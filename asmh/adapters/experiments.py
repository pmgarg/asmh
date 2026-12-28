"""The stores and the controller's replay of a research experiment (S2.6.1; FR-RS-08; LLD C09.9, C09.14 G03; SR-16;
trust-zones.yaml research_experiment).

One experiment task has one host directory per store of its profile, all under the runtime's workspace root:

* `scratch/<task id>`: the writable scratch workspace, a fresh repository that is never merged and is destroyed when the
  task has ended and its spikes are replayed. The run works here (`/workspace`);
* `experiment-inputs/<task id>/product`: the product repository's files at one commit, mounted read-only (`/product`);
  empty while the project has no repository;
* `experiment-inputs/<task id>/datasets`: the approved datasets, one file per digest, each hashed while it is copied,
  mounted read-only (`/datasets`);
* `experiment-inputs/<task id>/deps`: the controller's own copy of every admitted scratch dependency. Never mounted.

`record:experiment_workspace` is written once, before any run of the task gets the directories: the product commit, the
datasets and the environment digest a spike report must name. The scratch workspace is untrusted: the host never follows a
link in it, never runs its Git configuration, and puts a dependency there by renaming a finished directory into it.

`replay` runs the reported commands again: the committed tree of the run fetched into a clean clone, the controller's own
copies of the dependencies, the same image and read-only inputs, no network, no run socket. The commands write
`metrics.json`; a committed one is removed first. Nothing of the experiment runs in the control plane's process (ISO-4).
"""
from __future__ import annotations

import bisect
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import workdirs
from asmh.context.api import contains_secret
from asmh.core.api import PolicyDenied, PreconditionFailed, TreeRefused, Unavailable, agent_repository, documents, open_to_owner, \
    record_digest, thaw
from asmh.adapters.container import compat

PROFILE = "research_experiment"
RECORD = "experiment_workspace"
ACTOR = {"id": "asmh-adapter-manager", "kind": "service"}
SCRATCH = "scratch"
INPUTS = "experiment-inputs"
WORKDIR = "/workspace"
MODES = {"scratch_workspace": "rw", "product_snapshot": "ro", "dataset_registry": "ro"}
TASK_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
MOUNTS = {"product_snapshot": "/product", "dataset_registry": "/datasets"}
CANDIDATES = "paper-candidates"     # one repository of the controller for each project: the products of paper contracts (S5.2.3). Never mounted
NOTE_FILE = "asmh-experiment.json"
LOCK_FILE = "asmh-experiment.lock.json"
METRICS_FILE = "metrics.json"
MAX_METRICS_BYTES = 1 << 20
UPLOAD = "git -c uploadpack.allowAnySHA1InWant=true upload-pack"
REPLAY_TIMEOUT_S = 600
MAX_READ_FILES, MAX_READ_BYTES = 500, 8 << 20                       # committed inputs searched for the reported values
MAX_INPUTS, MAX_FILE_CHARS, MAX_SHOWN_CHARS = 50, 4000, 24_000     # of them kept for the reviewer
NUMBER = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?(?=(?:[A-Za-z]{1,3})?(?!\w))")     # a unit may follow it
SAME_VALUE = 1e-3                                                    # a copy may be rounded or altered in a late digit
WITHHELD = "(withheld: it looks like it holds a secret)"


def _stands_in(value: float, numbers: list[float]) -> bool:
    """`value` is one of the sorted `numbers`, but for rounding."""
    off = abs(value) * SAME_VALUE
    i = bisect.bisect_left(numbers, value - off)
    return i < len(numbers) and numbers[i] <= value + off


def store_paths(root: Path, task_id: Any) -> dict[str, Path]:
    """Host directory per store of an experiment task, from the task id alone."""
    if not isinstance(task_id, str) or not TASK_ID.fullmatch(task_id):
        raise PolicyDenied(f"not a task id: {task_id!r}")
    base = Path(root) / INPUTS / task_id
    return {"scratch_workspace": Path(root) / SCRATCH / task_id, "product_snapshot": base / "product",
            "dataset_registry": base / "datasets"}


def input_flags(paths: Mapping[str, Path]) -> list[str]:
    return [x for s, at in MOUNTS.items() for x in ("-v", f"{Path(paths[s]).resolve()}:{at}:ro")]


def _git(*args: str, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess:
    """Git with no configuration but the arguments': no system or user file, no hook, no monitor program."""
    e = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
         "GIT_TERMINAL_PROMPT": "0", **(env or {})}
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "safe.directory=*",
                           "-c", "user.name=asmh-adapter", "-c", "user.email=adapter@asmh.invalid", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", timeout=300, env=e)


def _ok(r: subprocess.CompletedProcess, what: str) -> str:
    if r.returncode != 0:
        raise PreconditionFailed(f"{what}: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def _open_to_run(path: Path) -> None:
    subprocess.run(["chmod", "-R", "a+rwX", str(path)], check=True)


class ExperimentWorkspaces:
    """`repo_of(project_id)` -> the product repository or None; `datasets_of(project_id)` -> {sha256 digest: host file} of
    the approved datasets; `adapter` runs the containers (its image, network and launcher)."""

    def __init__(self, engine: Any, adapter: Any, *, root: Path, repo_of: Callable[[str], Any] | None = None,
                 datasets_of: Callable[[str], Mapping[str, Any]] | None = None, replay_timeout_s: int = REPLAY_TIMEOUT_S):
        self.engine, self.adapter, self.root = engine, adapter, Path(root).resolve()
        self.repo_of, self.datasets_of = repo_of or (lambda pid: None), datasets_of or (lambda pid: {})
        self.replay_timeout_s = replay_timeout_s

    # ------------------------------------------------------------------ the stores
    def record(self, task_id: str) -> dict[str, Any] | None:
        """The task's record, only as this class wrote it: once, by the adapter manager, for this task."""
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", task_id)
            ev = None if p is None else next(iter(u.events.since(p.last_seq - 1, limit=1)), None)
        if p is None:
            return None
        writer = dict((ev.envelope.get("actor") if ev is not None else None) or {})
        d = thaw(p.data)
        if p.version != 1 or ev is None or ev.seq != p.last_seq or writer.get("id") != ACTOR["id"] \
                or d.get("task_id") != task_id:
            raise PreconditionFailed(f"experiment workspace record of {task_id} was not written once by the adapter manager")
        return d

    def prepare(self, task: Mapping[str, Any]) -> None:
        """Make the experiment task's stores, at the first call only. A crash before the record leaves
        directories no run received: they are made again. After the record a missing store refuses the start."""
        tid, pid = str(task.get("id")), str(task.get("project_id"))
        paths = store_paths(self.root, tid)
        if self.record(tid) is not None:
            for s, p in paths.items():
                if p.is_symlink() or not p.is_dir():
                    raise PreconditionFailed(f"{s} of experiment task {tid} is gone: not made again")
            return
        self._remove(tid)
        commit = self._product(pid, paths["product_snapshot"])
        datasets = self._datasets(pid, paths["dataset_registry"])
        image_id = getattr(self.adapter.rt, "image_id", None)
        env = {"image": self.adapter.image, "image_id": image_id(self.adapter.image) if callable(image_id) else None,
               "product_commit": commit, "datasets": datasets}
        note = {**env, "environment_digest": record_digest(env), "product": MOUNTS["product_snapshot"],
                "dataset_files": MOUNTS["dataset_registry"]}
        ws = paths["scratch_workspace"]
        ws.mkdir(parents=True)
        _ok(_git("init", "-q", str(ws)), "scratch workspace")
        if (base := self._base(tid)) is not None:
            _ok(_git("-C", str(ws), "fetch", "-q", "--no-tags", str(self.candidates(pid)), f"refs/candidates/{base}"), "the product to repair")
            _ok(_git("-C", str(ws), "reset", "-q", "--hard", base), "the product to repair")
        at = ws / NOTE_FILE                                  # an earlier run wrote this tree: its link or folder in this place is replaced, never followed
        shutil.rmtree(at) if at.is_dir() and not at.is_symlink() else at.unlink(missing_ok=True)
        at.write_text(json.dumps(note, indent=1, sort_keys=True) + "\n", "utf-8")
        for a in (("-C", str(ws), "add", "-f", NOTE_FILE), ("-C", str(ws), "commit", "-q", "--allow-empty", "-m", "scratch workspace")):
            _ok(_git(*a), "scratch workspace")
        _open_to_run(ws)
        self.engine.put_record(RECORD, tid, {"task_id": tid, **env, "environment_digest": note["environment_digest"]},
                               project_id=pid, actor=ACTOR, idempotency_key=f"experiment:{tid}")

    def _base(self, task_id: str) -> str | None:
        """The candidate that this task repairs, from the controller's own order on the task."""
        with self.engine.store.read() as u:
            t = u.projections.get("task", task_id)
        return ((t.data.get("paper_order") if t is not None else None) or {}).get("commit")

    def candidates(self, project_id: str) -> Path:
        """The controller's repository of the products that the runs of this project wrote for paper contracts."""
        if not isinstance(project_id, str) or not TASK_ID.fullmatch(project_id):
            raise PolicyDenied(f"not a project id: {project_id!r}")
        repo = self.root / CANDIDATES / project_id
        if not (repo / "HEAD").is_file():
            repo.mkdir(parents=True, exist_ok=True)
            _ok(_git("init", "-q", "--bare", str(repo)), "repository of the paper candidates")
        return repo

    def folders_of(self, project_id: str) -> list[Path]:
        """What this class keeps of a project on the disk, outside the sealed stores: its candidates, and the workspace and the inputs (a copy
        of the product, its datasets) of each of its tasks. A retirement deletes them (FR-OP-05)."""
        if not isinstance(project_id, str) or not TASK_ID.fullmatch(project_id):
            raise PolicyDenied(f"not a project id: {project_id!r}")
        with self.engine.store.read() as u:
            tasks = sorted(t.entity_id for t in u.projections.list("task") if t.data.get("project_id") == project_id)
        at = [self.root / CANDIDATES / project_id, *(self.root / part / t for t in tasks for part in (SCRATCH, INPUTS))]
        return [p for p in at if p.is_symlink() or p.exists()]

    def take(self, task_id: str, commit: Any) -> str | None:
        """Fetch the commit an ended run named from its scratch workspace into `candidates`. None: it is there now; else why not. Only objects
        cross, as in `_clone`."""
        rec = self.record(task_id)
        if rec is None:
            return "the task has no recorded workspace"
        if not isinstance(commit, str) or len(commit) != 40 or set(commit) - set("0123456789abcdef"):
            return "the run ended without a committed result"
        with self.engine.store.read() as u:
            repo = self.candidates(str(u.projections.get("task", task_id).data["project_id"]))
        ref = f"refs/candidates/{commit}"
        if _git("-C", str(repo), "rev-parse", "-q", "--verify", f"{ref}^{{commit}}").returncode == 0:
            return None
        ws = store_paths(self.root, task_id)["scratch_workspace"]
        if ws.is_symlink() or not ws.is_dir():
            return "the scratch workspace of the run is gone"
        open_to_owner(ws)
        try:
            with agent_repository(ws) as own:
                r = _git("-C", str(repo), "fetch", "-q", "--no-tags", "--no-recurse-submodules", "--upload-pack", UPLOAD, "--", str(own.dir), f"{commit}:{ref}")
        except TreeRefused as exc:
            return f"the scratch workspace of the run is no repository that can be read: {exc}"
        return None if r.returncode == 0 else f"commit {commit[:12]} is not in the scratch workspace of the run"

    def _product(self, project_id: str, target: Path) -> str | None:
        target.mkdir(parents=True)
        repo = self.repo_of(project_id)
        if repo is None:
            return None
        at = ("-C", str(repo))
        commit = _ok(_git(*at, "rev-parse", "--verify", "HEAD^{commit}"), "product snapshot")
        with workdirs.held("snapshot") as tmp:
            ix = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
            _ok(_git(*at, "read-tree", commit, env=ix), "product snapshot")
            _ok(_git(*at, "--work-tree", str(target), "checkout-index", "-a", f"--prefix={target}/", env=ix), "product snapshot")
        return commit

    def _datasets(self, project_id: str, target: Path) -> list[str]:
        target.mkdir(parents=True)
        out = []
        for digest, src in sorted(dict(self.datasets_of(project_id) or {}).items()):
            data = Path(src).read_bytes()
            if digest != "sha256:" + hashlib.sha256(data).hexdigest():
                raise PolicyDenied(f"dataset {digest} is not the approved file: the experiment is not started")
            (target / digest.replace(":", "-")).write_bytes(data)
            out.append(digest)
        return out

    # ------------------------------------------------------------------ admitted scratch dependencies
    def add_dependency(self, task_id: str, admission_id: str, entry: Mapping[str, Any],
                       install: Callable[[Path], Any]) -> None:
        """`install(target)` is the dependency controller's verified install of a SCRATCH admission. It writes a directory
        only the host can reach; the scratch workspace gets a copy, then the lockfile."""
        if self.record(task_id) is None:
            raise PreconditionFailed(f"task {task_id} has no experiment workspace")
        base = self.root / INPUTS / task_id
        deps, name = base / "deps", f"asmh-deps-{admission_id}"
        deps.mkdir(exist_ok=True)
        if not (deps / name).is_dir():
            staged = Path(tempfile.mkdtemp(prefix=".staging-", dir=base))
            install(staged)
            (staged / LOCK_FILE).write_text(json.dumps(entry, sort_keys=True), "utf-8")
            os.rename(staged, deps / name)
        self._place(base, name, store_paths(self.root, task_id)["scratch_workspace"])

    def _locks(self, base: Path) -> list[Any]:
        return [documents.read(d / LOCK_FILE, "the lock of an admitted dependency") for d in sorted((base / "deps").glob("asmh-deps-*"))]

    def _place(self, base: Path, name: str, ws: Path) -> None:
        """Copy one dependency and the lockfile into a workspace the agent writes, by rename through its directory handle:
        an entry the agent made in its place (a link, a directory) is refused or replaced, never followed."""
        staged = Path(tempfile.mkdtemp(prefix=".place-", dir=base))
        fd = os.open(ws, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            shutil.copytree(base / "deps" / name, staged / name, symlinks=True)
            (staged / LOCK_FILE).write_text(json.dumps({"scope": "SCRATCH", "admissions": self._locks(base)}, indent=1,
                                                       sort_keys=True) + "\n", "utf-8")
            _open_to_run(staged)
            try:
                os.rename(staged / name, name, dst_dir_fd=fd)
                os.rename(staged / LOCK_FILE, LOCK_FILE, dst_dir_fd=fd)
            except OSError as e:
                raise PreconditionFailed(f"the scratch workspace holds something at {name} or {LOCK_FILE}: {e.strerror}") from None
        finally:
            os.close(fd)
            shutil.rmtree(staged, ignore_errors=True)

    # ------------------------------------------------------------------ the replay (SR-16)
    def replay(self, task_id: str, commit: Any, report: Mapping[str, Any]) -> dict[str, Any]:
        """{metrics, problem, commit, exit, output_digest, inputs}: the metrics the reported commands produce again, or none and
        why. A replay shows that the commands give these numbers again, not that they compute them: a command that copies a
        committed file does too. `inputs` (see `_inputs`) lets the person and the independent checker see which it was.
        Unavailable: the sandbox itself did not start or did not answer, which says nothing about the spike."""
        rec = self.record(task_id)
        out: dict[str, Any] = {"metrics": [], "commit": commit, "exit": None, "output_digest": None, "inputs": []}
        if rec is None:
            return {**out, "problem": "the experiment task has no recorded workspace"}
        if report.get("environment_digest") != rec["environment_digest"]:
            return {**out, "problem": "the report names another environment than the one the experiment ran in"}
        if not isinstance(commit, str) or len(commit) != 40 or set(commit) - set("0123456789abcdef"):
            return {**out, "problem": "the experiment run ended without a committed result"}
        base, paths = self.root / INPUTS / task_id, store_paths(self.root, task_id)
        work = Path(tempfile.mkdtemp(prefix=".replay-", dir=base))
        clone = work / "workspace"
        try:
            open_to_owner(paths["scratch_workspace"])        # what the agent closed against its own user (V-YDD-03)
            problem = self._clone(paths["scratch_workspace"], commit, clone)
            if problem:
                return {**out, "problem": problem}
            out["inputs"] = self._inputs(clone, commit, report)
            shutil.rmtree(clone / ".git")          # the commands get the committed tree alone: what is removed below, or stood in
                                                   # an earlier commit, could else be read back from the history unseen
            for n in [METRICS_FILE, LOCK_FILE, *(p.name for p in clone.glob("asmh-deps-*"))]:
                p = clone / n
                shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink(missing_ok=True)
            for d in sorted((base / "deps").glob("asmh-deps-*")):
                self._place(base, d.name, clone)
            _open_to_run(clone)
            flags = compat.sandbox_flags(network=self.adapter.network, workspace=clone, workspace_mode="rw", bundle=None) \
                + input_flags(paths) + ["-e", "ASMH_SEEDS=" + ",".join(str(int(s)) for s in report.get("seeds") or ())]
            script = 'for c in "$@"; do sh -ec "$c" || exit $?; done'
            code, text = self.adapter.rt.run_once(
                self.adapter.image, ["timeout", "-k", "5", str(self.replay_timeout_s), "sh", "-c", script, "replay",
                                     *map(str, report["commands"])], flags, self.replay_timeout_s + 60)
            if code == 125:
                raise Unavailable(f"the replay sandbox did not start: {text[:300]}")
            if (code, text) == (124, "timeout"):       # the runtime's own limit: the commands' limit inside, a minute shorter, never ended them
                raise Unavailable("the replay sandbox did not end, not even at the time limit of its commands")
            out.update(exit=code, output_digest="sha256:" + hashlib.sha256(text.encode()).hexdigest())
            if code != 0:
                return {**out, "problem": f"the reported commands ended with exit code {code}"}
            open_to_owner(clone)
            metrics, problem = self._metrics(clone)
            return {**out, "metrics": metrics, "problem": problem}
        finally:
            workdirs.remove_tree(work)

    @staticmethod
    def _clone(source: Path, commit: str, clone: Path) -> str | None:
        """The run's committed tree in a repository the controller made: only objects cross, so no configuration, hook or
        filter program of the agent's repository applies."""
        _ok(_git("init", "-q", str(clone)), "replay clone")
        try:
            with agent_repository(source) as own:
                r = _git("-C", str(clone), "fetch", "-q", "--no-tags", "--no-recurse-submodules", "--upload-pack", UPLOAD, "--",
                         str(own.dir), commit)
        except TreeRefused as exc:
            return f"the scratch workspace of the experiment run is no repository that can be read: {exc}"
        if r.returncode == 0:
            r = _git("-C", str(clone), "checkout", "-q", "--detach", commit)
        return None if r.returncode == 0 else f"commit {commit[:12]} of the experiment run is not in its scratch workspace"

    @staticmethod
    def _inputs(clone: Path, commit: str, report: Mapping[str, Any]) -> list[dict[str, Any]]:
        """What the experiment run committed for its commands to read, from the commit's own blobs (never through the work
        tree, where a link could point elsewhere): path, kind, size, digest, the start of its text, and `holds`, the reported
        metrics whose value stands in it as a number. `read` False: too large, or past the limits, so nothing is known about it.
        Files holding a reported value come first, then those nobody read. The controller's note is listed like any file: the
        run can write it. Text that looks like it holds a secret is withheld (it goes to a model and into records)."""
        def git(*args: str) -> bytes:
            r = subprocess.run(["git", "-C", str(clone), "-c", "core.hooksPath=/dev/null", *args], capture_output=True, timeout=60,
                               env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1"})
            if r.returncode != 0:
                raise PreconditionFailed(f"committed inputs of the experiment: {r.stderr.decode('utf-8', 'replace')[:200]}")
            return r.stdout
        entries = []
        for line in git("ls-tree", "-r", "-l", "-z", commit).split(b"\0"):
            if not line:
                continue
            meta, _, raw = line.partition(b"\t")
            mode, _kind, blob, size = meta.decode("ascii").split()
            path = raw.decode("utf-8", "replace")
            if path in (LOCK_FILE, METRICS_FILE) or path.startswith("asmh-deps-") or size == "-":
                continue                              # removed before the commands run
            entries.append((int(size), path, mode, blob))
        rows, budget, files, values = [], MAX_READ_BYTES, 0, [(f"{m['name']}/{m['option']}", float(m["value"])) for m in report.get("metrics") or ()]
        for size, path, mode, blob in sorted(entries):          # small ones first: one large file hides no other
            row = {"path": path[:300], "kind": "link" if mode == "120000" else "file", "bytes": size, "digest": None,
                   "text": None, "holds": [], "read": False}
            if files < MAX_READ_FILES and size <= budget:
                files, budget = files + 1, budget - size
                data = git("cat-file", "blob", blob)
                text = data.decode("utf-8", "replace")
                numbers = sorted({float(n) for n in NUMBER.findall(text)})
                row.update(read=True, digest="sha256:" + hashlib.sha256(data).hexdigest(), text=WITHHELD if contains_secret(text) else None if b"\0" in data else text,
                           holds=sorted({name for name, v in values if _stands_in(v, numbers)}))
            rows.append(row)
        rows.sort(key=lambda r: (not r["holds"], r["read"], r["path"]))           # then what nobody has read, by name
        left = MAX_SHOWN_CHARS
        for r in rows:
            if r["text"] is not None:
                n = min(left, MAX_FILE_CHARS)
                r["cut"], r["text"] = len(r["text"]) > n, r["text"][:n]
                left -= len(r["text"])
        more = len(rows) - MAX_INPUTS
        return rows[:MAX_INPUTS] + ([{"path": f"({more} more files, none shown)", "kind": "omitted", "bytes": None, "digest": None,
                                      "text": None, "holds": sorted({h for r in rows[MAX_INPUTS:] for h in r["holds"]}),
                                      "read": all(r["read"] for r in rows[MAX_INPUTS:])}]
                                    if more > 0 else [])

    @staticmethod
    def _metrics(clone: Path) -> tuple[list[dict[str, Any]], str | None]:
        try:
            fd = os.open(clone / METRICS_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return [], f"the reported commands wrote no {METRICS_FILE}"
        except OSError as e:
            return [], f"{METRICS_FILE} cannot be read: {e.strerror}"
        try:                                        # a folder of this name opens too, and Python's own file object refuses one with an error
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_METRICS_BYTES:
                return [], f"{METRICS_FILE} is not a file of at most {MAX_METRICS_BYTES} bytes"
            with os.fdopen(fd, "rb", closefd=False) as f:
                raw = f.read(MAX_METRICS_BYTES)
        finally:
            os.close(fd)
        try:
            rows = json.loads(raw)
            out = [{"name": r["name"], "option": r["option"], "value": r["value"]} for r in rows]
            good = bool(out) and all(isinstance(r["name"], str) and isinstance(r["option"], str) and type(r["value"]) in (int, float)
                                     and math.isfinite(r["value"]) for r in out)
        except OverflowError:                       # FR-13-3: a whole number beyond every float
            good = False
        except (ValueError, TypeError, KeyError, RecursionError):
            return [], f"{METRICS_FILE} is not a list of {{name, option, value}}"
        if not good:
            return [], f"{METRICS_FILE} has a row without a name, an option and a finite number"
        return out, None

    # ------------------------------------------------------------------ the end of the task
    def destroy(self, task_id: str) -> bool:
        """Remove the task's stores (scratch_workspace: "destroyed with the task"). The record stays."""
        there = any((self.root / k / task_id).exists() for k in (SCRATCH, INPUTS))
        if there:
            self._remove(task_id)
        return there

    def _remove(self, task_id: str) -> None:
        for p in (store_paths(self.root, task_id)["scratch_workspace"], self.root / INPUTS / task_id):
            if p.is_symlink():
                raise PreconditionFailed(f"{p} is a link: not removed")
            if p.exists() and not workdirs.remove_tree(p):          # the agent may have closed or nested its folders
                raise PreconditionFailed(f"{p} cannot be removed completely")


__all__ = ["ExperimentWorkspaces", "INPUTS", "METRICS_FILE", "MOUNTS", "PROFILE", "RECORD", "SCRATCH", "WORKDIR",
           "MODES", "input_flags", "store_paths"]
