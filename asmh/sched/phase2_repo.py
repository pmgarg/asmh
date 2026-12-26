"""Phase 2 wiring of C08 repository understanding (S2.1.1, S2.1.2; FR-RU-01, FR-RU-02) into the running plane.

:class:`RepositoryUnderstanding` is one project's controller job (no agent, no model):

* :meth:`step` keeps ONE record:repository_index of the project's CURRENT verified baseline (baseline 0 of an accepted
  intake counts, CR-0010). It exports the baseline's exact tree with the controller's own git into a new directory,
  checks that commit and tree are the baseline record's, builds the index, discovers the build and test commands and
  runs them once through the ``runner`` port (`CommandRunner`, MICROVM only: `validate` refuses any other class). The
  record binds commit, tree and baseline id, and the digest of the stored index body; the body itself is a file of the
  plane's work directory, read back only at that digest.
* :meth:`impact_of` gives the K5 impact-analysis-report of one candidate against that index: record:impact_analysis,
  bound to candidate, index record and index digest. REFUSED (no report, so the verifier runs the FULL suite: FR-VR-07)
  when there is no index, the index is of another commit or tree than the current baseline (stale), its stored body is
  missing or altered, its record was not written by this controller or names another project, or the change cannot be
  read. A refusal is recorded with its reason; it is never an empty analysis.
* :meth:`build_job` wraps the plane's ``build_job`` port: the same job plus ``impact_report`` and ``test_components``.
  An APPROXIMATE report has scope EXPANDED or FULL_SUITE (K5), so it can only widen what level 1 runs.

What stays full whatever this reports: the merge-tree verification and every release-scope run take no impact report.
* the coverage map (C08.2) is what each of the project's own tests executed in the full-suite run of the baseline's own merge
  tree (``executed_of``: the verification controller's attempt on exactly that tree). No such run (baseline 0), a test it did
  not see, a file no test executed: MISSING_COVERAGE, and the scope stays EXPANDED. The candidate's process reports it, so a
  false map can only narrow which own tests its successor's level 1 runs before the merge tree runs them all.
* the tests linked to an affected requirement (C08.3) come from the VALIDATED trace links of the same baseline (``trace_of``:
  asmh.sched.phase2_trace.TraceControl.links_of). Links that are missing, proposed or of another tree leave the affected
  code MISSING_COVERAGE: they widen the scope, never narrow it."""
from __future__ import annotations

import copy
import gzip
import hashlib
import json
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import workdirs
from asmh.core.api import AsmhError, Conflict, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.repo.api import (WHOLE_REPOSITORY, CommandRunner, CoverageMap, RepoIndex, RunOutcome, analyse, build_index, component_of, diff_change,
                           discover, git_text, mutation_scope, run_order, validate)
from asmh.req.api import is_brownfield
from asmh.schemas.registry import k5
from asmh.sched.integration.controller import BASELINE_RECORD, INTEGRATION_CONTROLLER, latest_verified_baseline
from asmh.verify.api import ExecutorUnavailable

INDEX_RECORD = "repository_index"
INTAKE = "intake"                      # the "baseline" of an index made before discovery: the repository a project starts on
IMPACT_RECORD = "impact_analysis"
INDEXER = {"id": "asmh-repository-indexer", "kind": "service"}
IMPACT_SCHEMA = "artifacts/impact-analysis-report.schema.json"



def _stable(kind: str, *parts: str) -> str:
    h = hashlib.sha256("\0".join((kind, *parts)).encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def _git(root: Path, *a: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *a], capture_output=True)
    if r.returncode != 0:
        raise ValidationError(f"git {a[0]}: {git_text(r.stderr).strip()[:300]}")
    return git_text(r.stdout).strip()


def _why(e: Exception) -> str:
    """What an exception says, as text a record can hold."""
    return f"{type(e).__name__}: {e}"[:500].encode("utf-8", "backslashreplace").decode()


def provenance_problem(view: ReadView, record_type: str, rid: str, writer: Mapping[str, str], *,
                       last_only: bool = False) -> str | None:
    """Why the current content of record:<record_type> `rid` is not what `writer` committed (None: it is): never
    written, any version written by another identity, an event that does not match its own hash or its successor's
    link, or a projection that differs from the last event. ``last_only``: only the last version must be the writer's
    (a record whose earlier versions another identity wrote, e.g. a design made before the compiler was deployed)."""
    etype = f"record:{record_type}"
    try:
        evs = view.record_provenance(etype, rid)
    except AsmhError as e:
        return f"{record_type} {rid}: {e}"
    p = view.projection(etype, rid)
    if p is None or not evs:
        return f"{record_type} {rid} has no committed event"
    if any(thaw(e.envelope.get("actor")) != dict(writer) for e in (evs[-1:] if last_only else evs)):
        return f"{record_type} {rid} was not written by {writer['id']}"
    after = thaw(evs[-1].payload).get("projection") or {}
    if after.get("data") != thaw(p.data):
        return f"{record_type} {rid} is not what its last committed event recorded"
    return None


def brownfield_index_verified(view: ReadView, project_id: str, baseline: Mapping[str, Any]) -> bool:
    """The depth selector's brownfield port (C09.1 rule 2) read in the guard's own view: the commit the discovery
    report names was indexed for THIS project by the repository indexer, with parsed or tracked source in it. No
    record, a FAILED index, an index of another commit or project, or an empty repository is not verified."""
    commit = str((baseline or {}).get("repo_commit") or "")
    rid = _stable(INDEX_RECORD, project_id, commit)
    p = view.projection(f"record:{INDEX_RECORD}", rid)
    if not commit or p is None or provenance_problem(view, INDEX_RECORD, rid, INDEXER):
        return False
    d = thaw(p.data)
    cov = d.get("coverage") or {}
    return (d.get("status") == "INDEXED" and d.get("project_id") == project_id and d.get("commit") == commit
            and bool(cov.get("supported_source_files") or cov.get("unsupported_source")))


brownfield_index_verified.needs_view = True


def intake_index(view: ReadView, project_id: str) -> dict[str, Any] | None:
    """{"repo_commit", "index_ref"} of the existing repository a project starts on, as its discovery report has to name them: the index
    the repository indexer made before discovery (:meth:`RepositoryUnderstanding.step`). None: there is none (yet)."""
    for p in sorted(view.projections(f"record:{INDEX_RECORD}"), key=lambda p: p.entity_id):
        if p.data.get("project_id") == project_id and p.data.get("status") == "INDEXED" and p.data.get("baseline") == INTAKE \
                and provenance_problem(view, INDEX_RECORD, p.entity_id, INDEXER) is None:
            return {"repo_commit": p.data["commit"], "index_ref": {"artifact_id": p.entity_id, "digest": p.data["index_digest"]}}
    return None


def intake_index_problem(view: ReadView, project_id: str, baseline: Mapping[str, Any] | None) -> str | None:
    """Why a discovery report's ``brownfield_baseline`` is not the repository the owner will be asked to accept (None: it is)."""
    want, got = intake_index(view, project_id), thaw(baseline or {})
    if want is None:
        return "the project's repository is not indexed yet: there is no repository baseline to report"
    if (got.get("repo_commit"), got.get("index_ref")) != (want["repo_commit"], want["index_ref"]):
        return f"brownfield_baseline must name the indexed repository of this project: {json.dumps(want)}"
    return None


PYTHON_PROGRAMS = frozenset({"python", "python3", "pytest", "uv", "poetry", "hatch"})
OTHER_PROGRAMS = {"npm": "node", "npx": "node", "yarn": "node", "pnpm": "node", "node": "node", "go": "go", "cargo": "rust",
                  "mvn": "java", "./mvnw": "java", "gradle": "java", "./gradlew": "java"}
CXX_SOURCES = (".c", ".cc", ".cpp", ".cxx")


def toolchain_of(argvs: Iterable[Sequence[str]], root: str | Path) -> str:
    """Which toolchain the commands need: "cxx" for CMake, or for a make build of a repository with C or C++ sources and no
    Python command; "node", "go", "rust" or "java" when every command is one of that language (no toolchain is built for those: they
    are unavailable, by name); else "python"."""
    programs = {next((x for x in (a[3:] if a[:2] == ["env", "-C"] else a)), "") for a in map(list, argvs)}
    if programs & {"cmake", "ctest"}:
        return "cxx"
    if "make" in programs and not programs & PYTHON_PROGRAMS and any(
            p.suffix in CXX_SOURCES for p in Path(root).rglob("*") if ".git" not in p.parts):
        return "cxx"
    if programs and programs <= set(OTHER_PROGRAMS):
        return OTHER_PROGRAMS[min(programs)]
    return "python"


# the image's Python is read-only: the repository is installed into an environment of the session that sees the image's packages
_PYTHON_ENV = (
    'python -m venv --without-pip "$o/venv"',
    'python -c "import site, sys; print(\\"\\n\\".join(p for p in sys.path if p.endswith(\\"-packages\\")))" > "$o/image.pth"',
    'mv "$o/image.pth" "$("$o/venv/bin/python" -c "import sysconfig; print(sysconfig.get_path(\\"purelib\\"))")/image.pth"',
    'printf \'#!/bin/sh\\nexec python -m pytest "$@"\\n\' > "$o/venv/bin/pytest"; chmod +x "$o/venv/bin/pytest"',
    'export PATH="$o/venv/bin:$PATH" VIRTUAL_ENV="$o/venv"',
)


def session_script(argvs: Sequence[Sequence[str]], timeout_s: int, *, python: bool = True) -> str:
    """The POSIX shell session that runs the commands one after the other on ONE scratch copy of the read-only tree, so a test
    finds what the install and the build made. Per command: its exit code, start and end time and the end of its output, as
    files of the build's output folder. Without network: a dependency that is not in the image makes the command fail."""
    lines = ['o="$ASMH_BUILD_OUT/session"', 'mkdir -p "$o/src" "$o/home" "$o/res"', 'cp -R /ws/. "$o/src" || exit 90',
             'cd "$o/src" || exit 90',
             # the tree carries no Git history: a version derived from tags has none to read
             'export HOME="$o/home" PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 '
             'SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0', *(_PYTHON_ENV if python else ())]
    for n, argv in enumerate(argvs):
        lines += [f'date +%s > "$o/res/{n}.start"',
                  f'timeout -s KILL {int(timeout_s)} {shlex.join(argv)} > "$o/log" 2>&1 < /dev/null; c=$?',
                  f'date +%s > "$o/res/{n}.end"; tail -c 1500 "$o/log" > "$o/res/{n}.log"; echo "$c" > "$o/res/{n}.exit"']
    return "\n".join(lines + ["exit 0"])


class ExecutorCommandRunner:
    """The discovery's `CommandRunner` over the plane's isolated executor (C19): the job tree is mounted read-only and
    network-less, exactly as a candidate build, and all commands run in one sandbox on a scratch copy in the build's output
    folder. ``toolchains``: {"cxx" | "python": executor, or the ExecutorUnavailable that says why there is none}; a toolchain it does
    not name is unavailable. None: ``executor`` runs every repository. ``isolation_for`` is the class the executor that would run reports; `validate` runs nothing on a class
    that is not a microVM. An exit code is what the repository's own command returned; a missing one is a failure.

    An image name is a mutable tag. Its content id is read once, when the runner is composed (at its first use when the image was not
    there yet), and every later run and check uses that id, never the tag: one record holds the outcomes of one image. A microVM executor
    boots a private copy of its rootfs. :meth:`content_id` lets the index job see that the record in force is of another one."""

    def __init__(self, executor: Any, toolchains: Mapping[str, Any] | None = None):
        self.executor, self.toolchains = executor, dict(toolchains) if toolchains is not None else None
        self._pinned: dict[str, tuple[Any, dict[str, str]]] = {}             # kind -> (executor of the image id, {image, image_id})
        self._rootfs: dict[str, str] = {}
        for kind, ex in (self.toolchains or {}).items():
            try:
                self._pin(kind, ex)
            except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
                continue                                                     # named by :meth:`toolchain` when it is needed

    def _pin(self, kind: str, ex: Any) -> tuple[Any, dict[str, str]]:
        if kind in self._pinned:
            return self._pinned[kind]
        tag = getattr(ex, "image", None)
        if tag is None:
            return ex, {}
        got = ex.identity().get("image_id")
        if not got:
            raise ExecutorUnavailable(f"the image {tag} has no content id")
        pinned = copy.copy(ex)
        pinned.image = got
        self._pinned[kind] = pinned, {"image": tag, "image_id": got}
        return self._pinned[kind]

    def content_id(self, kind: str) -> str | None:
        """The content id of the image or rootfs this runner runs ``kind`` with; None: there is none now."""
        ex = self.executor if self.toolchains is None else self.toolchains.get(kind)
        if ex is None or isinstance(ex, Exception):
            return None
        try:
            if (rootfs := getattr(ex, "trial_rootfs", None)) is not None:
                if kind not in self._rootfs:
                    with Path(rootfs).open("rb") as f:
                        self._rootfs[kind] = "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()
                return self._rootfs[kind]
            return self._pin(kind, ex)[1].get("image_id")
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
            return None

    def executor_for(self, argvs, root) -> Any:
        kind = toolchain_of(argvs, root)
        got = self.executor if self.toolchains is None else self.toolchains.get(kind)
        if got is None:
            raise ExecutorUnavailable(f"this deployment has no {kind} discovery toolchain")
        if isinstance(got, Exception):
            raise got
        return self._pin(kind, got)[0]

    def toolchain(self, argvs, root) -> dict[str, Any]:
        """What would run the commands: {kind, and the image or rootfs the executor's identity names}, or {kind, unavailable: why}."""
        out: dict[str, Any] = {"kind": toolchain_of(argvs, root)}
        try:
            got = self.executor_for(argvs, root).identity()
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
            return {**out, "unavailable": f"{e}"[:400] or type(e).__name__}
        got = {**got, **self._pinned.get(out["kind"], (None, {}))[1]}         # the name the deployment gave, beside the id
        return {**out, **{k: str(got[k]) for k in ("image", "image_id", "trial_rootfs", "isolation") if got.get(k)}}

    def isolation_for(self, argvs, root) -> str:
        return str(self.executor_for(argvs, root).identity().get("isolation") or "UNDECLARED")

    def run_all(self, argvs, *, cwd: str, commit: str, timeout_s: int) -> list[RunOutcome]:
        argvs = [list(a) for a in argvs]
        ex = self.executor_for(argvs, cwd)
        ident = ex.identity()
        isolation, content = str(ident.get("isolation") or "UNDECLARED"), str(ident.get("image_id") or ident.get("trial_rootfs") or "")
        with workdirs.held("disc") as tmp:
            ws, out = Path(tmp) / "ws", Path(tmp) / "out"
            shutil.copytree(cwd, ws, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            ws.chmod(0o755)                     # the job's checkout folder is private to this user; the sandbox is another one
            try:
                r = ex.build(ws, ["sh", "-c", session_script(
                    argvs, timeout_s, python=toolchain_of(argvs, cwd) == "python")], timeout_s * len(argvs) + 60, out)
                return [replace(self._outcome(out / "session" / "res", n, r, isolation), toolchain=content) for n in range(len(argvs))]
            finally:
                if (release := getattr(ex, "release", None)) is not None and out.exists():
                    release(out)                          # the sandbox identity's files, so the scratch folder can go

    def run(self, argv, *, cwd: str, commit: str, timeout_s: int) -> RunOutcome:
        return self.run_all([argv], cwd=cwd, commit=commit, timeout_s=timeout_s)[0]

    @staticmethod
    def _outcome(res: Path, n: int, r: Any, isolation: str) -> RunOutcome:
        def read(name: str) -> str:
            p = res / f"{n}.{name}"
            # a repository's command can write here: a link is not followed, and what is read is bounded
            if res.is_symlink() or res.parent.is_symlink() or p.is_symlink() or not p.is_file():
                return ""
            with p.open("rb") as f:
                return f.read(4096).decode("utf-8", "replace").strip()
        code, log = read("exit"), read("log")
        known = code.isdigit() and not r.timed_out
        start, end = read("start"), read("end")
        body = json.dumps({"exit": code, "timed_out": r.timed_out, "log": log}).encode()
        failed = not known or int(code) != 0
        return RunOutcome(int(code) if known else -1, float(int(end) - int(start)) if start.isdigit() and end.isdigit()
                          else 0.0, "sha256:" + hashlib.sha256(body).hexdigest(), isolation,
                          bool(r.timed_out) or code == "137", (log or r.log_tail)[-600:] if failed else "")


def accepted_repository(engine: Any, project_id: str) -> str | None:
    """The commit of the existing repository the owner accepted at the project's intake (CR-0010): its baseline 0 as the integration
    controller wrote it. None: ASMH created the repository, or the record is another writer's."""
    with engine.store.read() as u:
        v = ReadView(u)
        for p in u.projections.list(f"record:{BASELINE_RECORD}"):
            if (p.data.get("project_id") == project_id and p.data.get("sequence") == 0
                    and p.data.get("intake") == "BROWNFIELD_BASELINE_INDEX"
                    and provenance_problem(v, BASELINE_RECORD, p.entity_id, INTEGRATION_CONTROLLER) is None):
                return p.data.get("commit")
    return None


class RepositoryUnderstanding:
    def __init__(self, engine: Any, project_id: str, *, repo_of: Callable[[str], Any], workdir: Path,
                 clock: Callable[[], str], runner: CommandRunner | None = None, command_timeout_s: int = 1800,
                 safety_critical_of: Callable[[str], Any] | None = None,
                 executed_of: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 trace_of: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 marked_of: Callable[[], Iterable[str]] = tuple,
                 accept: Callable[[str], Mapping[str, Any] | None] | None = None):
        """``marked_of()``: the components the project's active profile marks safety-critical (CR-0062). ``executed_of(baseline)`` -> {attempt, coverage {own test: definitions executed}} of the verified run of exactly
        the baseline's tree (asmh.sched.phase2_trace.TraceControl.run_of); None or an empty coverage: no map. ``trace_of(baseline)`` -> {trace,
        unknown, report} (TraceControl.links_of); None: no link is known."""
        self.engine, self.project_id, self.repo_of = engine, project_id, repo_of
        self.workdir, self.clock, self.runner = Path(workdir), clock, runner
        self.command_timeout_s = command_timeout_s
        self.executed_of, self.trace_of, self.accept = executed_of, trace_of, accept
        self.safety_critical_of, self.marked_of = safety_critical_of or self._critical, marked_of
        self._loaded: tuple[str, RepoIndex] | None = None

    def _critical(self, project_id: str) -> tuple[str, ...]:
        """The safety-critical components (C08.3): the marks of the project's active profile (CR-0062), and every component of a project
        the owner classed HIGH or CRITICAL or gave no class. A profile only adds marks."""
        with self.engine.store.read() as u:
            p = u.projections.get("project", project_id)
        return tuple(self.marked_of()) if p is not None and p.data.get("risk_class") in ("LOW", "MEDIUM") else ("*",)

    def _marks(self, ix: RepoIndex) -> tuple[str, ...]:
        """The marks for this index. A mark that names no component of it (renamed, misspelt) cannot be placed, so it marks all. Only code that
        defines something, or that nobody could read, and is no test makes a component here: a README, a settings file, an empty
        `__init__.py` or an old test left under the old name does not keep the mark there. A component of data alone marks all, too; "." (what stands
        in no folder) cannot be renamed."""
        marks = tuple(self.safety_critical_of(self.project_id) or ())
        code = {s.file for s in ix.symbols.values()}
        known = {"."} | {component_of(p, ix) for p, f in ix.files.items() if not f.get("test") and (
            f["role"] == "unsupported_source" or f["role"] == "source" and (p in code or p in ix.unparsed))}
        lost = [m for m in marks if m != "*" and not any(c == m or c.startswith(m + "/") for c in known)]
        return ("*",) if lost else marks

    # ------------------------------------------------------------------------------------------------ the job
    def step(self, project_id: str | None = None) -> list[dict]:
        """Index the current baseline when it has no index record yet. A failure of any kind is recorded (FAILED, with its reason), so it
        is not tried again on the same baseline, and is not a verification result: candidates then get the full suite. A toolchain that was unavailable is named in the
        record and in the action; the commands are tried again once it is there. Outcomes of another image or rootfs than the one this
        deployment runs are discovered anew: a new version of the record, whose ``rediscovered`` and whose action say what changed."""
        pid = self.project_id
        if project_id not in (None, pid):
            return []
        base = latest_verified_baseline(self.engine, pid)
        if self.repo_of(pid) is None:
            return []
        if base is None and self._brownfield():
            try:
                base = self.accept(pid) if self.accept is not None else None
            except AsmhError as e:
                return [{"action": "INTAKE_BASELINE_REFUSED", "reason": _why(e)}]
            base = base or self._intake()
        if base is None:
            return []
        rec = self._record(base["commit"])
        changed = self._toolchain_changed(thaw(rec.data)) if rec is not None else None
        if rec is not None and rec.data.get("status") == "FAILED" and rec.data.get("baseline") == base["id"]:
            return []                                                     # one attempt per baseline record: visible
        if rec is not None and rec.data.get("status") == "INDEXED" and self._problem(rec, base) is None \
                and not self._toolchain_is_back(thaw(rec.data)) and not changed:
            return []
        try:
            data = self._index(base)
        except Exception as e:                    # what a repository of any shape can raise ends here, named in the record
            data = {"status": "FAILED", "reason": _why(e)}
        if changed:
            data["rediscovered"] = changed
        data = {**data, "commit": base["commit"], "tree": base["tree"], "baseline": base["id"], "at": self.clock()}
        try:
            self._put(INDEX_RECORD, self._index_id(base["commit"]), data, rec.version if rec is not None else 0)
        except Conflict:
            return []                                                     # another process indexed it first
        return [{"action": f"REPOSITORY_{'INDEXED' if data['status'] == 'INDEXED' else 'INDEX_FAILED'}",
                 "commit": base["commit"], **({"reason": data["reason"]} if data["status"] == "FAILED" else {}),
                 **({"discovery": why} if (why := (data.get("toolchain") or {}).get("unavailable")) else {}),
                 **({"rediscovered": changed} if changed else {})}]

    def _brownfield(self) -> bool:
        with self.engine.store.read() as u:
            p = u.projections.get("project", self.project_id)
        return p is not None and is_brownfield(thaw(p.data))

    def waits(self, view: ReadView) -> str | None:
        """Why the project's discovery cannot start yet: its report names the index of the repository it starts on."""
        p = view.projection("project", self.project_id)
        if p is None or not is_brownfield(thaw(p.data)) or self.repo_of(self.project_id) is None or intake_index(view, self.project_id):
            return None
        failed = next((r.data.get("reason") for r in view.projections(f"record:{INDEX_RECORD}") if r.data.get("project_id") == self.project_id
                       and r.data.get("baseline") == INTAKE and r.data.get("status") == "FAILED"), None)
        return "the existing repository is not indexed yet (S2.1.1): the discovery report has to name its index" + (
            f"; the last attempt failed: {failed}" if failed else "")

    def _intake(self) -> dict[str, Any] | None:
        """The repository a brownfield project starts on, while discovery has not reported it: the head of its main branch. The first one
        indexed stays, so the report, the owner's approval and baseline 0 name one commit."""
        with self.engine.store.read() as u:
            v = ReadView(u)
            p, have = v.projection("project", self.project_id), intake_index(v, self.project_id)
        if have is not None or p.data.get("discovery_report") or p.state not in ("INTAKE", "DISCOVERY"):
            return None
        src = Path(self.repo_of(self.project_id))
        try:
            commit = _git(src, "rev-parse", "--verify", "refs/heads/main^{commit}")
        except ValidationError:
            commit = _git(src, "rev-parse", "--verify", "HEAD^{commit}")
        return {"id": INTAKE, "commit": commit, "tree": _git(src, "rev-parse", f"{commit}^{{tree}}")}

    def _toolchain_changed(self, d: Mapping[str, Any]) -> str | None:
        """Why the recorded outcomes are not of the toolchain this deployment runs (None: they are, or nothing ran, or there is none now)."""
        t = d.get("toolchain") or {}
        was, probe = t.get("image_id") or t.get("trial_rootfs"), getattr(self.runner, "content_id", None)
        now = probe(t["kind"]) if was and probe is not None else None
        return f"the {t['kind']} toolchain is another one: {was} -> {now}" if now and now != was else None

    def _toolchain_is_back(self, d: Mapping[str, Any]) -> bool:
        if self.runner is None or not (d.get("toolchain") or {}).get("unavailable"):
            return False
        argvs = [c["argv"] for c in d["discovery"]["commands"] if c["kind"] in ("INSTALL", "BUILD", "TEST")]
        return "unavailable" not in self.runner.toolchain(argvs, self._root(d["commit"]))

    def _index(self, base: Mapping[str, Any]) -> dict[str, Any]:
        root = self._checkout(base)
        ix = build_index(root, base["commit"])
        disc = discover(root, base["commit"])
        toolchain = None
        if self.runner is not None:
            todo = run_order(disc)
            probe = getattr(self.runner, "toolchain", None)
            toolchain = probe([c.argv for c in todo], root) if probe is not None and todo else None
            try:
                if toolchain is not None and "unavailable" in toolchain:
                    raise ExecutorUnavailable(toolchain["unavailable"])
                validate(disc, self.runner, root, timeout_s=self.command_timeout_s)
            except ExecutorUnavailable as e:                              # the index stands; no command was shown to work
                toolchain = {**(toolchain or {}), "unavailable": f"{e}"[:400]}
                for c in todo:
                    c.status, c.evidence = "REFUSED", {"reason": f"toolchain unavailable: {toolchain['unavailable']}"}
                disc.problems.append(f"the discovered commands were not run, their toolchain is unavailable: {toolchain['unavailable']}")
        else:
            disc.problems.append("no sandboxed command runner is composed: the commands were discovered, never run")
        body = gzip.compress(json.dumps(ix.to_record(), sort_keys=True).encode(), mtime=0)
        path = self._body_path(base["commit"])
        path.write_bytes(body)
        return {"status": "INDEXED", "index_digest": ix.digest(), "coverage": ix.coverage(), "tools": dict(ix.tools),
                "tests": len(ix.tests), "interfaces": len(ix.interfaces), "discovery": disc.to_record(),
                "discovery_digest": disc.digest(), "toolchain": toolchain}

    def _checkout(self, base: Mapping[str, Any]) -> Path:
        """A new clean checkout of exactly the baseline commit in the controller's work directory."""
        src = Path(self.repo_of(self.project_id))
        root = self._root(base["commit"])
        root.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="checkout-", dir=root.parent))
        try:
            _git(tmp, "init", "-q")
            _git(tmp, "-c", "protocol.file.allow=always", "fetch", "-q", "--no-tags", str(src.resolve()), base["commit"])
            _git(tmp, "-c", "core.hooksPath=/dev/null", "checkout", "-q", "--detach", base["commit"])
            got = (_git(tmp, "rev-parse", "HEAD"), _git(tmp, "rev-parse", "HEAD^{tree}"))
            if got != (base["commit"], base["tree"]):
                raise ValidationError(f"the checkout is {got}, not the verified baseline {base['commit']} {base['tree']}")
            shutil.rmtree(root, ignore_errors=True)
            tmp.rename(root)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return root

    def _root(self, commit: str) -> Path:
        return self.workdir / commit / "tree"

    def _body_path(self, commit: str) -> Path:
        return self.workdir / commit / "index.json.gz"

    # ------------------------------------------------------------------------------------------------ reads
    def _index_id(self, commit: str) -> str:
        return _stable(INDEX_RECORD, self.project_id, commit)

    def _record(self, commit: str) -> Any:
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{INDEX_RECORD}", self._index_id(commit))

    def _problem(self, rec: Any, base: Mapping[str, Any]) -> str | None:
        """Why the index record may not be used for the current baseline (None: it may)."""
        if rec is None:
            return f"no index of the current baseline {base['commit'][:12]}"
        d = thaw(rec.data)
        if d.get("status") != "INDEXED":
            return f"the baseline's index is {d.get('status')}: {d.get('reason')}"
        if d.get("project_id") != self.project_id:
            return "the index record is another project's"
        if (d.get("commit"), d.get("tree")) != (base["commit"], base["tree"]):
            return "STALE_INDEX: the index is of another commit or tree than the current baseline"
        with self.engine.store.read() as u:
            why = provenance_problem(ReadView(u), INDEX_RECORD, rec.entity_id, INDEXER)
        if why:
            return why
        try:
            self._load(d)
        except Exception as e:                    # whatever an altered file raises (zlib.error, AttributeError): it is not used
            return f"the stored index is missing or altered ({_why(e)})"
        return None

    def _load(self, d: Mapping[str, Any]) -> RepoIndex:
        if self._loaded is not None and self._loaded[0] == d["index_digest"]:
            return self._loaded[1]
        rec = json.loads(gzip.decompress(self._body_path(d["commit"]).read_bytes()))
        if record_digest(rec) != d["index_digest"]:
            raise ValidationError("its digest is not the recorded one")
        ix = RepoIndex.from_record(rec, self._root(d["commit"]))
        if ix.commit != d["commit"]:
            raise ValidationError("it is the index of another commit")
        self._loaded = (d["index_digest"], ix)
        return ix

    def current(self) -> tuple[RepoIndex | None, dict[str, Any] | None, str | None]:
        """(index, its record data with ``id``, None) of the current baseline, or (None, None, why)."""
        base = latest_verified_baseline(self.engine, self.project_id)
        if base is None:
            return None, None, "the project has no verified baseline"
        rec = self._record(base["commit"])
        why = self._problem(rec, base)
        if why:
            return None, None, why
        d = thaw(rec.data)
        return self._load(d), {**d, "id": rec.entity_id}, None

    def baseline_files(self, *, suffixes: tuple[str, ...] = ()) -> list[str]:
        """Tracked files of the indexed baseline commit with one of ``suffixes`` (none indexed: empty)."""
        _ix, meta, why = self.current()
        if why:
            return []
        out = _git(self._root(meta["commit"]), "-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "-z",
                   meta["commit"])
        return [f for f in out.split("\0") if f and f.lower().endswith(suffixes or ("",))]

    def baseline_file(self, path: str, limit: int = 4_000_000) -> bytes | None:
        """The bytes of one tracked regular file at the indexed baseline commit, read from the commit itself (never the
        checkout, so no link or untracked file is followed); None when there is none, or it is over ``limit``."""
        _ix, meta, why = self.current()
        if why or path not in self.baseline_files():
            return None
        r = subprocess.run(["git", "-C", str(self._root(meta["commit"])), "cat-file", "blob", f"{meta['commit']}:{path}"],
                           capture_output=True)
        return r.stdout if r.returncode == 0 and len(r.stdout) <= limit else None

    def coverage(self, ix: RepoIndex) -> tuple[CoverageMap | None, str | None]:
        """(the coverage map of the indexed baseline, the attempt it is from); (None, None) when nothing ran on its tree."""
        base = latest_verified_baseline(self.engine, self.project_id)
        if self.executed_of is None or base is None or base["commit"] != ix.commit:
            return None, None
        run = self.executed_of(base)
        cov = CoverageMap.from_executed(run.get("coverage"), ix)
        return cov, (run.get("attempt") if cov is not None else None)

    def trace(self, ix: RepoIndex) -> dict[str, Any]:
        """The validated trace links of the indexed baseline, its own tests under the ids the index gives them."""
        base = latest_verified_baseline(self.engine, self.project_id)
        if self.trace_of is None or base is None or base["commit"] != ix.commit:
            return {"trace": {}, "unknown": {"*": "no validated trace links of this baseline"}, "report": None}
        got = dict(self.trace_of(base))

        def named(t: str) -> str:
            path, _, qual = t.partition("::")
            tid = f"{path}::{qual.replace('.', '::')}"
            return tid if tid in ix.tests else t                             # a protected test keeps its handle
        got["trace"] = {r: {**e, "verified_by": sorted(map(named, e["verified_by"]))} for r, e in got["trace"].items()}
        return got

    # ------------------------------------------------------------------------------------------------ impact
    def impact_of(self, task_id: str, candidate: str, repo: Any) -> tuple[dict | None, dict[str, str], str | None]:
        """(K5 report, {test file: component}, None) of ``candidate``, or (None, {}, why refused): anything the change, the coverage map or
        the trace links raise refuses the analysis (full scope), never the verification."""
        ix, meta, why = self.current()
        report: dict[str, Any] | None = None
        comps: dict[str, str] = {}
        cov = attempt = seen = links = traced = None
        try:
            if ix is not None:
                cov, attempt = self.coverage(ix)
                seen = cov.digest() if cov is not None else None
                links = self.trace(ix)
                traced = record_digest(links)
        except Exception as e:
            ix, cov, attempt, seen, links, traced, why = None, None, None, None, None, None, f"impact analysis refused: {_why(e)}"[:500]
        rid = _stable(IMPACT_RECORD, self.project_id, task_id, candidate, (meta or {}).get("index_digest") or str(why),
                      str(seen), str(traced))
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{IMPACT_RECORD}", rid)
        if ix is not None:
            try:
                root = self._root(ix.commit)
                if _git(root, "rev-parse", "HEAD") != ix.commit or _git(root, "status", "--porcelain"):
                    raise ValidationError("the indexed checkout changed")
                change = diff_change(repo, ix.commit, candidate)
                if change.head_commit != candidate:
                    raise ValidationError("the candidate is not a full commit id")
                report = analyse(ix, change, project_id=self.project_id, produced_by={"principal": dict(INDEXER)},
                                 root=root, coverage=cov, trace=links["trace"], trace_unknown=links["unknown"],
                                 now=datetime.fromisoformat(self.clock().replace("Z", "+00:00")),
                                 safety_critical=self._marks(ix))
                k5().validate(IMPACT_SCHEMA, report)
                comps = {f: component_of(f, ix) for f in _git(Path(repo), "-c", "core.quotePath=false", "ls-tree", "-r",
                                                              "--name-only", "-z", candidate).split("\0") if f}
            except Exception as e:
                report, comps, why = None, {}, f"impact analysis refused: {_why(e)}"[:500]
        if prior is None:
            self._put(IMPACT_RECORD, rid, {"task": task_id, "candidate": candidate, "index": (meta or {}).get("id"),
                                           "index_digest": (meta or {}).get("index_digest"),
                                           "coverage": {"digest": seen, "attempt": attempt} if seen else None,
                                           "trace": {"digest": traced, "report": links["report"]} if links else None,
                                           "status": "ANALYSED" if report is not None else "REFUSED",
                                           **({"report": report} if report is not None else {"reason": why})}, 0)
        return report, comps, why

    def build_job(self, job: Callable[[Mapping], Any]) -> Callable[[Mapping], Any]:
        def wrapped(request: Mapping) -> Any:
            out = job(request)
            if not out:
                return out
            report, comps, why = self.impact_of(request["subject"]["id"], out["candidate"], out["repo"])
            scope = self._mutation_scope(report, why, out["repo"])
            if scope is not None:
                out = {**out, "plan": replace(out["plan"], mutation_scope=scope)}
            return {**out, "impact_report": report, "test_components": comps} if report is not None else out
        return wrapped

    def existing_repository(self) -> bool:
        """The project works on a repository that existed before it: its baseline 0, as the integration controller wrote it,
        is the commit the owner accepted at intake (CR-0010), not ASMH's own empty initial commit."""
        return accepted_repository(self.engine, self.project_id) is not None

    def mutation_scope(self, task_id: str, candidate: str, repo: Any) -> dict | None:
        """Owner decision 8 of 2026-12-24: what level 3 mutates in ``candidate``; None on a repository ASMH created. It trusts this
        controller's index and impact analysis only (:meth:`impact_of`); a refused one narrows nothing, an APPROXIMATE one widens the scope by what it names
        and the scope says so (asmh.repo.impact.mutation_scope)."""
        if not self.existing_repository():
            return None
        report, _comps, why = self.impact_of(task_id, candidate, repo)
        return self._mutation_scope(report, why, repo)

    def system_job(self, job: Callable[[Mapping], Any]) -> Callable[[Mapping], Any]:
        """The ``system_job`` port: the release verification of an existing repository is no task's change and has no impact
        report, so its level 3 mutates the whole repository, and its evidence says so."""
        def wrapped(request: Mapping) -> Any:
            out = job(request)
            if not out or not self.existing_repository():
                return out
            return {**out, "plan": replace(out["plan"], mutation_scope={
                "mode": WHOLE_REPOSITORY, "reason": "a system verification has no impact analysis"})}
        return wrapped

    def _mutation_scope(self, report: Mapping | None, why: str | None, repo: Any) -> dict | None:
        if not self.existing_repository():
            return None
        ix, _meta, stale = self.current()
        if report is None or ix is None:
            return {"mode": WHOLE_REPOSITORY, "reason": f"no impact analysis: {why or stale}"[:300]}
        try:
            return mutation_scope(ix, repo, report)
        except Exception as e:                    # no narrower scope is known
            return {"mode": WHOLE_REPOSITORY, "reason": f"no mutation scope: {_why(e)}"[:300]}

    def _put(self, record_type: str, rid: str, data: Mapping[str, Any], version: int) -> Any:
        return self.engine.put_record(record_type, rid, dict(data), project_id=self.project_id, actor=dict(INDEXER),
                                      idempotency_key=f"{rid}:{version}:{record_digest(dict(data))}",
                                      expected_version=version)


__all__ = ["ExecutorCommandRunner", "IMPACT_RECORD", "INDEXER", "INDEX_RECORD", "RepositoryUnderstanding",
           "brownfield_index_verified", "intake_index", "intake_index_problem", "provenance_problem"]
