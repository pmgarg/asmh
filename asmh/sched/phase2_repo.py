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

import gzip
import hashlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, Conflict, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.repo.api import (WHOLE_REPOSITORY, CommandRunner, CoverageMap, RepoIndex, analyse, build_index, component_of, diff_change,
                           discover, git_text, mutation_scope, run_order, validate)
from asmh.req.api import is_brownfield
from asmh.schemas.registry import k5
from asmh.sched.integration.controller import BASELINE_RECORD, INTEGRATION_CONTROLLER, latest_verified_baseline
from asmh.verify.api import ExecutorCommandRunner, ExecutorUnavailable

INDEX_RECORD = "repository_index"
INTAKE = "intake"                      # the "baseline" of an index made before discovery: the repository a project starts on
IMPACT_RECORD = "impact_analysis"
MACHINE = (OSError, subprocess.SubprocessError, MemoryError)      # the machine's fault (a full disk, no memory), not the repository's
NEEDS_INDEX = ("INTAKE", "DISCOVERY", "RESEARCH", "DESIGN")       # what these stages end with names the index or the reuse it shows
INDEXER = {"id": "asmh-repository-indexer", "kind": "service"}
IMPACT_SCHEMA = "artifacts/impact-analysis-report.schema.json"



def _stable(kind: str, *parts: str) -> str:
    h = hashlib.sha256("\0".join((kind, *parts)).encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def _git(root: Path, *a: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *a], capture_output=True)
    if r.returncode < 0:
        raise OSError(f"git {a[0]} was ended by signal {-r.returncode}")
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
                 accept: Callable[[str], Mapping[str, Any] | None] | None = None, waits: Any = None):
        """``marked_of()``: the components the project's active profile marks safety-critical (CR-0062). ``executed_of(baseline)`` -> {attempt, coverage {own test: definitions executed}} of the verified run of exactly
        the baseline's tree (asmh.sched.phase2_trace.TraceControl.run_of); None or an empty coverage: no map. ``trace_of(baseline)`` -> {trace,
        unknown, report} (TraceControl.links_of); None: no link is known."""
        self.engine, self.project_id, self.repo_of, self.bounds = engine, project_id, repo_of, waits      # the plane's WaitBounds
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
        """Index the current baseline when it has no index record yet. A failure of the repository is recorded (FAILED, with its reason), so it
        is not tried again on the same baseline, and is not a verification result: candidates then get the full suite. FR-03-1: a stage
        that cannot end without the index asks the owner, whose GRANT tries again; a fault of the MACHINE is tried again each round, counted,
        and becomes the same question at the bound. A toolchain that was unavailable is named in the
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
        key = f"repository-index:{base['commit'][:12]}"
        if rec is not None and rec.data.get("status") == "FAILED" and rec.data.get("baseline") == base["id"] \
                and not (self.bounds is not None and self.bounds.owner_granted(pid, key)):
            return self._ask(key, base, str(rec.data.get("reason")))      # one attempt per baseline record and answer of the owner
        if self.bounds is not None and self.bounds.held(pid, key):
            return []
        if rec is not None and rec.data.get("status") == "INDEXED" and self._problem(rec, base) is None \
                and not self._toolchain_is_back(thaw(rec.data)) and not changed:
            return []
        try:
            data = self._index(base)
        except MACHINE as e:
            if self.bounds is None:
                return [{"action": "REPOSITORY_INDEX_WAITING", "commit": base["commit"], "reason": _why(e)}]
            b = self.bounds.observe(pid, key, f"the repository at {base['commit'][:12]} could not be indexed: {_why(e)}")
            return [{"action": "REPOSITORY_INDEX_WAITING", "commit": base["commit"], "reason": _why(e), "bound": b}]
        except Exception as e:                    # what a repository of any shape can raise ends here, named in the record
            data = {"status": "FAILED", "reason": _why(e)}
        if changed:
            data["rediscovered"] = changed
        data = {**data, "commit": base["commit"], "tree": base["tree"], "baseline": base["id"], "at": self.clock()}
        try:
            self._put(INDEX_RECORD, self._index_id(base["commit"]), data, rec.version if rec is not None else 0)
        except Conflict:
            return []                                                     # another process indexed it first
        if self.bounds is not None and data["status"] == "INDEXED":
            self.bounds.clear(pid, key)
        return (self._ask(key, base, data["reason"]) if data["status"] == "FAILED" else []) + [{"action": f"REPOSITORY_{'INDEXED' if data['status'] == 'INDEXED' else 'INDEX_FAILED'}",
                 "commit": base["commit"], **({"reason": data["reason"]} if data["status"] == "FAILED" else {}),
                 **({"discovery": why} if (why := (data.get("toolchain") or {}).get("unavailable")) else {}),
                 **({"rediscovered": changed} if changed else {})}]

    def _ask(self, key: str, base: Mapping[str, Any], why: str) -> list[dict]:
        """The owner's question about a failed index, in a stage that cannot end without it. Later a missing index only means more tests."""
        with self.engine.store.read() as u:
            p = u.projections.get("project", self.project_id)
        if self.bounds is None or p is None or p.state not in NEEDS_INDEX:
            return []
        b = self.bounds.escalate(self.project_id, key, f"the repository at commit {base['commit'][:12]} could not be indexed, and the work on "
                                 f"the design needs its index: {why}. The owner decides (GRANT + release: it is tried once more, after the "
                                 "cause was removed; DENY: the project stays held)", details={"commit": base["commit"]})
        return [{"action": b["action"], "commit": base["commit"], "reason": why}] if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED") else []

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
