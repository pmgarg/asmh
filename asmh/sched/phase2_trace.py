"""Automatic trace construction and the independent validator on the control plane (S2.5.1, S2.5.2, S2.7.5, S2.6.5;
FR-DT-04 to FR-DT-07; LLD C18.3 to C18.6; SR-11).

From phase 2 `ControlPlane.trace_maintainer()` returns `Phase2TraceMaintainer`: the same step as in phase 1, but

* the DERIVER proposes the phase 1 links plus: the design compilation's covers and derives links; the controller's
  provenance of the integrated commit (commit -> task -> requirement, from the merge request's own records) and its
  commit trailers; implements links from the symbols of the integrated tree whose signature matches an interface;
* nothing validates a link but the independent validator (asmh.thread.trace_validator, the verification controller's
  identity), over a baseline read from committed records: a mismatched signature is a stored REJECTED link;
* its report (K5) for the integrated tree is stored and signed (TRACE_VALIDATION, REQ-2 and ARC-2 evidence), and P10
  needs that report COMPLETE for exactly the latest verified baseline, the current requirements and the current design.

Semantic assurance of the design's realises mapping is a human's: the reviewer's GRANTED REVIEW of the CURRENT design
record. Without one the links stay PROPOSED and the review is asked for. Behavioural assurance is the controller's own
observation of an obligation of the matching behaviour kind; the kind is read from the design (`behaviour_kinds`).

The five sources of C18.3 on this plane:

* the design compilation; the commit trailers;
* AST symbols of the integrated tree: Python here, JavaScript, TypeScript, Go, Rust, Java, C and C++ from the C08 grammars
  (asmh.repo.signatures);
* coverage: what each of the candidate's own tests executed in the full-suite run of the exact merge tree
  (asmh.verify.own_coverage, kept on that run's attempt). It gives `tests` links to the symbols that implement an interface
  or were changed, and the validator's coverage check. Own tests are Python, so a symbol of another language that no Python
  test runs stays in `untested_functionality` (informational). The protected tests of that run give `tests` links to
  their obligations;
* provenance: a builder's `implementation_provenance.submit` (:meth:`TraceControl.committers`). What a builder states is a
  proposal of origin AGENT_PROPOSED: it stays PROPOSED until the validator compared the signature, and a statement the
  validator rejects neither proves nor contradicts an interface that a validated symbol implements.
"""
from __future__ import annotations

import re
import subprocess
from functools import partial
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import AsmhError, Conflict, NotFound, PolicyDenied, ReadView, ValidationError, record_digest, thaw
from asmh.repo.api import git_text, language_symbols
from asmh.sched import phase2_adaptation as AD
from asmh.sched.design_stage import MAX_REWORK, compilation_of
from asmh.sched.phase2_constraints import VERIFIER, derived
from asmh.sched.phase2_gates import TRACE_SUITE
from asmh.sched.phase2_repo import provenance_problem
from asmh.sched.phase2_reviews import review, standing, standing_approval
from asmh.sched.project import open_planning_task
from asmh.sched.trace_nodes import interface_version
from asmh.thread.api import (OBLIGATION_FOR, TraceBaseline, TraceMaintainer, TraceValidator, apply_trace_decisions,
                             observed_obligations, run_principal, trace_builder, trace_req2)
from asmh.verify.api import attempts_of, evidence_tests, expectation_digest, expectations

# the design's requirement-to-interface mapping, confirmed by a person. A subject of its own: the evaluation operator decides
# REVIEWs of subject "artifact" (CR-0012) and its grant is no semantic confirmation, so a request on the design record was
# granted by it and asked again at every step
MAPPING_SUBJECT = "design_mapping"
SYMBOLS, REPORT = "code_symbols", "trace_validation_report"
PROVENANCE = "implementation_provenance"
MAX_COVERAGE_LINKS = 2000          # one tree's `tests` links to symbols; what is beyond them is still validator coverage
GAP, GAP_REASON = "trace_gap", "TRACE_GAP"
# the task kind that gives a gap to its owning role: a design gap is designed, any other is planned as work of its role
GAP_TASKS = {"DESIGN": "DESIGN", "IMPLEMENTATION": "PLANNING", "VERIFICATION_JOB": "PLANNING"}
ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL")
PRIORITY = ("STATE_MACHINE", "CONCURRENCY", "CROSS_COMPONENT_INVARIANT", "DATA_FLOW", "TIMING", "INTERACTION")
DERIVER = trace_builder.DERIVER


def behaviour_kinds(comp: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, list[dict]]]:
    """({criterion: behaviour kind}, {criterion: [{id, kind}] obligations}) as the design states them: a criterion
    realised by a STATE_MACHINE interface is STATE_MACHINE behaviour, whether or not an obligation states its transitions
    (none: the validator's DESIGN gap); an obligation that states a state path, a time limit or an ordered message
    sequence, a data flow or overlapping requests in executable form (asmh.verify.behaviour.expectations) makes its criteria
    that kind. A criterion that both ends of a data flow of the design realise is carried by it: DATA_FLOW, or
    CROSS_COMPONENT_INVARIANT when more than one flow carries it. A sequence in prose states nothing that can be checked, so it
    makes no kind and no obligation of one. Any other criterion has none. That a criterion's TEXT asks for concurrency or a
    time limit is decided before, by the route of its obligation (asmh.verify.capabilities: NEED_CONCURRENCY, NEED_TIMING),
    which refuses an obligation that does not state it."""
    machine = {c for i in comp.get("interfaces") or [] if i.get("kind") == "STATE_MACHINE" for c in i.get("realises") or []}
    realises = {i["id"]: set(i.get("realises") or ()) for i in comp.get("interfaces") or [] if i.get("id")}
    carried: dict[str, int] = {}
    for f in comp.get("data_flows") or []:
        for c in realises.get(f["producer"], set()) & realises.get(f["consumer"], set()) if f["producer"] != f["consumer"] else ():
            carried[c] = carried.get(c, 0) + 1
    kinds: dict[str, str] = {}
    obls: dict[str, list[dict]] = {}
    for o in comp.get("test_obligations") or []:
        own = expectations(o.get("contract")) if o.get("tier") == 2 else {}
        for c in o.get("criteria") or []:
            obls.setdefault(c, []).extend([{"id": o["id"], "kind": k} for k in own] + [{"id": o["id"], "kind": "TEST"}])
            mine = [k for k in PRIORITY if OBLIGATION_FOR[k] in own or k == kinds.get(c)]
            if mine:
                kinds[c] = mine[0]
    kinds.update({c: "DATA_FLOW" if n == 1 else "CROSS_COMPONENT_INVARIANT" for c, n in carried.items()})
    kinds.update({c: "STATE_MACHINE" for c in machine})
    return kinds, obls


class Phase2TraceMaintainer(TraceMaintainer):
    control: Any = None

    def step(self, pid: str) -> list[dict[str, Any]]:
        return self.control.step(self, pid)


def _lines(region: Mapping[str, Any]) -> tuple[int, int] | None:
    """(first, last) line of a provenance region; None: no lines of any file (the schema bounds neither the digits nor the order)."""
    m = re.fullmatch(r"([0-9]{1,7})-([0-9]{1,7})", str(region.get("lines")))
    got = (int(m[1]), int(m[2])) if m else (1, 0)
    return got if got[0] <= got[1] else None


class TraceControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.hosts: dict[str, Any] = {}
        self._rows: tuple[str, list[dict], dict[str, str]] | None = None         # the symbols of the tree last read (immutable by its id)
        self._runs: dict[tuple, dict] = {}                       # (project, tree, merge request) -> the merge-tree attempt that verified it

    def maintainer(self, design_of: Any) -> Phase2TraceMaintainer:
        m = Phase2TraceMaintainer(self.cp.engine, current_of=self.cp._trace_versions,
                                  evidence_store_of=self.cp.evidence_store_of or (lambda _pid: None),
                                  current_versions=self.cp._project_versions, design_of=design_of,
                                  clock=self.cp.clock.iso, phase=self.cp.deployed_phase)
        m.control = self
        return m

    # ------------------------------------------------------------------------------------------- committed facts
    @staticmethod
    def _baseline(view: Any, pid: str) -> dict | None:
        """The latest verified baseline of a merge (sequence 1 and up; baseline 0 is no verified product)."""
        rows = [thaw(p.data) for p in view.projections("record:verified_baseline") if p.data.get("project_id") == pid
                and int(p.data.get("sequence", 0)) >= 1]
        return max(rows, key=lambda d: d["sequence"], default=None)

    @staticmethod
    def requirements(view: Any, pid: str) -> dict[str, dict]:
        return {p.entity_id: {"version": str(p.data.get("version", 1)), "priority": p.data.get("priority") or "MANDATORY",
                              "criteria": [c for c in p.data.get("criteria") or [] if isinstance(c, str)]}
                for p in view.projections("requirement") if p.data.get("project_id") == pid and p.state == "APPROVED"
                and not p.data.get("stale")}

    def baseline_digest(self, view: Any, pid: str) -> str:
        """What a trace report is about, besides the tree: the approved requirements and the current design."""
        rec = current_design_record(view, pid)
        return record_digest({"requirements": self.requirements(view, pid),
                              "design": design_record_digest(rec.data) if rec is not None else None})

    def node_version(self, view: Any, pid: str, node_type: str, node_id: str) -> str | None:
        """CODE_SYMBOL nodes: the symbols the controller read from the latest integrated tree; TEST nodes: its own tests
        (by their source) and the protected tests its merge-tree run executed (by their body's digest)."""
        if node_type not in ("CODE_SYMBOL", "TEST"):
            return None
        p = view.projection(f"record:{SYMBOLS}", derived("art", SYMBOLS, pid))
        base = self._baseline(view, pid)
        if p is None or base is None or p.data.get("project_id") != pid or p.data.get("tree") != base["tree"]:
            return None
        return (p.data.get("symbols" if node_type == "CODE_SYMBOL" else "tests") or {}).get(node_id)

    def run_of(self, pid: str, base: Mapping[str, Any], host: Any) -> dict:
        """The merge-tree verification of the integrated tree: {attempt, coverage, tests} from the attempt the verification
        controller recorded for this merge request on exactly this tree; empty when there is none (nothing is inferred)."""
        key = (pid, base["tree"], str(base.get("merge_request")))
        if key not in self._runs:
            hit = [r for r in self.runs_of(pid, base, host) if r["outcome"] in ("PASS", "UNVERIFIABLE")]
            if not hit:
                return {"attempt": None, "coverage": {}, "tests": {}}
            self._runs = {key: {k: hit[-1][k] for k in ("attempt", "coverage", "tests")}}
        return self._runs[key]

    def runs_of(self, pid: str, base: Mapping[str, Any], host: Any) -> list[dict]:
        """Every whole verification the controller recorded of exactly this tree for this merge request, oldest first, whatever its
        outcome (read from the event log each time: a later run is never hidden by an earlier read)."""
        want = {"kind": "merge_request", "id": str(base.get("merge_request"))}
        return [{"attempt": a["id"], "outcome": a["data"].get("outcome"), "coverage": a["data"].get("coverage") or {},
                 "tests": a["data"].get("tests") or {}} for a in attempts_of(self.cp.engine, pid)
                if a["status"] == "EXECUTED" and not a["problems"] and a["data"].get("subject") == want
                and self._git(host, "rev-parse", a["data"]["candidate"] + "^{tree}").strip() == base["tree"]]

    def _symbols(self, pid: str, base: Mapping[str, Any], files: Mapping[str, str], run: Mapping[str, Any]) -> list[dict]:
        if self._rows is None or self._rows[0] != base["tree"]:
            unread: dict[str, str] = {}
            self._rows = (base["tree"], trace_builder.python_symbols(files, "", unread) + language_symbols(files), unread)
        rows = self._rows[1]
        version = {r["id"]: r["version"] for r in rows}
        tests = {t: version[t] for t in run["coverage"] if t in version}
        tests.update({t["handle"]: t["test_digest"] for ts in run["tests"].values() for t in ts})
        rid = derived("art", SYMBOLS, pid)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{SYMBOLS}", rid)
        if prior is None or prior.data.get("tree") != base["tree"] or thaw(prior.data.get("tests") or {}) != tests:
            v = prior.version if prior else 0
            self.cp.engine.put_record(SYMBOLS, rid, {
                "project_id": pid, "tree": base["tree"], "commit": base["commit"], "symbols": version, "tests": tests,
                "attempt": run["attempt"], **({"unread": self._rows[2]} if self._rows[2] else {})}, project_id=pid, actor=VERIFIER,
                idempotency_key=f"symbols:{v + 1}:{base['tree']}", expected_version=v)
        return rows

    # ------------------------------------------------------------------------------------------- builder provenance
    def committers(self) -> dict[str, Callable[[Any], dict]]:
        """``implementation_provenance.submit`` (C18.3): the builder run's own statement of which code realises what, kept
        as submitted under that run (K5 checked by the pipeline). It proposes; it validates nothing."""
        def submit(ctx: Any) -> dict[str, Any]:
            run, d = ctx.run, thaw(ctx.body)["provenance"]
            by = d.get("produced_by") or {}
            if d.get("project_id") != run.project_id or d.get("run_id") != run.run_id:
                raise PolicyDenied("implementation provenance names the submitting run and its project")
            if dict(by.get("principal") or {}) != run_principal(run) or by.get("run_id", run.run_id) != run.run_id \
                    or by.get("task_id", run.task_id) != run.task_id:
                raise PolicyDenied("produced_by must be the submitting run (principal {run_id, agent_role})")
            if odd := [r["lines"] for r in d["regions"] if _lines(r) is None]:
                raise ValidationError(f"the lines of a region are <first>-<last>: {[x[:40] for x in odd[:5]]}")
            rid = derived("art", PROVENANCE, run.run_id, d["source_commit"])
            with self.cp.store.read() as u:
                prior = u.projections.get(f"record:{PROVENANCE}", rid)
            if prior is not None:
                if record_digest(thaw(prior.data).get("provenance")) != record_digest(d):
                    raise ValidationError("this run already stated the provenance of that commit")
                return {"entity": f"record:{PROVENANCE}", "id": rid, "version": prior.version}
            self.cp.engine.put_record(PROVENANCE, rid, {"project_id": run.project_id, "task": run.task_id, "run_id": run.run_id,
                                                        "commit": d["source_commit"], "provenance": d},
                                      project_id=run.project_id, actor=run_principal(run),
                                      idempotency_key=f"provenance:{ctx.idempotency_key}", expected_version=0)
            return {"entity": f"record:{PROVENANCE}", "id": rid, "version": 1}
        return {"implementation_provenance.submit": submit}

    @staticmethod
    def _stated(view: Any, pid: str, base: Mapping[str, Any], task: str, symbols: list[dict]) -> list[dict]:
        """The provenance rows of the integrated candidate: the statement of a run of the merged task about exactly the
        verified commit; a region names a symbol of the integrated tree, or the outermost symbols its lines hold."""
        by_id, out = {s["id"]: s for s in symbols}, []
        for p in view.projections(f"record:{PROVENANCE}"):
            d = thaw(p.data)
            if (d.get("project_id"), d.get("task"), d.get("commit")) != (pid, task, base["verified_commit"]):
                continue
            for r in d["provenance"]["regions"]:
                if (lines := _lines(r)) is None:
                    continue                                    # FR-03-4: stored before the committer looked; it names no symbol
                lo, hi = lines
                if r.get("symbol"):
                    name = re.sub(r"::|#|/", ".", str(r["symbol"]).split("(", 1)[0])
                    hit = [by_id[i] for i in (f"{r['path']}::{name}",) if i in by_id]
                else:
                    inside = [s for s in symbols if s["file"] == r["path"] and lo <= s["line"] and s["end_line"] <= hi]
                    hit = [s for s in inside if not any(o is not s and o["line"] <= s["line"] and s["end_line"] <= o["end_line"]
                                                        for o in inside)]
                out += [{"node_type": "CODE_SYMBOL", "node_id": s["id"], "node_version": s["version"], "interface": i,
                         "commit": base["verified_commit"], "ref": f"{PROVENANCE} {p.entity_id} run {d['run_id']}"}
                        for s in hit for i in r["realises"]]
        return out

    def _coverage(self, run: Mapping[str, Any], symbols: list[dict]) -> dict[str, set[str]]:
        """{test: symbols of the tree it executed}; a class is executed by a test that ran one of its methods."""
        known = {s["id"]: s for s in symbols}
        out: dict[str, set[str]] = {}
        for t, ids in run["coverage"].items():
            got = {i for i in ids if i in known}
            got |= {c for i in got if (c := i.rpartition(".")[0]) in known and "attributes" in known[c]["signature"]}
            if t in known and got:
                out[t] = got
        return out

    # ------------------------------------------------------------------------------------------- one round
    def _derive(self, pid: str, base: Mapping[str, Any], symbols: list[dict], view: Any, cur: Any, at: str
                ) -> list[dict]:
        rec = current_design_record(view, pid)
        comp, _ = compilation_of(rec)
        out: list[dict] = []
        commit = base["verified_commit"]
        mr = view.projection("record:merge_request", str(base.get("merge_request")))
        task = view.projection("task", str(mr.data.get("task"))) if mr is not None else None
        stated = self._stated(view, pid, base, task.entity_id, symbols) if task is not None else []
        if comp is not None:
            ref = {"artifact_id": rec.entity_id, "digest": record_digest(comp)}
            out += trace_builder.from_compilation(comp, ref, at=at, commit=commit, version_of=cur)
            for i in comp.get("interfaces") or []:
                if iv := cur("INTERFACE", i["id"]):
                    mine = [r for r in stated if r["interface"] == i["id"]]
                    said = trace_builder.from_provenance(pid, mine, interface_version=iv, at=at, by=DERIVER)
                    seen = trace_builder.from_ast(pid, symbols, [i], interface_version=iv, at=at, commit=commit)
                    both = {x["link_id"]: x["evidence"] for x in said}
                    # the same link from both sources is the analysis' link, with the builder's statement as evidence too
                    out += [x for x in said if x["link_id"] not in {y["link_id"] for y in seen}]
                    out += [{**x, "evidence": x["evidence"] + both.get(x["link_id"], [])} for x in seen]
        if task is not None and cur("COMMIT", commit) and cur("TASK", task.entity_id):
            ev = [{"method": "PROVENANCE_RECORD", "ref": f"merge_request {mr.entity_id}"}]
            tn = ("TASK", task.entity_id, cur("TASK", task.entity_id))
            dg = record_digest({"merge_request": mr.entity_id, "task": task.entity_id, "commit": commit})
            out.append(trace_builder.link(pid, "produced_by", ("COMMIT", commit, cur("COMMIT", commit)), tn,
                                          origin="STRUCTURAL_ANALYSIS", at=at, commit=commit, digest=dg, evidence=ev))
            for r in task.data.get("requirement_refs") or []:
                rv = cur("REQUIREMENT", r["id"])
                if rv is not None and rv == str(r["version"]):
                    out.append(trace_builder.link(pid, "depends_on", tn, ("REQUIREMENT", r["id"], rv),
                                                  origin="STRUCTURAL_ANALYSIS", at=at, commit=commit, digest=dg, evidence=ev))
        return out

    @staticmethod
    def _git(host: Any, *args: str) -> str:
        r = subprocess.run(["git", "-C", str(host.repo), *args], capture_output=True, timeout=120)
        return git_text(r.stdout) if r.returncode == 0 else ""

    def step(self, m: Phase2TraceMaintainer, pid: str) -> list[dict[str, Any]]:
        at, actions = self.cp.clock.iso(), []
        base_links, _ = m.plan(pid)
        with self.cp.store.read() as u:
            base = self._baseline(ReadView(u), pid)
        host = self.hosts.get(pid)
        links, symbols, regions, coverage = [lk for lk, _ in base_links], [], [], {}
        if base is not None and host is not None:
            files = self.cp.phase2.files(host, base["tree"])
            run = self.run_of(pid, base, host)
            symbols = self._symbols(pid, base, files, run)
            coverage = self._coverage(run, symbols)
            with self.cp.store.read() as u:
                view = ReadView(u)
                links += self._derive(pid, base, symbols, view, self.cp._trace_versions(view, pid), at)
                cur = self.cp._trace_versions(view, pid)
                msgs = [{"sha": s, "message": self._git(host, "log", "-1", "--format=%B", s)}
                        for s in (base["verified_commit"],) if cur("COMMIT", s)]
                links += trace_builder.from_trailers(pid, msgs, cur, at=at)
            parent = next(iter(host.parents_of(base["commit"])), None)
            changed = self._git(host, "diff", "--name-only", "--no-renames", "-z", parent, base["commit"]) if parent else ""
            regions = [{"path": p, "lines": "", "commit": base["verified_commit"],
                        "symbols": [s["id"] for s in symbols if s["file"] == p]} for p in changed.split("\0") if p]
            links += self._tested(pid, base, links, symbols, regions, coverage, run, at)
        graph = m._graph(pid)
        with self.cp.store.read() as u:
            known = {p.entity_id for p in u.projections.list("record:trace_link")}
        for lk in {x["link_id"]: x for x in links}.values():
            if lk["link_id"] not in known:
                graph.propose(lk, actor=DERIVER, idempotency_key=f"derive:{lk['link_id']}")
                actions.append({"action": "proposed", "edge": lk["edge"], "link_id": lk["link_id"]})
        return actions + self._validate(m, graph, pid, base, base_links, symbols, regions, coverage, at)

    def _tested(self, pid: str, base: Mapping[str, Any], links: list, symbols: list, regions: list,
                coverage: Mapping[str, set[str]], run: Mapping[str, Any], at: str) -> list[dict]:
        """`tests` links: each own test to the symbols it executed that implement an interface or are in a changed file
        (never a test to another test), and each protected test of the run to its obligation."""
        version = {s["id"]: s["version"] for s in symbols}
        wanted = {x["from"]["id"] for x in links if x["edge"] == "implements" and x["from"]["type"] == "CODE_SYMBOL"} | {
            i for r in regions for i in r["symbols"]}
        files = {t.partition("::")[0] for t in coverage}
        rows = {t: sorted(i for i in ids if i in wanted and i.partition("::")[0] not in files) for t, ids in coverage.items()}
        out, left = [], MAX_COVERAGE_LINKS
        for t, ids in sorted(rows.items()):
            out += trace_builder.from_coverage(pid, {t: ids[:left]}, version, {t: version[t]}, (), obligation_version="",
                                               at=at, commit=base["verified_commit"])
            left -= len(ids[:left])
        with self.cp.store.read() as u:
            cur = self.cp._trace_versions(ReadView(u), pid)
            for ob, tests in sorted(run["tests"].items()):
                if (ov := cur("TEST_OBLIGATION", ob)) is None:
                    continue                                                # an obligation of an earlier design
                for t in tests:
                    out += trace_builder.from_coverage(pid, {}, {}, {t["handle"]: t["test_digest"]},
                                                       [{"id": ob, "test_ref": t["handle"]}], obligation_version=ov, at=at,
                                                       commit=base["verified_commit"])
        return out

    def _validate(self, m: Any, graph: Any, pid: str, base: Mapping[str, Any] | None, base_links: list, symbols: list,
                  regions: list, coverage: Mapping[str, set[str]], at: str) -> list[dict[str, Any]]:
        actions: list[dict[str, Any]] = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            cur = self.cp._trace_versions(view, pid)
            rec = current_design_record(view, pid)
            comp, _ = compilation_of(rec)
            stored = [thaw(p.data) for p in view.projections("record:trace_link") if p.data.get("project_id") == pid]
            live = [x for x in stored if all(cur(n["type"], n["id"]) == str(n["version"]) for n in (x["from"], x["to"]))]
            # a person's review of the design itself, or of its mapping alone (asked below), at the design's current digest
            reviewed = "GRANTED" if rec is not None and "GRANTED" in {
                standing(self.cp, view, pid, (t, rec.entity_id), "reviewer")[0] for t in ("artifact", MAPPING_SUBJECT)} else None
            reqs, facts = self.requirements(view, pid), self.baseline_digest(view, pid)
            seen = observed_obligations(view, pid)
        if comp is None:
            return actions
        triple = lambda x: (x["from"]["id"], x["edge"], x["to"]["id"])                       # noqa: E731
        realises = [x for x in live if x["edge"] == "realises"]
        confirmed = {triple(x) for x in realises if reviewed == "GRANTED" and x["origin"] == "COMPILER_DERIVED"} | \
            {triple(x) for x in realises if x["validation"]["status"] == "VALIDATED"}           # confirmed before
        mapping: dict[str, str] | None = None              # FR-03-2: a person's no to the mapping: {criterion it is about: why}, and which no
        if any(triple(x) not in confirmed for x in realises) and \
                review(self.cp, pid, (MAPPING_SUBJECT, rec.entity_id), role="reviewer")[0] == "DENIED":
            mapping = {c: "a person refused that the design realises the approved criteria as its mapping says" for c in sorted(
                {c for i in comp.get("interfaces") or [] for c in i.get("realises") or []})}
        kinds, obls = behaviour_kinds(comp)
        rows = []
        store = m.store_of(pid)
        contracts = {o["id"]: o.get("contract") for o in comp.get("test_obligations") or []}
        for lk, a in base_links:                            # the evidence rules of phase 1 decide what is an observation
            if lk["edge"] != "verifies" or a.get("behavioural") != "PASS":
                continue
            ev, crit = store.get(lk["from"]["id"]), lk["to"]["id"]
            ob = seen.get((ev["id"], ev["subject"]["source_commit"])) or ev.get("obligation_id")
            if ob is None:
                continue
            if ob not in {o["id"] for o in obls.get(crit, [])}:          # e.g. a product validation journey (CR-0018)
                obls.setdefault(crit, []).append({"id": ob, "kind": "TEST"})
            rows.append((lk, ev, crit, ob, self._behaviour(pid, ev, contracts.get(ob)) if crit in kinds else "PASS"))
        observations = []
        for lk, ev, crit, ob, seen_as in rows:
            for k in sorted({o["kind"] for o in obls[crit] if o["id"] == ob}):
                verdict = "PASS"
                if k != "TEST":
                    # every obligation that states a behaviour of this criterion was itself observed, or none counts: a
                    # design with two stated behaviours is not proved by one of them
                    stating = {o["id"] for o in obls[crit] if o["kind"] != "TEST"}
                    got = {o: {r[4] for r in rows if r[2] == crit and r[3] == o} for o in stating}
                    verdict = "FAIL" if seen_as == "FAIL" else "PASS" if all("PASS" in v for v in got.values()) and \
                        seen_as == "PASS" else None
                if verdict is None:
                    continue
                observations.append({"obligation": ob, "kind": k, "verdict": verdict, "observed_by": VERIFIER["id"],
                                     "artifact_versions": {f"EVIDENCE:{ev['id']}": lk["from"]["version"],
                                                           f"CRITERION:{crit}": lk["to"]["version"]}, "release": None})
        commit = base["verified_commit"] if base is not None else "0" * 40
        ref = {"artifact_id": rec.entity_id, "digest": record_digest(comp)}
        b = TraceBaseline(
            project_id=pid, source_commit=commit, requirement_set_digest=record_digest(reqs), compilation=ref,
            requirements=reqs, symbols={s["id"]: s for s in symbols}, changed_regions=regions,
            interfaces={i["id"]: {"version": interface_version(i), "kind": i.get("kind"), "name": i.get("name"),
                                  "signature": i.get("signature") or {}, "in_scope": bool(i.get("realises"))}
                        for i in comp.get("interfaces") or []},
            protected_paths=self.cp.phase2.protected_paths, behaviour_kinds=kinds, obligations=obls,
            observations=observations, confirmations=confirmed, coverage=coverage)
        versions = {(n["type"], n["id"]): str(n["version"]) for x in live for n in (x["from"], x["to"])}
        validator = TraceValidator(b, lambda t, i: versions.get((t, i)), phase=self.cp.deployed_phase)
        with self.cp.store.read() as u:
            rid = derived("art", REPORT, pid, base["commit"] if base else "none")
            prior = u.projections.get(f"record:{REPORT}", rid)
        res = validator.run(live, version=(prior.version if prior else 0) + 1, created_at=at)
        status = {d["link_id"]: d["status"] for d in res["decisions"]}
        res["decisions_links"] = [{**x, "status": status[x["link_id"]]} for x in live if x["link_id"] in status]
        proposed = {x["link_id"] for x in live if x["validation"]["status"] == "PROPOSED"}
        for out in apply_trace_decisions(graph, [d for d in res["decisions"] if d["link_id"] in proposed], at=at):
            actions.append({"action": "validated", "edge": out["edge"], "link_id": out["link_id"],
                            "status": out["validation"]["status"]})
        if base is None or self.hosts.get(pid) is None:
            return actions                                    # no integrated tree read: there is no report to make
        actions += self._gaps(pid, base, rec, live, res["decisions"], kinds, mapping)
        body = {k: v for k, v in res["report"].items() if k not in ("version", "created_at")}
        if prior is None or prior.data.get("body_digest") != record_digest(body) or prior.data.get("facts") != facts:
            data = {"project_id": pid, "commit": base["commit"], "tree": base["tree"], "facts": facts,
                    "report": res["report"], "digest": record_digest(res["report"]), "body_digest": record_digest(body),
                    "feedback": res["findings"]["feedback"]}
            self.cp.engine.put_record(REPORT, rid, data, project_id=pid, actor=VERIFIER,
                                      idempotency_key=f"trace-report:{rid}:{res['report']['version']}",
                                      expected_version=prior.version if prior else 0)
            actions.append({"action": "TRACE_REPORT", "edge": res["report"]["verdict"], "commit": commit})
        else:
            data = thaw(prior.data)
        return actions + self._publish(pid, base, comp, res, rid, data)

    def _behaviour(self, pid: str, record: Mapping[str, Any], contract: Mapping[str, Any] | None) -> str:
        """What the controller itself observed of the behaviour ``contract`` (the CURRENT design's) states, in the run
        behind one evidence record: PASS, FAIL or UNKNOWN. Read from the attempt that made the evidence
        (``evidence_tests``: hash-chained, written only by the verification controller, tied to this evidence, candidate
        and environment); an observation judged against another contract, a row without one, or any problem of that chain
        is UNKNOWN. Every stated check must have PASSED."""
        want = expectation_digest(contract)
        got = evidence_tests(self.cp.engine, pid, record)
        if want is None or got["problems"]:
            return "UNKNOWN"
        need, verdicts = set(expectations(contract)), []
        for t in got["tests"]:
            b = t.get("behaviour") or {}
            checks = b.get("checks") or {}
            if b.get("expectation") != want or set(checks) != need or not b.get("observed"):
                verdicts.append("UNKNOWN")
                continue
            vs = {c.get("verdict") for c in checks.values()}
            verdicts.append("FAIL" if "FAIL" in vs else "PASS" if vs == {"PASS"} else "UNKNOWN")
        return "FAIL" if "FAIL" in verdicts else "PASS" if "PASS" in verdicts else "UNKNOWN"

    def _gaps(self, pid: str, base: Mapping[str, Any], rec: Any, live: list, decisions: list, kinds: Mapping[str, str],
              mapping: Mapping[str, str] | None = None) -> list[dict]:
        """AT-FR-DT-07: the behavioural gaps of the integrated tree become ONE control-plane task per owning role
        (record:trace_gap, the task in the record's own transaction, one reason per criterion).

        Bounded as every stage's rework (CR-0016; LLD C18.4 "bounded by the task retry budget"): a criterion's next task
        opens only when no work opened since its last one is open any more AND the design or the tree changed since its last one, at
        most MAX_REWORK times per owner decision. A gap whose task changed nothing, or that survived them all, is the
        owner's: an ESCALATION that holds the project (GRANT and release: another bounded round; DENY: it stays held).
        `mapping`: what a person refused of the design's mapping: a DESIGN gap that opens the whole design, with their words."""
        by_id, open_ = {x["link_id"]: x for x in live}, {}
        passed = {by_id[d["link_id"]]["to"]["id"] for d in decisions if by_id[d["link_id"]]["edge"] == "verifies"
                  and d["assurance"]["behavioural"] == "PASS"}
        for d in decisions:
            gap, crit = d.get("gap"), by_id[d["link_id"]]["to"]["id"]
            if gap and crit in kinds and crit not in passed:     # a stated behaviour no other evidence record shows
                open_.setdefault(gap["role"], {}).setdefault(crit, gap["reason"])
        if mapping:
            kinds = {**dict.fromkeys(mapping, "REQUIREMENT_MAPPING"), **kinds}
            open_["DESIGN"] = {**mapping, **open_.get("DESIGN", {})}
        about, out = {"design": design_record_digest(rec.data), "tree": base["tree"]}, []
        for role, gaps in sorted(open_.items()):
            key = f"trace-gap:{role}"
            gen, held = self._generation(pid, key)
            if held:
                continue
            with self.cp.store.read() as u:
                view = ReadView(u)
                rows = sorted((thaw(p.data) for p in view.projections(f"record:{GAP}") if p.data.get("project_id") == pid
                               and p.data.get("role") == role), key=lambda d: d["attempt"])
                running = {t.entity_id for t in view.projections("task") if t.data.get("project_id") == pid and t.state not in ENDED}
            mine = {c: [r for r in rows if r["generation"] == gen and c in r["criteria"]] for c in gaps}
            if any(mine.values()) and running - set(rows[-1]["running"]):
                continue                                            # its task, or what was planned since, is not over
            why = {c: "it is unchanged after its task ended" if all(r[-1][k] == v for k, v in about.items())
                   else f"it is still open after {len(r)} tasks" for c, r in mine.items()
                   if r and (len(r) >= MAX_REWORK or all(r[-1][k] == v for k, v in about.items()))}
            if why:
                named = "; ".join(f"{c} ({kinds[c]}): {gaps[c]}, {w}" for c, w in sorted(why.items()))
                b = self.cp.waits.escalate(
                    pid, key, f"behavioural trace gap of role {role} on the integrated tree {base['tree'][:12]}: the owner "
                    f"decides (GRANT + release: another bounded round; DENY: it stays held): {named}",
                    details={"role": role, "criteria": sorted(why), **about})
                if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED"):
                    out.append({"action": "TRACE_GAP_ESCALATED", "edge": role, "criteria": sorted(why)})
                continue
            n = len(rows) + 1
            rid = derived("art", GAP, pid, role, str(n))
            ad = None
            if role == "DESIGN":                                    # FR-AC-08: the decision to adapt, one step up when it recurred
                with self.cp.store.read() as u:
                    view = ReadView(u)
                    last = {c: next((r for r in reversed(rows) if c in r["criteria"]), None) for c in gaps}
                    ad = AD.feedback(view, pid, [{}] if mapping else [{"criterion": c, "step": AD.next_step(view, pid, last[c], {"criterion": c})}
                                                 for c in sorted(gaps)])
                use, go = AD.root_grant(self.cp, pid, ad, "behavioural trace gaps of " + ", ".join(sorted(gaps)))
                if not go:
                    continue
                ad = {**ad, **({"root_grant": use} if use else {})} if ad is not None else None
            named = {"adaptation": ad} if ad is not None else {}
            if role == "DESIGN" and mapping:
                with self.cp.store.read() as u:
                    named["approval"] = standing_approval(self.cp, ReadView(u), pid, (MAPPING_SUBJECT, rec.entity_id), "reviewer")[3]
            reason = [{"type": GAP_REASON, "id": rid, "criterion": c, "role": role, "behaviour": kinds[c], "gap": g, **named}
                      for c, g in sorted(gaps.items())]
            try:
                self.cp.engine.put_record(GAP, rid, {
                    "project_id": pid, "criteria": sorted(gaps), "role": role, "attempt": n, "generation": gen,
                    "gaps": {c: {"behaviour": kinds[c], "reason": g} for c, g in sorted(gaps.items())},
                    "running": sorted(running), **about, **named},
                    project_id=pid, actor=VERIFIER, idempotency_key=f"trace-gap:{rid}", expected_version=0,
                    then=partial(_open_gap, pid, GAP_TASKS[role], reason))
            except Conflict:
                continue                                            # another step took this attempt first
            out.append({"action": "TRACE_GAP", "edge": role, "criteria": sorted(gaps)})
        return out

    def _generation(self, pid: str, key: str) -> tuple[int, bool]:
        """(the owner's releases of this gap's escalation, whether it is held): as DesignStageController._generation."""
        w = self.cp.waits.record(pid, key) or {}
        gen = int(w.get("generation", 0))
        if w.get("status") != "ESCALATED":
            return gen, False
        if self.cp.waits.owner_granted(pid, key):
            return gen + 1, False
        return gen, self.cp.waits.held(pid, key)

    def _publish(self, pid: str, base: Mapping[str, Any], comp: Mapping[str, Any], res: Mapping[str, Any], rid: str,
                 data: Mapping[str, Any]) -> list[dict]:
        """Sign what the stored report says, whatever of it is not signed yet under the environment and bundle in force: a report whose evidence was
        interrupted got none at all before, and its gate waited for good (DEC28-13)."""
        rep, commit, gates = res["report"], base["verified_commit"], self.cp.phase2.gates
        suite = {"suite_id": TRACE_SUITE, "digest": data["facts"]}
        why = trace_req2(rep, candidate_commit=commit)
        text = "; ".join(why) or f"trace {rep['verdict']}: {rep['counts']}"
        common = dict(commit=commit, tree=base["tree"], suite=suite)
        ref = {"trace_report": {"artifact_id": rid, "digest": data["digest"]}}
        # ARC-2: every interface in scope has a validated implementation, and no implementation contradicts its signature
        scope = [i["id"] for i in comp.get("interfaces") or [] if i.get("realises")]
        by_symbol = {x["to"]["id"] for x in res["decisions_links"] if x["edge"] == "implements" and
                     x["from"]["type"] == "CODE_SYMBOL" and x["status"] == "VALIDATED"}
        # a builder's rejected statement decides nothing where a validated symbol implements the interface (it stays in the
        # report's invalid edges); any other rejected implementation, and a statement with nothing better, contradicts it
        clash = sorted({x["to"]["id"] for x in res["decisions_links"] if x["edge"] == "implements" and x["status"] == "REJECTED"
                        and not (x["origin"] == "AGENT_PROPOSED" and x["to"]["id"] in by_symbol)})
        lacking = sorted(set(scope) - by_symbol)
        outcome = "FAIL" if clash or rep["unimplemented_interfaces"] else "PASS" if scope and not lacking else "UNVERIFIABLE"
        said = {"TRACE": dict(scope="TRACE_VALIDATION", outcome="FAIL" if why else "PASS", details=text),
                "REQ-2": dict(scope="GATE_ITEM", gate_item={"gate": "REQUIREMENTS", "item": "REQ-2"}, outcome="FAIL" if why else "PASS", details=text),
                "ARC-2": dict(scope="GATE_ITEM", gate_item={"gate": "ARCHITECTURE", "item": "ARC-2"}, outcome=outcome,
                              details=f"interfaces {scope}: contradicted {clash}, not implemented {rep['unimplemented_interfaces']}, "
                                      f"no symbol with a comparable signature {lacking}")}
        out = [{"action": "GATE_EVIDENCE", "edge": f"{item} {x['outcome']}"} for item, x in said.items()
               if gates.recorded(pid, **x, **common) is None and gates.publish(pid, **x, **common, extra=ref if item == "TRACE" else None)]
        return out and out + [{**a, "edge": f"{a['gate']} {a['result']}"} for a in gates.evaluate(pid, str(base["merge_request"]))]

    # ------------------------------------------------------------------------------------------- P10
    def _validated_report(self, view: Any, pid: str, base: Mapping[str, Any] | None) -> tuple[dict | None, str | None]:
        """(the record data of the validator's report of exactly ``base``, None), or (None, why it is no current one)."""
        if base is None:
            return None, "no integrated, verified product tree: its trace cannot be validated"
        p = view.projection(f"record:{REPORT}", derived("art", REPORT, pid, base["commit"]))
        if p is None:
            return None, f"no trace validation report of the integrated commit {base['commit']}"
        d = thaw(p.data)
        if (d.get("project_id"), d.get("commit"), d.get("tree")) != (pid, base["commit"], base["tree"]) \
                or d.get("digest") != record_digest(d.get("report")):
            return None, "the stored trace validation report is not intact"
        if d.get("facts") != self.baseline_digest(view, pid):
            return None, "the trace validation report is for older requirements or an older design"
        return d, None

    def latest_report(self, project_id: str) -> dict[str, Any]:
        """K4 GET trace/validation: the validator's report of the integrated product as it is now. An older or altered one, or one that is
        not the validator's, is none (404 with the reason)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            base = self._baseline(view, project_id)
            d, why = self._validated_report(view, project_id, base)
            why = why or provenance_problem(view, REPORT, derived("art", REPORT, project_id, base["commit"]), VERIFIER)
        if why:
            raise NotFound(why)
        return d["report"]

    def p10_problems(self, view: Any, pid: str) -> list[str]:
        base = self._baseline(view, pid)
        d, why = self._validated_report(view, pid, base)
        return [why] if why else trace_req2(d["report"], candidate_commit=base["verified_commit"])

    # ------------------------------------------------------------------------------------------- C08.3
    def links_of(self, pid: str, base: Mapping[str, Any]) -> dict[str, Any]:
        """What the validated trace of the verified baseline ``base`` says to the change-impact analysis (C08.3 "tests linked
        by trace edges to affected requirements"): {trace: {requirement: {implemented_by: [symbol or file], verified_by:
        [test]}}, unknown: {symbol, file or "*": why the trace cannot say which requirement it serves}, report: its digest}.

        It trusts the links the independent validator or a person VALIDATED (the last event of the link is theirs and is what
        the projection holds), both endpoints current, once the validator reported on exactly this baseline's commit and tree
        with the requirements and the design in force. A PROPOSED link (a builder's word, a mapping nobody confirmed) names no
        requirement and makes its symbol unknown; a REJECTED, stale, altered or foreign one names nothing. No report
        (absent, older, altered, another writer's): everything is unknown ("*"). What the design or a criterion asks for and no
        validated code provides may be anywhere, so each of these makes everything unknown too: a criterion the baseline's own run
        tested without a validated symbol, ANY interface of the current design without validated code (a requirement's first
        interface says nothing about its second; a commit that names an interface is no code), and a report that is not COMPLETE."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            latest = self._baseline(view, pid)
            if latest is None or (latest["commit"], latest["tree"]) != (base.get("commit"), base.get("tree")):
                d, why = None, "the baseline is no integrated, verified product tree"
            else:
                d, why = self._validated_report(view, pid, latest)
            why = why or provenance_problem(view, REPORT, derived("art", REPORT, pid, base["commit"]), VERIFIER)
            if why:
                return {"trace": {}, "unknown": {"*": why}, "report": None}
            cur = self.cp._trace_versions(view, pid)
            version: dict[tuple, str | None] = {}
            to: dict[tuple[str, str], list[dict]] = {}
            for p in view.projections("record:trace_link"):
                if p.data.get("project_id") != pid or p.data["edge"] not in ("implements", "realises", "covers", "tests", "derives") \
                        or p.data["validation"]["status"] not in ("VALIDATED", "PROPOSED"):
                    continue
                x = thaw(p.data)
                for n in (x["from"], x["to"]):
                    if (k := (n["type"], n["id"])) not in version:
                        version[k] = cur(*k)
                if any(version[(n["type"], n["id"])] != str(n["version"]) for n in (x["from"], x["to"])):
                    continue
                valid = x["validation"]["status"] == "VALIDATED" and self._link_intact(view, p)
                to.setdefault((x["edge"], x["to"]["id"]), []).append({**x["from"], "valid": valid, "link": x["link_id"]})
            reqs = self.requirements(view, pid)
            comp, no_design = compilation_of(current_design_record(view, pid))

        def back(edge: str, node: str, valid: bool = True) -> list[dict]:
            return [n for n in to.get((edge, node), ()) if n["valid"] or not valid]
        code, unknown = ("CODE_SYMBOL", "CODE_FILE"), {}
        anywhere = [] if comp is not None else [f"the current design cannot be read: {no_design}"]
        if d["report"]["verdict"] != "COMPLETE":
            found = ("orphan_requirements", "unrealised_criteria", "unimplemented_interfaces", "unjustified_changes")
            anywhere.append(f"the trace report of this baseline is {d['report']['verdict']}: " + ", ".join(
                f"{len(d['report'][k])} {k.replace('_', ' ')}" for k in found if d["report"].get(k)))
        if bare := sorted(i["id"] for i in (comp or {}).get("interfaces") or []
                          if not any(s["type"] in code for s in back("implements", i["id"]))):
            anywhere.append(f"no validated code implements interface {', '.join(bare)} of the current design")
        out = {r: {"implemented_by": set(), "verified_by": set()} for r in reqs}
        for r, meta in reqs.items():
            for c in (r, *meta["criteria"]):
                obligations = [o["id"] for o in back("covers", c)]
                tests = {t["id"] for o in (c, *obligations) for t in back("tests", o)}
                impl: set[str] = set()
                for i in back("realises", c, valid=False):
                    for s in back("implements", i["id"], valid=False):
                        if s["type"] not in code:
                            continue
                        if i["valid"] and s["valid"]:
                            impl.add(s["id"])
                            tests |= {t["id"] for t in back("tests", s["id"])}
                        else:
                            unknown[s["id"]] = f"trace link {(i if s['valid'] else s)['link']} to {c} is not validated"
                if tests and not impl and not any(s["type"] in code for i in back("realises", c, valid=False)
                                                  for s in back("implements", i["id"], valid=False)):
                    anywhere.append(f"no code is linked to {c}, which the baseline's run tested")
                out[r]["implemented_by"] |= impl
                out[r]["verified_by"] |= tests
        if anywhere:
            unknown["*"] = "; ".join(dict.fromkeys(anywhere))
        for _ in out:                                    # a requirement is affected with the ones derived from it
            for r in out:
                for up in back("derives", r):
                    if up["id"] in out:
                        for k in ("implemented_by", "verified_by"):
                            out[up["id"]][k] |= out[r][k]
        return {"trace": {r: {k: sorted(v) for k, v in e.items()} for r, e in sorted(out.items()) if e["implemented_by"]},
                "unknown": dict(sorted(unknown.items())), "report": d["digest"]}

    @staticmethod
    def _link_intact(view: Any, p: Any) -> bool:
        """The VALIDATED link is what its last event holds, and the validator or a person wrote that event."""
        try:
            evs = view.record_provenance("record:trace_link", p.entity_id)
        except AsmhError:
            return False
        actor = thaw(evs[-1].envelope.get("actor")) if evs else {}
        return bool(evs) and (actor == VERIFIER or actor.get("kind") == "human") and \
            actor == thaw(p.data["validation"]).get("by") and thaw(evs[-1].payload)["projection"]["data"] == thaw(p.data)


def _open_gap(pid: str, kind: str, reason: list[dict], ctx: Any) -> None:
    if kind == "DESIGN":
        return AD.open_design(pid, reason, ctx)
    open_planning_task(ctx, pid, kind, reason=reason)


__all__ = ["REPORT", "SYMBOLS", "TraceControl", "behaviour_kinds"]
