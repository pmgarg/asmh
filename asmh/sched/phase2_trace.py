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

What it does not have: no test coverage map is composed, so `untested_functionality` lists every implementing symbol
(informational, never a pass). Python is the only language whose symbols are read.
"""
from __future__ import annotations

import subprocess
from typing import Any, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import ReadView, record_digest, thaw
from asmh.sched.design_stage import compilation_of
from asmh.sched.phase2_constraints import VERIFIER, derived
from asmh.sched.phase2_gates import TRACE_SUITE
from asmh.sched.phase2_reviews import review, standing
from asmh.thread.api import (OBLIGATION_FOR, TraceBaseline, TraceMaintainer, TraceValidator, apply_trace_decisions,
                             observed_obligations, trace_builder, trace_req2)

# the design's requirement-to-interface mapping, confirmed by a person. A subject of its own: the evaluation operator decides
# REVIEWs of subject "artifact" (CR-0012) and its grant is no semantic confirmation, so a request on the design record was
# granted by it and asked again at every step
MAPPING_SUBJECT = "design_mapping"
SYMBOLS, REPORT = "code_symbols", "trace_validation_report"
DERIVER = trace_builder.DERIVER


def behaviour_kinds(comp: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, list[dict]]]:
    """({criterion: behaviour kind}, {criterion: [{id, kind}] obligations}) as the design states them: a criterion
    realised by a STATE_MACHINE interface is STATE_MACHINE behaviour; an obligation with a time limit makes it TIMING;
    one with an ordered sequence makes it INTERACTION. Any other criterion has no special kind."""
    ifaces = {i["id"]: i for i in comp.get("interfaces") or []}
    machine = {c for i in ifaces.values() if i.get("kind") == "STATE_MACHINE" for c in i.get("realises") or []}
    kinds: dict[str, str] = {}
    obls: dict[str, list[dict]] = {}
    for o in comp.get("test_obligations") or []:
        k = o.get("contract") or {}
        own = {"TIMING": bool(k.get("timing")), "INTERACTION": bool(k.get("sequence")),
               "STATE_MACHINE": bool(k.get("sequence")) and any((ifaces.get(i) or {}).get("kind") == "STATE_MACHINE"
                                                                for i in o.get("interfaces") or [])}
        for c in o.get("criteria") or []:
            for kind in ("STATE_MACHINE", "TIMING", "INTERACTION"):
                if own[kind]:
                    obls.setdefault(c, []).append({"id": o["id"], "kind": OBLIGATION_FOR[kind]})
            obls.setdefault(c, []).append({"id": o["id"], "kind": "TEST"})
            for kind in ("TIMING", "INTERACTION"):
                if own[kind]:
                    kinds.setdefault(c, kind)
    kinds.update({c: "STATE_MACHINE" for c in machine})
    return kinds, obls


class Phase2TraceMaintainer(TraceMaintainer):
    control: Any = None

    def step(self, pid: str) -> list[dict[str, Any]]:
        return self.control.step(self, pid)


class TraceControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.hosts: dict[str, Any] = {}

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
        """CODE_SYMBOL nodes: the symbols the controller read from the latest integrated tree."""
        if node_type != "CODE_SYMBOL":
            return None
        p = view.projection(f"record:{SYMBOLS}", derived("art", SYMBOLS, pid))
        base = self._baseline(view, pid)
        if p is None or base is None or p.data.get("project_id") != pid or p.data.get("tree") != base["tree"]:
            return None
        return (p.data.get("symbols") or {}).get(node_id)

    def _symbols(self, pid: str, base: Mapping[str, Any], files: Mapping[str, str]) -> list[dict]:
        rows = trace_builder.python_symbols(files, "")
        rid = derived("art", SYMBOLS, pid)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{SYMBOLS}", rid)
        if prior is None or prior.data.get("tree") != base["tree"]:
            v = prior.version if prior else 0
            self.cp.engine.put_record(SYMBOLS, rid, {
                "project_id": pid, "tree": base["tree"], "commit": base["commit"],
                "symbols": {r["id"]: r["version"] for r in rows}}, project_id=pid, actor=VERIFIER,
                idempotency_key=f"symbols:{v + 1}:{base['tree']}", expected_version=v)
        return rows

    # ------------------------------------------------------------------------------------------- one round
    def _derive(self, pid: str, base: Mapping[str, Any], symbols: list[dict], view: Any, cur: Any, at: str
                ) -> list[dict]:
        rec = current_design_record(view, pid)
        comp, _ = compilation_of(rec)
        out: list[dict] = []
        commit = base["verified_commit"]
        if comp is not None:
            ref = {"artifact_id": rec.entity_id, "digest": record_digest(comp)}
            out += trace_builder.from_compilation(comp, ref, at=at, commit=commit, version_of=cur)
            for i in comp.get("interfaces") or []:
                if iv := cur("INTERFACE", i["id"]):
                    out += trace_builder.from_ast(pid, symbols, [i], interface_version=iv, at=at, commit=commit)
        mr = view.projection("record:merge_request", str(base.get("merge_request")))
        task = view.projection("task", str(mr.data.get("task"))) if mr is not None else None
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
        r = subprocess.run(["git", "-C", str(host.repo), *args], capture_output=True, text=True, timeout=120)
        return r.stdout if r.returncode == 0 else ""

    def step(self, m: Phase2TraceMaintainer, pid: str) -> list[dict[str, Any]]:
        at, actions = self.cp.clock.iso(), []
        base_links, _ = m.plan(pid)
        with self.cp.store.read() as u:
            base = self._baseline(ReadView(u), pid)
        host = self.hosts.get(pid)
        links, symbols, regions = [lk for lk, _ in base_links], [], []
        if base is not None and host is not None:
            files = self.cp.phase2.files(host, base["tree"])
            symbols = self._symbols(pid, base, files)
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
        graph = m._graph(pid)
        with self.cp.store.read() as u:
            known = {p.entity_id for p in u.projections.list("record:trace_link")}
        for lk in {x["link_id"]: x for x in links}.values():
            if lk["link_id"] not in known:
                graph.propose(lk, actor=DERIVER, idempotency_key=f"derive:{lk['link_id']}")
                actions.append({"action": "proposed", "edge": lk["edge"], "link_id": lk["link_id"]})
        return actions + self._validate(m, graph, pid, base, base_links, symbols, regions, at)

    def _validate(self, m: Any, graph: Any, pid: str, base: Mapping[str, Any] | None, base_links: list, symbols: list,
                  regions: list, at: str) -> list[dict[str, Any]]:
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
        if any(triple(x) not in confirmed for x in realises):
            review(self.cp, pid, (MAPPING_SUBJECT, rec.entity_id), role="reviewer")
        kinds, obls = behaviour_kinds(comp)
        observations = []
        store = m.store_of(pid)
        for lk, a in base_links:                            # the evidence rules of phase 1 decide what is an observation
            if lk["edge"] != "verifies" or a.get("behavioural") != "PASS":
                continue
            ev, crit = store.get(lk["from"]["id"]), lk["to"]["id"]
            ob = seen.get((ev["id"], ev["subject"]["source_commit"])) or ev.get("obligation_id")
            if ob is None:
                continue
            if ob not in {o["id"] for o in obls.get(crit, [])}:          # e.g. a product validation journey (CR-0018)
                obls.setdefault(crit, []).append({"id": ob, "kind": "TEST"})
            for k in {o["kind"] for o in obls[crit] if o["id"] == ob}:
                observations.append({"obligation": ob, "kind": k, "verdict": "PASS", "observed_by": VERIFIER["id"],
                                     "artifact_versions": {f"EVIDENCE:{ev['id']}": lk["from"]["version"],
                                                           f"CRITERION:{crit}": lk["to"]["version"]}, "release": None})
        commit = base["verified_commit"] if base is not None else "0" * 40
        ref = {"artifact_id": rec.entity_id, "digest": record_digest(comp)}
        b = TraceBaseline(
            project_id=pid, source_commit=commit, requirement_set_digest=record_digest(reqs), compilation=ref,
            requirements=reqs, symbols={s["id"]: s for s in symbols}, changed_regions=regions,
            interfaces={i["id"]: {"version": cur_v(i), "kind": i.get("kind"), "name": i.get("name"),
                                  "signature": i.get("signature") or {}, "in_scope": bool(i.get("realises"))}
                        for i in comp.get("interfaces") or []},
            protected_paths=self.cp.phase2.protected_paths, behaviour_kinds=kinds, obligations=obls,
            observations=observations, confirmations=confirmed)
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
        body = {k: v for k, v in res["report"].items() if k not in ("version", "created_at")}
        if prior is None or prior.data.get("body_digest") != record_digest(body) or prior.data.get("facts") != facts:
            data = {"project_id": pid, "commit": base["commit"], "tree": base["tree"], "facts": facts,
                    "report": res["report"], "digest": record_digest(res["report"]), "body_digest": record_digest(body),
                    "feedback": res["findings"]["feedback"]}
            self.cp.engine.put_record(REPORT, rid, data, project_id=pid, actor=VERIFIER,
                                      idempotency_key=f"trace-report:{rid}:{res['report']['version']}",
                                      expected_version=prior.version if prior else 0)
            actions.append({"action": "TRACE_REPORT", "edge": res["report"]["verdict"], "commit": commit})
            actions += self._publish(pid, base, comp, res, rid, data)
        return actions

    def _publish(self, pid: str, base: Mapping[str, Any], comp: Mapping[str, Any], res: Mapping[str, Any], rid: str,
                 data: Mapping[str, Any]) -> list[dict]:
        rep, commit, gates = res["report"], base["verified_commit"], self.cp.phase2.gates
        suite = {"suite_id": TRACE_SUITE, "digest": data["facts"]}
        why = trace_req2(rep, candidate_commit=commit)
        text = "; ".join(why) or f"trace {rep['verdict']}: {rep['counts']}"
        common = dict(commit=commit, tree=base["tree"], suite=suite)
        ref = {"trace_report": {"artifact_id": rid, "digest": data["digest"]}}
        gates.publish(pid, scope="TRACE_VALIDATION", outcome="FAIL" if why else "PASS", details=text, extra=ref, **common)
        gates.publish(pid, scope="GATE_ITEM", gate_item={"gate": "REQUIREMENTS", "item": "REQ-2"},
                      outcome="FAIL" if why else "PASS", details=text, **common)
        # ARC-2: every interface in scope has a validated implementation, and no implementation contradicts its signature
        scope = [i["id"] for i in comp.get("interfaces") or [] if i.get("realises")]
        by_symbol = {x["to"]["id"] for x in res["decisions_links"] if x["edge"] == "implements" and
                     x["from"]["type"] == "CODE_SYMBOL" and x["status"] == "VALIDATED"}
        clash = sorted({x["to"]["id"] for x in res["decisions_links"] if x["edge"] == "implements" and x["status"] == "REJECTED"})
        lacking = sorted(set(scope) - by_symbol)
        outcome = "FAIL" if clash or rep["unimplemented_interfaces"] else "PASS" if scope and not lacking else "UNVERIFIABLE"
        gates.publish(pid, scope="GATE_ITEM", gate_item={"gate": "ARCHITECTURE", "item": "ARC-2"}, outcome=outcome,
                      details=f"interfaces {scope}: contradicted {clash}, not implemented {rep['unimplemented_interfaces']}, "
                              f"no symbol with a comparable signature {lacking}", **common)
        out = [{"action": "GATE_EVIDENCE", "edge": f"REQ-2 {'FAIL' if why else 'PASS'}"},
               {"action": "GATE_EVIDENCE", "edge": f"ARC-2 {outcome}"}]
        return out + [{**a, "edge": f"{a['gate']} {a['result']}"} for a in gates.evaluate(pid, str(base["merge_request"]))]

    # ------------------------------------------------------------------------------------------- P10
    def p10_problems(self, view: Any, pid: str) -> list[str]:
        base = self._baseline(view, pid)
        if base is None:
            return ["no integrated, verified product tree: its trace cannot be validated"]
        p = view.projection(f"record:{REPORT}", derived("art", REPORT, pid, base["commit"]))
        if p is None:
            return [f"no trace validation report of the integrated commit {base['commit']}"]
        d = thaw(p.data)
        if (d.get("project_id"), d.get("commit"), d.get("tree")) != (pid, base["commit"], base["tree"]) \
                or d.get("digest") != record_digest(d.get("report")):
            return ["the stored trace validation report is not intact"]
        if d.get("facts") != self.baseline_digest(view, pid):
            return ["the trace validation report is for older requirements or an older design"]
        return trace_req2(d["report"], candidate_commit=base["verified_commit"])


def cur_v(interface: Mapping[str, Any]) -> str:
    return record_digest(dict(interface))


__all__ = ["REPORT", "SYMBOLS", "TraceControl", "behaviour_kinds"]
