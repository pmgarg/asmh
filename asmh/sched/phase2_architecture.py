"""Phase 2: the control plane runs the SR-25 architecture comparison itself (S2.6.3, S2.7.9; FR-AC-08, FR-AC-13; LLD
C10.12, C10.18). No agent, service or weight of its own: the operations are DesignCompiler's (freeze_basis,
record_feasibility, compare); this step decides when they are due.

P07 needs a reviewed selection for a MEDIUM+ project (architecture_selected) and for a design that realises a criterion
by an ALTERNATIVE (C10.19). While such a project is in DESIGN, or has a design made after P07 that is not accepted yet (FR-AC-08),
every step of the design stage:

1. freezes the basis over the criteria approved now, before anything is compared: the controller's own constraints (every
   obligation has a verifier route; no call cycle), the owner's constraints and weights kept from the basis in force
   (ControlPlane.set_architecture_basis), and the quality targets of the approved requirements;
2. with only one design, opens ONE more DESIGN task that asks for a different architecture (its reason:
   ARCHITECTURE_ALTERNATIVE). A submission of that task equal to a design already held is refused in the run;
3. checks the controller's constraints on every design, and records the figures the seven estimated dimensions are read
   from (record:architecture_assessment: counts of the compiled design, never an agent's number);
4. compares, when the latest comparison is not of exactly these designs, checks, figures and basis;
5. asks for the architect's REVIEW again when it lapsed. A tie, no eligible design, a denied selection or an alternative
   task that ended without a second design is the owner's decision: one escalation; its GRANT allows one more
   alternative task, and the owner can freeze other weights at any time.

Which designs: the current record and the retained earlier ones (controller-written), one per submitting task (its last),
without a design whose REVIEW was DENIED, that feedback adapted away since (FR-AC-08) or that was compiled for other requirement versions. What it trusts: the event log
(who wrote a record), as DesignCompiler does; an assessment another identity wrote is not evidence.

The figures are proxies from the design alone, method ESTIMATED: a person reviews them before P07 (SR-25)."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from asmh.arch.api import (ARCH_DIMENSIONS, constraint_digest, current_design_record, derive_coverage,
                           design_fingerprint, normalise_signature)
from asmh.core.api import Conflict, ReadView, ValidationError, record_digest, thaw
from asmh.sched import design_stage as DS
from asmh.sched.phase2_adaptation import adapted_away, content_key
from asmh.sched.phase2_repo import _stable, provenance_problem

ASSESSMENT = "architecture_assessment"
REQUEST = "architecture_alternative_request"
REASON = "ARCHITECTURE_ALTERNATIVE"                 # the reason type of the DESIGN task that asks for another architecture
WAIT_KEY = "architecture-selection"
MAX_REVIEW_ASKS = 3                                 # TBC (owner-tunable): lapsed REVIEWs of one comparison before the owner
OWN_CONSTRAINTS = (
    {"id": "VERIFIER-ROUTES", "statement": "a verifier route can observe every test obligation of the design"},
    {"id": "ACYCLIC-CALLS", "statement": "no call cycle: the implementation order builds every callee before its caller"})
# interface kinds that need something of their own running beside a request (a schedule, a bus, a pipeline, a device)
BACKGROUND = ("JOB", "EVENT_MESSAGE", "DATA_PIPELINE_STAGE", "HARDWARE_INTERFACE")
INTERNAL = ("DATA_ENTITY", "CONFIG_SCHEMA", "STATE_MACHINE")


def shape(interfaces: Iterable[Mapping[str, Any]], modes: Iterable[Mapping[str, Any]] = ()) -> str:
    """What makes two designs different architectures: kinds, signatures, events, who realises what, and which realiser
    is selected. Ids, names, locations and wording are not."""
    ifs = list(interfaces)
    sig = {i["id"]: record_digest({"k": i["kind"], "s": repr(normalise_signature(i.get("signature") or {}, i["kind"])),
                                   "p": sorted(i.get("produces") or ()), "c": sorted(i.get("consumes") or ()),
                                   "r": sorted(i.get("realises") or ())}) for i in ifs}
    return record_digest({"i": sorted(sig.values()), "m": sorted(
        [m["criterion"], sorted(sig.get(x, x) for x in m.get("selected") or ())] for m in modes
        if m.get("mode") == "ALTERNATIVE")})


def assess(comp: Mapping[str, Any], pending_reviews: int) -> dict[str, Any]:
    """The figures of a compiled design and a value in [0, 1] per estimated dimension (higher is better). Fewer calls in
    a chain, exposed operations, couplings, kinds of running parts, background parts and new interfaces score higher;
    adaptations whose compatibility is not proven score lower."""
    ifs, edges = comp["interfaces"], comp.get("call_edges") or ()
    n = max(len(ifs), 1)
    flows = {tuple(sorted((f["producer"], f["consumer"]))) for f in comp.get("data_flows") or ()}
    couplings = len({tuple(sorted(e)) for e in edges} | flows)
    f = {"interfaces": len(ifs), "call_chain": len(comp.get("implementation_order") or ()), "couplings": couplings,
         "exposed": sum(i["kind"] not in INTERNAL for i in ifs), "kinds": len({i["kind"] for i in ifs}),
         "background": sum(i["kind"] in BACKGROUND for i in ifs),
         "new": sum((i.get("reuse") or {}).get("decision", "NEW") == "NEW" for i in ifs),
         "undecided_adaptations": int(pending_reviews)}
    return {"figures": f, "values": {k: round(v, 6) for k, v in {
        "PERFORMANCE": 1 / max(f["call_chain"], 1), "SECURITY": 1 / (1 + f["exposed"]),
        "MAINTAINABILITY": 1 / (1 + f["couplings"] / n), "DEPLOYMENT_COMPLEXITY": 1 / max(f["kinds"], 1),
        "RESOURCE_EFFICIENCY": 1 / (1 + f["background"]), "COST": 1 / (1 + f["new"]),
        "MIGRATION_COMPATIBILITY": 1 - min(f["undecided_adaptations"], n) / n}.items()}}


class ArchitectureStage:
    def __init__(self, compiler: Any, waits: Any):
        self.compiler, self.engine, self.approvals, self.clock, self.waits = \
            compiler, compiler.engine, compiler.approvals, compiler.clock, waits

    # ---- what the project needs
    def required(self, view: Any, pid: str, rec: Any) -> bool:
        from asmh.sched.phase2_design import declares_alternative
        return self.compiler._risk(view, pid) in DS.HIGH_RISK or declares_alternative(thaw(rec.data).get("content")) \
            or any(declares_alternative(thaw(p.data)["content"]) for p in self.designs(view, pid))

    def pending(self, view: Any, pid: str, rec: Any) -> bool:
        """Whether the current design still waits for its selection: its REVIEW would review a design that may not stay."""
        if not self.required(view, pid, rec):
            return False
        comp, _ = DS.compilation_of(rec)
        return comp is None or DS.DesignStagePredicates(clock=self.clock, compiler=self.compiler)._selected_comparison(
            view, pid, rec, comp, DS.approved_criteria(view, pid))[0] is None

    def designs(self, view: Any, pid: str) -> list[Any]:
        from asmh.sched.phase2_design import CONTROLLER, DESIGN
        denied = {dig for (_rid, dig) in DS.DesignStageController._denied(view, pid)}
        cur = current_design_record(view, pid)
        away = adapted_away(view, cur) if cur is not None else set()         # FR-AC-08: feedback changed these on purpose
        last: dict[str, Any] = {}
        for p in DS._records(view, DESIGN, pid):
            d = thaw(p.data)
            if "compiled" not in d or provenance_problem(view, DESIGN, p.entity_id, CONTROLLER, last_only=True) \
                    or DS.requirement_version_problems(view, pid, d["content"]) or content_key(d) in denied \
                    or d.get("superseded") and content_key(d) in away:
                continue
            prop = d["compiled"]["proposal"]
            task = prop["produced_by"].get("task_id") or d["compiled"]["submission_digest"]
            rank = (not d.get("superseded"), int(d["content"]["version"]))
            if task not in last or rank > last[task][0]:
                last[task] = (rank, p, shape(prop["interfaces"], prop.get("realisation_modes") or ()))
        out: dict[str, tuple] = {}
        for rank, p, s in sorted(last.values(), key=lambda x: x[0], reverse=True):
            out.setdefault(s, (rank, p))                                     # the same architecture twice is one design
        return [p for _r, p in out.values()]

    def same_as(self, view: Any, pid: str, proposal: Mapping[str, Any]) -> str | None:
        """The design already held that this proposal repeats."""
        s = shape(proposal["interfaces"], proposal.get("realisation_modes") or ())
        return next((p.entity_id for p in self.designs(view, pid) if s == shape(
            (pr := thaw(p.data)["compiled"]["proposal"])["interfaces"], pr.get("realisation_modes") or ())), None)

    @staticmethod
    def asked_for(view: Any, pid: str, task_id: str | None) -> bool:
        """Whether the control plane opened this task for another architecture (a planned task never carries the reason:
        only the control plane's own tasks are read)."""
        from asmh.sched.project import is_control_plane_task
        t = view.projection("task", str(task_id))
        return t is not None and t.data.get("project_id") == pid and is_control_plane_task(t.data) and any(
            r.get("type") == REASON for r in t.data.get("reason") or ())

    @staticmethod
    def _writing(view: Any, pid: str) -> bool:
        """A DESIGN task that can still submit; a terminally failed one cannot."""
        return any(t.data.get("project_id") == pid and t.data.get("kind") == "DESIGN" and t.state not in (
            "SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL") for t in view.projections("task"))

    # ---- the step
    def step(self, pid: str) -> list[str]:
        try:
            return self._step(pid)
        except ValidationError as e:                  # a basis, design or figure that is not the controller's own
            with self.engine.store.read() as u:
                rec = current_design_record(ReadView(u), pid)
            return self._escalate(pid, rec, f"the comparison cannot be derived: {e}"[:600])

    def _step(self, pid: str) -> list[str]:
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, pid)
            if rec is None or not self.required(view, pid, rec) or self.compiler.awaiting_sources(view, pid, rec) \
                    or self._writing(view, pid):
                return []                           # nothing to select, or the design is still being written
            designs = self.designs(view, pid)
            if rec.entity_id not in {p.entity_id for p in designs}:
                return []                           # the current design was refused: its rework comes first
        done = self._freeze(pid)
        if len(designs) < 2:
            return done + self._ask(pid, rec, "it has one design and SR-25 compares two or more")
        alts = [self._alternative(pid, p) for p in designs]
        with self.engine.store.read() as u:
            view = ReadView(u)
            latest = self._latest(view, pid)
            # one another identity wrote is answered by the controller's own (P07 reads the latest and refuses it)
            stale = latest is None or provenance_problem(
                view, DS.COMPARISON, latest.entity_id, DS.DESIGN_CONTROLLER) is not None or self._inputs_of(latest) != self._inputs(view, pid, alts, designs)
        if stale:
            out = self.compiler.compare(pid, alts, decision_ref={"id": rec.entity_id, "version": rec.version})
            done.append(f"architecture comparison {out['outcome']} {out['selected'] or ''}".strip())
            with self.engine.store.read() as u:
                latest = self._latest(ReadView(u), pid)
        c = thaw(latest.data)["comparison"]
        if c["outcome"] == "SELECTED":
            return done + self._review(pid, rec, latest)
        return done + self._ask(pid, rec, "two designs score the same" if c["outcome"] == "HUMAN_TIEBREAK" else
                                "no design is eligible: " + "; ".join(
                                    f"{a['name']}: {', '.join(a['ineligible_reasons'])}" for a in c["alternatives"])[:600])

    def _freeze(self, pid: str) -> list[str]:
        """The controller's constraints and the quality targets of the requirements approved now; what the owner froze
        (weights, further constraints) stays. Unchanged content writes nothing, so a comparison stays current."""
        from asmh.sched.phase2_design import BASIS
        own = {c["id"] for c in OWN_CONSTRAINTS}
        with self.engine.store.read() as u:
            view = ReadView(u)
            old = self.compiler._basis(view, pid) if view.projection(f"record:{BASIS}", _stable(BASIS, pid)) else {}
            targets = {r.entity_id: {"characteristic": r.data.get("quality_characteristic"), "target": r.data["target"]}
                       for r in view.projections("requirement") if r.data.get("project_id") == pid
                       and r.state == "APPROVED" and not r.data.get("stale") and r.data.get("target")}
        self.compiler.freeze_basis(pid, [*OWN_CONSTRAINTS, *(c for c in old.get("constraints") or () if c["id"] not in own)],
                                   weights=old.get("weights"), quality_targets=targets)
        with self.engine.store.read() as u:
            return [] if self.compiler._basis(ReadView(u), pid) == old else ["architecture basis frozen"]

    def owner_basis(self, pid: str, weights: Mapping[str, float] | None, constraints: list, by: Mapping[str, str]) -> str:
        """The owner's part of the basis (each constraint says who set it); the controller's own constraints are always in."""
        from asmh.sched.phase2_design import BASIS
        with self.engine.store.read() as u:
            view = ReadView(u)
            old = self.compiler._basis(view, pid) if view.projection(f"record:{BASIS}", _stable(BASIS, pid)) else {}
        own = {c["id"] for c in OWN_CONSTRAINTS}
        if taken := sorted(own & {str(c.get("id")) for c in constraints}):
            raise ValidationError(f"SR-25: {taken} are the controller's own constraints")
        rid = self.compiler.freeze_basis(pid, [*OWN_CONSTRAINTS, *(dict(c, set_by=dict(by)) for c in constraints)],
                                         weights=weights or old.get("weights"), quality_targets=old.get("quality_targets"))
        self._freeze(pid)
        return rid

    def _alternative(self, pid: str, p: Any) -> dict[str, Any]:
        """One alternative as compare() takes it: the controller's checks, and the figures its values are read from."""
        d = thaw(p.data)
        comp = d["content"]
        with self.engine.store.read() as u:
            view = ReadView(u)
            gaps = DS.capability_gaps(comp, criteria_texts=DS.approved_criterion_texts(view, pid), phase=2,
                                      timing=self.compiler.timing_of(pid))
            basis = self.compiler._basis(view, pid)
        found = {"VERIFIER-ROUTES": not gaps, "ACYCLIC-CALLS": not derive_coverage(comp, (), phase=2)["order_violations"]}
        feas = []
        for c in basis["constraints"]:
            cid = c["id"]
            cur = self._check(pid, basis, cid, comp)
            if cid in found and (cur is None or (cur[1] == "PASS") != found[cid]):
                self.compiler.record_feasibility(pid, cid, p.entity_id, "PASS" if found[cid] else "FAIL",
                                                 "derived by the controller from the compiled design")
                cur = self._check(pid, basis, cid, comp)
            ev = [cur[0]] if cur else self._spikes(pid, c)
            feas.append({"constraint_id": cid, "verdict": "PASS" if ev else "UNKNOWN", "evidence": ev})
        key = content_key(d)
        aid = _stable(ASSESSMENT, pid, key)
        a = assess(comp, len(d["compiled"].get("pending_reviews") or ()))
        self.compiler._put(ASSESSMENT, aid, {"design": key, **a}, pid, DS.DESIGN_CONTROLLER)
        return {"name": f"design-{key[-8:]}", "design": p.entity_id, "feasibility": feas,
                "dimensions": [{"dimension": x, "value": a["values"].get(x, 0.0), "evidence": [aid], "method": "ESTIMATED"}
                               for x in ARCH_DIMENSIONS]}

    def _check(self, pid: str, basis: Mapping[str, Any], cid: str, comp: Mapping[str, Any]) -> tuple[str, str] | None:
        with self.engine.store.read() as u:
            held = self.compiler._held(ReadView(u), pid)
        a = held.current_check(cid, constraint_digest(basis, cid), record_digest(comp), design_fingerprint(comp))
        return None if a is None else (a["id"], a["record"]["outcome"])

    def _spikes(self, pid: str, constraint: Mapping[str, Any]) -> list[str]:
        """The spikes of the research subtasks the frozen constraint names; what they prove is derived in compare()."""
        with self.engine.store.read() as u:
            held = self.compiler._held(ReadView(u), pid)
        return sorted(i for i, s in held.spikes.items()
                      if s["record"].get("subtask_id") in (constraint.get("established_by") or ()))

    @staticmethod
    def _latest(view: Any, pid: str) -> Any:
        return max(DS._records(view, DS.COMPARISON, pid), key=lambda p: (p.last_seq, p.version), default=None)

    def _inputs(self, view: Any, pid: str, alts: list[dict], designs: list[Any]) -> str:
        return record_digest({"basis": record_digest(self.compiler._basis(view, pid)), "alternatives": sorted(
            [a["name"], sorted((f["constraint_id"], f["evidence"]) for f in a["feasibility"]),
             sorted((x["dimension"], x["value"]) for x in a["dimensions"] if x["dimension"] != "REQUIREMENT_SATISFACTION")]
            for a in alts)})

    @staticmethod
    def _inputs_of(p: Any) -> str:
        """The same over a stored comparison (P07 derives it again: a stored one is never trusted there)."""
        c = thaw(p.data)["comparison"]
        return record_digest({"basis": c["basis"]["digest"], "alternatives": sorted(
            [a["name"], sorted((f["constraint_id"], f.get("evidence") or []) for f in a.get("feasibility") or ()),
             sorted((x["dimension"], x["value"]) for x in a["dimensions"] if x["dimension"] != "REQUIREMENT_SATISFACTION")]
            for a in c["alternatives"])})

    def _review(self, pid: str, rec: Any, p: Any) -> list[str]:
        """compare() asked for the architect's REVIEW; asked again when it lapsed, the owner's question when denied."""
        dig = DS.content_digest(p.data)
        with self.engine.store.read() as u:
            asks = self.compiler._asks(ReadView(u), pid, p.entity_id, dig)
        if any(a.state == "DENIED" for a in asks):
            return self._ask(pid, rec, "the architect denied the selected design")
        if self.compiler._waiting(asks, self.clock()):
            return []
        if len(asks) >= MAX_REVIEW_ASKS:
            return self._ask(pid, rec, f"the architecture review lapsed undecided {len(asks)} times")
        self.approvals.request(project_id=pid, kind="REVIEW", subject=("artifact", p.entity_id),
                               scope={"action": "approve.REVIEW", "target": f"artifact/{p.entity_id}"},
                               binds={"artifact_digests": [dig]}, requested_by=dict(DS.DESIGN_CONTROLLER),
                               required_role="reviewer", idempotency_key=f"review:{p.entity_id}:{dig}:{len(asks)}")
        return [f"architecture review requested again {p.entity_id}"]

    def _ask(self, pid: str, rec: Any, why: str) -> list[str]:
        """One alternative DESIGN task per owner decision (the first needs none); then the owner's escalation."""
        w = self.waits.record(pid, WAIT_KEY) or {}
        gen = int(w.get("generation", 0))
        if w.get("status") == "ESCALATED":
            if self.waits.owner_granted(pid, WAIT_KEY):
                gen += 1
            elif self.waits.held(pid, WAIT_KEY):
                return []
        rid = _stable(REQUEST, pid, str(gen))
        with self.engine.store.read() as u:
            view = ReadView(u)
            asked = view.projection(f"record:{REQUEST}", rid) is not None
            runs = view.projection("project", pid).state in ("DESIGN", "IMPLEMENTATION")       # where a DESIGN task may run (K2)
        if not asked and runs:
            tid: list[str] = []

            def then(ctx) -> None:
                from asmh.sched.project import open_planning_task
                tid.append(open_planning_task(ctx, pid, "DESIGN", reason=reason))
            reason = [{"type": REASON, "record": rec.entity_id, "digest": content_key(rec.data), "version": rec.version}]
            try:
                self.engine.put_record(REQUEST, rid, {"why": why, "generation": gen, "design": content_key(rec.data)},
                                       project_id=pid, actor=dict(DS.DESIGN_CONTROLLER), expected_version=0,
                                       idempotency_key=f"alternative:{pid}:{gen}", then=then)
            except Conflict:
                return []                                                     # another controller asked first
            return [f"another architecture requested ({why}): DESIGN task {tid[0] if tid else '(already open)'}"]
        return self._escalate(pid, rec, why)

    def _escalate(self, pid: str, rec: Any, why: str) -> list[str]:
        b = self.waits.escalate(pid, WAIT_KEY, f"the architecture of the product is not selected (SR-25): {why}. The owner "
                                "decides: GRANT + release asks for one more alternative design; other frozen weights "
                                "compare again; DENY: held", details={"design": rec.entity_id, "why": why})
        return ["architecture selection escalated to the owner"] if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED") \
            else []
