"""Gate service (C14.evaluator; S1.11.2, S1.11.3 wiring): evaluates gates from trusted sources, records each gate
state change, owns the K2 `gate.evaluate` outbox effect and the waiver expiry maintenance job.

Trusted sources only (LLD C14.1, K3 sections 1 to 4):
* evidence: B's signed evidence store (`asmh.thread.api.EvidenceStore`), re-verified on every read, with status
  (CURRENT, STALE, REVOKED) derived by `evidence_status` from the versions in force now, never from the record;
* waivers: the `waiver` projections of the core transition engine (K2 waiver machine), with `binds_current` from the
  approval guards' current binds digest of the waived subject (fail closed when there is no binds provider);
* release state, applicability context, blocked inputs and stale bindings: an `inputs` provider of the composition
  root (scheduler and release path).

Where the state lives. K5 keeps a gate's state inside its subject (release.schema.json `gates[]`), and LLD-0.2 has
no identifier prefix for a gate, so a gate cannot be an engine entity of its own. The service therefore stores the
gates of one subject as ONE controller record `record:gate_status` keyed by the subject's id (a merge request's
`art_` id now, a release's `rel_` id from phase 4): one hash-chained event per change, carrying the K2 gate
transitions (`transition_for`) that moved each gate, so the gate machine's history is replayable from the log.

Waivers are unauthorised until C14 (owner decision 2026-12-11: W01 is refused unless the composition root enables
waivers), so in phase 1 the `gate.evaluate` effect is reached only through W03/W04/W05 of a waiver that some later
phase activated; the handler is registered anyway so no outbox row is left unowned.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Command, Conflict, ReadView, ValidationError, record_digest, thaw
from asmh.gates.applicability import ApplicabilityContext
from asmh.gates.catalogue import GateCatalogue
from asmh.gates.evaluator import (DEFAULT_TRUSTED_VERIFIERS, GateEvaluation, GateRecords, ItemEvidence, WaiverView,
                                  evaluate_gate, parse_time, transition_for)

RECORD = "gate_status"
EFFECT = "gate.evaluate"
OWNER = "C14.evaluator"
EVALUATOR = {"id": "asmh-gate-evaluator", "kind": "service"}
CLOCK = {"id": "asmh-clock", "kind": "service"}              # the same clock actor B's approval service uses
# K2 trigger of the gate transition that a waiver transition's gate.evaluate effect stands for.
WAIVER_TRIGGER = {"W01": "waiver.activated", "W03": "waiver.expired", "W04": "waiver.revoked",
                  "W05": "dependency.new_version"}


@dataclass(frozen=True)
class GateInputs:
    """What the composition root knows about the gate's subject now (never taken from a requester)."""
    release_state: str
    context: ApplicabilityContext
    current: Any                                   # asmh.thread.api.CurrentVersions: the versions in force now
    blocked_inputs: tuple[str, ...] = ()
    stale_bindings: tuple[str, ...] = ()


class StoreEvidence:
    """Gate-item evidence from B's evidence store. Only records of the current source commit belong to this
    evaluation (earlier candidates' records are superseded, not stale); status is derived, signatures re-verified
    on read (a tampered row raises instead of being served)."""

    def __init__(self, store: Any, evidence_status: Callable[[Mapping, Any, Iterable[str]], str]):
        self.store, self.evidence_status = store, evidence_status

    def items(self, gate: str, item_ids: Iterable[str], current: Any) -> list[ItemEvidence]:
        revoked = self.store.revoked_ids()
        out = []
        for item in item_ids:
            like = {"scope": "GATE_ITEM", "subject": {"gate_item": {"gate": gate, "item": item}}}
            for rec in self.store.by_subject(like):
                if rec["subject"]["source_commit"] != getattr(current, "source_commit", None):
                    continue
                out.append(ItemEvidence(rec["id"], gate, item, rec["result"]["outcome"],
                                        self.evidence_status(rec, current, revoked), True,
                                        rec["verifier"]["identity"]))
        return out


@dataclass
class GateService:
    engine: Any
    catalogue: GateCatalogue
    project_id: str
    inputs: Callable[[str], GateInputs]                       # subject id -> GateInputs
    evidence: Any                                             # .items(gate, item_ids, current) -> [ItemEvidence]
    current_binds: Callable[[Any, tuple[str, str]], str | None]   # (ReadView, subject) -> current binds digest
    clock: Callable[[], datetime]
    trusted_verifiers: frozenset[str] = field(default_factory=lambda: DEFAULT_TRUSTED_VERIFIERS)

    # ------------------------------------------------------------------ trusted reads
    def waivers(self, subject_id: str, gate: str) -> list[WaiverView]:
        with self.engine.store.read() as u:
            view = ReadView(u)
            out = []
            for p in u.projections.list("waiver"):
                d = thaw(p.data)
                subj, w = d.get("subject") or {}, d.get("waiver") or {}
                if subj.get("id") != subject_id or w.get("gate") != gate or d.get("project_id") != self.project_id:
                    continue
                cur = self.current_binds(view, (subj.get("type"), subject_id))
                out.append(WaiverView(p.entity_id, gate, tuple(w.get("items") or ()), p.state, d["expires_at"],
                                      cur is not None and cur == d.get("binds_digest")))
        return out

    def evaluate(self, subject_id: str, gate: str) -> GateEvaluation:
        if gate not in self.catalogue.gates:
            raise ValidationError(f"unknown gate {gate}")
        inp = self.inputs(subject_id)
        if not isinstance(inp, GateInputs):
            raise ValidationError("the gate inputs provider must return GateInputs (fail closed)")
        items = [i.id for i in self.catalogue.items_of(gate)]
        recs = GateRecords(gate, inp.release_state, inp.context,
                           evidence=self.evidence.items(gate, items, inp.current),
                           blocked_inputs=inp.blocked_inputs, stale_bindings=inp.stale_bindings,
                           waivers=self.waivers(subject_id, gate), trusted_verifiers=self.trusted_verifiers)
        return evaluate_gate(self.catalogue, recs, self.clock())

    def status(self, subject_id: str) -> dict:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", subject_id)
        return thaw(p.data) if p is not None else {}

    # ------------------------------------------------------------------ recording a state change
    def record(self, subject_id: str, gate: str, trigger: str = EFFECT) -> tuple[GateEvaluation, tuple[str, ...]]:
        """Evaluate and record. Idempotent: the same inputs leave the record unchanged (at-least-once delivery)."""
        ev = self.evaluate(subject_id, gate)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", subject_id)
        data = thaw(p.data) if p is not None else {"subject_id": subject_id, "gates": {}}
        prev = (data["gates"].get(gate) or {}).get("state")
        moves = transition_for(prev, ev, trigger)
        # A gate with no K2 edge to the new state (STALE from BLOCKED, NOT_APPLICABLE or STALE) stays where it is.
        state = ev.state if moves or prev is None else prev
        entry = {"state": state, "evaluated_state": ev.state, "transitions": list(moves), "trigger": trigger,
                 "reasons": list(ev.reasons), "evidence_ids": list(ev.evidence_ids), "waiver_ids": list(ev.waiver_ids),
                 "inputs_digest": ev.inputs_digest, "stage": ev.stage}
        old = data["gates"].get(gate) or {}
        same = {k: v for k, v in old.items() if k not in ("evaluated_at", "inputs_digest", "trigger", "transitions")}
        if prev is not None and not moves and same == {k: v for k, v in entry.items()
                                                       if k not in ("inputs_digest", "trigger", "transitions")}:
            return ev, ()                              # nothing changed: a redelivery or a no-op re-evaluation
        data["gates"][gate] = {**entry, "evaluated_at": ev.evaluated_at}
        self.engine.put_record(RECORD, subject_id, data, project_id=self.project_id, actor=EVALUATOR,
                               idempotency_key=record_digest([gate, ev.inputs_digest, trigger, prev]),
                               expected_version=p.version if p is not None else 0)
        return ev, moves

    # ------------------------------------------------------------------ K2 gate.evaluate (outbox, C14.evaluator)
    def handle(self, item: Any) -> None:
        a = thaw(item.args)
        if a.get("machine") != "waiver":
            raise ValidationError(f"gate.evaluate from {a.get('machine')} has no gate subject rule (fail closed)")
        with self.engine.store.read() as u:
            p = u.projections.get("waiver", a["entity_id"])
        if p is None:
            raise ValidationError(f"waiver {a['entity_id']} not found")
        d = thaw(p.data)
        if d.get("project_id") != self.project_id:
            return                                     # another project's evaluator owns it
        trigger = WAIVER_TRIGGER.get(a.get("transition_id"), EFFECT)
        self.record(d["subject"]["id"], d["waiver"]["gate"], trigger)

    def register(self, dispatcher: Any) -> None:
        dispatcher.register(EFFECT, OWNER, self.handle)

    # ------------------------------------------------------------------ waiver expiry (A's MaintenanceJobs)
    def expire_waivers(self) -> list[str]:
        """W03 for every ACTIVE waiver of the project past expires_at. Idempotent: the command's idempotency key is
        the one B's ApprovalService.expire_due uses (W03:<version>), so whichever job runs first wins and the other
        replays or finds nothing; a concurrent change is left for the next run."""
        now = self.clock()
        with self.engine.store.read() as u:
            due = [p for p in u.projections.list("waiver") if p.state == "ACTIVE"
                   and p.data.get("project_id") == self.project_id and parse_time(p.data["expires_at"]) <= now]
        done = []
        for p in sorted(due, key=lambda x: (x.data["expires_at"], x.entity_id)):
            cmd = Command("waiver", p.entity_id, "W03", p.version, dict(CLOCK), f"W03:{p.version}", self.project_id)
            try:
                self.engine.transition(cmd)
            except Conflict:
                continue
            done.append(p.entity_id)
        return done

    def register_jobs(self, jobs: Any, every_s: float = 60.0) -> None:
        jobs.register("waiver_expiry", every_s, self.expire_waivers)


__all__ = ["CLOCK", "EFFECT", "EVALUATOR", "GateInputs", "GateService", "OWNER", "RECORD", "StoreEvidence",
           "WAIVER_TRIGGER"]
