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

Review A04 (owner, 2026-12-12):
* gate.state_changed semantics: every write carries ``state_changes``, one K5 ``gate.state_changed`` payload per gate
  that changed state in it ({gate, from, to, transitions, trigger, subject}), so each per-gate K2 change is logged in
  the hash-chained event of that write (aggregated storage, per-gate log).
* One snapshot: an evaluation reads the composition inputs ONCE and the evidence store ONCE (items and the binds the
  record keeps come from the same records), never a second read between evaluating and recording.
* Invalidation: a new version of a bound dependency (``stale_mark``, in the version-change transaction) and a signed
  evidence revocation (``evidence_revoked``, connected to B's ``EvidenceStore.on_revocation``) move the gates that rest
  on it to STALE (G07) and log it.
* The persisted record is history, not authority: ``current`` re-evaluates from the trusted sources now (recording any
  change) and is what a consumer uses; ``status`` only reads the log's latest projection.
* Gate use (owner review A11): a record counts only if B's ``gate_use_problems`` accepts it for this project and the
  artifact digests the gate requires (``GateInputs.required_artifacts``; none -> no usable evidence, fail closed),
  apart from staleness and revocation, which the evaluator turns into STALE / FAIL itself.

Waivers are unauthorised until C14 (owner decision 2026-12-11: W01 is refused unless the composition root enables
waivers), so in phase 1 the `gate.evaluate` effect is reached only through W03/W04/W05 of a waiver that some later
phase activated; the handler is registered anyway so no outbox row is left unowned.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Command, Conflict, ReadView, ValidationError, closed_items, record_digest, thaw
from asmh.gates.applicability import ApplicabilityContext
from asmh.gates.catalogue import GateCatalogue
from asmh.gates.waivers import tighten_waivability
from asmh.thread.api import gate_use_problems
from asmh.gates.evaluator import (DEFAULT_TRUSTED_VERIFIERS, CheckResult, GateEvaluation, GateRecords, ItemEvidence, WaiverView,
                                  evaluate_gate, parse_time, transition_for, valid_waivers)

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
    binds: tuple[Mapping[str, str], ...] = ()      # extra dependency nodes {type, id} the subject binds (FR-GT-05)
    required_artifacts: tuple[str, ...] = ()       # artifact digests the gate's evidence must cover (A11; none: fail closed)


class StoreEvidence:
    """Gate-item evidence from B's evidence store. Only records of the current source commit belong to this
    evaluation (earlier candidates' records are superseded, not stale); status is derived, signatures re-verified
    on read (a tampered row raises instead of being served). A record of another project, or one that does not cover
    every artifact digest the gate requires, is not gate evidence (B's gate_use_problems, owner review A11)."""

    def __init__(self, store: Any, evidence_status: Callable[[Mapping, Any, Iterable[str]], str],
                 use_problems: Callable[..., list[str]] = gate_use_problems):
        self.store, self.evidence_status, self.use_problems = store, evidence_status, use_problems

    def snapshot(self, gate: str, item_ids: Iterable[str], inputs: "GateInputs", project_id: str
                 ) -> tuple[list[ItemEvidence], list[dict]]:
        """ONE read of the store for one evaluation: (item evidence, dependency nodes those same records bind)."""
        current = inputs.current
        revoked = self.store.revoked_ids()
        items, nodes = [], []
        for item in item_ids:
            like = {"scope": "GATE_ITEM", "subject": {"gate_item": {"gate": gate, "item": item}}}
            for rec in self.store.by_subject(like):
                if rec["subject"]["source_commit"] != getattr(current, "source_commit", None):
                    continue
                why = [w for w in self.use_problems(rec, current, revoked, project_id=project_id,
                                                    required_artifacts=inputs.required_artifacts)
                       if not (w == "REVOKED" or w.startswith("STALE") or w.startswith("outcome "))]
                if why:
                    continue                         # not gate evidence at all (project, artifact coverage)
                items.append(ItemEvidence(rec["id"], gate, item, rec["result"]["outcome"],
                                          self.evidence_status(rec, current, revoked), True,
                                          rec["verifier"]["identity"], rec["created_at"], rec["test_suite"]["suite_id"]))
                req = rec["subject"].get("requirement")
                if req:
                    nodes.append({"type": "REQUIREMENT", "id": req["id"]})
                nodes += [{"type": "COMMIT", "id": rec["subject"]["source_commit"]},
                          {"type": "TEST", "id": rec["test_suite"]["suite_id"]},
                          {"type": "POLICY", "id": rec["policy_bundle"]["digest"]}]
        return items, nodes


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
    # checkpoint 24 (FR-VR-28, S1.17.4): the catalogue in force for one evaluation, read from committed state (e.g. the
    # SECURITY items derived from the project's current reviewed threat model); None: the fixed ``catalogue``
    catalogue_of: Callable[[ReadView], GateCatalogue] | None = None
    # gate-item overlays (owner decision 6): controller check name -> fn(ReadView, project id, now) -> (PASS|FAIL,
    # detail), computed from committed records. A check item whose check is not composed here has no result (PENDING).
    checks: Mapping[str, Callable[[ReadView, str, datetime], "tuple[str, str]"]] = field(default_factory=dict)
    # controller checks about the gate's own subject: (view, project id, now, subject id), e.g. whether THIS release was accepted
    subject_checks: Mapping[str, Callable[[ReadView, str, datetime, str], "tuple[str, str]"]] = field(default_factory=dict)
    closed_by_plane: frozenset[str] = frozenset()          # DEC28-06: what the plane's configuration closes to waivers

    def _catalogue(self) -> GateCatalogue:
        """The catalogue in force now, with every item that the project's configuration closes to waivers non-waivable (DEC28-06)."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            cat = self.catalogue if self.catalogue_of is None else self.catalogue_of(view)
            closed = self.closed_by_plane | closed_items(view, self.project_id)
        if not isinstance(cat, GateCatalogue):
            raise ValidationError("the catalogue provider must return a GateCatalogue (fail closed)")
        return tighten_waivability(cat, closed) if closed else cat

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

    def waived(self, subject_id: str, gate: str) -> dict[str, list[str]]:
        """{item: waiver ids} the waivers in force NOW cover for exactly this subject and gate, by the evaluator's own rule: ACTIVE, not
        expired, bound to the subject's current digest, every item it names waivable. It says nothing of the items' results, and records nothing."""
        by_id = {i.id: i for i in self._catalogue().items_of(gate)}
        out: dict[str, list[str]] = {}
        for w in valid_waivers(self.waivers(subject_id, gate), gate, by_id, self.clock())[0]:
            for i in w.items:
                out.setdefault(i, []).append(w.waiver_id)
        return out

    def _snapshot(self, subject_id: str, gate: str) -> tuple[GateEvaluation, list[tuple[str, str]]]:
        """One consistent snapshot: inputs read once, evidence read once; returns the evaluation and the binds of the
        very records it used."""
        cat = self._catalogue()
        if gate not in cat.gates:
            raise ValidationError(f"unknown gate {gate}")
        inp = self.inputs(subject_id)
        if not isinstance(inp, GateInputs):
            raise ValidationError("the gate inputs provider must return GateInputs (fail closed)")
        items = [i.id for i in cat.items_of(gate) if i.check is None]      # check items are never evidence-decided
        evidence, nodes = self.evidence.snapshot(gate, items, inp, self.project_id)
        now = self.clock()
        checks = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for it in cat.items_of(gate):
                fn = self.checks.get(it.check) if it.check is not None else None
                about = self.subject_checks.get(it.check) if it.check is not None else None
                if fn is not None or about is not None:
                    result, detail = about(view, self.project_id, now, subject_id) if about is not None else fn(view, self.project_id, now)
                    checks.append(CheckResult(it.id, result, detail))
        # AT-FR-SM-12 / RX3-09 (K2 G07 effect, NT-G06h): a gate made STALE by a new version of something it binds never
        # re-PASSes on the evidence it rested on then; only evidence recorded after the staleness can decide it again
        spent = set(self._recorded(subject_id).get(gate, {}).get("spent_evidence") or ())
        evidence = [e for e in evidence if e.evidence_id not in spent]
        recs = GateRecords(gate, inp.release_state, inp.context, evidence=evidence,
                           blocked_inputs=inp.blocked_inputs, stale_bindings=inp.stale_bindings,
                           waivers=self.waivers(subject_id, gate), trusted_verifiers=self.trusted_verifiers,
                           checks=checks)
        ev = evaluate_gate(cat, recs, now)
        binds = sorted({(str(n["type"]), str(n["id"])) for n in [*map(dict, inp.binds), *nodes]})
        return ev, binds

    def _recorded(self, subject_id: str) -> dict:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", subject_id)
        return (thaw(p.data).get("gates") or {}) if p is not None and p.data.get("project_id") == self.project_id else {}

    def evaluate(self, subject_id: str, gate: str) -> GateEvaluation:
        return self._snapshot(subject_id, gate)[0]

    def status(self, subject_id: str) -> dict:
        """The latest recorded gate states (history: a consumer that decides uses ``current``)."""
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", subject_id)
        return thaw(p.data) if p is not None else {}

    def current(self, subject_id: str, gate: str) -> GateEvaluation:
        """The gate as it stands NOW, recomputed from the trusted sources (never the persisted state); a change since
        the last record is recorded first."""
        ev, _moves = self.record(subject_id, gate, "gate.evaluate")
        return ev

    # ------------------------------------------------------------------ recording a state change
    def record(self, subject_id: str, gate: str, trigger: str = EFFECT) -> tuple[GateEvaluation, tuple[str, ...]]:
        """Evaluate and record. Idempotent: the same inputs leave the record unchanged (at-least-once delivery)."""
        ev, binds = self._snapshot(subject_id, gate)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", subject_id)
        data = thaw(p.data) if p is not None else {"subject_id": subject_id, "gates": {}}
        prev = (data["gates"].get(gate) or {}).get("state")
        moves = transition_for(prev, ev, trigger)
        # A gate with no K2 edge to the new state (STALE from BLOCKED, NOT_APPLICABLE or STALE) stays where it is.
        state = ev.state if moves or prev is None else prev
        entry = {"state": state, "evaluated_state": ev.state, "transitions": list(moves), "trigger": trigger,
                 "reasons": list(ev.reasons), "evidence_ids": list(ev.evidence_ids), "waiver_ids": list(ev.waiver_ids),
                 "inputs_digest": ev.inputs_digest, "stage": ev.stage,
                 "binds": [{"type": t, "id": i} for t, i in binds],
                 # FR-AD-02: the selection is recorded with the rule that made it and the rule-table version
                 "applicability": {"applies": ev.applicability.applies, "rule_id": ev.applicability.rule_id,
                                   "rules_version": ev.applicability.rules_version}}
        old = data["gates"].get(gate) or {}
        if old.get("spent_evidence"):
            entry["spent_evidence"] = list(old["spent_evidence"])      # stays spent (RX3-09)
        same = {k: v for k, v in old.items() if k not in ("evaluated_at", "inputs_digest", "trigger", "transitions")}
        if prev is not None and not moves and same == {k: v for k, v in entry.items()
                                                       if k not in ("inputs_digest", "trigger", "transitions")}:
            return ev, ()                              # nothing changed: a redelivery or a no-op re-evaluation
        data["gates"][gate] = {**entry, "evaluated_at": ev.evaluated_at}
        data["state_changes"] = [state_changed(subject_id, gate, prev, state, moves, trigger)] if state != prev else []
        self.engine.put_record(RECORD, subject_id, data, project_id=self.project_id, actor=EVALUATOR,
                               idempotency_key=record_digest([gate, ev.inputs_digest, trigger, prev]),
                               expected_version=p.version if p is not None else 0)
        return ev, moves

    # ------------------------------------------------------------------ evidence revocation (B's on_revocation)
    def evidence_revoked(self, evidence_id: str) -> list[str]:
        """B's ``EvidenceStore.on_revocation`` listener: every gate of this project whose recorded state rests on the
        revoked record moves to STALE (G07, trigger evidence.revoked) and the change is logged; the next evaluation
        recomputes it (a revoked record never decides an item). Returns the gates marked as "subject/gate"."""
        marked = []
        with self.engine.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{RECORD}") if p.data.get("project_id") == self.project_id]
        for p in rows:
            d = thaw(p.data)
            hit = [g for g, e in sorted((d.get("gates") or {}).items())
                   if evidence_id in (e.get("evidence_ids") or ()) and e.get("state") in STALE_FROM]
            if not hit:
                continue
            changes = []
            for g in hit:
                e = d["gates"][g]
                changes.append(state_changed(p.entity_id, g, e["state"], "STALE", ("G07",), "evidence.revoked"))
                d["gates"][g] = {**e, "state": "STALE", "evaluated_state": "STALE", "transitions": ["G07"],
                                 "trigger": "evidence.revoked", "reasons": [f"evidence revoked: {evidence_id}"]}
            d["state_changes"] = changes
            try:
                self.engine.put_record(RECORD, p.entity_id, d, project_id=self.project_id, actor=EVALUATOR,
                                       idempotency_key=f"revoked:{evidence_id}:{p.version}", expected_version=p.version)
            except Conflict:                     # a concurrent evaluation wrote first: it already read the revocation
                continue
            marked += [f"{p.entity_id}/{g}" for g in hit]
        return marked

    def connect_revocations(self, store: Any) -> None:
        """Connect to B's signed evidence store (``on_revocation``), as the composition root does."""
        if not callable(getattr(store, "on_revocation", None)):
            raise ValidationError("the evidence store offers no revocation listener (fail closed)")
        store.on_revocation(self.evidence_revoked)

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


# ------------------------------------------------------------------ FR-GT-05: STALE in the version-change transaction
STALE_FROM = ("PASS", "FAIL", "WAIVED", "PENDING")       # K2 G07 from-states


def state_changed(subject_id: str, gate: str, frm: str | None, to: str, transitions: Iterable[str],
                  trigger: str) -> dict:
    """The K5 ``gate.state_changed`` payload of one gate's K2 change (logged inside the record's event)."""
    return {"type": "gate.state_changed", "subject": subject_id, "gate": gate, "from": frm, "to": to,
            "transitions": list(transitions), "trigger": trigger}


def stale_mark(ctx: Any, changed: Iterable[Mapping[str, Any]]) -> list[tuple[str, str]]:
    """The replanner's in-transaction mark (A's Replanner(marks=[stale_mark])): every gate of the project whose
    recorded binds include a changed node moves to STALE by G07 in the SAME transaction as the new version (FR-GT-05).
    A gate in BLOCKED, NOT_APPLICABLE or STALE has no G07 edge and stays; a later evaluation records its new state.
    Returns the (subject id, gate) pairs marked."""
    hit = {(str(c.get("type")), str(c.get("id"))) for c in changed}
    project_id = ctx.command.project_id
    marked = []
    for p in ctx.view.projections(f"record:{RECORD}"):
        d = thaw(p.data)
        if d.get("project_id") != project_id:
            continue
        changed_gates, changes = [], []
        for gate, g in sorted((d.get("gates") or {}).items()):
            bound = {(b["type"], b["id"]) for b in g.get("binds", [])}
            if g.get("state") in STALE_FROM and bound & hit:
                changes.append(state_changed(p.entity_id, gate, g["state"], "STALE", ("G07",), "dependency.new_version"))
                d["gates"][gate] = {**g, "state": "STALE", "evaluated_state": "STALE", "transitions": ["G07"],
                                    "trigger": "dependency.new_version",
                                    "reasons": [f"binding changed: {t} {i}" for t, i in sorted(bound & hit)],
                                    # K2 G07 effect (RX3-09, NT-G06h): the evidence it rested on is spent for this gate
                                    "spent_evidence": sorted(set(g.get("spent_evidence") or ())
                                                             | set(g.get("evidence_ids") or ()))}
                changed_gates.append(gate)
        if changed_gates:
            d["state_changes"] = changes
            ctx.put_entity(f"record:{RECORD}", p.entity_id, p.state, d, p.version)
            marked += [(p.entity_id, gname) for gname in changed_gates]
    return marked


__all__ = ["CLOCK", "EFFECT", "EVALUATOR", "GateInputs", "GateService", "OWNER", "RECORD", "STALE_FROM", "StoreEvidence",
           "WAIVER_TRIGGER", "stale_mark", "state_changed"]
