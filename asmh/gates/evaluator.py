"""Pure gate evaluator (C14.1, C14.2, K2 gate machine G01 to G06; FR-GT-01, FR-GT-02, FR-VR-17; S1.11.1).

`evaluate_gate` is a pure function of stored records: the gate definition (core catalogue plus profile additions),
the applicability facts, the release state, the resolved evidence per item, upstream blocks, waivers and the
evaluation time. It reads no clock, store or environment, so replaying it on the same records gives the same state
and the same `inputs_digest` (AT-FR-GT-01). It never changes state: the transition engine (C02, workstream A) applies
the result as G01 to G06, using `guard_facts()` for the K2 guard predicates of the gate machine.

Evidence enters only as `ItemEvidence` views built by the evidence store from signature-verified records (K3
sections 2 and 3); the evaluator still refuses anything that is not CURRENT, verified and signed by a trusted
verifier identity, so an agent's assertion can never satisfy an item.

Order of C14.2: NOT_APPLICABLE (only from the applicability rule) > PENDING (release before the gate's evidence
states) > BLOCKED > STALE > PENDING (a mandatory item without evidence) > PASS > WAIVED > FAIL.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Mapping

from asmh.core.api import ValidationError, record_digest
from asmh.gates.applicability import NOT_APPLICABLE, Applicability, ApplicabilityContext, applies, check_catalogue_rules
from asmh.gates.catalogue import GateCatalogue, GateItem

GATE_STATES = ("PENDING", "PASS", "FAIL", "BLOCKED", "STALE", NOT_APPLICABLE, "WAIVED")
ITEM_RESULTS = ("PASS", "FAIL", "UNVERIFIABLE")
EVIDENCE_OUTCOMES = ("PASS", "FAIL", "ERROR", "UNVERIFIABLE")
EVIDENCE_STATUSES = ("CURRENT", "STALE", "REVOKED")
DEFAULT_TRUSTED_VERIFIERS = frozenset({"asmh-verification-controller"})

# release machine order (K2 release). A gate is evaluated from the first of its evidence_states onwards; before that
# its evidence cannot exist yet, so it is PENDING (C14.2, staging never waits on staging evidence, CHK-11).
RELEASE_ORDER = ("DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "DEPLOYING_STAGING",
                 "STAGING_VERIFYING", "STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED",
                 "CANARY", "PROMOTING", "DEPLOYED")
RELEASE_OFF_PATH = ("ROLLING_BACK", "ROLLED_BACK", "FAILED")

# state -> K2 gate transition that produces it from gate.evaluate (G07 STALE is driven by dependency.new_version and
# G08 WAIVED->FAIL by waiver expiry or revocation; see transition_for)
_TRANSITION = {NOT_APPLICABLE: "G01", "BLOCKED": "G02", "PENDING": "G03", "PASS": "G04", "FAIL": "G05",
               "WAIVED": "G06", "STALE": "G07"}


def parse_time(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        dt = ts
    else:
        try:
            dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError as e:
            raise ValidationError(f"bad timestamp {ts!r}") from e
    if dt.tzinfo is None:
        raise ValidationError(f"timestamp {ts!r} has no time zone")
    return dt


def _iso(dt: datetime) -> str:
    return dt.isoformat()


@dataclass(frozen=True)
class ItemEvidence:
    """One verification evidence record for a gate item, as resolved by the evidence store (K3 sections 1 to 3)."""
    evidence_id: str
    gate: str
    item: str
    outcome: str                 # PASS | FAIL | ERROR | UNVERIFIABLE
    status: str                  # CURRENT | STALE | REVOKED (derived, never taken from the signed record)
    signature_verified: bool     # DSSE signature, canonical form and signer checked by the evidence store
    verifier: str                # signer identity
    created_at: str = ""         # when the record was signed ("": unknown, it supersedes nothing and is not superseded)
    suite: str = ""              # its test suite id

    def __post_init__(self):
        if self.outcome not in EVIDENCE_OUTCOMES:
            raise ValidationError(f"evidence {self.evidence_id}: unknown outcome {self.outcome!r}")
        if self.status not in EVIDENCE_STATUSES:
            raise ValidationError(f"evidence {self.evidence_id}: unknown status {self.status!r}")
        if not isinstance(self.signature_verified, bool):
            raise ValidationError(f"evidence {self.evidence_id}: signature_verified must be a bool")


@dataclass(frozen=True)
class CheckResult:
    """The result of a controller check that decides a gate item carrying `check` (gate-item overlays, owner decision
    6): computed by the composition root from committed records (e.g. the risk register), never from a requester."""
    item: str
    result: str                  # PASS | FAIL
    detail: str

    def __post_init__(self):
        if self.result not in ("PASS", "FAIL"):
            raise ValidationError(f"check result for {self.item}: unknown result {self.result!r}")
        if not isinstance(self.detail, str):
            raise ValidationError(f"check result for {self.item}: detail must be a string")


@dataclass(frozen=True)
class WaiverView:
    """A waiver record (K5 approval record_type WAIVER) as the gate sees it."""
    waiver_id: str
    gate: str
    items: tuple[str, ...]
    state: str                   # REQUESTED | ACTIVE | DENIED | EXPIRED | REVOKED | STALE
    expires_at: str
    binds_current: bool          # its binds digest still equals the current digest of what it waived (W05)

    def __post_init__(self):
        object.__setattr__(self, "items", tuple(self.items))
        parse_time(self.expires_at)


@dataclass(frozen=True)
class GateRecords:
    gate: str
    release_state: str
    context: ApplicabilityContext
    evidence: tuple[ItemEvidence, ...] = ()
    blocked_inputs: tuple[str, ...] = ()        # upstream dependency failed or missing (G02), with the reason
    stale_bindings: tuple[str, ...] = ()        # bound requirement, code, policy, suite or environment changed (G07)
    waivers: tuple[WaiverView, ...] = ()
    trusted_verifiers: frozenset[str] = DEFAULT_TRUSTED_VERIFIERS
    checks: tuple[CheckResult, ...] = ()        # results of the controller checks of the gate's check items

    def __post_init__(self):
        for name in ("evidence", "blocked_inputs", "stale_bindings", "waivers", "checks"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        object.__setattr__(self, "trusted_verifiers", frozenset(self.trusted_verifiers))
        if self.release_state not in RELEASE_ORDER + RELEASE_OFF_PATH:
            raise ValidationError(f"unknown release state {self.release_state!r}")


@dataclass(frozen=True)
class ItemOutcome:
    item: str
    mandatory: bool
    waivable: bool
    weight: float | None
    result: str | None           # PASS | FAIL | UNVERIFIABLE, None when no usable evidence
    evidence_ids: tuple[str, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class GateEvaluation:
    gate: str
    stage: str
    state: str
    reasons: tuple[str, ...]
    applicability: Applicability
    items: tuple[ItemOutcome, ...]
    weighted_score: float | None
    threshold: float
    mandatory_ok: bool | None
    failing_items: tuple[str, ...]
    waiver_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    evaluated_at: str
    inputs_digest: str

    @property
    def transition(self) -> str:
        return _TRANSITION[self.state]

    def as_record(self) -> dict:
        """Release `gates[]` entry (K5 release.schema.json); waiver_id only when WAIVED."""
        r = {"gate": self.gate, "stage": self.stage, "state": self.state, "evidence_ids": list(self.evidence_ids),
             "evaluated_at": self.evaluated_at}
        if self.state == "WAIVED" and self.waiver_ids:
            r["waiver_id"] = self.waiver_ids[0]
        return r


def _allowed(spec) -> frozenset[str]:
    first = min(RELEASE_ORDER.index(s) for s in spec["evidence_states"] if s in RELEASE_ORDER)
    return frozenset(RELEASE_ORDER[first:]) | frozenset(RELEASE_OFF_PATH)


def _item_outcome(item: GateItem, evs: list[ItemEvidence], trusted: frozenset[str]) -> tuple[ItemOutcome, bool]:
    """-> (outcome, stale). Only CURRENT, signature-verified evidence by a trusted verifier decides an item; a REVOKED
    record makes the item UNVERIFIABLE (K3 section 4: the gate turns STALE or FAIL); STALE evidence makes the gate
    STALE. Several CURRENT records: the worst outcome wins (a FAIL is never hidden by a later PASS). VER-03: new evidence
    replaces what decided nothing: a REVOKED, STALE or UNVERIFIABLE record is superseded by a CURRENT one of the same
    suite recorded strictly later (FR-VR-11); never a CURRENT FAIL."""
    notes, ids, stale = [], [], False
    usable = []
    latest: dict[str, datetime] = {}                     # per suite, the newest trusted CURRENT record
    for e in evs:
        if e.signature_verified and e.verifier in trusted and e.status == "CURRENT" and e.suite and e.created_at:
            latest[e.suite] = max(latest.get(e.suite, parse_time(e.created_at)), parse_time(e.created_at))
    for e in sorted(evs, key=lambda x: x.evidence_id):
        ids.append(e.evidence_id)
        if not e.signature_verified or e.verifier not in trusted:
            notes.append(f"{e.evidence_id}: not signed by a trusted verifier, ignored")
            continue
        undecided = e.status != "CURRENT" or e.outcome not in ("PASS", "FAIL")
        if undecided and e.created_at and e.suite in latest and parse_time(e.created_at) < latest[e.suite]:
            notes.append(f"{e.evidence_id}: {e.outcome if e.status == 'CURRENT' else e.status}, superseded by later "
                         "evidence of the same suite")
            continue
        if e.status == "STALE":
            stale = True
            notes.append(f"{e.evidence_id}: STALE")
            continue
        if e.status == "REVOKED":
            usable.append("UNVERIFIABLE")
            notes.append(f"{e.evidence_id}: REVOKED")
            continue
        usable.append({"PASS": "PASS", "FAIL": "FAIL"}.get(e.outcome, "UNVERIFIABLE"))
    result = None
    if usable:
        result = "FAIL" if "FAIL" in usable else "UNVERIFIABLE" if "UNVERIFIABLE" in usable else "PASS"
    return ItemOutcome(item.id, item.mandatory, item.waivable, item.weight, result, tuple(ids), tuple(notes)), stale


def _valid_waivers(waivers: Iterable[WaiverView], gate: str, items_by_id: Mapping[str, GateItem],
                   now: datetime) -> tuple[list[WaiverView], list[str]]:
    ok, notes = [], []
    for w in sorted(waivers, key=lambda x: x.waiver_id):
        if w.gate != gate:
            continue
        why = []
        if w.state != "ACTIVE":
            why.append(f"state {w.state}")
        if parse_time(w.expires_at) <= now:
            why.append("expired")
        if not w.binds_current:
            why.append("binds a superseded digest")
        bad = [i for i in w.items if i not in items_by_id or not items_by_id[i].waivable]
        if bad:
            why.append(f"names non-waivable or unknown items {bad}")
        if why:
            notes.append(f"waiver {w.waiver_id} not valid: {', '.join(why)}")
        else:
            ok.append(w)
    return ok, notes


def _weighted_score(scored: list[ItemOutcome], passed: frozenset[str], by_id: Mapping[str, GateItem]) -> tuple[float, str]:
    """The lowest weighted score that the core's items reach with any of the additions, and with which. An addition only adds (FR-AD-01): items
    that pass easily never lift what the gate says without them (V-P0-02), and the order of the additions says nothing (V-QAA-04)."""
    def share(of: list[ItemOutcome]) -> float:
        total = sum(float(o.weight or 0) for o in of)
        return 1.0 if total == 0 else sum(float(o.weight or 0) for o in of if o.item in passed) / total
    by: dict[str, list[ItemOutcome]] = {}
    for o in scored:
        by.setdefault(by_id[o.item].source, []).append(o)
    used, named = by.pop("core", []), ["core"]
    if not used and by:
        named = [min(by, key=lambda s: (share(by[s]), s))]
        used = by.pop(named[0])
    for s in sorted(by, key=lambda s: (share(by[s]), s)):          # one that does worse than what is counted so far lowers it, no other does
        if share(by[s]) < share(used):
            used, named = used + by.pop(s), [*named, s]
    return share(used), f" (items of {', '.join(named)} alone)" if len(used) < len(scored) else ""


def evaluate_gate(catalogue: GateCatalogue, records: GateRecords, now: str | datetime) -> GateEvaluation:
    if not isinstance(records, GateRecords):
        raise ValidationError("evaluate_gate needs GateRecords")
    now_dt = parse_time(now)
    check_catalogue_rules(dict(catalogue.gates))
    if records.gate not in catalogue.gates:
        raise ValidationError(f"unknown gate {records.gate}")
    spec = catalogue.gates[records.gate]
    items = catalogue.items_of(records.gate)
    by_id = {i.id: i for i in items}
    threshold = float(spec["threshold"])
    stray = sorted({e.item for e in records.evidence if e.gate != records.gate or e.item not in by_id})
    if stray:
        raise ValidationError(f"{records.gate}: evidence for items outside the gate: {stray}")
    checks: dict[str, CheckResult] = {}
    for c in records.checks:
        if not isinstance(c, CheckResult) or c.item not in by_id or by_id[c.item].check is None or c.item in checks:
            raise ValidationError(f"{records.gate}: check result for {getattr(c, 'item', c)!r} names no check item "
                                  "of the gate (or repeats one)")
        checks[c.item] = c

    digest = record_digest({
        "catalogue": catalogue.digest, "gate": records.gate, "release_state": records.release_state,
        "context": records.context.as_record(),
        "evidence": sorted([e.__dict__ for e in records.evidence], key=lambda d: (d["item"], d["evidence_id"])),
        "blocked_inputs": sorted(records.blocked_inputs), "stale_bindings": sorted(records.stale_bindings),
        "waivers": sorted([dict(w.__dict__, items=list(w.items)) for w in records.waivers],
                          key=lambda d: d["waiver_id"]),
        "trusted_verifiers": sorted(records.trusted_verifiers), "now": _iso(now_dt),
        **({"checks": sorted([c.__dict__ for c in records.checks], key=lambda d: d["item"])} if records.checks else {})})

    app = applies(records.gate, spec, records.context)

    def out(state, reasons, outcomes=(), score=None, mand=None, failing=(), waiver_ids=()):
        ev_ids = tuple(sorted({x for o in outcomes for x in o.evidence_ids}))
        return GateEvaluation(records.gate, spec["stage"], state, tuple(reasons), app, tuple(outcomes), score,
                              threshold, mand, tuple(failing), tuple(waiver_ids), ev_ids, _iso(now_dt), digest)

    if not app.applies:
        return out(NOT_APPLICABLE, [f"{app.rule_id} ({app.rules_version}): {app.reason}"])
    if records.release_state not in _allowed(spec):
        return out("PENDING", [f"release {records.release_state} is before the gate's evidence states "
                               f"{list(spec['evidence_states'])}"])
    if records.blocked_inputs:
        return out("BLOCKED", [f"input blocked: {b}" for b in sorted(records.blocked_inputs)])

    outcomes, stale = [], False
    for it in items:
        if it.check is not None:
            # decided by its controller check alone: evidence naming it is not read, no result is PENDING (fail closed)
            c = checks.get(it.id)
            ignored = [f"{e.evidence_id}: evidence never decides the controller-check item {it.id}, ignored"
                       for e in records.evidence if e.item == it.id]
            notes = ([f"check {it.check}: {c.detail}"] if c is not None else [f"check {it.check}: no result"]) + ignored
            outcomes.append(ItemOutcome(it.id, it.mandatory, it.waivable, it.weight, None if c is None else c.result,
                                        (), tuple(notes)))
            continue
        o, s = _item_outcome(it, [e for e in records.evidence if e.item == it.id], records.trusted_verifiers)
        outcomes.append(o)
        stale = stale or s
    if records.stale_bindings or stale:
        return out("STALE", [f"binding changed: {b}" for b in sorted(records.stale_bindings)] +
                   [n for o in outcomes for n in o.notes if n.endswith("STALE")], outcomes)
    missing = [o.item for o in outcomes if o.mandatory and o.result is None]
    if missing:
        return out("PENDING", [f"mandatory items without usable evidence: {missing}"], outcomes)

    mandatory_ok = all(o.result == "PASS" for o in outcomes if o.mandatory)
    scored = [o for o in outcomes if not o.mandatory]
    score, among = _weighted_score(scored, frozenset(o.item for o in scored if o.result == "PASS"), by_id)
    if mandatory_ok and score >= threshold:
        return out("PASS", ["every mandatory item PASS", f"weighted score {score:.4f} >= threshold {threshold}"],
                   outcomes, score, True)

    failing = [o.item for o in outcomes if o.mandatory and o.result != "PASS"]
    if score < threshold:
        failing += [o.item for o in scored if o.result != "PASS"]
    reasons = [f"mandatory item {o.item} {o.result}" for o in outcomes if o.mandatory and o.result != "PASS"]
    if score < threshold:
        reasons.append(f"weighted score {score:.4f}{among} < threshold {threshold}")
    valid, wnotes = _valid_waivers(records.waivers, records.gate, by_id, now_dt)
    covered = {i for w in valid for i in w.items}
    if failing and all(by_id[i].waivable for i in failing) and set(failing) <= covered:
        used = sorted(w.waiver_id for w in valid if set(w.items) & set(failing))
        return out("WAIVED", reasons + [f"every failing item is waivable and covered by {used}"] + wnotes,
                   outcomes, score, mandatory_ok, failing, used)
    non_waivable = [i for i in failing if not by_id[i].waivable]
    if non_waivable:
        reasons.append(f"non-waivable failing items {non_waivable}")
    uncovered = sorted(set(failing) - covered)
    if uncovered:
        reasons.append(f"failing items without a valid waiver {uncovered}")
    return out("FAIL", reasons + wnotes, outcomes, score, mandatory_ok, failing)


def transition_for(previous_state: str | None, ev: GateEvaluation, trigger: str = "gate.evaluate") -> tuple[str, ...]:
    """K2 transitions that move a gate from `previous_state` to `ev.state` (empty when unchanged).

    G06 (WAIVED) leaves only FAIL, so a gate reaching WAIVED from any other state passes FAIL first (G05, G06).
    WAIVED -> FAIL on waiver expiry or revocation is G08; STALE from PASS, FAIL, WAIVED or PENDING is G07; G07 has no
    edge from BLOCKED, NOT_APPLICABLE or STALE, where the gate stays put until it can be evaluated again."""
    if previous_state is not None and previous_state not in GATE_STATES:
        raise ValidationError(f"unknown gate state {previous_state!r}")
    new = ev.state
    if previous_state == new:
        return ()
    if new == "STALE":
        return ("G07",) if previous_state in ("PASS", "FAIL", "WAIVED", "PENDING") else ()
    if new == "WAIVED":
        return ("G06",) if previous_state == "FAIL" else ("G05", "G06")
    if new == "FAIL" and previous_state == "WAIVED" and trigger in ("waiver.expired", "waiver.revoked"):
        return ("G08",)
    return (_TRANSITION[new],)


def guard_facts(ev: GateEvaluation) -> dict[str, bool]:
    """Values of the K2 gate guard predicates (guard-predicates.yaml) for this evaluation, for the transition engine:
    gate_not_applicable (G01), gate_input_blocked (G02), gate_evidence_incomplete (G03), gate_items_pass (G04),
    gate_items_fail (G05), waivers_cover_failures (G06)."""
    return {"gate_not_applicable": ev.state == NOT_APPLICABLE,
            "gate_input_blocked": ev.state == "BLOCKED",
            "gate_evidence_incomplete": ev.state == "PENDING",
            "gate_items_pass": ev.state == "PASS",
            "gate_items_fail": ev.state in ("FAIL", "WAIVED"),
            "waivers_cover_failures": ev.state == "WAIVED"}


def evaluate_release(catalogue: GateCatalogue, release_state: str, context: ApplicabilityContext,
                     per_gate: Mapping[str, Mapping], now: str | datetime) -> dict[str, GateEvaluation]:
    """Evaluate every gate of the catalogue for one release. `per_gate[gate]` holds the GateRecords keyword fields
    (evidence, blocked_inputs, stale_bindings, waivers, trusted_verifiers); a gate with no entry has no evidence."""
    unknown = sorted(set(per_gate) - set(catalogue.gates))
    if unknown:
        raise ValidationError(f"records for unknown gates {unknown}")
    return {g: evaluate_gate(catalogue, GateRecords(g, release_state, context, **dict(per_gate.get(g, {}))), now)
            for g in catalogue.gates}
