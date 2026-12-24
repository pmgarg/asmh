"""Waivers: non-waivable enforcement, request checks and the expiry job (C14.1, C14.2, K3 section 6, K2 waiver
machine W01 to W05; FR-GT-03, FR-GT-04; S1.11.2).

* `check_catalogue_integrity` is SR-05 on the effective catalogue: unique ids, a mandatory item per gate, thresholds
  in [0, 1], and every item of a K3 section 6 non-waivable class marked `waivable: false`.
* `check_waiver_request` decides the rule branch of W02 (`rule.non_waivable`): a request naming any item that is not
  waivable, or not in the gate, is refused before any human sees it. It never grants: W01 also needs the policy
  checks of approver authority, separation of duties and the current binds digest (C04, workstream B).
* `due_expiries` and `next_expiry` are the scheduled job of C14.2 (G08, FR-GT-04): at every expiry the waiver moves
  ACTIVE -> EXPIRED (W03) and its gate is re-evaluated; the evaluator itself also ignores an expired waiver, so a
  gate is FAIL at expiry even if the job runs late.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Iterable, Mapping

from asmh.core.api import ValidationError, record_digest
from asmh.gates.catalogue import GateCatalogue
from asmh.gates.evaluator import WaiverView, parse_time
from asmh.schemas import k5
from asmh.schemas.overlays import k5_with_overlays

APPROVAL_SCHEMA = "entities/approval.cr-0039.schema.json"

# K3 section 6 classes -> core items that carry them. Profile-added mandatory items are non-waivable by construction
# (apply_profiles). Changing this table is a contract change (K3), not a configuration change.
NON_WAIVABLE_CLASSES: Mapping[str, tuple[str, ...]] = {
    "security_release_blocker": ("SEC-1", "SEC-2"),
    "supply_chain_and_provenance": ("SUP-1", "SUP-2"),
    "protected_acceptance_tests_of_mandatory_requirements": ("FUN-1",),
    "required_approvals": ("REQ-1", "CMP-1"),
    "audit_evidence": ("CMP-1",),
}
TEXT_FIELDS = ("authority", "reason", "risk_accepted")


def check_catalogue_integrity(catalogue: GateCatalogue) -> list[str]:
    """SR-05 on an effective catalogue. Returns problems (empty when sound)."""
    problems = []
    seen = set()
    for it in catalogue.items:
        if it.id in seen:
            problems.append(f"duplicate item id {it.id}")
        seen.add(it.id)
    for g, spec in catalogue.gates.items():
        its = catalogue.items_of(g)
        if not any(i.mandatory for i in its):
            problems.append(f"{g}: no mandatory item")
        th = spec.get("threshold")
        if not isinstance(th, (int, float)) or not 0 <= th <= 1:
            problems.append(f"{g}: threshold {th!r} outside [0, 1]")
        for i in its:
            if not i.mandatory and (i.weight is None or i.weight <= 0):
                problems.append(f"{g}/{i.id}: scored item without a positive weight")
    by_id = {i.id: i for i in catalogue.items}
    for cls, ids in NON_WAIVABLE_CLASSES.items():
        for i in ids:
            if i not in by_id:
                problems.append(f"non-waivable class {cls}: item {i} missing from the catalogue")
            elif by_id[i].waivable:
                problems.append(f"non-waivable class {cls}: item {i} is marked waivable")
    return problems


@dataclass(frozen=True)
class WaiverRequestDecision:
    accepted: bool               # True: the request may become REQUESTED and go to a human (W01 still checks policy)
    transition: str | None       # "W02" (trigger rule.non_waivable) when refused by rule
    reasons: tuple[str, ...]


def check_waiver_request(catalogue: GateCatalogue, request: Mapping, now: str | datetime) -> WaiverRequestDecision:
    """K4 waiver-create body -> rule decision (FR-GT-03, FR-GT-04)."""
    k5().validate("api/waiver-create.schema.json", dict(request))
    now_dt = parse_time(now)
    gate = request["gate"]
    reasons = []
    if gate not in catalogue.gates:
        reasons.append(f"gate {gate} is not in the catalogue")
        by_id = {}
    else:
        by_id = {i.id: i for i in catalogue.items_of(gate)}
    items = list(request["items"])
    if len(set(items)) != len(items):
        reasons.append("an item is listed twice")
    for i in items:
        if i not in by_id:
            reasons.append(f"item {i} is not an item of gate {gate}")
        elif not by_id[i].waivable:
            reasons.append(f"item {i} is non-waivable (K3 section 6)")
    for f in TEXT_FIELDS:
        if not str(request[f]).strip():
            reasons.append(f"{f} is blank")
    if not all(str(c).strip() for c in request["compensating_controls"]):
        reasons.append("a compensating control is blank")
    if parse_time(request["expires_at"]) <= now_dt:
        reasons.append("expires_at is not in the future")
    if reasons:
        return WaiverRequestDecision(False, "W02", tuple(reasons))
    return WaiverRequestDecision(True, None, ())


@dataclass(frozen=True)
class WaiverExpiry:
    waiver_id: str
    gate: str
    transition: str              # W03 (ACTIVE -> EXPIRED); effect gate.evaluate, which gives G08 when the gate was WAIVED
    expired_at: str


def due_expiries(waivers: Iterable[WaiverView], now: str | datetime) -> list[WaiverExpiry]:
    now_dt = parse_time(now)
    out = [WaiverExpiry(w.waiver_id, w.gate, "W03", w.expires_at) for w in waivers
           if w.state == "ACTIVE" and parse_time(w.expires_at) <= now_dt]
    return sorted(out, key=lambda x: (parse_time(x.expired_at), x.waiver_id))


def next_expiry(waivers: Iterable[WaiverView]) -> str | None:
    """When the expiry job must run next (the earliest expiry of an ACTIVE waiver), or None."""
    act = [w for w in waivers if w.state == "ACTIVE"]
    if not act:
        return None
    return min(act, key=lambda w: parse_time(w.expires_at)).expires_at


def validate_waiver_record(record: Mapping) -> None:
    """K5 approval record of record_type WAIVER, with the waiver fields FR-GT-04 requires (schema-enforced)."""
    if record.get("record_type") != "WAIVER":
        raise ValidationError("not a waiver record")
    # owner decision 4 (CR-0039 item 2): the K5 approval schema with the overlay applied (a rule-denied waiver records
    # its denial_rule instead of an approver); every other record validates exactly as against the frozen schema
    k5_with_overlays().validate(APPROVAL_SCHEMA, dict(record))


def tighten_waivability(catalogue: GateCatalogue, non_waivable_items: Iterable[str]) -> GateCatalogue:
    """Apply the configuration key `gates.non_waivable_items` (a CR-0003 mandatory key, tighten-only): every listed
    item becomes non-waivable; nothing becomes waivable. A listed id that is not in the catalogue is refused."""
    listed = frozenset(non_waivable_items)
    unknown = sorted(listed - catalogue.item_ids())
    if unknown:
        raise ValidationError(f"gates.non_waivable_items names unknown items {unknown}")
    items = tuple(replace(i, waivable=False) if i.id in listed else i for i in catalogue.items)
    return GateCatalogue(catalogue.version, catalogue.digest if items == catalogue.items else
                         record_digest({"catalogue": catalogue.digest, "non_waivable_items": sorted(listed)}),
                         catalogue.gates, items)
