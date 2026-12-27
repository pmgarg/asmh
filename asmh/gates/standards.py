"""Standards control records and exception classes (FR-AD-04, FR-AD-06; S0.5.1, S0.5.4; LLD C14).

Records come from the frozen baseline document 16 (tools/gen_standards_controls.py). They are scope-level: no clause
numbers and no compliance claim (R08). `exception_decision` is the gate's single rule for whether an unmet row may be
excepted:
  NON_WAIVABLE         no approval route at all; the only route is to meet the control.
  WAIVABLE             a WAIVER bound to the release digest and the unchanged scope digest, unexpired, with reason,
                       compensating controls, not granted by the requester; risk class HIGH needs a second approver
                       distinct from both.
  LEGAL                only a recorded legal exception (named authority, legal-basis reference, unexpired); never a
                       waiver.
  LEGAL_ELSE_WAIVABLE  LEGAL when an authority applies to the project, else WAIVABLE. Whether one applies is a
                       project fact recorded at discovery, passed in, never inferred here.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping, Protocol

from asmh.core.api import FrozenDict, ValidationError, freeze, named_in

EXCEPTION_CLASSES = ("NON_WAIVABLE", "WAIVABLE", "LEGAL", "LEGAL_ELSE_WAIVABLE")
FORBIDDEN_STATUS = ("COMPLIANT", "CERTIFIED", "IMPLEMENTED", "RUNTIME_VERIFIED")
REQUIRED_FIELDS = ("owner", "enforcement_point", "evidence", "acceptance_test")


@lru_cache(maxsize=1)
def control_records() -> tuple[FrozenDict, ...]:
    doc = json.loads(resources.files("asmh.gates").joinpath("contracts/standards-controls.json").read_text("utf-8"))
    recs = tuple(freeze(r) for r in doc["records"])
    problems = check_records(recs)
    if problems:
        raise ValidationError("standards control records invalid", issues=problems)
    return recs


def check_records(recs) -> list[str]:
    """FR-AD-04: every applicable (M or C) control has owner, enforcement point, evidence and test; FR-AD-06: every
    row has an exception class; no row claims compliance."""
    p, seen = [], set()
    for r in recs:
        rid = r.get("id")
        if rid in seen:
            p.append(f"duplicate id {rid}")
        seen.add(rid)
        if r.get("exception_class") not in EXCEPTION_CLASSES:
            p.append(f"{rid}: exception class missing or unknown")
        if r.get("applicability_class") in ("M", "C"):
            p += [f"{rid}: {f} missing" for f in REQUIRED_FIELDS if not str(r.get(f) or "").strip()]
        if r.get("compliance_claim") != "NONE" or any(s in str(r.get("status", "")) for s in FORBIDDEN_STATUS):
            p.append(f"{rid}: compliance or implementation claimed")
        if r.get("clause") is not None:
            p.append(f"{rid}: clause-level reference without the licensed text (R08)")
    return p


RISK_CLASSES = ("LOW", "MEDIUM", "HIGH")
WAIVER_APPROVER_ROLE = "waiver_approver"
RISK_OWNER_ROLE = "risk_owner"


class TrustedRecords(Protocol):
    """Authoritative records the decision must read instead of trusting the request (review 02 IR16). In phase 0
    no such store exists yet (C14 integration, C04 approvals): without one, decisions are structural only."""

    def assessed_risk(self, control_id: str, scope_digest: str) -> str | None:
        """Risk class from the recorded risk assessment of this control for this scope; None if not assessed."""
        ...

    def roles(self, identity: str) -> frozenset[str]:
        """Roles the identity holds in the role directory."""
        ...

    def authority_applies(self, control_id: str) -> bool | None:
        """For LEGAL_ELSE_WAIVABLE rows: whether a legal authority governs this control (recorded fact)."""
        ...

    def authority_permits(self, authority: str, control_id: str, legal_basis_ref: str) -> bool:
        """Whether the legal register holds a decision of `authority` permitting an exception to this control."""
        ...


@dataclass(frozen=True)
class ExceptionDecision:
    allowed: bool
    route: str          # NONE | WAIVER | LEGAL
    reason: str
    structurally_valid: bool = False   # the request is complete and well-formed
    authoritative: bool = False        # checked against trusted records (only then may `allowed` be true)


def _ts(v: Any) -> datetime:
    if isinstance(v, datetime):
        return v
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def _waiver(w: Mapping[str, Any], release_digest: str, scope_digest: str, now: datetime) -> str | None:
    need = ("release_digest", "scope_digest", "reason", "compensating_controls", "expires_at", "requester",
            "approver", "risk_class")
    missing = [k for k in need if not w.get(k)]
    if missing:
        return f"waiver incomplete: {missing}"
    if w["risk_class"] not in RISK_CLASSES:
        return f"unknown risk class {w['risk_class']!r}"
    if w["release_digest"] != release_digest:
        return "waiver bound to another release digest"
    if w["scope_digest"] != scope_digest:
        return "scope changed since the waiver was granted"
    if _ts(w["expires_at"]) <= now:
        return "waiver expired"
    if named_in(w["approver"], [w["requester"]]):
        return "requester may not grant their own waiver"
    if w["risk_class"] == "HIGH":
        second = w.get("second_approver")
        if not second or named_in(second, [w["approver"], w["requester"]]):
            return "risk class HIGH needs a second, distinct approver"
    return None


def _waiver_trusted(row: Mapping[str, Any], w: Mapping[str, Any], scope_digest: str,
                    records: TrustedRecords) -> str | None:
    assessed = records.assessed_risk(row["id"], scope_digest)
    if assessed not in RISK_CLASSES:
        return "no recorded risk assessment for this control and scope: blocks"
    if RISK_CLASSES.index(w["risk_class"]) < RISK_CLASSES.index(assessed):
        return f"waiver states risk {w['risk_class']} but the recorded assessment is {assessed} (downgrade refused)"
    if w["risk_class"] != assessed:
        return f"waiver risk {w['risk_class']} differs from the recorded assessment {assessed}"
    if WAIVER_APPROVER_ROLE not in records.roles(w["approver"]):
        return f"{w['approver']} does not hold the {WAIVER_APPROVER_ROLE} role"
    if assessed == "HIGH" and RISK_OWNER_ROLE not in records.roles(w["second_approver"]):
        return f"second approver {w['second_approver']} does not hold the {RISK_OWNER_ROLE} role"
    return None


def _legal(rec: Mapping[str, Any], now: datetime) -> str | None:
    missing = [k for k in ("authority", "legal_basis_ref", "expires_at") if not rec.get(k)]
    if missing:
        return f"legal exception incomplete: {missing}"
    if _ts(rec["expires_at"]) <= now:
        return "legal exception expired"
    return None


STRUCTURAL_ONLY = "structurally valid; not authoritative: no trusted records (C14 integration pending)"


def exception_decision(row: Mapping[str, Any], *, release_digest: str, scope_digest: str, now: datetime,
                       waiver: Mapping[str, Any] | None = None, legal: Mapping[str, Any] | None = None,
                       records: TrustedRecords | None = None) -> ExceptionDecision:
    """May an UNMET control row be excepted for this release? (A met row needs no exception.)

    The request's own fields only establish structural validity. Permission needs `records` (IR16): the waiver's
    risk class must equal the recorded assessment (unknown or downgraded classes refused), the approvers must hold
    their roles in the role directory, a legal exception needs the legal register to show that the authority
    permits it, and whether an authority applies to a LEGAL_ELSE_WAIVABLE row is read from the records, never from
    the caller. Without records the decision is never `allowed`."""
    cls = row.get("exception_class")
    if cls not in EXCEPTION_CLASSES:
        return ExceptionDecision(False, "NONE", "row has no exception class (FR-AD-06): blocks")
    if cls == "NON_WAIVABLE":
        return ExceptionDecision(False, "NONE", "NON-WAIVABLE: no approval route; meet the control")
    if cls == "LEGAL_ELSE_WAIVABLE":
        applies = records.authority_applies(row["id"]) if records is not None else None
        if applies is None:
            return ExceptionDecision(False, "NONE", "whether a legal authority applies is not recorded in trusted "
                                     "records: blocks")
        cls = "LEGAL" if applies else "WAIVABLE"
    if cls == "LEGAL":
        if legal is None:
            return ExceptionDecision(False, "NONE", "LEGAL: only an authority-permitted legal exception applies"
                                     + (" (a waiver is not accepted)" if waiver else ""))
        why = _legal(legal, now)
        if why:
            return ExceptionDecision(False, "LEGAL", why)
        if records is None:
            return ExceptionDecision(False, "LEGAL", STRUCTURAL_ONLY, structurally_valid=True)
        if records.authority_permits(legal["authority"], row["id"], legal["legal_basis_ref"]) is not True:
            return ExceptionDecision(False, "LEGAL", "the legal register does not show that this authority permits "
                                     "an exception to this control", structurally_valid=True, authoritative=True)
        return ExceptionDecision(True, "LEGAL", "legal exception permitted by a recorded authority decision", True, True)
    if waiver is None:
        return ExceptionDecision(False, "NONE", "WAIVABLE: no waiver")
    why = _waiver(waiver, release_digest, scope_digest, now)
    if why:
        return ExceptionDecision(False, "WAIVER", why)
    if records is None:
        return ExceptionDecision(False, "WAIVER", STRUCTURAL_ONLY, structurally_valid=True)
    why = _waiver_trusted(row, waiver, scope_digest, records)
    if why:
        return ExceptionDecision(False, "WAIVER", why, structurally_valid=True, authoritative=True)
    return ExceptionDecision(True, "WAIVER", "scoped waiver valid against trusted records", True, True)
