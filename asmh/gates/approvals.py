"""Version-bound approvals and release readiness (C14.3, K3 section 7, K2 approval A04 and waiver W05; FR-GT-05,
FR-GT-06; S1.11.3).

* An approval (or waiver) binds `requirement_versions[]`, `artifact_digests[]`, `evidence_ids[]` and, for policy
  changes, `policy_bundle_digest`; `binds_digest` is the record digest of that binding in a canonical order.
  `binding_problems` tells why a record no longer matches the current versions; `stale_on_change` lists the records
  that a version change makes STALE (A04 for approvals, W05 for waivers), for the transition engine to apply in the
  same transaction as the change (AT-FR-GT-05; the engine is C02, workstream A).
* `staging_readiness` and `production_readiness` are the guards of release L03 and L08 (C14.3): every applicable gate
  of the stage(s) PASS or WAIVED (NOT_APPLICABLE only as decided by the applicability rule), current verification
  evidence for the release scope, and the stage's authorisation (a GRANTED, current STAGING_DEPLOY approval or a
  policy ALLOW for staging; a GRANTED, current RELEASE approval and level 5 staging evidence for production). Any
  other combination is refused with reasons (AT-FR-GT-06). Release, deploy and operations paths stay disabled until
  phases 4 and 6 (risk R31); these are pure checks for those paths to call.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

from asmh.core.api import ValidationError
from asmh.gates.applicability import NOT_APPLICABLE
from asmh.gates.catalogue import GateCatalogue
from asmh.gates.evaluator import GateEvaluation, ItemEvidence
from asmh.schemas import k5
from asmh.schemas.overlays import k5_with_overlays

APPROVAL_SCHEMA = "entities/approval.cr-0039.schema.json"

# One canonical binds form for every component (workstream B owns it, asmh.policy.api; checkpoint 3 wiring): the
# digest an approval stores and the digest the gates recompute are computed by the same function.
from asmh.policy.api import binds_digest  # noqa: E402


@dataclass(frozen=True)
class CurrentVersions:
    """The current versions of everything an approval can bind (from the digital thread and evidence store)."""
    requirements: Mapping[str, int] = field(default_factory=dict)        # requirement id -> current APPROVED version
    artifact_digests: frozenset[str] = frozenset()                       # digests that are current artifacts
    current_evidence: frozenset[str] = frozenset()                       # evidence ids whose derived status is CURRENT
    policy_bundle_digest: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "requirements", dict(self.requirements))
        object.__setattr__(self, "artifact_digests", frozenset(self.artifact_digests))
        object.__setattr__(self, "current_evidence", frozenset(self.current_evidence))


def binding_problems(record: Mapping, current: CurrentVersions) -> list[str]:
    b = record.get("binds")
    if not isinstance(b, Mapping):
        return ["record has no binds"]
    p = []
    if record.get("binds_digest") != binds_digest(b):
        p.append("binds_digest does not match the bound versions")
    for r in b.get("requirement_versions", []):
        cur = current.requirements.get(r["id"])
        if cur != r["version"]:
            p.append(f"requirement {r['id']}@{r['version']} is not current (current {cur})")
    for d in b.get("artifact_digests", []):
        if d not in current.artifact_digests:
            p.append(f"artifact {d} is not current")
    for e in b.get("evidence_ids", []):
        if e not in current.current_evidence:
            p.append(f"evidence {e} is not CURRENT")
    if "policy_bundle_digest" in b and b["policy_bundle_digest"] != current.policy_bundle_digest:
        p.append("policy bundle changed")
    return p


@dataclass(frozen=True)
class VersionChange:
    """One committed change of bound versions (the event the transition engine is applying)."""
    requirements: Mapping[str, int] = field(default_factory=dict)        # id -> new version (or superseded/withdrawn)
    artifacts_replaced: frozenset[str] = frozenset()
    evidence_not_current: frozenset[str] = frozenset()
    policy_bundle_digest: str | None = None                              # new digest when the policy changed

    def __post_init__(self):
        object.__setattr__(self, "requirements", dict(self.requirements))
        object.__setattr__(self, "artifacts_replaced", frozenset(self.artifacts_replaced))
        object.__setattr__(self, "evidence_not_current", frozenset(self.evidence_not_current))


def _touched(binds: Mapping, ch: VersionChange) -> list[str]:
    why = []
    for r in binds.get("requirement_versions", []):
        if r["id"] in ch.requirements and ch.requirements[r["id"]] != r["version"]:
            why.append(f"requirement {r['id']} {r['version']} -> {ch.requirements[r['id']]}")
    why += [f"artifact {d} replaced" for d in binds.get("artifact_digests", []) if d in ch.artifacts_replaced]
    why += [f"evidence {e} no longer CURRENT" for e in binds.get("evidence_ids", []) if e in ch.evidence_not_current]
    if ch.policy_bundle_digest is not None and "policy_bundle_digest" in binds and \
            binds["policy_bundle_digest"] != ch.policy_bundle_digest:
        why.append("policy bundle changed")
    return why


@dataclass(frozen=True)
class StaleMark:
    record_id: str
    transition: str              # A04 (approval) or W05 (waiver)
    reasons: tuple[str, ...]


def stale_on_change(records: Iterable[Mapping], change: VersionChange) -> list[StaleMark]:
    """Every approval (GRANTED or REQUESTED) and waiver (REQUESTED or ACTIVE) that binds a changed version."""
    out = []
    for r in records:
        rt = r.get("record_type")
        live = ("GRANTED", "REQUESTED") if rt == "APPROVAL" else ("REQUESTED", "ACTIVE") if rt == "WAIVER" else ()
        if not live:
            raise ValidationError(f"record {r.get('id')}: unknown record_type {rt!r}")
        if r.get("state") not in live:
            continue
        why = _touched(r.get("binds") or {}, change)
        if why:
            out.append(StaleMark(r["id"], "A04" if rt == "APPROVAL" else "W05", tuple(why)))
    return sorted(out, key=lambda m: m.record_id)


def approval_current(record: Mapping | None, kind: str, release_id: str, current: CurrentVersions) -> list[str]:
    """Problems that stop `record` from being a GRANTED, current `kind` approval for `release_id` (empty = current)."""
    if record is None:
        return [f"no {kind} approval"]
    # owner decision 4 (CR-0039 item 2): the K5 approval schema with the overlay applied (a rule-denied waiver records
    # its denial_rule instead of an approver); every other record validates exactly as against the frozen schema
    k5_with_overlays().validate(APPROVAL_SCHEMA, dict(record))
    p = []
    if record["record_type"] != "APPROVAL" or record["kind"] != kind:
        p.append(f"record {record['id']} is not a {kind} approval")
    if record["state"] != "GRANTED":
        p.append(f"{kind} approval {record['id']} is {record['state']}")
    if record["scope"]["target"] != release_id:
        p.append(f"{kind} approval {record['id']} is for {record['scope']['target']}, not {release_id}")
    p += [f"{kind} approval {record['id']}: {x}" for x in binding_problems(record, current)]
    if kind in RELEASE_APPROVAL_KINDS:
        # cp22 Fverify-06 (FR-GT-05/06): an approval that binds nothing never goes stale; a release or staging deploy
        # approval must bind what it approves (the release's artifact digests and its verification evidence)
        b = record.get("binds") if isinstance(record.get("binds"), Mapping) else {}
        p += [f"{kind} approval {record['id']} binds no {what}" for what, key in
              (("artifact digest", "artifact_digests"), ("evidence", "evidence_ids")) if not b.get(key)]
    return p


RELEASE_APPROVAL_KINDS = ("RELEASE", "STAGING_DEPLOY")


@dataclass(frozen=True)
class Readiness:
    stage: str
    ready: bool
    reasons: tuple[str, ...]


def _gate_problems(catalogue: GateCatalogue, evals: Mapping[str, GateEvaluation], stages: set[str]) -> list[str]:
    p = []
    for g, spec in sorted(catalogue.gates.items()):
        if spec["stage"] not in stages:
            continue
        ev = evals.get(g)
        if ev is None:
            p.append(f"gate {g} not evaluated")
        elif not isinstance(ev, GateEvaluation) or ev.gate != g:
            p.append(f"gate {g}: not an evaluation of this gate")
        elif ev.state == NOT_APPLICABLE and ev.applicability.applies:
            p.append(f"gate {g}: marked not applicable although its applicability rule applies")
        elif ev.state not in ("PASS", "WAIVED", NOT_APPLICABLE):
            p.append(f"gate {g} is {ev.state}")
    return p


def _scope_problems(required: Iterable[str], evidence: Mapping[str, ItemEvidence],
                    trusted: frozenset[str]) -> list[str]:
    p = []
    for c in sorted(set(required)):
        e = evidence.get(c)
        if e is None:
            p.append(f"no verification evidence for {c}")
        elif not (e.signature_verified and e.verifier in trusted and e.status == "CURRENT" and e.outcome == "PASS"):
            p.append(f"verification evidence {e.evidence_id} for {c} is not CURRENT signed PASS")
    return p


def staging_readiness(catalogue: GateCatalogue, release_id: str, evals: Mapping[str, GateEvaluation], *,
                      required_scope: Iterable[str], scope_evidence: Mapping[str, ItemEvidence],
                      current: CurrentVersions, staging_approval: Mapping | None = None,
                      staging_policy_decision: Mapping | None = None, expected_params_digest: str | None = None,
                      trusted_verifiers: frozenset[str] = frozenset({"asmh-verification-controller"})) -> Readiness:
    """Guard of release L03 (C14.3): PRE_STAGING gates only, so staging never waits on staging evidence."""
    p = _gate_problems(catalogue, evals, {"PRE_STAGING"})
    p += _scope_problems(required_scope, scope_evidence, trusted_verifiers)
    a = approval_current(staging_approval, "STAGING_DEPLOY", release_id, current) if staging_approval else None
    allow = None
    if staging_policy_decision is not None:
        k5().validate("policy/decision.schema.json", dict(staging_policy_decision))
        allow = staging_policy_decision["decision"] == "ALLOW" and expected_params_digest is not None and \
            staging_policy_decision["params_digest"] == expected_params_digest
    if not (a == [] or allow):
        p.append("no staging authorisation: " + ("; ".join(a) if a else "no STAGING_DEPLOY approval") +
                 ("" if allow is None else "; policy decision is not an ALLOW for this release's staging deploy"))
    return Readiness("STAGING", not p, tuple(p))


def production_readiness(catalogue: GateCatalogue, release_id: str, evals: Mapping[str, GateEvaluation], *,
                         current: CurrentVersions, release_approval: Mapping | None,
                         staging_level5_evidence: Iterable[ItemEvidence] = (),
                         trusted_verifiers: frozenset[str] = frozenset({"asmh-verification-controller"})) -> Readiness:
    """Guard of release L08 / L09 (C14.3, FR-GT-06): every applicable gate of both stages PASS or WAIVED, level 5
    staging evidence (L07) CURRENT signed PASS, and a GRANTED, current RELEASE approval."""
    p = _gate_problems(catalogue, evals, {"PRE_STAGING", "PRODUCTION"})
    l5 = list(staging_level5_evidence)
    if not l5:
        p.append("no level 5 staging evidence")
    for e in l5:
        if not (e.signature_verified and e.verifier in trusted_verifiers and e.status == "CURRENT"
                and e.outcome == "PASS"):
            p.append(f"staging evidence {e.evidence_id} is not CURRENT signed PASS")
    p += approval_current(release_approval, "RELEASE", release_id, current)
    return Readiness("PRODUCTION", not p, tuple(p))
