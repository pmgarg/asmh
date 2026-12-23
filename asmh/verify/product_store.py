"""Product evidence store and runtime sessions (S1.18.1, S1.18.2; FR-VR-32, FR-VR-39; LLD C13.23 "Runtime separation").

Coding agents cannot read product validation sessions, protected journeys (their expected values) or the product evidence
bundles: every read names a principal and a purpose, is decided from trusted role records (never from the request) and is
appended to a hash-chained access log, refused reads included. Only the verification controller writes.

:func:`run_runtime_session` validates the exact subject in a fresh :class:`ProductSandbox`: the lifecycle (BUILD to
DEPENDENCIES), every manifest check through its oracle, and, at RELEASE_CANDIDATE and STAGING, the development build against
the packaged release (PACKAGING_DIFFERENCE). The observed sandbox separation is part of the result: a sandbox that is not
isolated makes the session UNVERIFIABLE.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, canonical_json
from asmh.verify import oracles as OR
from asmh.verify.product_runtime import (ProductSandbox, ServiceSpec, compare_sessions, lifecycle_defects, run_lifecycle,
                                         runtime_verdict, sandbox_isolated)
from asmh.verify.service import CONTROLLER, FrozenCandidate

STAGES = ("INCREMENT", "MERGE_CANDIDATE", "RELEASE_CANDIDATE", "STAGING", "PRODUCTION_HEALTH")
KINDS = ("session", "protected_journey", "evidence")
READER_ROLES = frozenset({"qa", "reviewer", "owner"})
GENESIS = "sha256:" + "0" * 64


def _digest(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj)).hexdigest()


@dataclass(frozen=True)
class AccessRecord:
    seq: int
    principal: str
    action: str
    kind: str
    target: str
    purpose: str
    allowed: bool
    at: str
    prev: str
    hash: str


@dataclass
class ProductEvidenceStore:
    """Tier-2 store of the product runtime: sessions, protected journeys and evidence bundles (FR-VR-39)."""
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    _items: dict[tuple[str, str], dict] = field(default_factory=dict)
    _log: list[AccessRecord] = field(default_factory=list)

    def _who(self, p: Mapping) -> str:
        return f"{p.get('kind')}:{p.get('id')}"

    def _role(self, p: Mapping) -> str:
        if isinstance(p, Mapping) and dict(p) == CONTROLLER:
            return "controller"
        if isinstance(p, Mapping) and p.get("kind") == "human" and READER_ROLES & set(self.human_roles(str(p.get("id")))):
            return "reader"
        return "none"

    def _record(self, principal, action, kind, target, purpose, allowed) -> None:
        prev = self._log[-1].hash if self._log else GENESIS
        body = {"seq": len(self._log) + 1, "principal": self._who(principal), "action": action, "kind": kind, "target": target,
                "purpose": purpose, "allowed": allowed, "at": self.clock()}
        self._log.append(AccessRecord(prev=prev, hash=_digest({"prev": prev, **body}), **body))

    def _gate(self, principal, action, kind, target, purpose, roles) -> None:
        if kind not in KINDS:
            raise ValidationError(f"unknown product store kind {kind!r}")
        if not isinstance(principal, Mapping):
            principal = {"kind": "unknown", "id": str(principal)}
        if not str(purpose or "").strip():
            self._record(principal, action, kind, target, "(none)", False)
            raise ValidationError("every product evidence access needs a purpose")
        ok = self._role(principal) in roles
        self._record(principal, action, kind, target, str(purpose), ok)
        if not ok:
            raise PolicyDenied(f"{self._who(principal)} may not {action} the product {kind} store (FR-VR-39: coding agents have no "
                               "access to the product runtime's sessions, protected journeys or evidence)")

    def put(self, principal: Mapping, kind: str, item_id: str, body: Mapping, *, purpose: str) -> str:
        self._gate(principal, "write", kind, item_id, purpose, {"controller"})
        if (kind, item_id) in self._items:
            raise ValidationError(f"product {kind} {item_id} already stored (append-only)")
        self._items[(kind, item_id)] = dict(body)
        return _digest(body)

    def get(self, principal: Mapping, kind: str, item_id: str, *, purpose: str) -> dict:
        self._gate(principal, "read", kind, item_id, purpose, {"controller", "reader"})
        if (kind, item_id) not in self._items:
            raise NotFound(f"no product {kind} {item_id}")
        return dict(self._items[(kind, item_id)])

    def access_log(self) -> tuple[AccessRecord, ...]:
        return tuple(self._log)

    def verify_log(self) -> list[str]:
        problems, prev = [], GENESIS
        for i, r in enumerate(self._log, 1):
            body = {"seq": r.seq, "principal": r.principal, "action": r.action, "kind": r.kind, "target": r.target,
                    "purpose": r.purpose, "allowed": r.allowed, "at": r.at}
            if r.seq != i or r.prev != prev or r.hash != _digest({"prev": prev, **body}):
                problems.append(f"access record {i} does not chain")
            prev = r.hash
        return problems


# ------------------------------------------------------------------ one runtime session
@dataclass
class RuntimeSession:
    session: str
    stage: str
    artifact: str | None
    phases: dict
    checks: list
    verdict: str
    reasons: list
    defects: list
    comparisons: dict
    separation: dict
    observations: list

    def evidence(self) -> dict:
        return {"session": self.session, "stage": self.stage, "artifact": self.artifact, "phases": self.phases, "checks": self.checks,
                "verdict": self.verdict, "reasons": self.reasons, "defects": self.defects, "comparisons": self.comparisons,
                "separation": self.separation, "trajectory": self.observations}


def _one(snapshot, manifest, services, packaged, image, judge):
    kw = {"image": image} if image else {}
    with ProductSandbox(snapshot, manifest, services, packaged=packaged, **kw) as sb:
        phases = run_lifecycle(sb.act, manifest)
        checks = OR.run_checks(sb.act, manifest, judge) if phases.get("START") == "PASS" else []
        sep = sb.separation()
        problems = sandbox_isolated(sep, sb.session)
        v = runtime_verdict({"phases": phases, "checks": checks}, manifest)
        if problems:
            v = {**v, "verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"],
                 "reasons": v["reasons"] + [f"product sandbox separation NOT_RUN: {p}" for p in problems]}
        return sb.session, sb.artifact, phases, checks, v, sep, list(sb.log)


def run_runtime_session(snapshot: FrozenCandidate, manifest: Mapping, *, stage: str, services: Mapping[str, ServiceSpec],
                        image: str | None = None, judge=None) -> RuntimeSession:
    """Lifecycle and checks of the exact subject in a fresh product sandbox (packaged build), plus the development-build comparison
    at RELEASE_CANDIDATE and STAGING. Defects come from the lifecycle, failed checks and the comparison."""
    if stage not in STAGES:
        raise ValidationError(f"unknown validation stage {stage!r}")
    sid, artifact, phases, checks, v, sep, log = _one(snapshot, manifest, services, True, image, judge)
    defects = lifecycle_defects(phases)
    for c in checks:
        if c["verdict"] == "FAIL":
            defects.append({"class": "CHECK_FAILED", "where": c["id"], "route": "IMPLEMENTATION_REPAIR", "reproduction": c["trace"],
                            "criteria": c.get("criteria", []), "mandatory": c.get("mandatory", True)})
    comparisons = {}
    if stage in ("RELEASE_CANDIDATE", "STAGING"):
        _, dev_artifact, _, _, dv, _, _ = _one(snapshot, manifest, services, False, image, judge)
        comparisons["development_build"] = {"artifact": dev_artifact, **dv}
        defects += compare_sessions(dv, v, "PACKAGING")
    verdict = v["verdict"]
    if verdict == "PASS" and any(d.get("mandatory", True) for d in defects):
        verdict = "FAIL"
    return RuntimeSession(sid, stage, artifact, phases, checks, verdict, list(v["reasons"]), defects, comparisons, sep, log)
