"""Risk register, supplier qualification, configuration baselines and feasibility-first architecture selection
(S1.17.5; FR-POL-13; LLD C04.7, SR-25).

* `RiskRegister`: one versioned record per risk through the core TransitionEngine (`put_record("risk", ...)`): source,
  named human owner, likelihood and impact, treatment, linked controls and evidence, residual risk and review date.
  Residual-risk acceptance (RISK_ACCEPTANCE) is given by the risk's human owner and binds the digest of the assessed
  content: any later change to the treatment, controls or residual level, or the review date passing, makes the
  acceptance not current. `gate_item` FAILS while any HIGH residual risk has no current acceptance.
* `SupplierRegister`: qualification records for models, tools, packages and infrastructure (identity, licence,
  security posture, SLA, data terms, conformance results), qualified and revoked by a human only. `require` refuses
  an unqualified supplier; dependency admission (`OrgContext.suppliers`) and the AI model inventory
  (`ModelInventory(suppliers=...)`) call it.
* `ConfigurationBaselines`: a baseline digests code commit, requirement versions, compilation, dependency lock,
  policy bundle version, environment definitions and tool versions together; any change records a new baseline
  that supersedes the previous one, and evidence bound to an older baseline digest is not current (`is_current`).
* `select_architecture`: SR-25 semantic rule. An alternative with any mandatory feasibility constraint not PASS with
  evidence (FAIL or UNKNOWN) is ineligible whatever its weighted score; only alternatives covering every approved
  criterion on all eight dimensions with evidence are ranked; a tie goes to a human; none eligible gives
  NO_ELIGIBLE_ALTERNATIVE.
"""
from __future__ import annotations

import hashlib
import math
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, record_digest, thaw

LEVELS = ("LOW", "MEDIUM", "HIGH")
SOURCES = ("REQUIREMENT", "THREAT_MODEL", "RESEARCH", "OPERATIONS")
TREATMENTS = ("AVOID", "MITIGATE", "TRANSFER", "ACCEPT")
SUPPLIER_KINDS = ("MODEL", "TOOL", "PACKAGE", "INFRASTRUCTURE")
QUALIFICATION_FIELDS = ("identity", "licence", "security_posture", "sla", "data_terms", "conformance_results")
BASELINE_ITEMS = ("code_commit", "requirement_versions", "compilation", "dependency_lock", "policy_bundle_version",
                  "environment_definitions", "tool_versions")
ARCH_DIMENSIONS = ("REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY",
                   "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _key_id(*parts: str) -> str:
    """Deterministic record id art_<26 Crockford> for a natural key (first char 0 keeps it within the ULID range)."""
    h = int.from_bytes(hashlib.sha256("\0".join(parts).encode()).digest()[:17], "big")
    return "art_0" + "".join(_CROCKFORD[(h >> (5 * i)) & 31] for i in range(25))


def _human(actor: Mapping[str, Any], what: str) -> None:
    if actor.get("kind") != "human" or not actor.get("id"):
        raise PolicyDenied(f"{what} is a human decision")


def _ts(s: str) -> datetime:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError as e:
        raise ValidationError(f"not an RFC 3339 timestamp: {s!r}") from e
    if d.tzinfo is None:
        raise ValidationError(f"timestamp without offset: {s!r}")
    return d


class _Records:
    record_type = ""

    def __init__(self, engine: Any, *, project_id: str):
        self.engine, self.project_id = engine, project_id

    def _get(self, rid: str):
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{self.record_type}", rid)

    def _put(self, rid: str, data: Mapping[str, Any], actor: Mapping[str, Any], key: str) -> dict[str, Any]:
        p = self._get(rid)
        self.engine.put_record(self.record_type, rid, data, project_id=self.project_id, actor=dict(actor),
                               idempotency_key=key, expected_version=0 if p is None else p.version)
        return thaw(data)

    def _all(self) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            return [thaw(p.data) for p in u.projections.list(f"record:{self.record_type}")
                    if thaw(p.data).get("project_id") == self.project_id]


# --------------------------------------------------------------------------------------------------- risk register
def _assessed(entry: Mapping[str, Any]) -> str:
    """Digest of what an acceptance is about: everything except the acceptance itself."""
    return record_digest({k: v for k, v in entry.items() if k != "acceptance"})


class RiskRegister(_Records):
    record_type = "risk"

    def __init__(self, engine: Any, *, project_id: str, now: Callable[[], str]):
        super().__init__(engine, project_id=project_id)
        self.now = now

    def get(self, risk_key: str) -> dict[str, Any]:
        p = self._get(_key_id(self.project_id, "risk", risk_key))
        if p is None:
            raise NotFound(f"risk {risk_key} is not in the register")
        return thaw(p.data)

    @staticmethod
    def _check(entry: Mapping[str, Any]) -> None:
        if entry["source"] not in SOURCES:
            raise ValidationError(f"risk source must be one of {SOURCES}")
        for k in ("likelihood", "impact", "residual"):
            if entry[k] not in LEVELS:
                raise ValidationError(f"{k} must be one of {LEVELS}")
        if entry["treatment"] not in TREATMENTS:
            raise ValidationError(f"treatment must be one of {TREATMENTS}")
        owner = entry["owner"]
        if not isinstance(owner, Mapping) or owner.get("kind") != "human" or not owner.get("id"):
            raise ValidationError("every risk has a named human owner")
        if entry["treatment"] in ("MITIGATE", "TRANSFER") and not entry["controls"]:
            raise ValidationError(f"treatment {entry['treatment']} names the controls that implement it")
        _ts(entry["review_date"])

    def register(self, *, risk_key: str, title: str, source: str, owner: Mapping[str, Any], likelihood: str,
                 impact: str, treatment: str, controls: Iterable[str] = (), evidence: Iterable[str] = (),
                 residual: str, review_date: str, actor: Mapping[str, Any]) -> dict[str, Any]:
        if not actor.get("id"):
            raise PolicyDenied("an unauthenticated caller cannot register a risk")
        rid = _key_id(self.project_id, "risk", risk_key)
        if self._get(rid) is not None:
            raise PolicyDenied(f"risk {risk_key} already registered: update its treatment instead")
        entry = {"project_id": self.project_id, "risk_key": risk_key, "title": title, "source": source,
                 "owner": dict(owner), "likelihood": likelihood, "impact": impact, "treatment": treatment,
                 "controls": sorted(set(controls)), "evidence": sorted(set(evidence)), "residual": residual,
                 "review_date": review_date, "acceptance": None}
        self._check(entry)
        return self._put(rid, entry, actor, f"risk:{risk_key}")

    def update(self, risk_key: str, *, actor: Mapping[str, Any], **changes: Any) -> dict[str, Any]:
        """Treatment, controls, evidence, residual, likelihood, impact, review date or owner change. The old
        acceptance stays recorded but no longer matches the assessed content, so it is not current."""
        if not actor.get("id"):
            raise PolicyDenied("an unauthenticated caller cannot change a risk")
        allowed = {"title", "owner", "likelihood", "impact", "treatment", "controls", "evidence", "residual",
                   "review_date"}
        if set(changes) - allowed or not changes:
            raise ValidationError(f"a risk update changes only {sorted(allowed)}")
        e = self.get(risk_key)
        for k, v in changes.items():
            e[k] = sorted(set(v)) if k in ("controls", "evidence") else (dict(v) if k == "owner" else v)
        self._check(e)
        return self._put(_key_id(self.project_id, "risk", risk_key), e, actor,
                         f"risk:{risk_key}:update:{record_digest({k: e[k] for k in allowed})}")

    def accept(self, risk_key: str, *, actor: Mapping[str, Any], approval_ref: str, rationale: str) -> dict[str, Any]:
        """RISK_ACCEPTANCE by the risk's human owner, bound to the assessed content and valid to the review date."""
        _human(actor, "residual-risk acceptance")
        e = self.get(risk_key)
        if actor["id"] != e["owner"]["id"]:
            raise PolicyDenied(f"only the risk owner {e['owner']['id']} accepts the residual risk of {risk_key}")
        if not approval_ref or not rationale:
            raise ValidationError("an acceptance references its approval and states the rationale")
        at = self.now()
        if _ts(e["review_date"]) <= _ts(at):
            raise PolicyDenied(f"risk {risk_key} is past its review date: review it before accepting")
        e["acceptance"] = {"by": dict(actor), "approval_ref": approval_ref, "rationale": rationale, "at": at,
                           "assessed_digest": _assessed(e), "residual": e["residual"]}
        return self._put(_key_id(self.project_id, "risk", risk_key), e, actor,
                         f"risk:{risk_key}:accept:{e['acceptance']['assessed_digest']}")

    def acceptance_current(self, entry: Mapping[str, Any]) -> bool:
        return acceptance_current(entry, self.now())

    def entries(self) -> list[dict[str, Any]]:
        return sorted(self._all(), key=lambda e: e["risk_key"])

    def gate_item(self) -> dict[str, Any]:
        """Release gate item: FAIL while a HIGH residual risk has no current acceptance."""
        return high_residual_gate_item(self.entries(), self.now())


def acceptance_current(entry: Mapping[str, Any], now: str | datetime) -> bool:
    """The entry's acceptance is current: given by the risk's CURRENT human owner, bound to exactly the assessed content
    (any change to treatment, controls, residual, owner or review date makes the digest differ) and before the review
    date. Anything malformed (EMPTY acceptance, missing fields) is not current (fail closed)."""
    try:
        a = entry.get("acceptance")
        if not isinstance(a, Mapping) or not a:
            return False
        by, owner = a.get("by"), entry.get("owner")
        at = now if isinstance(now, datetime) else _ts(now)
        return (isinstance(by, Mapping) and isinstance(owner, Mapping) and by.get("kind") == "human"
                and owner.get("kind") == "human" and bool(owner.get("id")) and by.get("id") == owner["id"]
                and a.get("assessed_digest") == _assessed(entry) and at < _ts(entry["review_date"]))
    except (KeyError, TypeError, ValidationError):
        return False


HIGH_RESIDUAL_CHECK = "risk_register.high_residual_accepted"


def high_residual_gate_item(entries: Iterable[Mapping[str, Any]], now: str | datetime) -> dict[str, Any]:
    """FAIL while any HIGH residual risk of the entries has no current acceptance by its owner (FR-POL-13). An entry
    whose residual is unreadable counts as HIGH (fail closed)."""
    unaccepted = sorted(str(e.get("risk_key")) for e in entries
                        if e.get("residual") not in ("LOW", "MEDIUM") and not acceptance_current(e, now))
    return {"item": HIGH_RESIDUAL_CHECK, "status": "FAIL" if unaccepted else "PASS", "unaccepted": unaccepted}


def high_residual_check(view: Any, project_id: str, now: str | datetime) -> tuple[str, str]:
    """The gate check `risk_register.high_residual_accepted` (owner decision 6, 2026-12-23; gate item SEC-RSK-1 of the
    CR-0041 gate-item overlay) over the committed risk records of the project in one ReadView: (PASS|FAIL, detail).
    Trusts only `record:risk` projections of this project (written through the transition engine)."""
    rows = [thaw(p.data) for p in view.projections("record:risk")]
    g = high_residual_gate_item([r for r in rows if r.get("project_id") == project_id], now)
    detail = ("no HIGH residual risk without a current acceptance by its owner" if g["status"] == "PASS"
              else f"HIGH residual risks without a current acceptance by their owner: {g['unaccepted']}")
    return g["status"], detail


# ------------------------------------------------------------------------------------------- supplier qualification
class SupplierRegister(_Records):
    record_type = "supplier"

    def entry(self, kind: str, identity: str) -> dict[str, Any] | None:
        p = self._get(_key_id(self.project_id, "supplier", kind, identity))
        return None if p is None else thaw(p.data)

    def qualify(self, *, kind: str, identity: str, record: Mapping[str, Any], actor: Mapping[str, Any],
                at: str) -> dict[str, Any]:
        _human(actor, "supplier qualification")
        if kind not in SUPPLIER_KINDS:
            raise ValidationError(f"supplier kind must be one of {SUPPLIER_KINDS}")
        missing = [f for f in QUALIFICATION_FIELDS if not record.get(f)]
        if missing:
            raise ValidationError(f"a qualification record needs {missing}")
        if record["identity"] != identity:
            raise ValidationError("the qualification record is about a different supplier identity")
        _ts(at)
        data = {"project_id": self.project_id, "kind": kind, "identity": identity, "status": "QUALIFIED",
                "record": {f: thaw(record[f]) for f in QUALIFICATION_FIELDS}, "by": dict(actor), "at": at}
        return self._put(_key_id(self.project_id, "supplier", kind, identity), data, actor,
                         f"supplier:{kind}:{identity}:qualify:{at}")

    def revoke(self, *, kind: str, identity: str, reason: str, actor: Mapping[str, Any], at: str) -> dict[str, Any]:
        _human(actor, "supplier revocation")
        e = self.entry(kind, identity)
        if e is None:
            raise NotFound(f"{kind} supplier {identity} is not registered")
        e.update(status="REVOKED", revoked={"by": dict(actor), "at": at, "reason": reason})
        return self._put(_key_id(self.project_id, "supplier", kind, identity), e, actor,
                         f"supplier:{kind}:{identity}:revoke:{at}")

    def qualified(self, kind: str, identity: str) -> bool:
        e = self.entry(kind, identity)
        return e is not None and e["status"] == "QUALIFIED"

    def require(self, kind: str, identity: str) -> None:
        e = self.entry(kind, identity)
        if e is None:
            raise PolicyDenied(f"{kind} supplier {identity} is not qualified (FR-POL-13)")
        if e["status"] != "QUALIFIED":
            raise PolicyDenied(f"{kind} supplier {identity} is {e['status']}")


# ------------------------------------------------------------------------------------------ configuration baselines
class ConfigurationBaselines(_Records):
    record_type = "config_baseline"

    def _head_id(self) -> str:
        return _key_id(self.project_id, "config_baseline", "head")

    def current(self) -> dict[str, Any] | None:
        p = self._get(self._head_id())
        return None if p is None else thaw(p.data)

    def record(self, items: Mapping[str, Any], *, actor: Mapping[str, Any]) -> dict[str, Any]:
        """Records the baseline of the given items; returns the current baseline (unchanged if identical)."""
        if actor.get("kind") not in ("human", "service") or not actor.get("id"):
            raise PolicyDenied("configuration baselines are recorded by the controller or a human")
        missing = [k for k in BASELINE_ITEMS if items.get(k) in (None, "", {}, [])]
        extra = sorted(set(items) - set(BASELINE_ITEMS))
        if missing or extra:
            raise ValidationError(f"a configuration baseline needs exactly {list(BASELINE_ITEMS)}; "
                                  f"missing {missing}, unknown {extra}")
        body = {k: thaw(items[k]) for k in BASELINE_ITEMS}
        digest = record_digest(body)
        head = self.current()
        if head is not None and head["digest"] == digest:
            return head
        data = {"project_id": self.project_id, "digest": digest, "items": body, "sequence":
                0 if head is None else head["sequence"] + 1, "supersedes": None if head is None else head["digest"],
                "changed": [] if head is None else [k for k in BASELINE_ITEMS if head["items"][k] != body[k]]}
        self._put(_key_id(self.project_id, "config_baseline", digest), data, actor, f"baseline:{digest}")
        return self._put(self._head_id(), data, actor, f"baseline-head:{digest}")

    def get(self, digest: str) -> dict[str, Any]:
        p = self._get(_key_id(self.project_id, "config_baseline", digest))
        if p is None:
            raise NotFound(f"no configuration baseline {digest}")
        return thaw(p.data)

    def is_current(self, digest: str) -> bool:
        """Evidence bound to a baseline counts only while that baseline is the current one."""
        head = self.current()
        return head is not None and head["digest"] == digest


# ------------------------------------------------------------------------------------- SR-25 architecture selection
def _finite(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def select_architecture(comparison: Mapping[str, Any], satisfaction: Mapping[str, float]) -> dict[str, Any]:
    """comparison: {weights?: {dimension: w}, alternatives: [{name, dimensions: [{dimension, value, evidence}],
    feasibility: [{constraint_id, mandatory, verdict PASS|FAIL|UNKNOWN, evidence}]}]}. satisfaction: fraction of the
    approved criteria each alternative covers, recomputed for its own compilation (SR-01), never the agent's value.
    Returns {selected: name | HUMAN_TIEBREAK | NO_ELIGIBLE_ALTERNATIVE, eligible, ineligible: {name: reasons},
    scores}."""
    weights = comparison.get("weights") or {d: 1 for d in ARCH_DIMENSIONS}
    if set(weights) - set(ARCH_DIMENSIONS) or not all(_finite(w) and w >= 0 for w in weights.values()):
        raise ValidationError("weights are finite and non-negative, over the eight SR-25 dimensions only")
    ineligible: dict[str, list[str]] = {}
    scores: dict[str, float] = {}
    for a in comparison.get("alternatives") or []:
        name, why = a["name"], []
        for f in a.get("feasibility") or []:
            if f.get("mandatory", True) and (f.get("verdict") != "PASS" or not f.get("evidence")):
                why.append(f"mandatory constraint {f.get('constraint_id')} is {f.get('verdict') or 'UNKNOWN'}"
                           + ("" if f.get("evidence") else " without evidence"))
        dims = {d["dimension"]: d for d in a.get("dimensions") or []}
        miss = [d for d in ARCH_DIMENSIONS if d not in dims]
        if miss:
            why.append(f"not scored on {miss}")
        if any(not d.get("evidence") for d in dims.values()):
            why.append("a dimension has no evidence")
        if not all(_finite(d.get("value")) for d in dims.values()):
            why.append("a dimension value is not a finite number")
        sat = satisfaction.get(name)
        rs = dims.get("REQUIREMENT_SATISFACTION", {}).get("value")
        if sat is None or sat < 1.0:
            why.append(f"covers {sat if sat is not None else 'unknown'} of the approved criteria")
        elif rs is not None and _finite(rs) and abs(rs - sat) > 1e-9:
            why.append(f"claims REQUIREMENT_SATISFACTION {rs} but the recomputed value is {sat}")
        if why:
            ineligible[name] = why
            continue
        scores[name] = sum(weights.get(d, 0) * dims[d]["value"] for d in ARCH_DIMENSIONS)
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    if not ranked:
        sel = "NO_ELIGIBLE_ALTERNATIVE"
    elif len(ranked) > 1 and abs(ranked[0][1] - ranked[1][1]) < 1e-9:
        sel = "HUMAN_TIEBREAK"
    else:
        sel = ranked[0][0]
    return {"selected": sel, "eligible": [n for n, _ in ranked], "ineligible": ineligible, "scores": scores}
