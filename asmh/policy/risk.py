"""Risk register, supplier qualification, configuration baselines and feasibility-first architecture selection
(S1.17.5; FR-POL-13; LLD C04.7, SR-25).

* `RiskRegister`: one versioned record per risk through the core TransitionEngine (`put_record("risk", ...)`): source,
  named human owner, likelihood and impact, treatment, linked controls and evidence, residual risk and review date.
  Residual-risk acceptance is a GRANTED RISK_ACCEPTANCE approval of the core approval service, decided by the risk's
  human owner and bound to the digest of the assessed content: any later change to the treatment, controls or residual
  level, the review date passing, or the approval no longer being GRANTED, makes the acceptance not current.
  `gate_item` FAILS while any HIGH residual risk has no current acceptance, and while the project's risks have no current
  assessment (`assess`: scope, owner, outcome and the risks found): a register nobody assessed shows nothing, an assessed one
  that holds no risk is fine (owner decision 6 of 2026-12-27, CR-0089). Anyone authenticated may register a risk or
  raise it; only a registered human who owns the risk or may decide a RISK_ACCEPTANCE lowers its likelihood, impact or
  residual level or names another owner (EV2-04).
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

from asmh.core.api import NotFound, PolicyDenied, ReadView, ValidationError, quotas, record_digest, thaw
from asmh.policy.approvals import APPROVER_ROLES, ApprovalService, Directory, binds_digest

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


ACCEPTANCE_KIND = "RISK_ACCEPTANCE"
ASSESSMENT_OUTCOMES = ("NO_RISK_IDENTIFIED", "RISKS_IDENTIFIED")
RISK_FIELDS = ("title", "source", "owner", "likelihood", "impact", "treatment", "controls", "evidence", "residual", "review_date")
RISK_SUBJECT = "risk"
ASSESSMENT = "risk_assessment"
RATED = ("likelihood", "impact", "residual")


def risk_binds(view: Any, rid: str) -> dict[str, Any] | None:
    """Binds provider of the approval subject ("risk", record id): the digest of the assessed content. None when there
    is no such record or it cannot be read, so an approval of it is refused or goes STALE."""
    p = view.projection("record:risk", rid)
    data = None if p is None else thaw(p.data)
    return {"artifact_digests": [_assessed(data)]} if isinstance(data, Mapping) and data else None


def acceptance_grant_problem(view: Any, entry: Mapping[str, Any], approval_ref: Any, now: str | datetime) -> str:
    """Why `approval_ref` is not a GRANTED, unexpired RISK_ACCEPTANCE of exactly this assessed risk by its owner; ""
    when it is. Trusts only the committed approval record, which K2's guarded A01 transition moved to GRANTED."""
    p = view.projection("approval", approval_ref) if isinstance(approval_ref, str) and approval_ref else None
    if p is None:
        return f"approval {approval_ref!r} does not exist"
    d = thaw(p.data)
    rid = _key_id(str(entry.get("project_id")), "risk", str(entry.get("risk_key")))
    want = {"artifact_digests": [_assessed(entry)]}
    if p.state != "GRANTED":
        return f"approval {approval_ref} is {p.state}, not GRANTED"
    if d.get("kind") != ACCEPTANCE_KIND or d.get("project_id") != entry.get("project_id") \
            or d.get("subject") != {"type": RISK_SUBJECT, "id": rid}:
        return f"approval {approval_ref} is not a {ACCEPTANCE_KIND} of this risk"
    if d.get("binds_digest") != binds_digest(want) or binds_digest(d.get("binds") or {}) != d.get("binds_digest"):
        return f"approval {approval_ref} binds another assessment of this risk"
    if (d.get("approver") or {}).get("id") != (entry.get("owner") or {}).get("id"):
        return f"approval {approval_ref} was not decided by the risk's owner"
    if _ts(d.get("expires_at")) <= (now if isinstance(now, datetime) else _ts(now)):
        return f"approval {approval_ref} has expired"
    return ""


@quotas.one_act
class RiskRegister(_Records):
    """`directory`: the plane's owner-maintained principals. Without one nobody can be recognised as a registered
    human, so a risk cannot be lowered or given another owner (fail closed). `requirements_of(view, project)`: the digest of
    the project's requirements that an assessment is about; without it no assessment can be made or is current."""
    record_type = "risk"

    def __init__(self, engine: Any, *, project_id: str, now: Callable[[], str], directory: Directory | None = None,
                 requirements_of: Callable[[Any, str], str] | None = None):
        super().__init__(engine, project_id=project_id)
        self.now, self.requirements_of = now, requirements_of
        self.directory = directory if directory is not None else Directory()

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
        rid = _key_id(self.project_id, "risk", risk_key)
        e = self.get(risk_key)
        before = dict(e)
        for k, v in changes.items():
            e[k] = sorted(set(v)) if k in ("controls", "evidence") else (dict(v) if k == "owner" else v)
        self._check(e)
        lowered = [k for k in RATED if LEVELS.index(e[k]) < LEVELS.index(before[k])]
        new_owner = e["owner"]["id"] != before["owner"]["id"]
        if lowered or new_owner:
            what = " and ".join([*([f"lowering {', '.join(lowered)}"] if lowered else []),
                                 *(["naming another owner"] if new_owner else [])])
            who = actor.get("id")
            with self.engine.store.read() as u:                 # P7-IR07: of the project as it stands now, in an organisation too
                view = ReadView(u)
                held = quotas.roles_there(view, self.project_id, who, self.directory.human_roles(who))
                named = who == before["owner"]["id"] and bool(held) | (quotas.organisation_of(view, self.project_id) is None) \
                    and not quotas.owned_before(view, self.project_id, who)
            if actor.get("kind") != "human" or not self.directory.is_human(who) or not (named or held & APPROVER_ROLES[ACCEPTANCE_KIND]):
                raise PolicyDenied(f"{what} of risk {risk_key} is a decision of its registered human owner or of a "
                                   f"human who may decide a {ACCEPTANCE_KIND}, not of {who}")
        if new_owner and not self.directory.is_human(e["owner"]["id"]):
            raise PolicyDenied(f"the new owner {e['owner']['id']} of risk {risk_key} is not a registered human")
        # the version belongs to the key: a change back to an earlier content is a new change, not a replay of the first
        return self._put(rid, e, actor, f"risk:{risk_key}:update:{self._get(rid).version}:"
                                        f"{record_digest({k: e[k] for k in allowed})}")

    def request_acceptance(self, approvals: ApprovalService, risk_key: str, *,
                           requested_by: Mapping[str, str]) -> str:
        """Asks the risk's owner to accept its residual risk: a RISK_ACCEPTANCE approval request bound to the content
        assessed now and open until the review date. Returns its id, which `accept` takes once it is GRANTED."""
        e = self.get(risk_key)
        left = int((_ts(e["review_date"]) - _ts(self.now())).total_seconds())
        if left <= 0:
            raise PolicyDenied(f"risk {risk_key} is past its review date: review it before accepting")
        return approvals.request(project_id=self.project_id, kind=ACCEPTANCE_KIND, scope={"action": "risk.accept", "target": risk_key},
                                 binds={"artifact_digests": [_assessed(e)]},
                                 subject=(RISK_SUBJECT, _key_id(self.project_id, "risk", risk_key)),
                                 requested_by=requested_by, expires_in_s=left)

    def accept(self, risk_key: str, *, actor: Mapping[str, Any], approval_ref: str, rationale: str) -> dict[str, Any]:
        """Records the owner's acceptance: `approval_ref` is his GRANTED RISK_ACCEPTANCE of the content assessed now
        (`request_acceptance`). Valid to the review date."""
        _human(actor, "residual-risk acceptance")
        e = self.get(risk_key)
        if actor["id"] != e["owner"]["id"]:
            raise PolicyDenied(f"only the risk owner {e['owner']['id']} accepts the residual risk of {risk_key}")
        if not approval_ref or not rationale:
            raise ValidationError("an acceptance references its approval and states the rationale")
        at = self.now()
        if _ts(e["review_date"]) <= _ts(at):
            raise PolicyDenied(f"risk {risk_key} is past its review date: review it before accepting")
        with self.engine.store.read() as u:
            why = acceptance_grant_problem(ReadView(u), e, approval_ref, at)
        if why:
            raise PolicyDenied(f"risk {risk_key} is not accepted: {why}")
        e["acceptance"] = {"by": dict(actor), "approval_ref": approval_ref, "rationale": rationale, "at": at,
                           "assessed_digest": _assessed(e), "residual": e["residual"]}
        return self._put(_key_id(self.project_id, "risk", risk_key), e, actor,
                         f"risk:{risk_key}:accept:{approval_ref}:{e['acceptance']['assessed_digest']}")

    def accept_signed(self, approvals: ApprovalService, risk_key: str, *, digest: str, owner: Mapping[str, str], reason: str) -> dict[str, Any]:
        """The risk owner's one signed decision (the owner operation RISK_ASSESSMENT / accept) carried through the ordinary approval: asked,
        granted by them and recorded, for exactly the content `digest` they were shown. Safe to repeat: what is there is used."""
        e = self.get(risk_key)
        if _assessed(e) != digest:
            raise ValidationError(f"risk {risk_key} changed after it was shown: it is {_assessed(e)} now")
        if self.acceptance_current(e):
            return e
        if owner.get("id") != e["owner"]["id"]:
            raise PolicyDenied(f"only the risk owner {e['owner']['id']} accepts the residual risk of {risk_key}")
        subject = {"type": RISK_SUBJECT, "id": _key_id(self.project_id, "risk", risk_key)}
        with self.engine.store.read() as u:
            mine = {p.state: p.entity_id for p in ReadView(u).projections("approval")
                    if p.data.get("kind") == ACCEPTANCE_KIND and thaw(p.data.get("subject")) == subject
                    and p.data.get("binds_digest") == binds_digest({"artifact_digests": [digest]})
                    and _ts(p.data["expires_at"]) > _ts(self.now())}
        ref = mine.get("GRANTED") or mine.get("REQUESTED") or self.request_acceptance(approvals, risk_key, requested_by={
            "id": "asmh-control-plane", "kind": "service"})
        if "GRANTED" not in mine:
            approvals.grant(ref, owner, approvals.record(ref)["binds_digest"])
        return self.accept(risk_key, actor=owner, approval_ref=ref, rationale=reason)

    def needs(self) -> dict[str, Any]:
        """What a person still has to do before the register shows compliance ({}: nothing, or the project has no requirement yet)."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            if self.requirements_of is None or not any(p.data.get("project_id") == self.project_id and p.state == "APPROVED"
                                                       for p in view.projections("requirement")):
                return {}
            g = high_residual_gate_item(view, self.project_id, self.now(), self.requirements_of)
            digest = self.requirements_of(view, self.project_id)
        if g["status"] == "PASS":
            return {}
        rows = {e["risk_key"]: e for e in self.entries()}
        return {"unassessed": g["unassessed"], "requirements": digest, "registered": sorted(rows),
                "to_accept": [{"risk": k, "digest": _assessed(rows[k]), "title": rows[k]["title"], "owner": rows[k]["owner"]["id"]}
                              for k in g["unaccepted"] if k in rows]}

    def acceptance_current(self, entry: Mapping[str, Any]) -> bool:
        with self.engine.store.read() as u:
            return acceptance_current(ReadView(u), entry, self.now())

    def entries(self) -> list[dict[str, Any]]:
        return sorted(self._all(), key=lambda e: e["risk_key"])

    def assess(self, *, scope: str, requirements: str, outcome: str, owner: Mapping[str, Any], review_date: str,
               risks: Iterable[Mapping[str, Any]] = (), actor: Mapping[str, Any]) -> dict[str, Any]:
        """Records that a registered human assessed the project's risks: what was looked at (`scope`, over exactly the requirements with
        the digest `requirements`), who answers for it, the outcome, and the risks found (`risk_key` and the fields of `register`), which
        are registered here. The outcome speaks of the whole register, risks of others included. A later assessment takes its place."""
        _human(actor, "a risk assessment")
        for who in (actor, owner):
            if not isinstance(owner, Mapping) or owner.get("kind") != "human" or not self.directory.is_human(who.get("id")):
                raise PolicyDenied("a risk assessment is made by, and owned by, a registered human")
        at, rows = self.now(), [dict(r) for r in risks]
        if not isinstance(scope, str) or not scope.strip():
            raise ValidationError("a risk assessment says what it looked at")
        if outcome not in ASSESSMENT_OUTCOMES:
            raise ValidationError(f"the outcome of a risk assessment is one of {ASSESSMENT_OUTCOMES}")
        if _ts(review_date) <= _ts(at):
            raise ValidationError("the review date of a risk assessment is in the future")
        for r in rows:
            if set(r) != {"risk_key", *RISK_FIELDS} or not isinstance(r["risk_key"], str) or not r["risk_key"].strip():
                raise ValidationError(f"a risk of the assessment names exactly risk_key, {', '.join(RISK_FIELDS)}")
            self._check(r)
        with self.engine.store.read() as u:
            now = None if self.requirements_of is None else self.requirements_of(ReadView(u), self.project_id)
        if now is None or requirements != now:
            raise ValidationError(f"the assessment is about other requirements than the project's current ones ({now})")
        have = {e["risk_key"]: e for e in self.entries()}
        if len({r["risk_key"] for r in rows}) != len(rows):
            raise ValidationError("each risk of the assessment has a key of its own")
        for r in rows:                                     # all checked before the first is written; written ones are met again after a crash
            old = have.get(r["risk_key"])
            if old is not None and any(old[k] != (sorted(set(r[k])) if k in ("controls", "evidence") else r[k]) for k in RISK_FIELDS):
                raise PolicyDenied(f"risk {r['risk_key']} already registered: update its treatment instead")
        if (outcome == "RISKS_IDENTIFIED") != bool(have or rows):
            raise ValidationError(f"the outcome {outcome} contradicts the register: {sorted({*have, *(r['risk_key'] for r in rows)}) or 'no risk'}")
        for r in rows:
            if r["risk_key"] not in have:
                self.register(risk_key=r["risk_key"], actor=actor, **{k: r[k] for k in RISK_FIELDS})
        data = {"project_id": self.project_id, "scope": scope.strip(), "requirements": requirements, "owner": {"id": owner["id"], "kind": "human"},
                "outcome": outcome, "risks": sorted({*have, *(r["risk_key"] for r in rows)}), "review_date": review_date,
                "by": {"id": actor["id"], "kind": "human"}, "at": at}
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{ASSESSMENT}", _key_id(self.project_id, ASSESSMENT))
        if p is not None and {**thaw(p.data), "at": at} == data:
            return thaw(p.data)                            # the same one again, after a crash
        self.engine.put_record(ASSESSMENT, _key_id(self.project_id, ASSESSMENT), data, project_id=self.project_id, actor=data["by"],
                               idempotency_key=f"{ASSESSMENT}:{0 if p is None else p.version}:{record_digest(data)}",
                               expected_version=0 if p is None else p.version)
        return data

    def gate_item(self) -> dict[str, Any]:
        """Release gate item: FAIL while the risks are not assessed or a HIGH residual risk has no current acceptance."""
        with self.engine.store.read() as u:
            return high_residual_gate_item(ReadView(u), self.project_id, self.now(), self.requirements_of)


def acceptance_current(view: Any, entry: Mapping[str, Any], now: str | datetime) -> bool:
    """The entry's acceptance is current: given by the risk's CURRENT human owner in a RISK_ACCEPTANCE approval that is
    still GRANTED (CR-0041 item 2), bound to exactly the assessed content (any change to treatment, controls, residual,
    owner or review date makes the digest differ) and before the review date. Anything malformed (EMPTY acceptance,
    missing fields) is not current (fail closed)."""
    try:
        a = entry.get("acceptance")
        if not isinstance(a, Mapping) or not a:
            return False
        by, owner = a.get("by"), entry.get("owner")
        at = now if isinstance(now, datetime) else _ts(now)
        return (isinstance(by, Mapping) and isinstance(owner, Mapping) and by.get("kind") == "human"
                and owner.get("kind") == "human" and bool(owner.get("id")) and by.get("id") == owner["id"]
                and a.get("assessed_digest") == _assessed(entry) and at < _ts(entry["review_date"])
                and not acceptance_grant_problem(view, entry, a.get("approval_ref"), at))
    except (AttributeError, KeyError, TypeError, ValidationError):
        return False


HIGH_RESIDUAL_CHECK = "risk_register.high_residual_accepted"


def assessment_problem(view: Any, project_id: str, now: str | datetime, keys: Iterable[str],
                       requirements_of: Callable[[Any, str], str] | None) -> str:
    """Why the project's risks count as not assessed ("" when a current assessment covers them): nobody recorded one, it is past its
    review date, it was made for other requirements, or the register holds a risk it did not see. Unreadable is not assessed."""
    p = view.projection(f"record:{ASSESSMENT}", _key_id(project_id, ASSESSMENT))
    if p is None:
        return "nobody assessed the risks of this project"
    try:
        d, at = thaw(p.data), now if isinstance(now, datetime) else _ts(now)
        if d["project_id"] != project_id or d["outcome"] not in ASSESSMENT_OUTCOMES or d["owner"]["kind"] != "human" or d["by"]["kind"] != "human":
            return "the risk assessment cannot be read"
        if _ts(d["review_date"]) <= at:
            return f"the risk assessment is past its review date {d['review_date']}"
        if requirements_of is None or d["requirements"] != requirements_of(view, project_id):
            return "the requirements changed after the risk assessment"
        if new := sorted(set(keys) - set(d["risks"])):
            return f"risks registered after the risk assessment: {new}"
        return ""
    except (KeyError, TypeError, ValidationError):
        return "the risk assessment cannot be read"


def high_residual_gate_item(view: Any, project_id: str, now: str | datetime,
                            requirements_of: Callable[[Any, str], str] | None = None) -> dict[str, Any]:
    """FAIL while the project's risks have no current assessment (`unassessed` says why; CR-0089) or any HIGH residual risk has no
    current acceptance by its owner (FR-POL-13). An entry whose residual is unreadable counts as HIGH (fail closed)."""
    entries = [e for e in (thaw(p.data) for p in view.projections("record:risk")) if e.get("project_id") == project_id]
    unaccepted = sorted(str(e.get("risk_key")) for e in entries
                        if e.get("residual") not in ("LOW", "MEDIUM") and not acceptance_current(view, e, now))
    why = assessment_problem(view, project_id, now, (str(e.get("risk_key")) for e in entries), requirements_of)
    return {"item": HIGH_RESIDUAL_CHECK, "status": "FAIL" if unaccepted or why else "PASS", "unaccepted": unaccepted,
            "registered": len(entries), "unassessed": why}


def high_residual_check(view: Any, project_id: str, now: str | datetime,
                        requirements_of: Callable[[Any, str], str] | None = None) -> tuple[str, str]:
    """The gate check `risk_register.high_residual_accepted` (owner decision 6, 2026-12-23; gate item SEC-RSK-1 of the
    CR-0041 gate-item overlay) over the committed risk records of the project in one ReadView: (PASS|FAIL, detail).
    Trusts only `record:risk`, `record:risk_assessment` and `approval` projections (written through the transition engine)."""
    g = high_residual_gate_item(view, project_id, now, requirements_of)
    detail = "; ".join([*([g["unassessed"]] if g["unassessed"] else []),
                        *([f"HIGH residual risks without a current acceptance by their owner: {g['unaccepted']}"] if g["unaccepted"] else [])])
    return g["status"], detail or (f"{g['registered']} risks assessed, no HIGH residual risk without a current acceptance by its owner"
                                   if g["registered"] else "the risks were assessed and none was identified")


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
