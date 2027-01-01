"""Approval and waiver service (S1.4.3; FR-POL-05, FR-POL-06, FR-POL-08, FR-GT-04, FR-RQ-08; LLD C04.3; K2 approval
and waiver machines; K5 entities/approval; guard-predicates.yaml).

Approvals and waivers are entities of the core transition engine (machines `approval` and `waiver`, one K5 table);
every state change is a K2 transition (A01-A05, W01-W05) and every guard runs in the committing transaction (INV-16).
This module owns (C04.approvals):

guards     approver_authorised, separation_of_duties, binds_digest_current, items_waivable, deny_authorised_or_rule,
           approval_current(KIND), policy_allow_current, intent_authorization_current, and the approval and waiver
           branches of the shared trigger fact dependency_new_version (MACHINE_SCOPED; see `dispatch_by_machine`)
effects    approval.request(KIND), escalation.create (in-transaction, K2 effect registry)
service    ApprovalService: request, grant (409 on a stale expected_binds_digest), deny, revoke, mark_stale,
           expire_due, find_grant (scope-only grants, FR-POL-08)

Records are K5 approval records plus controller-internal keys (INTERNAL_KEYS) that the K5 view strips: the subject
the record binds, the change's authors and reviewers (separation of duties) and the assumptions a SPEC grant must
acknowledge. A subject's CURRENT binds come from `SubjectBinds` providers registered by the components that own the
subject (requirements, releases, tasks, intents); a subject type without a provider fails closed.

Owner decision 2026-12-11: waivers and legal exceptions are unauthorised until C14, so W01 is refused unless a
`WaiverAuthority` (asmh/policy/waiver_authority.py: a signed owner authorization verified against owner keys of the
signer register, plus available trusted C14 records, both re-checked at every W01) allows it for the project. There is
no boolean switch (owner review A06): `waivers_enabled=True` is refused. Denying and revoking stay open.
Release intents are refused at I01 and STAGING_DEPLOY/RELEASE approvals cannot be requested while
asmh.core.enablement keeps release paths off (risk R31).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Iterable, Mapping

import yaml

from asmh.core.api import (AsmhError, DISABLED, GATE_RESTRICTIONS, closed_items, k2, named_in, one_person, quotas, RUNTIME_PHASE, Command, Conflict, EffectContext, GuardContext, NotFound,
                           PolicyDenied, PreconditionFailed, Projection, ReadView, refusal,
                           TransitionEngine, TransitionResult, Unavailable, ValidationError, new_id, record_digest,
                           thaw)

# Who may decide each kind, in the K4 role vocabulary (org_admin, owner, product_owner, contributor, reviewer,
# release_manager, security_approver, waiver_authority, operator, auditor). The reference kernel's short names map as
# product -> product_owner, qa/expert/architect -> reviewer, security -> security_approver. ASK also admits the
# security approver because policy ASKs (for example a dependency on a high-risk project) are security decisions.
APPROVER_ROLES: dict[str, frozenset[str]] = {
    "SPEC": frozenset({"owner", "product_owner"}), "DISCOVERY": frozenset({"owner"}),
    "TEST_REVIEW": frozenset({"reviewer", "owner"}), "ASK": frozenset({"owner", "security_approver"}),
    "ESCALATION": frozenset({"owner"}), "REVIEW": frozenset({"owner", "reviewer"}),
    "STAGING_DEPLOY": frozenset({"owner", "release_manager"}), "RELEASE": frozenset({"owner", "release_manager"}),
    "POLICY_CHANGE": frozenset({"security_approver"}), "HARNESS_PROMOTION": frozenset({"owner"}),
    "RISK_ACCEPTANCE": frozenset({"owner"})}
# CR-0170, LLD A10: the approval of one clean replay of a paper's results. It is a REVIEW that a person with the directory role `expert`
# decides, and only with their signed decision on that replay; the role decides nothing else, and nobody else decides this.
REPLAY_SUBJECT, REPLAY_ROLE = "scientific_replay", "expert"
WAIVER_AUTHORITIES = frozenset({"waiver_authority", "security_approver"})    # K4 waivers/{id}:grant
# CR-0012 (owner-approved 2026-12-13 10:21 UTC): a scoped evaluation operator decides only these kinds, as these
# roles, only on evaluation projects whose protocol includes the current operator-rule digest. Everything else
# (ASK/security_approver, ESCALATION, waivers, dependency, release, intent approvals) stays human-only.
EVAL_OPERATOR_ID = "asmh-eval-operator"
EVAL_OPERATOR_KIND = "evaluation_operator"
EVAL_OPERATOR_ACTOR = {"id": EVAL_OPERATOR_ID, "kind": "service"}   # K5 principal kinds: never recorded as human
EVAL_OPERATOR_GRANTS: dict[str, frozenset[str]] = {"DISCOVERY": frozenset({"owner"}),
                                                   "SPEC": frozenset({"owner"}), "REVIEW": frozenset({"reviewer"}),
                                                   "TEST_REVIEW": frozenset({"reviewer"})}   # amendment 2 (10:53 UTC)
EVALUATION_KEYS = ("protocol_digest", "trial_id", "arm")
# CR-0021 condition 6 (owner-approved 2026-12-16 16:17 UTC): an ambiguity, conflict or exclusion about a part of the
# original request is resolved only by the owner. Such a decision is an ASK approval for the `owner` role whose subject
# is ("request_resolution", <record:request_resolution id>) (names agreed with workstream C), decided by a human
# holding the `owner` role; agents, services, the requester, the evaluation operator (CR-0012 amendment 4 covers
# assumptions only) and any other role (the security approver included) are refused. Its binds come from C's provider
# request_resolution_binds: artifact_digests [digest of the resolution record, which holds request_digest and
# part_digest], None when the request or the part changed, so a changed request, part or resolution makes it stale.
OWNER_RESOLUTION_SUBJECTS = frozenset({"request_resolution"})
OWNER_RESOLUTION_KIND, OWNER_RESOLUTION_ROLE = "ASK", "owner"
# REVIEW by the operator: only of research plans and design records (CR-0012 item 3), i.e. subject ("artifact", id)
# where id is a record of one of these types in the same project (WS-A design_stage).
EVAL_OPERATOR_REVIEW_RECORDS = ("research_plan", "design_compilation")
# CR-0024: a TEST_REVIEW is AUTOMATED_RULE (the CR-0012 operator, development only) or HUMAN; qualification and
# acceptance use only HUMAN reviews bound to the candidate evidence shown (subject type of D's protected tests)
TEST_REVIEW_SUBJECT = "protected_test"
# the human TEST_REVIEW of a qualification packet (C7/C8) is its own subject (id = the test handle), so development
# TEST_REVIEW binds of "protected_test" never change; its binds provider adds the candidate evidence shown
TEST_REVIEW_QUALIFICATION_SUBJECT = "protected_test_qualification"
TEST_REVIEW_HUMAN, TEST_REVIEW_AUTOMATED = "HUMAN", "AUTOMATED_RULE"
OPERATOR_SCHEMA_FILE = "approval.cr-0012.schema.json"   # byte copy of governance/change-requests/CR-0012.approval-operator.schema.json
BIND_KEYS = ("requirement_versions", "artifact_digests", "evidence_ids", "policy_bundle_digest")
INTERNAL_KEYS = ("subject", "authors", "reviewers", "required_acknowledgements", "origin_event", "decision_binding",
                 "renews", "decision_notes", "asked_for", "reask_reason")
MAX_ASK_ATTEMPTS = 3                 # CR-0081: how many requests of one exact question may stay without an answer in all, whatever was granted between
WAITER_RECORD = "approval_waiter"    # V-TA-02: a run that waited for a request another run had opened (`wait_for`)
MAX_DECISION_NOTES = 2000            # characters of the approver's words kept with a denial (as the signed reviews keep)
# FR-DT-01, owner decision 4 (2026-12-23, CR-0039 item 2): a waiver DENIED by the fixed rule (W02 rule.non_waivable)
# records the rule as the K5 property `denial_rule` (no longer a controller-internal key) instead of a human approver
DENIAL_RULE = "non_waivable"
APPROVAL_SCHEMA = "entities/approval.cr-0039.schema.json"     # the K5 approval schema with that overlay applied
# CP21-01: the verdict each decision transition records, and the K2 transitions that decide a request
DECISION_VERDICT = {"A01": "APPROVE", "W01": "APPROVE", "A02": "DENY", "W02": "DENY"}
INTENT_ACTION = {"MERGE": "git.merge", "DEPLOY_STAGING": "deploy", "DEPLOY_CANARY": "deploy", "DEPLOY_FULL": "deploy",
                 "ROLLBACK": "deploy", "TICKET": "api.call"}
API_LAYER = "x_asmh_permission_enforced"     # the duty that the bundles put on a request to the harness's own API
RELEASE_APPROVAL_KINDS = frozenset({"STAGING_DEPLOY", "RELEASE"})   # decide releases: refused while releases are off
CONTROL_PLANE = {"id": "asmh-control-plane", "kind": "service"}
CLOCK = {"id": "asmh-clock", "kind": "service"}

_SIGNED = re.compile(r"sha256:[0-9a-f]{64}")
Guard = Callable[[GuardContext], "bool | tuple[bool, str]"]
SubjectBinds = Callable[[ReadView, str], "Mapping[str, Any] | None"]


def _ts(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _r(ok: bool, why: str) -> tuple[bool, str]:
    return (True, "") if ok else (False, why)


# ------------------------------------------------------------------------------------------------ binds
def canonical_binds(binds: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical binds form shared with asmh.gates (workstream D): unknown keys refused, lists sorted, so the same
    binding always has the same digest whichever component computes it."""
    unknown = sorted(set(binds) - set(BIND_KEYS))
    if unknown:
        raise ValidationError(f"binds has unknown keys {unknown}")
    out: dict[str, Any] = {}
    if "requirement_versions" in binds:
        refs = [{"id": r["id"], "version": r["version"]} for r in binds["requirement_versions"]]
        out["requirement_versions"] = sorted(refs, key=lambda r: (r["id"], r["version"]))
    for k in ("artifact_digests", "evidence_ids"):
        if k in binds:
            out[k] = sorted(binds[k])
    if "policy_bundle_digest" in binds:
        out["policy_bundle_digest"] = binds["policy_bundle_digest"]
    return out


def binds_digest(binds: Mapping[str, Any]) -> str:
    return record_digest(canonical_binds(binds))


SIGNED_APPROVAL = "signed_approval"


def signed_approvals(view: Any, project_id: str) -> list[dict[str, Any]]:
    """{packet, signed} of every signed decision kept for the project (:meth:`ApprovalService.keep_signed`), the newest first."""
    rows = [thaw(p.data) for p in view.projections(f"record:{SIGNED_APPROVAL}") if p.data.get("project_id") == project_id]
    return sorted(rows, key=lambda d: _parse(str(d["signed"]["body"]["reviewed_at"])), reverse=True)


def merge_binds(*parts: Mapping[str, Any]) -> dict[str, Any]:
    """Union of several canonical binds (e.g. a requirement's own binds plus its threat model digest for SPEC):
    requirement versions, artifact digests and evidence ids are unioned; two different policy bundle digests, or two
    versions of the same requirement, are refused."""
    reqs: dict[str, int] = {}
    out: dict[str, Any] = {}
    for b in parts:
        c = canonical_binds(b)
        for r in c.get("requirement_versions", []):
            if reqs.setdefault(r["id"], r["version"]) != r["version"]:
                raise ValidationError(f"binds name two versions of requirement {r['id']}")
        for k in ("artifact_digests", "evidence_ids"):
            if k in c:
                out[k] = sorted(set(out.get(k, [])) | set(c[k]))
        if "policy_bundle_digest" in c:
            if out.setdefault("policy_bundle_digest", c["policy_bundle_digest"]) != c["policy_bundle_digest"]:
                raise ValidationError("binds name two policy bundle digests")
    if reqs:
        out["requirement_versions"] = [{"id": i, "version": v} for i, v in reqs.items()]
    return canonical_binds(out)


def compose_binds(*providers: Callable[[Any, str], Mapping[str, Any] | None]) -> Callable[[Any, str], Any]:
    """One binds provider from several for the same subject type. If any provider cannot establish its binds (None)
    the whole binding is unknown (None: approvals refuse, fail closed); a provider that raises refuses the request."""
    def provider(view: Any, subject_id: str) -> dict[str, Any] | None:
        parts = [p(view, subject_id) for p in providers]
        if any(x is None for x in parts):
            return None
        return merge_binds(*parts)
    return provider


@lru_cache(maxsize=1)
def gate_items() -> dict[str, dict[str, bool]]:
    """gates.yaml: gate id -> item id -> waivable."""
    text = resources.files("asmh.core").joinpath("contracts", "gates.yaml").read_text("utf-8")
    return {g["id"]: {i["id"]: bool(i.get("waivable", False)) for i in g["items"]} for g in yaml.safe_load(text)["gates"]}


def non_waivable(gate: str, items: Iterable[str], closed: Iterable[str] = ()) -> list[str]:
    """Items that may not be waived: declared `waivable: false`, unknown to the gate (fail closed), or in ``closed``, the items that the
    project's configuration closes (DEC28-06: `gates.non_waivable_items`; asmh.core.plane_config)."""
    known, shut = gate_items().get(gate, {}), set(closed)
    return [i for i in items if i in shut or not known.get(i, False)]


def deciders(kind: Any, subject_type: Any) -> frozenset[str]:
    """The roles that may decide this kind of approval about this type of subject."""
    if subject_type == REPLAY_SUBJECT:
        return frozenset({REPLAY_ROLE}) if kind == "REVIEW" else frozenset()
    return APPROVER_ROLES.get(str(kind), frozenset())


# ------------------------------------------------------------------------------------------------ records
def k5_view(entity_id: str, p: Projection) -> dict[str, Any]:
    data = thaw(p.data)
    rec = {k: v for k, v in data.items() if k not in INTERNAL_KEYS}
    rec.update({"id": entity_id, "version": p.version, "state": p.state})
    return rec


def decision_binding(decision: Mapping[str, Any], approver: Mapping[str, str], tid: str) -> dict[str, Any]:
    """CP21-01: the exact signed decision item a decision transition answers, as the approval records it
    (`decision_binding`, controller-internal): ``decision`` (the digest of the signed decision body), ``item`` (what in
    it this record answers), ``verdict`` (APPROVE for A01/W01, DENY for A02/W02) and ``signer`` (the identity that
    signed it, which must be the approver); further JSON keys (format, generation, packet) are kept as given. The
    caller authenticates the signature; this refuses a binding that names another signer or verdict, or none."""
    if not isinstance(decision, Mapping):
        raise ValidationError("a decision binding is a mapping naming the signed decision item")
    b = thaw(dict(decision))
    for k in ("decision", "item"):
        if not isinstance(b.get(k), str) or not b[k]:
            raise ValidationError(f"a decision binding names the signed decision's {k}")
    if b.get("verdict") != DECISION_VERDICT.get(tid):
        raise ValidationError(f"{tid} records the verdict {DECISION_VERDICT.get(tid)}, the signed item says "
                              f"{b.get('verdict')}")
    if b.get("signer") != approver.get("id"):
        raise PolicyDenied(f"the signed decision item was signed by {b.get('signer')}, not by the approver "
                           f"{approver.get('id')}")
    return b


@lru_cache(maxsize=1)
def _operator_validator():
    """CR-0012 K5 overlay: used ONLY for a decided approval whose approver is the evaluation operator."""
    import json

    from asmh.schemas import k5, validator_for
    schema = json.loads(resources.files("asmh.policy").joinpath("contracts", OPERATOR_SCHEMA_FILE).read_text("utf-8"))
    return validator_for(schema, registry=k5().registry)


def _check_k5(rec: Mapping[str, Any]) -> None:
    ap = rec.get("approver")
    if isinstance(ap, Mapping) and ap.get("id") == EVAL_OPERATOR_ID:
        validator = _operator_validator()
    else:
        from asmh.schemas.overlays import k5_with_overlays
        validator = k5_with_overlays().validator(APPROVAL_SCHEMA)
    errors = sorted(e.message for e in validator.iter_errors(dict(rec)))
    if errors:
        raise ValidationError(f"approval record violates K5: {errors[:3]}")


def operator_overlay(entity_type: str, rec: Mapping[str, Any]) -> list[str] | None:
    """FR-DT-01: the engine's K5 overlay for approval and waiver records (CR-0012, owner-approved): an approval decided
    by the evaluation operator is validated against the CR-0012 overlay schema; any other record is left to the frozen
    K5 schema (None)."""
    ap = rec.get("approver")
    if not (isinstance(ap, Mapping) and ap.get("id") == EVAL_OPERATOR_ID):
        return None
    return sorted(f"/{'/'.join(map(str, e.absolute_path))}: {e.message}"
                  for e in _operator_validator().iter_errors(dict(rec)))


def _subject(data: Mapping[str, Any]) -> tuple[str, str] | None:
    s = data.get("subject")
    return (s["type"], s["id"]) if isinstance(s, Mapping) and "type" in s and "id" in s else None


def find_grant(view: ReadView, project_id: str, action: str, target: str, params_digest: str | None,
               current_binds_digest: str, now: datetime) -> str | None:
    """FR-POL-08: a GRANTED, unexpired approval whose scope is EXACTLY (action, target, params_digest) and whose
    binds digest is the current one. A grant for other parameters or another target covers nothing."""
    for p in view.projections("approval"):
        d, s = p.data, p.data.get("scope") or {}
        if (p.state == "GRANTED" and d.get("project_id") == project_id and s.get("action") == action
                and s.get("target") == target and s.get("params_digest") == params_digest
                and d.get("binds_digest") == current_binds_digest and _parse(d["expires_at"]) > now):
            return p.entity_id
    return None


def superseded_requests(view: ReadView, project_id: str, action: str, target: str, params_digest: str | None,
                        current_binds_digest: str) -> list[str]:
    """REQUESTED records for exactly this scope that bind another digest than `current_binds_digest` (e.g. the
    policy bundle they were asked under is no longer the active one): no grant can ever be accepted for them (A01
    binds_digest_current), so they are stale (FR-GT-05), never "waiting" (cp22 Fpolicy-02)."""
    return [p.entity_id for p in view.projections("approval")
            if p.state == "REQUESTED" and p.data.get("project_id") == project_id
            and (p.data.get("scope") or {}).get("action") == action
            and (p.data.get("scope") or {}).get("target") == target
            and (p.data.get("scope") or {}).get("params_digest") == params_digest
            and p.data.get("binds_digest") != current_binds_digest]


def scope_outcome(view: ReadView, project_id: str, action: str, target: str, params_digest: str | None,
                  current_binds_digest: str | None = None) -> tuple[str, str] | None:
    """The newest record for exactly this scope that is still pending or that refused it: (id, state).
    With `current_binds_digest` (cp22 Fpolicy-02), a REQUESTED or EXPIRED record that binds another digest (asked
    under a superseded policy bundle) is not an outcome for the current binding: it never answers "waiting" or
    "expired" for it, so a routine bundle update does not turn a pending ASK into a permanent DENY. A DENIED record
    stays a refusal whatever it binds (a human said no to exactly these parameters).
    A REVOKED grant is a person's no and refuses like a DENIED one (CR-0081 clause 4).
    V-VC-02: an EXPIRED record is an outcome only until a later request of the same binding was granted. Then the question was
    answered: once that grant ran out there is no outcome, and the question is asked like a first one, unless MAX_ASK_ATTEMPTS
    requests stayed without an answer already."""
    best: tuple[tuple[str, int], str, str] | None = None
    exact = [p for p in view.projections("approval") if p.data.get("project_id") == project_id
             and _exact(p.data.get("scope") or {}) == (action, target, params_digest)]
    for p in exact:
        d, s = p.data, p.data.get("scope") or {}
        if (current_binds_digest is not None and p.state in ("REQUESTED", "EXPIRED")
                and d.get("binds_digest") != current_binds_digest):
            continue
        if (d.get("project_id") == project_id and s.get("action") == action and s.get("target") == target
                and s.get("params_digest") == params_digest and p.state in ("REQUESTED", "DENIED", "REVOKED", "EXPIRED")):
            if p.state == "EXPIRED" and _answered_after(exact, p) and len(_unanswered(exact, p)) < MAX_ASK_ATTEMPTS:
                continue
            key = _asked_at(p)
            if best is None or key > best[0]:
                best = (key, p.entity_id, p.state)
    return (best[1], best[2]) if best else None


def _exact(scope: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    return scope.get("action"), scope.get("target"), scope.get("params_digest")


def _asked_at(p: Any) -> tuple[str, int]:
    return p.data.get("created_at", ""), p.last_seq


def _answered_after(same_scope: Iterable[Any], p: Any) -> bool:
    """Whether a request of the same scope and binding, made after ``p``, was granted (also if the grant is over by now)."""
    return any(q.state in ("GRANTED", "REVOKED") and q.data.get("binds_digest") == p.data.get("binds_digest")
               and _asked_at(q) > _asked_at(p) for q in same_scope)


def _unanswered(same_scope: Iterable[Any], p: Any) -> list[Any]:
    """The requests of the scope and binding of ``p`` that no person answered, the open one included."""
    return [q for q in same_scope if q.data.get("binds_digest") == p.data.get("binds_digest")
            and (q.state in ("REQUESTED", "EXPIRED") or q.state == "STALE" and not q.data.get("approver"))]


def asker(subject: Mapping[str, Any]) -> str:
    """Whose waiting action a request is for: the run, or the principal of a caller without a run."""
    return str(subject.get("run_id") or f"principal:{subject.get('principal') or 'unknown'}")


# ------------------------------------------------------------------------------------------------ directory
@dataclass(frozen=True)
class Directory:
    """Authenticated principals (identity provider, owner-maintained): id -> {kind: human|agent_role|service,
    roles: [...]}. Only humans hold approval roles; an unknown id holds nothing. `platform(id)`: whether the signed register of platform
    administrators names the person now (asmh.evals.platform_grants); with it, a role written among the principals gives nobody that grant."""
    principals: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    platform: Callable[[Any], bool] | None = None

    def is_human(self, pid: Any) -> bool:
        p = self.principals.get(pid) if isinstance(pid, str) else None
        return bool(p) and p.get("kind") == "human"

    def human_roles(self, pid: Any) -> frozenset[str]:
        """What the person may do; while they act in a project, without the role of its owner if another owns it (phase 7, quotas.acting)."""
        return frozenset(self.principals[pid].get("roles", ())) - quotas.withheld(pid) if self.is_human(pid) else frozenset()

    def is_platform_person(self, pid: Any) -> bool:
        """P7-IR06: the explicit grant to run the plane itself (role platform_admin). Nothing else stands for it."""
        if self.platform is not None:
            return self.is_human(pid) and self.platform(pid) is True
        return quotas.PLATFORM_ADMIN in self.human_roles(pid)

    def person_roles(self, pid: Any) -> frozenset[str]:
        """The roles of the person behind ``pid``, under every way their name is written here ("Neha " and "neha" are one person). For keeping
        duties apart: all of them, also the owner's where another owns the project, since here a role refuses and never permits."""
        return frozenset(r for x in self.principals if named_in(x, [pid]) and self.is_human(x) for r in self.principals[x].get("roles", ()))

    def is_eval_operator(self, pid: Any) -> bool:
        """CR-0012: the owner-registered evaluation operator. Never a human and never holding human roles."""
        p = self.principals.get(pid) if isinstance(pid, str) else None
        return pid == EVAL_OPERATOR_ID and bool(p) and p.get("kind") == EVAL_OPERATOR_KIND


# ------------------------------------------------------------------------------------------------ guards
SOD_UNKNOWN = "the record does not name its requester and authors: separation of duties cannot be checked (fail closed)"


def _sod_parties(data: Mapping[str, Any]) -> frozenset[str] | None:
    """Everyone separation of duties excludes: the requester (`created_by.id`) and every listed author. None when the
    record lacks either (review P01 sweep: a missing authority field is never read as "nobody"). An author written with
    the kind of principal ("human:olivia") excludes that principal too: the approver is compared by the bare id, and a
    requester that writes its author another way must not open the guard (review 4 R4B-1)."""
    by, authors = data.get("created_by"), data.get("authors")
    if not isinstance(by, Mapping) or not isinstance(by.get("id"), str) or not by["id"] \
            or not isinstance(authors, (list, tuple)) or not all(isinstance(a, str) for a in authors):
        return None
    return _people({by["id"], *authors})


def _people(ids: Iterable[str]) -> frozenset[str]:
    """The people behind the ids, asked with `one_person(id) in ...`: `human:<id>` (a trace's writing) is <id> (SEC-12), "Olivia " is "olivia"."""
    return frozenset(map(one_person, ids))


@dataclass
class ApprovalGuards:
    directory: Directory
    subject_binds: Mapping[str, SubjectBinds] = field(default_factory=dict)
    clock: Callable[[], datetime] = _now
    waivers_enabled: bool = False          # kept only to refuse True: enablement is evidence, not a flag (A06)
    policy_engine: Any = None
    decision_context: Callable[[GuardContext], "Mapping[str, Any] | None"] | None = None
    merge_binding_current: Guard | None = None
    waiver_authority: Any = None           # asmh.policy.waiver_authority.WaiverAuthority
    revoked_evidence: Callable[[], "set[str]"] | None = None   # signed revocations (EvidenceStore.revoked_ids)
    # CR-0012 port (asmh.evals.api): operator_rule_current(project_data) -> (ok, reason). None: the operator is refused.
    operator_rule_current: Callable[[Mapping[str, Any]], "tuple[bool, str]"] | None = None
    # CR-0012 E01 port (asmh.evals.api rule_digest): the digest of the frozen operator rule in force. None: refused.
    operator_rule_digest: Callable[[], str] | None = None
    # cp22 F-runtime-02 (owner decision 2026-12-18; C06.7, FR-RQ-13) port, C's spec_quality_problem(view,
    # requirement_id, approver) -> reason or None: SPEC approval of a PROPOSED requirement (A01 of its SPEC approval,
    # Q02 through approval_current(SPEC)) needs a current, complete, all-PASS human REQUIREMENT_REVIEW. None: every
    # such SPEC approval is refused (fail closed).
    spec_quality: Callable[[ReadView, str, "str | None"], "str | None"] | None = None
    # intent kind -> claim(ctx of the intent) -> (ok, why): what its owner decides again when the executor claims it (I01). MERGE has its own
    # port above; every other kind without a claim is refused (C13.30: a deploy is decided at the executor, not only at its transition)
    intent_claims: Mapping[str, Guard] = field(default_factory=dict)
    # phase 4 (CR-0112) port: deploy_covered(ctx of the intent) -> (ok, why): a deploy the policy ASKs about is answered by the STAGING_DEPLOY or
    # RELEASE approval bound to this release's current files and evidence, and a rollback by the release machine's own rule. None: refused.
    deploy_covered: Guard | None = None
    enabled_phase: int = RUNTIME_PHASE
    # DEC28-06: the gate items the plane's own configuration closes to waivers, beside those committed for the project
    closed_by_plane: frozenset[str] = frozenset()

    def __post_init__(self):
        if self.waivers_enabled:
            raise PolicyDenied("waivers cannot be enabled by a flag: pass a WaiverAuthority built from a signed owner "
                               "authorization and trusted C14 records (owner review A06)")

    def current_digest(self, view: ReadView, subject: tuple[str, str] | None) -> str | None:
        if subject is None:
            return None
        provider = self.subject_binds.get(subject[0])
        if provider is None:
            return None
        binds = provider(view, subject[1])
        return None if binds is None else binds_digest(binds)

    def stale_candidates(self, view: ReadView, project_id: str) -> list[tuple[str, str]]:
        """(machine, id) of the project's live approvals (GRANTED, REQUESTED) and waivers (REQUESTED, ACTIVE) whose
        subject's current binds digest is not the recorded one (or can no longer be bound): the records A04 / W05's
        guard `dependency_new_version` would move to STALE (FR-GT-05; cp22 Fpolicy-02). Subjects with no provider here
        are left alone (the guard's "unknown subject")."""
        out: list[tuple[str, str]] = []
        for machine, live in (("approval", ("GRANTED", "REQUESTED")), ("waiver", ("REQUESTED", "ACTIVE"))):
            for p in view.projections(machine):
                d = p.data
                subject = _subject(d)
                if p.state not in live or d.get("project_id") != project_id or subject is None \
                        or subject[0] not in self.subject_binds:
                    continue
                try:
                    current = self.current_digest(view, subject)
                except Exception:  # noqa: BLE001 - a failing provider: the guard and the use-time checks decide
                    continue
                if current != d.get("binds_digest"):
                    out.append((machine, p.entity_id))
        return out

    # -------------------------------------------------------------------------- CR-0012 evaluation operator
    def operator_allowed(self, ctx: GuardContext) -> tuple[bool, str]:
        """Every condition of CR-0012 item 6 for the evaluation operator deciding this approval record."""
        data = thaw(ctx.entity.data)
        ap = (ctx.command.guard_inputs or {}).get("approver")
        if not self.directory.is_eval_operator(ap):
            return False, "not the registered evaluation operator"
        if dict(ctx.command.actor or {}) != EVAL_OPERATOR_ACTOR:
            return False, "the evaluation operator is not the authenticated actor"
        if ctx.machine != "approval":
            return False, "the evaluation operator never decides waivers"
        kind, need = data.get("kind"), data.get("required_role")
        if need not in EVAL_OPERATOR_GRANTS.get(kind, ()):
            return False, f"the evaluation operator cannot decide {kind} as {need} (CR-0012 item 3)"
        pid = data.get("project_id") or ctx.command.project_id
        proj = ctx.view.projection("project", pid) if isinstance(pid, str) else None
        pdata = thaw(proj.data) if proj is not None else {}
        ev = pdata.get("evaluation")
        if not isinstance(ev, Mapping) or not all(isinstance(ev.get(k), str) and ev.get(k) for k in EVALUATION_KEYS):
            return False, "not an evaluation project (no evaluation {protocol_digest, trial_id, arm} at creation)"
        # C1: the engine (asmh.core evaluation_refusal) lets `evaluation` exist only when the trial runner created the
        # project with it and never lets it change, so its presence is proof of a trial-runner-created project.
        if kind == "REVIEW":
            subj = _subject(data)
            if subj is None or subj[0] != "artifact" or not any(
                    (r := ctx.view.projection(f"record:{t}", subj[1])) is not None
                    and thaw(r.data).get("project_id") == pid for t in EVAL_OPERATOR_REVIEW_RECORDS):
                return False, "the evaluation operator reviews only research plans and design records of this project"
        if self.operator_rule_current is None:
            return False, "no operator-rule check composed (fail closed)"
        try:
            ok, why = self.operator_rule_current(pdata)
        except AsmhError as e:
            return False, f"operator rule check failed: {e}"
        if ok is not True:
            return False, why or "the protocol does not include the current operator-rule digest"
        if ctx.transition.id == "A01":                    # a grant needs the operator's bound GRANT; a denial does not
            bound, why = self._operator_decision_bound(ctx, data, pid, ev)
            if not bound:
                return False, why
        sod = _sod_parties(data)
        if sod is None:
            return False, SOD_UNKNOWN
        if one_person(ap) in sod:
            return False, "approver is the requester or an author of a bound change"
        return True, ""

    def _operator_decision_bound(self, ctx: GuardContext, data: Mapping[str, Any], pid: str,
                                 ev: Mapping[str, Any]) -> tuple[bool, str]:
        """CR-0012 E01: the grant is bound to the operator's frozen-rule GRANT for exactly this approval's content,
        a `record:operator_decision` keyed by the approval id that the operator wrote before granting."""
        refused = "no frozen-rule GRANT bound to this approval's content (CR-0012 E01)"
        if self.operator_rule_digest is None:
            return False, refused + ": no operator rule digest composed (fail closed)"
        try:
            rule = self.operator_rule_digest()
        except AsmhError as e:
            return False, f"{refused}: rule digest unavailable: {e}"
        rec = ctx.view.projection("record:operator_decision", ctx.entity.entity_id)
        d = thaw(rec.data) if rec is not None else None
        if not isinstance(d, Mapping):
            return False, refused + ": no operator decision record"
        checks = d.get("checks")
        expected = {"approval_id": ctx.entity.entity_id, "project_id": pid, "kind": data.get("kind"),
                    "required_role": data.get("required_role"), "binds_digest": data.get("binds_digest"),
                    "rule_digest": rule, "protocol_digest": ev.get("protocol_digest"), "outcome": "GRANT",
                    "decided_by": EVAL_OPERATOR_ID}
        for k, want in expected.items():
            if not isinstance(want, str) or not want or d.get(k) != want:
                return False, f"{refused}: {k} differs or is missing"
        if not isinstance(checks, Mapping) or not checks or any(v != "" for v in checks.values()):
            return False, f"{refused}: the rule checks are missing or not all passed"
        return True, ""

    def spec_quality_refusal(self, view: ReadView, requirement_id: str, approver: Any = None) -> str | None:
        """cp22 F-runtime-02: why the independent requirement-quality review blocks SPEC approval of this PROPOSED
        requirement (None: it does not). Requirements in any other state are not re-gated (an APPROVED version keeps
        its approval; a DRAFT one is refused by the SPEC approval's own guards)."""
        p = view.projection("requirement", requirement_id)
        if p is None or p.state != "PROPOSED":
            return None
        if self.spec_quality is None:
            return "no requirement-quality review check composed (fail closed; C06.7)"
        try:
            return self.spec_quality(view, requirement_id, approver if isinstance(approver, str) else None)
        except AsmhError as e:
            return f"requirement-quality review check failed: {e}"

    # -------------------------------------------------------------------------- decisions on a record
    def owner_resolution_refusal(self, ctx: GuardContext) -> str | None:
        """CR-0021: why this decider may not decide a request-part resolution (None: the record is no such
        resolution, or the decider is a human owner deciding it)."""
        data = thaw(ctx.entity.data)
        subj = _subject(data)
        if subj is None or subj[0] not in OWNER_RESOLUTION_SUBJECTS:
            return None
        ap = (ctx.command.guard_inputs or {}).get("approver")
        if ap == EVAL_OPERATOR_ID or self.directory.is_eval_operator(ap):
            return "the evaluation operator never resolves a request part (CR-0021; CR-0012 amendment 4 covers assumptions only)"
        if ctx.machine != "approval" or data.get("kind") != OWNER_RESOLUTION_KIND \
                or data.get("required_role") != OWNER_RESOLUTION_ROLE:
            return "a request-part resolution is an ASK approval for the owner (CR-0021)"
        if OWNER_RESOLUTION_ROLE not in self._roles_there(ctx, ap):
            return "only the owner resolves an ambiguity, conflict or exclusion of a request part (CR-0021)"
        return None

    def _roles_there(self, ctx: GuardContext, who: Any) -> frozenset[str]:
        """P7-IR07: what the person may do in the project the decision is about, by the transaction's own view."""
        return quotas.roles_there(ctx.view, ctx.entity.data.get("project_id") or ctx.command.project_id, who, self.directory.human_roles(who))

    def approver_authorised(self, ctx: GuardContext):
        data = thaw(ctx.entity.data)
        ap = (ctx.command.guard_inputs or {}).get("approver")
        refused = self.owner_resolution_refusal(ctx)
        if refused:
            return False, refused
        if ap == EVAL_OPERATOR_ID:
            return self.operator_allowed(ctx)
        roles = self._roles_there(ctx, ap)
        if ctx.machine == "waiver":
            if ctx.transition.id == "W01":
                if self.waiver_authority is None:
                    return False, "waivers are unauthorised until C14 (owner decision 2026-12-11)"
                ok, why = self.waiver_authority.allows(data.get("project_id") or ctx.command.project_id)
                if not ok:
                    return False, why
            need = data.get("required_role")
            return _r(need in WAIVER_AUTHORITIES and need in roles,
                      f"approver roles {sorted(roles)} cannot decide a waiver needing {need}")
        kind, need, about = data.get("kind"), data.get("required_role"), (_subject(data) or ("",))[0]
        if about == REPLAY_SUBJECT and ctx.transition.id in DECISION_VERDICT and not _SIGNED.fullmatch(
                str((thaw(ctx.command.data_patch or {}).get("decision_binding") or {}).get("decision"))):
            return False, "a replay is approved by the expert's own signed decision on it alone (CR-0170)"
        return _r(need in deciders(kind, about) and need in roles,
                  f"approver roles {sorted(roles)} cannot decide {kind} (needs {need})")

    def separation_of_duties(self, ctx: GuardContext):
        data = thaw(ctx.entity.data)
        ap = (ctx.command.guard_inputs or {}).get("approver")
        actor = ctx.command.actor or {}
        refused = self.owner_resolution_refusal(ctx)
        if refused:
            return False, refused
        if ap == EVAL_OPERATOR_ID:
            return self.operator_allowed(ctx)
        if not self.directory.is_human(ap) or actor.get("id") != ap or actor.get("kind") != "human":
            return False, "approver is an agent, a service, unknown, or not the authenticated actor"
        sod = _sod_parties(data)
        if sod is None:
            return False, SOD_UNKNOWN
        if one_person(ap) in sod:
            return False, "approver is the requester or an author of a bound change"
        if data.get("kind") == "RELEASE" and (not isinstance(data.get("reviewers"), list) or one_person(ap) in _people(data["reviewers"])):
            return False, "the release approver reviewed the change"
        return True, ""

    def binds_digest_current(self, ctx: GuardContext):
        data = thaw(ctx.entity.data)
        want = (ctx.command.guard_inputs or {}).get("expected_binds_digest")
        try:
            stored_ok = data.get("binds_digest") == binds_digest(data.get("binds", {}))
        except (ValidationError, KeyError, TypeError):
            return False, "binds are malformed"
        subject = _subject(data)
        current = self.current_digest(ctx.view, subject)
        if current is None:
            return False, "subject unknown or has no binds provider (fail closed)"
        if data.get("kind") == "SPEC" and subject is not None and subject[0] == "requirement":
            why = self.spec_quality_refusal(ctx.view, subject[1], (ctx.command.guard_inputs or {}).get("approver"))
            if why:
                return False, why
        return _r(stored_ok and want == data["binds_digest"] == current, "approval binds a superseded digest")

    def closed(self, view: Any, project_id: str | None) -> frozenset[str]:
        return self.closed_by_plane | closed_items(view, project_id)

    def items_waivable(self, ctx: GuardContext):
        w = thaw(ctx.entity.data).get("waiver") or {}
        bad = non_waivable(w.get("gate", ""), w.get("items", []), self.closed(ctx.view, ctx.entity.data.get("project_id")))
        return _r(bool(w.get("items")) and not bad, f"non-waivable items {bad}")

    def deny_authorised_or_rule(self, ctx: GuardContext):
        # owner decision 4 (CR-0039 item 2): the human branch records the person and never a rule; the rule branch
        # records the rule and never a person (a rule denial naming a human approver would forge an attribution)
        patch = thaw(ctx.command.data_patch or {})
        if (ctx.command.guard_inputs or {}).get("session"):
            if "denial_rule" in patch:
                return False, "a human deny records its approver, never a denial rule (W02 human branch)"
            return self.approver_authorised(ctx)
        if "approver" in patch:
            return False, "a rule denial records its rule, never a person as approver (W02 rule branch)"
        if patch.get("denial_rule", DENIAL_RULE) != DENIAL_RULE:
            return False, f"a W02 rule denial records the rule {DENIAL_RULE}, not {patch.get('denial_rule')!r}"
        ok, _ = self.items_waivable(ctx)
        return _r(not ok, "no authorised human deny and every item is waivable")

    def dependency_new_version(self, ctx: GuardContext):
        """A04/W05: something the record binds changed (the subject's current binds digest differs). FR-GT-05: a
        subject whose binds provider can no longer bind it (e.g. a requirement version SUPERSEDED or WITHDRAWN, or its
        review no longer matches) is a change too: the approval goes STALE. Only a subject type with no provider here
        is unknown (not this guard's to decide)."""
        data = thaw(ctx.entity.data)
        subject = _subject(data)
        if subject is None or subject[0] not in self.subject_binds:
            return False, "unknown subject"
        current = self.current_digest(ctx.view, subject)
        if current is None:
            return True, "the subject can no longer be bound (superseded, withdrawn or no longer reviewable)"
        return _r(current != data.get("binds_digest"), "binding still current")

    # -------------------------------------------------------------------------- uses of a grant
    def approval_current(self, ctx: GuardContext):
        """approval_current(KIND): a GRANTED, unexpired KIND approval whose subject is the transitioning entity and
        whose binds digest equals the entity's CURRENT binds digest (stale bindings do not count)."""
        kind = ctx.arg
        subject = (ctx.machine, ctx.entity.entity_id)
        current = self.current_digest(ctx.view, subject)
        if kind not in APPROVER_ROLES or current is None:
            return False, f"no current {kind} approval (unknown kind or subject has no binds provider)"
        if kind == "SPEC" and ctx.machine == "requirement":
            why = self.spec_quality_refusal(ctx.view, ctx.entity.entity_id)
            if why:
                return False, why
        found, revoked_hit = self._current_grant(ctx.view, kind, subject, current)
        if found is not None:
            return True, ""
        if revoked_hit:
            return False, f"the {kind} approval binds revoked or unverifiable evidence {sorted(set(revoked_hit))}"
        return False, f"no GRANTED {kind} approval bound to the current digest"

    def _current_grant(self, view: ReadView, kind: str, subject: tuple[str, str], current: str):
        """(the GRANTED, unexpired `kind` approval of `subject` bound to `current` and to no revoked evidence, or
        None; the revoked evidence ids that disqualified others)."""
        now = self.clock()
        revoked_hit: list[str] = []
        for p in view.projections("approval"):
            d = p.data
            if (p.state == "GRANTED" and d.get("kind") == kind and _subject(d) == subject
                    and d.get("binds_digest") == current and _parse(d["expires_at"]) > now):
                bad = self.revoked_bound_evidence(d)
                if bad:
                    revoked_hit.extend(bad)
                    continue
                return p, revoked_hit
        return None, revoked_hit

    def grant_of(self, view: ReadView, kind: str, subject: tuple[str, str]) -> Projection | None:
        """The approval that approval_current(KIND) accepts for `subject` now, for the record of what it permitted; None: there is none."""
        current = self.current_digest(view, subject)
        return None if current is None else self._current_grant(view, kind, subject, current)[0]

    def spec_approver(self, view: ReadView, cmd: Any, cur: Projection, data: Mapping[str, Any]) -> dict | None:
        """FR-DT-01 (K5 requirement: an APPROVED requirement records its approver): the engine's state recorder of
        Q02. The approver of the SPEC approval that approval_current(SPEC) accepts for this transition (GRANTED,
        unexpired, bound to the requirement's CURRENT binds, no revoked evidence). None: nothing is recorded, and the
        K5 check refuses the APPROVED requirement (fail closed)."""
        subject = ("requirement", cur.entity_id)
        current = self.current_digest(view, subject)
        if current is None:
            return None
        found, _ = self._current_grant(view, "SPEC", subject, current)
        ap = None if found is None else found.data.get("approver")
        return {"approver": thaw(ap)} if isinstance(ap, Mapping) else None

    def owner_resolution_current(self, view: ReadView, project_id: str, resolution_id: str) -> tuple[bool, str]:
        """CR-0021 reader for the coverage check: a GRANTED, unexpired owner ASK approval of
        ("request_resolution", resolution_id) in this project, decided by a human owner, whose binds digest equals
        the resolution's CURRENT binds (C's provider: the resolution record digest, None when stale). Else: unresolved."""
        subject = ("request_resolution", resolution_id)
        current = self.current_digest(view, subject)
        if current is None:
            return False, "the request part is unknown or has no binds provider (fail closed)"
        now = self.clock()
        for p in view.projections("approval"):
            d = p.data
            if (p.state == "GRANTED" and d.get("project_id") == project_id and _subject(d) == subject
                    and d.get("kind") == OWNER_RESOLUTION_KIND and d.get("required_role") == OWNER_RESOLUTION_ROLE
                    and d.get("binds_digest") == current and _parse(d["expires_at"]) > now
                    and OWNER_RESOLUTION_ROLE in self.directory.human_roles((d.get("approver") or {}).get("id"))):
                return True, ""
        return False, "no owner resolution bound to the current request, part and resolution digests"

    # ---------------------------------------------------------------- CR-0024 test review strength (qualification)
    def test_review_semantic(self, data: Mapping[str, Any]) -> str | None:
        """How a decided TEST_REVIEW reviewed the test's meaning (CR-0024 C1): AUTOMATED_RULE when the CR-0012
        evaluation operator decided it (or the record says so), HUMAN when a registered human holding a TEST_REVIEW
        role decided it, None otherwise (unknown decider: neither label is claimed)."""
        ap = (data.get("approver") or {}).get("id")
        if (ap == EVAL_OPERATOR_ID or self.directory.is_eval_operator(ap)
                or data.get("semantic_review") == TEST_REVIEW_AUTOMATED):
            return TEST_REVIEW_AUTOMATED
        if self.directory.human_roles(ap) & APPROVER_ROLES["TEST_REVIEW"]:
            return TEST_REVIEW_HUMAN
        return None

    def qualifying_test_review(self, view: ReadView, project_id: str, handle: str, *,
                               evidence_ids: Iterable[str]) -> tuple[bool, str]:
        """CR-0024 C2/C8 reader for qualification and acceptance: the protected test `handle` counts only with a
        GRANTED, unexpired TEST_REVIEW of ("protected_test_qualification", handle) in this project decided by a HUMAN
        reviewer (never the CR-0012 operator, whose
        AUTOMATED_RULE reviews are development-only), whose binds digest equals the test's CURRENT binds (body digest,
        requirement version and, for a qualification packet, the candidate evidence the reviewer was shown), whose
        bound `evidence_ids` include every candidate evidence id the qualification uses, none of them revoked.
        Anything else, or nothing to compare (no evidence named, no binds provider), refuses (fail closed)."""
        need = sorted(set(evidence_ids or ()))
        if not need:
            return False, "no candidate evidence named for the qualification (fail closed)"
        subject = (TEST_REVIEW_QUALIFICATION_SUBJECT, handle)
        current = self.current_digest(view, subject)
        if current is None:
            return False, "the protected test is unknown or has no binds provider (fail closed)"
        now = self.clock()
        why: list[str] = []
        for p in view.projections("approval"):
            d = thaw(p.data)
            if not (p.state == "GRANTED" and d.get("project_id") == project_id and _subject(d) == subject
                    and d.get("kind") == "TEST_REVIEW"):
                continue
            aid = p.entity_id
            if _parse(d["expires_at"]) <= now:
                why.append(f"{aid}: expired")
            elif (sem := self.test_review_semantic(d)) != TEST_REVIEW_HUMAN:
                why.append(f"{aid}: {sem or 'unknown'} test review (development only, never qualifying)")
            elif d.get("binds_digest") != current or binds_digest(d.get("binds") or {}) != d.get("binds_digest"):
                why.append(f"{aid}: binds a superseded test, requirement or evidence set")
            elif missing := sorted(set(need) - set((d.get("binds") or {}).get("evidence_ids") or ())):
                why.append(f"{aid}: was not shown candidate evidence {missing}")
            elif revoked := self.revoked_bound_evidence(d):
                why.append(f"{aid}: binds revoked or unverifiable evidence {revoked}")
            else:
                return True, ""
        return False, "no qualifying human TEST_REVIEW" + (": " + "; ".join(why) if why else "")

    def revoked_bound_evidence(self, data: Mapping[str, Any]) -> list[str]:
        """Evidence ids an approval binds that a signed revocation names (owner review A11: a revocation stops every
        approval that relied on the evidence, at use time, without waiting for a recomputation). An approval binding
        evidence with no revocation source wired is not usable (fail closed)."""
        ids = list((data.get("binds") or {}).get("evidence_ids") or [])
        if not ids:
            return []
        if self.revoked_evidence is None:
            return ids
        revoked = self.revoked_evidence()
        return [i for i in ids if i in revoked]

    def policy_allow_current(self, ctx: GuardContext):
        """I01: the intent's action re-decided now (same pipeline, current bundle). ASK counts only with a covering
        grant for exactly this action."""
        if self.policy_engine is None or self.decision_context is None:
            return False, "no policy engine wired (fail closed)"
        intent = thaw(ctx.entity.data)
        atype = INTENT_ACTION.get(intent.get("kind"))
        if atype is None:
            return False, f"no K6 action type for intent kind {intent.get('kind')}"
        base = self.decision_context(ctx)
        if not base:
            return False, "no decision context for the intent"
        action = {"type": atype, "target": intent["target"], "params": intent["params"],
                  "params_digest": intent["params_digest"]}
        d = self.policy_engine.recheck({**thaw(base), "action": action})
        if d["decision"] == "ALLOW" and API_LAYER in d["obligations"]:      # CR-0120: no API layer stands before an intent
            return False, f"policy ALLOW {d['reasons']} on {atype} {intent['target']} is for a request to the harness's own API, not for an intent"
        if d["decision"] == "ALLOW":
            return True, ""
        if d["decision"] == "ASK" and find_grant(ctx.view, ctx.command.project_id, atype, intent["target"],
                                                  intent["params_digest"],
                                                  binds_digest({"policy_bundle_digest": d["bundle"]["digest"]}),
                                                  self.clock()):
            return True, ""
        if d["decision"] == "ASK" and atype == "deploy" and self.deploy_covered is not None:
            got = self.deploy_covered(ctx)
            ok, why = (got, "") if isinstance(got, bool) else (got[0] is True, str(got[1]))
            return (True, "") if ok else (False, f"policy ASK {d['reasons']} on {atype} {intent['target']}: {why}")
        return False, f"policy {d['decision']} {d['reasons']} on {atype} {intent['target']}"

    def intent_authorization_current(self, ctx: GuardContext):
        data = thaw(ctx.entity.data)
        kind = data.get("kind")
        off = refusal("side_effect_intent", ctx.entity.state, data, ctx.entity.state, self.enabled_phase)   # one list: asmh.core
        if off:
            return False, off
        if kind == "MERGE":
            if self.merge_binding_current is None:
                return False, "MERGE intent without a controller merge-binding check (fail closed)"
            return self.merge_binding_current(ctx)
        claim = self.intent_claims.get(kind)
        return claim(ctx) if claim is not None else (False, f"{kind}: nobody decides this kind of intent here (fail closed)")

    def guards(self) -> dict[str, Guard]:
        """Single-owner guards for the transition engine's registry (dependency_new_version is in MACHINE_SCOPED)."""
        return {"approver_authorised": self.approver_authorised, "separation_of_duties": self.separation_of_duties,
                "binds_digest_current": self.binds_digest_current, "items_waivable": self.items_waivable,
                "deny_authorised_or_rule": self.deny_authorised_or_rule, "approval_current": self.approval_current,
                "policy_allow_current": self.policy_allow_current,
                "intent_authorization_current": self.intent_authorization_current}

    def machine_scoped(self) -> dict[str, dict[str, Guard]]:
        """Shared predicates with one implementation per machine (owners differ): name -> machine -> guard."""
        return {"dependency_new_version": {"approval": self.dependency_new_version,
                                           "waiver": self.dependency_new_version}}


def dispatch_by_machine(name: str, parts: Mapping[str, Guard]) -> Guard:
    """Compose a shared predicate from its per-machine owners; a machine without an owner fails closed."""
    def guard(ctx: GuardContext):
        fn = parts.get(ctx.machine)
        if fn is None:
            return False, f"{name} has no implementation for machine {ctx.machine} (fail closed)"
        return fn(ctx)
    return guard


# CR-0079, from phase 2: the question about a dependency is answered with a registered key, by nobody who is also the owner
SIGNED_ONLY = {("ASK", "security_approver"): frozenset({"owner"})}


# ------------------------------------------------------------------------------------------------ effects
PAYLOAD_KEYS = {"kind", "subject", "must_acknowledge", "required_role", "authors", "reviewers"}


def request_payload(ctx: EffectContext, kind: str) -> dict[str, Any]:
    """The optional `approval` object of the transition's command payload: what the subject's owner knows about the
    request (FR-RQ-08 `must_acknowledge`: UNVALIDATED assumptions on MANDATORY requirements; the change's authors and
    reviewers; a narrower `required_role` among the kind's roles). A payload that names another kind or subject, an
    unknown key or a role that cannot decide the kind refuses the whole transition."""
    req = thaw((ctx.command.payload or {}).get("approval") or {})
    if not isinstance(req, dict) or set(req) - PAYLOAD_KEYS:
        raise ValidationError(f"{ctx.effect}: payload.approval must be an object with keys {sorted(PAYLOAD_KEYS)}")
    if req.get("kind", kind) != kind:
        raise ValidationError(f"{ctx.effect}: payload names kind {req.get('kind')!r}, the effect creates {kind}")
    want = {"type": ctx.machine, "id": ctx.entity_id}
    if "subject" in req and req["subject"] != want:
        raise ValidationError(f"{ctx.effect}: payload names subject {req['subject']!r}, the effect binds {want}")
    for k in ("must_acknowledge", "authors", "reviewers"):
        if not isinstance(req.get(k, []), list) or not all(isinstance(x, str) and x for x in req.get(k, [])):
            raise ValidationError(f"{ctx.effect}: payload.approval.{k} must be a list of non-empty strings")
    if "required_role" in req and req["required_role"] not in APPROVER_ROLES[kind]:
        raise ValidationError(f"{ctx.effect}: {req['required_role']!r} cannot decide {kind}")
    return req


def make_effects(subject_binds: Mapping[str, SubjectBinds], *, clock: Callable[[], datetime] = _now,
                 expiry_s: Mapping[str, int] | None = None) -> dict[str, Callable[[EffectContext], None]]:
    """In-transaction effects (owner C04.approvals). `approval.request(KIND)` creates a REQUESTED KIND approval whose
    subject is the transitioning entity, bound to the entity's current binds; `escalation.create` creates an
    ESCALATION approval for the owner. Without a binds provider for the subject type the transaction is refused."""
    exp = {"ASK": 86400, "ESCALATION": 7 * 86400, **(expiry_s or {})}

    def create(ctx: EffectContext, kind: str) -> None:
        provider = subject_binds.get(ctx.machine)
        binds = provider(ctx.view, ctx.entity_id) if provider else None
        if binds is None:
            raise Unavailable(f"{ctx.effect}: no binds provider for subject {ctx.machine} {ctx.entity_id}")
        rid, now = new_id("apr"), clock()
        roles = APPROVER_ROLES[kind]
        req = request_payload(ctx, kind)
        data = {"record_type": "APPROVAL", "kind": kind, "data_class": "EVIDENCE_AUDIT",
                "scope": {"action": f"approve.{kind}", "target": f"{ctx.machine}/{ctx.entity_id}"},
                "binds": canonical_binds(binds), "binds_digest": binds_digest(binds),
                "required_role": req.get("required_role") or ("owner" if "owner" in roles else sorted(roles)[0]),
                "created_at": _ts(now), "created_by": dict(ctx.command.actor),
                "expires_at": _ts(now + timedelta(seconds=exp.get(kind, 7 * 86400))),
                "project_id": ctx.command.project_id, "subject": {"type": ctx.machine, "id": ctx.entity_id},
                "authors": sorted(set(req.get("authors", []))), "reviewers": sorted(set(req.get("reviewers", []))),
                "required_acknowledgements": sorted(set(req.get("must_acknowledge", []))),
                "origin_event": ctx.event_id}
        _check_k5({**{k: v for k, v in data.items() if k not in INTERNAL_KEYS}, "id": rid, "version": 1,
                   "state": "REQUESTED"})
        ctx.put_entity("approval", rid, "REQUESTED", data, 0)
        ctx.patch(**{f"pending_{kind.lower()}_approval": rid})

    def approval_request(ctx: EffectContext) -> None:
        if ctx.arg not in APPROVER_ROLES:
            raise ValidationError(f"approval.request needs a known approval kind, got {ctx.arg!r}")
        create(ctx, ctx.arg)

    def escalation_create(ctx: EffectContext) -> None:
        create(ctx, "ESCALATION")

    return {"approval.request": approval_request, "escalation.create": escalation_create}


def escalation_in_transaction(ctx: EffectContext, approval_id: str, *, subject: tuple[str, str],
                              binds: Mapping[str, Any], target: str, requested_by: Mapping[str, str], now: datetime,
                              expires_in_s: int = 7 * 86400) -> str:
    """Checkpoint 23 B7: an owner ESCALATION approval created INSIDE the caller's transaction (``ctx`` of a K2 effect or
    of a controller record's ``then``), so the escalation commits with the record that decided it, or not at all (a
    crash or a concurrent writer can never leave the decision without its owner ask, nor ask twice). Same record shape
    and K5 check as ``escalation.create``; the subject's binds are the caller's (bound to what is escalated)."""
    if not binds:
        raise Unavailable(f"escalation for {subject[0]} {subject[1]}: no binds (fail closed)")
    roles = APPROVER_ROLES["ESCALATION"]
    data = {"record_type": "APPROVAL", "kind": "ESCALATION", "data_class": "EVIDENCE_AUDIT",
            "scope": {"action": "approve.ESCALATION", "target": str(target)},
            "binds": canonical_binds(binds), "binds_digest": binds_digest(binds),
            "required_role": "owner" if "owner" in roles else sorted(roles)[0],
            "created_at": _ts(now), "created_by": dict(requested_by),
            "expires_at": _ts(now + timedelta(seconds=int(expires_in_s))),
            "project_id": ctx.command.project_id, "subject": {"type": subject[0], "id": subject[1]},
            "authors": [], "reviewers": [], "required_acknowledgements": [], "origin_event": ctx.event_id}
    _check_k5({**{k: v for k, v in data.items() if k not in INTERNAL_KEYS}, "id": approval_id, "version": 1,
               "state": "REQUESTED"})
    ctx.put_entity("approval", approval_id, "REQUESTED", data, 0)
    return approval_id


# ------------------------------------------------------------------------------------------------ service
class ApprovalService:
    """Requests and decisions. Every decision is a K2 transition whose guards (above) decide; the service adds the
    checks that need the request itself (409 on a stale expected_binds_digest, SPEC acknowledgements, expiry)."""

    def __init__(self, engine: TransitionEngine, *, clock: Callable[[], datetime] = _now, closed_by_plane: Iterable[str] = (),
                 signed_only: Mapping[tuple[str, str], frozenset[str]] | None = None,
                 roles_of: Callable[[Any], Iterable[str]] = lambda _identity: ()):
        """``signed_only``: (kind, required role) -> the directory roles a person may not hold beside it. Such an approval is decided by a signed
        decision item alone (CR-0079), never by a session of the API or the command line."""
        self.engine, self.clock, self.closed_by_plane = engine, clock, frozenset(closed_by_plane)
        self.signed_only, self.roles_of = dict(signed_only or {}), roles_of

    def close_gate_items(self, project_id: str, items: Iterable[str] | None = None) -> frozenset[str]:
        """DEC28-06 (FR-GT-03, CR-0003 tighten-only): commit that nobody waives these items of the project (none given: those of the
        plane's configuration). Items are only added. Every open request that names a closed item is denied by the rule; an ACTIVE waiver
        of one stops counting at the next gate evaluation. Safe to repeat. Returns all closed items."""
        want = self.closed_by_plane if items is None else frozenset(items)
        etype = f"record:{GATE_RESTRICTIONS}"
        while True:
            with self.engine.store.read() as u:
                have, p = closed_items(u, project_id), u.projections.get(etype, project_id)
            if want <= have:
                break
            version = p.version if p is not None else 0
            try:
                self.engine.put_record(GATE_RESTRICTIONS, project_id, {"project_id": project_id, "non_waivable_items": sorted(have | want)},
                                       project_id=project_id, actor=CONTROL_PLANE, expected_version=version,
                                       idempotency_key=record_digest([sorted(have | want), version]))
            except Conflict:                         # another process added items meanwhile: read again
                continue
        have |= self.closed_by_plane
        with self.engine.store.read() as u:
            hit = [p.entity_id for p in u.projections.list("waiver") if p.state == "REQUESTED" and p.data.get("project_id") == project_id
                   and set((p.data.get("waiver") or {}).get("items") or ()) & have]
        for rid in hit if have else ():
            self._deny_by_rule(rid)
        return have

    def _deny_by_rule(self, rid: str) -> None:
        """W02's rule branch: no human decides it; the denial records when and by which rule, the K5 `denial_rule` in place of an approver
        (FR-DT-01, owner decision 4, CR-0039 item 2)."""
        self._transition("waiver", rid, "W02", CONTROL_PLANE, {}, {"rule": DENIAL_RULE},
                         data_patch={"decided_at": _ts(self.clock()), "denial_rule": DENIAL_RULE})

    def _get(self, machine: str, rid: str) -> Projection:
        with self.engine.store.read() as u:
            p = u.projections.get(machine, rid)
        if p is None:
            raise NotFound(f"{machine} {rid} not found")
        return p

    def record(self, rid: str, machine: str = "approval") -> dict[str, Any]:
        return k5_view(rid, self._get(machine, rid))

    def request(self, *, project_id: str, kind: str, scope: Mapping[str, str], binds: Mapping[str, Any],
                subject: tuple[str, str], requested_by: Mapping[str, str], authors: Iterable[str] = (),
                reviewers: Iterable[str] = (), required_role: str | None = None, expires_in_s: int = 86400,
                required_acknowledgements: Iterable[str] = (), waiver: Mapping[str, Any] | None = None,
                idempotency_key: str | None = None, asked_for: str | None = None) -> str:
        """`asked_for`: the run (or, without one, the principal) whose action waits for the answer (`asker`)."""
        machine = "waiver" if waiver is not None else "approval"
        if expires_in_s <= 0:
            raise ValidationError("expires_in_s must be positive")
        if machine == "approval":
            if kind not in APPROVER_ROLES:
                raise ValidationError(f"unknown approval kind {kind}")
            roles = deciders(kind, subject[0])
            if not roles:
                raise ValidationError(f"a {subject[0]} is decided by a REVIEW alone, not {kind}")
            role = required_role or ("owner" if "owner" in roles else sorted(roles)[0])
            if role not in roles:
                raise ValidationError(f"{kind} approvals are decided by {sorted(roles)}, not {role}")
            if subject[0] in OWNER_RESOLUTION_SUBJECTS and (kind != OWNER_RESOLUTION_KIND
                                                             or role != OWNER_RESOLUTION_ROLE):
                raise ValidationError(f"a {subject[0]} is resolved only by an {OWNER_RESOLUTION_KIND} approval for "
                                      f"the {OWNER_RESOLUTION_ROLE} (CR-0021), not {kind}/{role}")
            if subject[0] in OWNER_RESOLUTION_SUBJECTS and (
                    not (binds or {}).get("artifact_digests") or required_acknowledgements):
                raise ValidationError("a request-part resolution binds the resolution record digest (which holds the "
                                      "request and part digests) and acknowledges no assumptions (CR-0021)")
            if subject[0] == TEST_REVIEW_QUALIFICATION_SUBJECT and (
                    kind != "TEST_REVIEW" or not (binds or {}).get("evidence_ids")
                    or not (binds or {}).get("artifact_digests")):
                raise ValidationError("a qualification test review is a TEST_REVIEW binding the test body digest and "
                                      "the candidate evidence shown (CR-0024 C8)")
            phase, what = DISABLED["release"]
            if kind in RELEASE_APPROVAL_KINDS and self.engine.enabled_phase < phase:
                raise PolicyDenied(f"{kind} approvals decide {what}, disabled until phase {phase} (R31)")
        else:
            role = waiver.get("authority")
            if role not in WAIVER_AUTHORITIES:
                raise ValidationError(f"waiver authority must be one of {sorted(WAIVER_AUTHORITIES)}")
            closed = self.close_gate_items(project_id)
        now = self.clock()
        rid = new_id("apr")
        data: dict[str, Any] = {
            "record_type": "WAIVER" if waiver is not None else "APPROVAL",
            "kind": "WAIVER" if waiver is not None else kind, "scope": dict(scope), "data_class": "EVIDENCE_AUDIT",
            "binds": canonical_binds(binds), "binds_digest": binds_digest(binds), "required_role": role,
            "created_at": _ts(now), "created_by": dict(requested_by),
            "expires_at": _ts(now + timedelta(seconds=expires_in_s)), "project_id": project_id,
            "subject": {"type": subject[0], "id": subject[1]}, "authors": sorted(set(authors)),
            "reviewers": sorted(set(reviewers)), "required_acknowledgements": sorted(set(required_acknowledgements))}
        if waiver is not None:
            data["waiver"] = dict(waiver)
        if asked_for is not None:
            data["asked_for"] = str(asked_for)
        _check_k5({**{k: v for k, v in data.items() if k not in INTERNAL_KEYS}, "id": rid, "version": 1,
                   "state": "REQUESTED"})
        self.engine.create(machine, rid, project_id=project_id, actor=requested_by,
                           idempotency_key=idempotency_key or rid, data=data)
        if waiver is not None and self._get(machine, rid).state == "REQUESTED" and non_waivable(waiver["gate"], waiver["items"],
                                                                                                closed):
            self._deny_by_rule(rid)
        return rid

    def _transition(self, machine: str, rid: str, tid: str, actor: Mapping[str, str], guard_inputs: Mapping[str, Any],
                    payload: Mapping[str, Any] | None = None, *, at: Projection | None = None,
                    data_patch: Mapping[str, Any] | None = None) -> TransitionResult:
        p = at if at is not None else self._get(machine, rid)
        cmd = Command(machine, rid, tid, p.version, dict(actor), f"{tid}:{p.version}", p.data["project_id"],
                      guard_inputs=dict(guard_inputs), payload=dict(payload or {}), data_patch=dict(data_patch or {}))
        return self.engine.transition(cmd)

    def _decision(self, machine: str, rid: str, p: Projection, tid: str, approver: Mapping[str, str],
                  extra: Mapping[str, Any], decision: Mapping[str, Any] | None, *,
                  decided_at: str | None = None) -> dict[str, Any]:
        """CP21-01: the decision's attribution (approver, decided_at, the acknowledged assumptions and, when the
        decision answers a signed decision item, the binding to exactly that item). It is committed BY the decision
        transition itself (`Command.data_patch`: the same event and transaction as A01/A02/W01/W02), so no committed
        GRANTED/DENIED/ACTIVE record ever lacks its reviewer. The record must be K5-valid before anything commits (e.g.
        a non-human approver never takes effect)."""
        apart = self.signed_only.get((str(p.data.get("kind")), str(p.data.get("required_role")))) if machine == "approval" else None
        if apart is not None:
            if decision is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(decision.get("decision"))):
                raise PolicyDenied(f"{p.data['kind']} {rid} asks for a {p.data['required_role']}: it is answered in the signed round only (CR-0079)")
            if both := apart & set(self.roles_of(approver.get("id"))):
                raise PolicyDenied(f"{approver.get('id')} is also {', '.join(sorted(both))}: {p.data['kind']} {rid} needs another person (CR-0079)")
        patch: dict[str, Any] = {"approver": dict(approver), "decided_at": decided_at or _ts(self.clock()), **extra}
        if decision is not None:
            patch["decision_binding"] = decision_binding(decision, approver, tid)
        try:
            _check_k5({**k5_view(rid, p), "state": k2().transitions[tid].to,
                       **{k: v for k, v in patch.items() if k not in INTERNAL_KEYS}})
        except ValidationError as e:
            raise PreconditionFailed(f"the decision cannot be recorded as a K5 approval: {e}") from None
        return patch

    def grant(self, rid: str, approver: Mapping[str, str], expected_binds_digest: str, *,
              acknowledged_assumptions: Iterable[str] = (), machine: str = "approval",
              decision: Mapping[str, Any] | None = None) -> TransitionResult:
        """A01 (W01 for a waiver). ``decision``: the exact signed decision item this grant answers (CP21-01:
        ``decision`` digest of the signed body, ``item``, ``verdict`` APPROVE, ``signer`` = the approver), recorded with
        the transition. The grant and its attribution are one durable write."""
        p = self._get(machine, rid)
        if p.state != "REQUESTED":
            raise Conflict(f"{machine} {rid} is {p.state}, not REQUESTED")
        if _parse(p.data["expires_at"]) <= self.clock():
            raise Conflict(f"{machine} {rid} has expired (expiry counts as deny)")
        if expected_binds_digest != p.data["binds_digest"]:
            raise Conflict("expected_binds_digest does not match: something bound changed while it was being read",
                           current_binds_digest=p.data["binds_digest"])
        acks = sorted(set(acknowledged_assumptions))
        required = p.data.get("required_acknowledgements")
        if machine == "approval" and not isinstance(required, (list, tuple)):
            raise PreconditionFailed("the approval record has no required_acknowledgements list (fail closed)")
        missing = sorted(set(required or ()) - set(acks))
        if missing:
            raise ValidationError(f"the grant must acknowledge every UNVALIDATED assumption: missing {missing}")
        tid = "A01" if machine == "approval" else "W01"
        patch = self._decision(machine, rid, p, tid, approver, {"acknowledged_assumptions": acks} if acks else {},
                               decision)
        return self._transition(machine, rid, tid, approver,
                                {"approver": approver.get("id"), "expected_binds_digest": expected_binds_digest},
                                {"acknowledged_assumptions": acks}, at=p, data_patch=patch)

    def deny(self, rid: str, approver: Mapping[str, str], *, machine: str = "approval",
             decision: Mapping[str, Any] | None = None, notes: str = "") -> TransitionResult:
        """A02 (W02 for a waiver), with its attribution (and the signed decision item it answers, verdict DENY) in the
        same durable write (CP21-01). ``notes`` (CORE2-06): the approver's own words why, kept with the decision
        (`decision_notes`, controller-internal like `decision_binding`) for the rework that answers it. They are text for
        the agent that revises, never an input of a guard."""
        p = self._get(machine, rid)
        tid = "A02" if machine == "approval" else "W02"
        said = str(notes or "").strip()[:MAX_DECISION_NOTES]
        patch = self._decision(machine, rid, p, tid, approver, {"decision_notes": said} if said else {}, decision)
        return self._transition(machine, rid, tid, approver, {"approver": approver.get("id"), "session": True},
                                at=p, data_patch=patch)

    def keep_signed(self, packet: Mapping[str, Any], signed: Mapping[str, Any]) -> None:
        """Keep the signed decision that answers an approval, with the packet it was signed for (without ``related``, which no signature covers), so
        that the verification controller's service can be shown it. Written before the decision is applied: alone it decides nothing."""
        d = record_digest(thaw(dict(signed)))
        rid = new_id("art", ms=int(d[7:19], 16), rand=bytes.fromhex(d[19:39]))
        self.engine.put_record(SIGNED_APPROVAL, rid, {"packet": {k: thaw(v) for k, v in packet.items() if k != "related"}, "signed": thaw(dict(signed))},
                               project_id=str(packet["project_id"]), actor=CONTROL_PLANE, idempotency_key=f"signed-approval:{d}", expected_version=0)

    def recover_attribution(self, rid: str, approver: Mapping[str, str], decision: Mapping[str, Any], *,
                            machine: str = "approval") -> Projection:
        """CP21-01 recovery for a store written before decisions and their attribution were one write: a decided
        record (GRANTED/DENIED, waiver ACTIVE/DENIED) whose attribution was lost with its process. The attribution is
        recovered only from the committed decision transition itself (the record's last event: A01/A02/W01/W02 into
        the record's state) and only for ``approver`` when that transition was committed by exactly that principal,
        with ``decision``: the exact signed decision item the caller authenticated (verdict of that transition,
        signer = approver). ``decided_at`` is the transition's own time. A reviewer is never inferred or substituted;
        an attributed record is never rewritten (the same attribution again is a no-op). Concurrent recoverers write it
        once (optimistic concurrency on the record version)."""
        for _ in range(2):
            with self.engine.store.read() as u:
                p = u.projections.get(machine, rid)
                if p is None:
                    raise NotFound(f"no {machine} {rid}")
                ev = next(iter(u.events.since(p.last_seq - 1, limit=1)), None) if p.last_seq > 0 else None
            decided = {k2().transitions[t].to: t for t in DECISION_VERDICT if k2().transitions[t].machine == machine}
            if p.state not in decided:
                raise Conflict(f"{machine} {rid} is {p.state}: no committed decision to recover")
            if p.data.get("approver") is not None:
                if dict(p.data["approver"]) == dict(approver) and thaw(p.data.get("decision_binding")) == \
                        decision_binding(decision, approver, decided[p.state]):
                    return p                                 # recovered (or committed) already: nothing to write
                raise Conflict(f"{machine} {rid} is attributed already: an attribution is never rewritten")
            if ev is None or ev.seq != p.last_seq or ev.subject_id != rid or ev.transition_id not in DECISION_VERDICT \
                    or k2().transitions[ev.transition_id].to != p.state:
                raise PolicyDenied(f"{machine} {rid}: its last event is not the committed decision transition "
                                   "(nothing to recover from; fail closed)")
            if thaw(ev.envelope["actor"]) != dict(approver):
                raise PolicyDenied(f"{machine} {rid} was decided by another principal than {approver.get('id')}: a "
                                   "reviewer is never inferred or substituted")
            acks = thaw(((ev.payload.get("command") or {}).get("payload") or {}).get("acknowledged_assumptions")) \
                or []
            patch = self._decision(machine, rid, p, ev.transition_id, approver,
                                   {"acknowledged_assumptions": sorted(acks)} if acks else {}, decision,
                                   decided_at=str(ev.envelope["ts"]))
            try:
                return self.engine.record_data(machine, rid, patch, expected_version=p.version,
                                               project_id=p.data["project_id"], actor=dict(approver),
                                               note="approval decision attribution recovered (CP21-01)")
            except Conflict:
                continue                                     # a concurrent recoverer wrote it: read it again
        raise Conflict(f"{machine} {rid}: the attribution changed while it was recovered")

    def revoke(self, rid: str, approver: Mapping[str, str], *, machine: str = "approval") -> TransitionResult:
        return self._transition(machine, rid, "A05" if machine == "approval" else "W04", approver,
                                {"approver": approver.get("id")})

    def mark_stale(self, rid: str, *, machine: str = "approval") -> TransitionResult:
        return self._transition(machine, rid, "A04" if machine == "approval" else "W05", CONTROL_PLANE, {})

    def expire_due(self) -> list[str]:
        """A03 for REQUESTED approvals and W03 for ACTIVE waivers past expires_at (expiry counts as deny)."""
        now = self.clock()
        with self.engine.store.read() as u:
            due = [(m, p.entity_id) for m, st in (("approval", "REQUESTED"), ("waiver", "ACTIVE"))
                   for p in u.projections.list(m) if p.state == st and _parse(p.data["expires_at"]) <= now]
        for m, rid in due:
            self._transition(m, rid, "A03" if m == "approval" else "W03", CLOCK, {})
        return [rid for _, rid in due]

    def renew(self, rid: str) -> str:
        """A new REQUESTED approval that asks exactly the question ``rid`` asked and nobody can decide any more (SW3-01):
        same kind, scope, subject, binds, role, authors, reviewers and acknowledgements, for as long again as the old
        request was open. Only a question that ended without a decision in force: EXPIRED or STALE, or GRANTED and past
        its ``expires_at``. A DENIED or REVOKED one is a person's answer and is never asked again. The caller asks again only
        what still waits (asmh.sched.lapsed); A01's own guard refuses a grant whose subject changed meanwhile. Asked
        once per old request: the old request's id gives the new one's, so a repeated or concurrent renewal finds it."""
        p, now = self._get("approval", rid), self.clock()
        d = thaw(p.data)
        lapsed = p.state in ("EXPIRED", "STALE") or (p.state == "GRANTED" and _parse(d["expires_at"]) <= now)
        if not lapsed:
            raise Conflict(f"approval {rid} is {p.state}: only a question that lapsed is asked again")
        new = new_id("apr", ms=int(_parse(d["expires_at"]).timestamp() * 1000),
                     rand=hashlib.sha256(f"renewed\x00{rid}".encode()).digest()[:10])
        with self.engine.store.read() as u:
            if u.projections.get("approval", new) is not None:
                return new
        return self._create_again(rid, new, d, now)

    def _create_again(self, rid: str, new: str, d: Mapping[str, Any], now: datetime, **more: Any) -> str:
        life = _parse(d["expires_at"]) - _parse(d["created_at"])
        data = {k: d[k] for k in ("record_type", "kind", "scope", "data_class", "binds", "binds_digest", "required_role",
                                  "created_by", "project_id", "subject")}
        data |= {k: d.get(k) or [] for k in ("authors", "reviewers", "required_acknowledgements")}
        data |= {"created_at": _ts(now), "expires_at": _ts(now + life), "renews": rid, **more}
        _check_k5({**{k: v for k, v in data.items() if k not in INTERNAL_KEYS}, "id": new, "version": 1,
                   "state": "REQUESTED"})
        try:
            self.engine.create("approval", new, project_id=d["project_id"], actor=CONTROL_PLANE,
                               idempotency_key=f"renew:{rid}", data=data)
        except Conflict:                    # a concurrent renewal of the same request created it
            self._get("approval", new)
        return new

    def wait_for(self, rid: str, asked_for: str, author: str) -> str:
        """Record that the action of `asked_for` waits for the open request ``rid`` which another run made, so its expiry is the
        DENY of this run too (CR-0081 clause 1, V-TA-02). The control plane writes it before it answers "waiting"; once per run
        and request. Returns ``rid``."""
        d = self._get("approval", rid).data
        if d.get("asked_for") == asked_for:
            return rid
        wid = new_id("apr", ms=int(_parse(d["created_at"]).timestamp() * 1000),
                     rand=hashlib.sha256(f"waits\x00{rid}\x00{asked_for}".encode()).digest()[:10])
        with self.engine.store.read() as u:
            if u.projections.get(f"record:{WAITER_RECORD}", wid) is not None:
                return rid
        self.engine.put_record(WAITER_RECORD, wid, {"approval_id": rid, "asked_for": asked_for, "author": author,
                                                    "project_id": d["project_id"]},
                               project_id=d["project_id"], actor=dict(CONTROL_PLANE), idempotency_key=f"{WAITER_RECORD}:{wid}")
        return rid

    @staticmethod
    def _waiters(u: Any, rid: str) -> list[Mapping[str, Any]]:
        return [w.data for w in u.projections.list(f"record:{WAITER_RECORD}") if w.data.get("approval_id") == rid]

    @classmethod
    def _waited(cls, u: Any, p: Any, asked_for: str) -> bool:
        """Whether this run opened the request or waited for it."""
        return p.data.get("asked_for") == asked_for or any(w.get("asked_for") == asked_for for w in cls._waiters(u, p.entity_id))

    def may_ask_again(self, rid: str, asked_for: str) -> bool:
        """CR-0081 (FR-POL-05): whether the action of `asked_for` may ask the expired request ``rid`` again. The expiry stays the
        DENY of every run that asked it before, so only another run may; MAX_ASK_ATTEMPTS requests of the exact scope and
        binding without an answer in all, whatever was granted between; never once a person denied exactly this scope or took a
        grant of it back, whatever it was bound to."""
        with self.engine.store.read() as u:
            p = u.projections.get("approval", rid)
            if p is None or p.state != "EXPIRED":
                return False
            same = [q for q in u.projections.list("approval") if q.data.get("project_id") == p.data.get("project_id")
                    and thaw(q.data.get("scope")) == thaw(p.data["scope"])]
            asked = [q for q in same if q.data.get("binds_digest") == p.data["binds_digest"]]
            return (not any(q.state in ("DENIED", "REVOKED") for q in same) and not _answered_after(asked, p)
                    and len(_unanswered(asked, p)) < MAX_ASK_ATTEMPTS
                    and not any(self._waited(u, q, asked_for) for q in asked))

    def expired_for(self, asked_for: str, project_id: str, action: str, target: str, params_digest: str | None,
                    current_binds_digest: str) -> tuple[str, str] | None:
        """(id, "EXPIRED") of the request of exactly this scope and binding that this asker's own action waited for."""
        with self.engine.store.read() as u:
            for p in u.projections.list("approval"):
                s = p.data.get("scope") or {}
                if (p.state == "EXPIRED" and p.data.get("project_id") == project_id
                        and (s.get("action"), s.get("target"), s.get("params_digest")) == (action, target, params_digest)
                        and p.data.get("binds_digest") == current_binds_digest and self._waited(u, p, asked_for)):
                    return p.entity_id, "EXPIRED"
        return None

    def ask_again(self, rid: str, *, asked_for: str, requested_by: Mapping[str, str], authors: Iterable[str] = ()) -> str:
        """The separate request (own id) that asks the expired ``rid`` again for another run: the same scope, binding and role,
        the reason recorded, everyone who asked before still barred from deciding it. Two runs asking at once share it."""
        d, now = thaw(self._get("approval", rid).data), self.clock()
        new = new_id("apr", ms=int(_parse(d["expires_at"]).timestamp() * 1000),
                     rand=hashlib.sha256(f"asked again\x00{rid}".encode()).digest()[:10])
        author = next(iter(authors := list(authors)), "unknown")
        with self.engine.store.read() as u:
            there, waited = u.projections.get("approval", new), [w["author"] for w in self._waiters(u, rid)]
        if there is not None and there.state == "EXPIRED":      # asked again already, and again nobody answered (V-VC-02)
            return self.ask_again(new, asked_for=asked_for, requested_by=requested_by, authors=authors)
        if there is not None and there.state == "REQUESTED":
            return self.wait_for(new, asked_for, author)
        if not self.may_ask_again(rid, asked_for):
            raise Conflict(f"approval {rid} may not be asked again for {asked_for}")
        d["authors"] = sorted({*(d.get("authors") or []), *waited, *authors})
        self._create_again(rid, new, {**d, "created_by": dict(requested_by)}, now, asked_for=asked_for,
                                  reask_reason=f"{rid} expired unanswered at {d['expires_at']}; needed again by {asked_for}")
        return self.wait_for(new, asked_for, author)         # another run's concurrent request may have won

    def find_grant(self, project_id: str, action: str, target: str, params_digest: str | None,
                   current_binds_digest: str) -> str | None:
        with self.engine.store.read() as u:
            return find_grant(ReadView(u), project_id, action, target, params_digest, current_binds_digest,
                              self.clock())

    def scope_outcome(self, project_id: str, action: str, target: str, params_digest: str | None,
                      current_binds_digest: str | None = None, asked_for: str | None = None):
        """With `current_binds_digest` (cp22 Fpolicy-02): REQUESTED records of the scope that bind another digest are
        first offered A04 (STALE; the guard decides) and records of another binding are no outcome for this one.
        With `asked_for`: a run whose own request expired keeps that DENY when a later grant is over again (CR-0081 clause 1)."""
        if current_binds_digest is not None:
            with self.engine.store.read() as u:
                stale = superseded_requests(ReadView(u), project_id, action, target, params_digest,
                                            current_binds_digest)
            for rid in stale:
                try:
                    self.mark_stale(rid)
                except AsmhError:     # the guard refused (no binds provider for the subject): still skipped below
                    pass
        with self.engine.store.read() as u:
            out = scope_outcome(ReadView(u), project_id, action, target, params_digest, current_binds_digest)
        if out is None and asked_for and not asked_for.startswith("principal:") and current_binds_digest is not None:
            return self.expired_for(asked_for, project_id, action, target, params_digest, current_binds_digest)
        return out
