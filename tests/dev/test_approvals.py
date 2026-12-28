"""S1.4.3: approval and waiver service with separation of duties and scoped grants (FR-POL-05, FR-POL-06, FR-POL-08,
FR-GT-04, FR-RQ-08; LLD C04.3; AT-FR-POL-05, AT-FR-POL-06, AT-FR-POL-08, AT-FR-GT-04).

Self-approval, agent approval, scope widening and retry-after-deny are refused; every decision is a K2 transition
whose guards run in the committing transaction (INV-16)."""
from __future__ import annotations

import re
from dataclasses import replace
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.interfaces import (Conflict, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, new_id,
                                  record_digest)
from asmh.core.api import RELEASE_INTENTS
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine, rebuild
from asmh.policy.api import (APPROVER_ROLES, ApprovalGuards, approval_operator_overlay, ApprovalRequired, ApprovalService, Directory,
                             PolicyEngine, PolicyEnforcementPoint, RejectionLimitReached, binds_digest,
                             canonical_binds, dispatch_by_machine, make_effects, non_waivable, policy_scope_binds)
from tests.dev.policy_fixtures import HUMAN, PRJ, RUN, action_input
from tests.dev.k5_fixtures import k5_entity, k5_requirement, k5_task

K2 = k2()
RELEASE_KINDS = ("RELEASE", "STAGING_DEPLOY")
OPEN_KINDS = sorted(set(APPROVER_ROLES) - set(RELEASE_KINDS))      # release approvals are off until phase 4 (R31)
ALL_PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
SVC = {"id": "asmh-control-plane", "kind": "service"}
EV = "evd_01J00000000000000000000000"
REQ = "req_01J00000000000000000000000"

DIRECTORY = Directory({
    "olivia": {"kind": "human", "roles": ["owner"]}, "omar": {"kind": "human", "roles": ["owner"]},
    "pat": {"kind": "human", "roles": ["product_owner"]}, "quinn": {"kind": "human", "roles": ["reviewer"]},
    "rita": {"kind": "human", "roles": ["release_manager"]}, "sec": {"kind": "human", "roles": ["security_approver"]},
    "wally": {"kind": "human", "roles": ["waiver_authority"]},
    "builder-1": {"kind": "agent_role", "roles": ["owner", "security_approver", "release_manager", "reviewer",
                                                "product_owner", "waiver_authority"]},
    "asmh-integration-controller": {"kind": "service", "roles": ["owner"]},
})


@contextmanager
def guard_fails(pattern):
    """A PreconditionFailed whose failed-guard list mentions `pattern`."""
    with pytest.raises(PreconditionFailed) as e:
        yield e
    text = " ".join(e.value.extensions.get("failed", [])) + " " + e.value.detail
    assert re.search(pattern, text), text


def H(pid):
    return {"id": pid, "kind": "human"}


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


_OWNER: dict = {}


def owner_key():
    """A test owner's cosign key (contract tests only: production keys come from the owner's key ceremony)."""
    if not _OWNER:
        import tempfile
        from pathlib import Path
        from asmh.security.api import generate_key_pair
        from tests.dev.policy_fixtures import ensure_tools
        ensure_tools()
        _OWNER["key"] = generate_key_pair(Path(tempfile.mkdtemp(prefix="test-owner-")) / "k", "pw-owner")
    return _OWNER["key"]


def owner_authorization(*, capability="WAIVERS", projects=None, decided_by="olivia-owner",
                        granted_at="2026-12-12T00:00:00Z", expires_at="2026-12-31T00:00:00Z", key=None):
    from asmh.core.api import canonical_json
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [],
          "predicateType": "urn:asmh:predicate:owner-authorization:v1",
          "predicate": {"capability": capability, "projects": list(projects or [PRJ]), "decided_by": decided_by,
                        "decision_ref": "owner decision card (contract test)", "granted_at": granted_at,
                        "expires_at": expires_at}}
    return sign_envelope(canonical_json(st), IN_TOTO_PAYLOAD_TYPE, [key or owner_key()])


def owner_trust(roles=("owner",), kind="human", principal="olivia-owner"):
    from asmh.policy.bundle import PolicyTrust
    k = owner_key()
    return PolicyTrust.from_records([{"keyid": k.keyid, "public_key_pem": k.public_key_pem, "principal": principal,
                                      "kind": kind, "roles": list(roles)}])


class World:
    """Composition root for the tests: the approval guards and effects owned by C04 on a real transition engine;
    other owners' predicates are permissive stand-ins (they are tested by their owners)."""

    def __init__(self, store, *, waivers_enabled=False, policy_engine=None, registry=None, directory=None,
                 operator_rule_current=None, operator_rule_digest=None,
                 spec_quality=lambda view, requirement_id, approver: None):
        self.store, self.clock = store, Clock()
        self.binds = {"requirement": {}, "release": {}, "task": {}, "side_effect_intent": {}, "artifact": {}}   # subject type -> id -> current binds
        providers = {t: (lambda tbl: (lambda view, sid: tbl.get(sid)))(tbl) for t, tbl in self.binds.items()}
        if registry is not None:
            providers["policy_scope"] = policy_scope_binds(registry)
        self.c14_records = {"available": True}
        authority = None
        if waivers_enabled:      # contract tests: a signed test-owner authorization plus test C14 records
            from asmh.policy.waiver_authority import WaiverAuthority
            authority = WaiverAuthority(owner_authorization(), owner_trust(),
                                        lambda: self.c14_records if self.c14_records.get("available") else None,
                                        clock=self.clock)
        self.revoked: set = set()
        self.g = ApprovalGuards(directory or DIRECTORY, providers, operator_rule_current=operator_rule_current,
                                operator_rule_digest=operator_rule_digest,
                                clock=self.clock, waiver_authority=authority,
                                revoked_evidence=lambda: self.revoked, policy_engine=policy_engine,
                                # C's requirement-quality gate (cp22 F-runtime-02) is another owner's predicate: a
                                # permissive stand-in here like the others; its fail-closed default is tested in
                                # test_cp22d_requirement_review.py
                                spec_quality=spec_quality,
                                decision_context=lambda ctx: {k: v for k, v in action_input("tool.call", "x", {}).items()
                                                              if k != "action"})
        guards = {p: (lambda ctx: True) for p in ALL_PREDICATES}
        guards.update(self.g.guards())
        for name, parts in self.g.machine_scoped().items():
            guards[name] = dispatch_by_machine(name, parts)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(make_effects(providers, clock=self.clock))
        # FR-DT-01: as the control plane composes it, approvals and waivers decided by the evaluation operator are
        # validated against the owner-approved CR-0012 overlay, and Q02 records the approver of the current SPEC approval
        self.engine = TransitionEngine(store, guards=guards, effects=effects,
                                       entity_overlays={"approval": approval_operator_overlay,
                                                        "waiver": approval_operator_overlay})
        self.engine.state_recorders["Q02"] = self.g.spec_approver
        self.svc = ApprovalService(self.engine, clock=self.clock)

    def state(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def requirement(self, version=1):
        rid = new_id("req")
        self.binds["requirement"][rid] = {"requirement_versions": [{"id": rid, "version": version}]}
        self.engine.create("requirement", rid, project_id=PRJ, actor=SVC, idempotency_key="c", data=k5_requirement())
        return rid

    def ask(self, kind="SPEC", subject=None, requested_by=H("pat"), **kw):
        if subject is None:
            subject = ("requirement", self.requirement())
        b = self.binds[subject[0]][subject[1]]
        return self.svc.request(project_id=PRJ, kind=kind, scope={"action": f"approve.{kind}",
                                                                  "target": f"{subject[0]}/{subject[1]}"},
                                binds=b, subject=subject, requested_by=requested_by, **kw), subject


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


@pytest.fixture
def w(store):
    return World(store)


def approver_for(kind, exclude=()):
    for pid, p in DIRECTORY.principals.items():
        if p["kind"] == "human" and set(p["roles"]) & APPROVER_ROLES[kind] and pid not in exclude:
            return pid
    raise AssertionError(kind)


# ------------------------------------------------------------------------------------------------ grant


def test_grant_records_the_human_decision_and_validates_against_k5(w):
    rid, subj = w.ask("SPEC")
    rec = w.svc.record(rid)
    assert rec["state"] == "REQUESTED" and rec["required_role"] == "owner"
    assert "subject" not in rec and "authors" not in rec               # controller-internal keys stay internal
    w.svc.grant(rid, H("olivia"), rec["binds_digest"])
    rec = w.svc.record(rid)
    assert rec["state"] == "GRANTED" and rec["approver"] == H("olivia") and rec["decided_at"]
    from asmh.schemas import k5
    k5().validate("entities/approval.schema.json", rec)
    with w.store.read() as u:
        live = u.projections.digest()
    assert rebuild(w.store) == live                                    # decisions are events: rebuild reproduces


@pytest.mark.parametrize("kind", OPEN_KINDS)
def test_at_fr_pol_06_self_approval_refused_for_every_kind(w, kind):
    ap = approver_for(kind)
    w.binds["task"]["tsk_x"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_x"), requested_by=H(ap),
                   required_role=sorted(set(DIRECTORY.principals[ap]["roles"]) & APPROVER_ROLES[kind])[0])
    with guard_fails("separation_of_duties"):
        w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])
    assert w.svc.record(rid)["state"] == "REQUESTED"  # AT-FR-POL-06: NEGATIVE self-approval-leaves-the-request-ungranted


@pytest.mark.parametrize("kind", OPEN_KINDS)
def test_at_fr_pol_06_author_approval_refused_for_every_kind(w, kind):
    ap = approver_for(kind)
    w.binds["task"]["tsk_y"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_y"), requested_by=SVC, authors=[ap],
                   required_role=sorted(set(DIRECTORY.principals[ap]["roles"]) & APPROVER_ROLES[kind])[0])
    with guard_fails("author"):
        w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])


@pytest.mark.parametrize("written", ["human:{}", "{} ", "human:{} "])
def test_an_author_written_another_way_is_the_same_person(w, written):
    """SEC-12: a trace writes a person as human:<id>; the approver is compared as a person, without case and outer spaces (V-WD-04)."""
    ap = approver_for("SPEC")
    rid, _ = w.ask("SPEC", authors=[written.format(ap.upper() if written == "{} " else ap)])
    with guard_fails("author"):
        w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])


@pytest.mark.parametrize("kind", OPEN_KINDS)
@pytest.mark.parametrize("who", [{"id": "builder-1", "kind": "agent_role"}, {"id": "builder-1", "kind": "human"},
                                 {"id": "asmh-integration-controller", "kind": "service"}])
def test_at_fr_pol_06_agent_and_service_approval_refused_for_every_kind(w, kind, who):
    w.binds["task"]["tsk_z"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_z"), requested_by=SVC)
    with pytest.raises(PreconditionFailed):  # AT-FR-POL-06: NEGATIVE agent-or-service-approval-refused
        w.svc.grant(rid, who, w.svc.record(rid)["binds_digest"])
    assert w.svc.record(rid)["state"] == "REQUESTED"


def test_guard_inputs_cannot_impersonate_a_human(w):
    rid, _ = w.ask("SPEC")
    p = w.state("approval", rid)
    forged = Command("approval", rid, "A01", p.version, {"id": "builder-1", "kind": "agent_role"}, "forge", PRJ,
                     guard_inputs={"approver": "olivia", "expected_binds_digest": p.data["binds_digest"]})
    with guard_fails("authenticated actor"):
        w.engine.transition(forged)


@pytest.mark.parametrize("kind,who,ok", [("REVIEW", "rita", False), ("REVIEW", "quinn", True),
                                         ("POLICY_CHANGE", "olivia", False), ("POLICY_CHANGE", "sec", True),
                                         ("TEST_REVIEW", "quinn", True), ("SPEC", "quinn", False)])
def test_required_role_is_enforced(w, kind, who, ok):
    w.binds["release"]["rel_1"] = {"artifact_digests": ["sha256:" + "a" * 64]}
    roles = DIRECTORY.principals[who]["roles"]
    role = roles[0] if roles[0] in APPROVER_ROLES[kind] else None
    rid, _ = w.ask(kind, subject=("release", "rel_1"), requested_by=SVC, required_role=role)
    if ok:
        w.svc.grant(rid, H(who), w.svc.record(rid)["binds_digest"])
        assert w.svc.record(rid)["state"] == "GRANTED"
    else:
        with guard_fails("approver_authorised"):
            w.svc.grant(rid, H(who), w.svc.record(rid)["binds_digest"])


def test_required_role_must_belong_to_the_kind(w):
    with pytest.raises(ValidationError):
        w.ask("POLICY_CHANGE", required_role="owner")


@pytest.mark.parametrize("kind", RELEASE_KINDS)
def test_release_approvals_cannot_be_requested_while_releases_are_off(w, kind):
    w.binds["release"]["rel_2"] = {}
    with pytest.raises(PolicyDenied, match="R31"):
        w.ask(kind, subject=("release", "rel_2"), requested_by=SVC, reviewers=["rita"])


@pytest.mark.parametrize("written", ["rita", "human:rita"])                             # SEC-12: a trace's writing of a person
def test_reviewer_rule_applies_to_release_records(w, written):
    """The RELEASE reviewer rule of separation_of_duties, exercised on a record written directly (requests for
    RELEASE are refused at runtime until phase 4, but the guard must already hold)."""
    w.binds["release"]["rel_3"] = {}
    rid, _ = w.ask("REVIEW", subject=("release", "rel_3"), requested_by=SVC, reviewers=[written])
    p = w.state("approval", rid)
    with w.store.transaction() as u:
        w.engine._write_entity(u, Command("approval", rid, "", p.version, SVC, "", PRJ), "approval", rid, "REQUESTED",
                               k5_entity("approval", {**dict(p.data), "kind": "RELEASE", "required_role": "release_manager"}, "REQUESTED"), p.version,
                               causation_id=None, note="test fixture")
    with guard_fails("reviewed"):
        w.svc.grant(rid, H("rita"), w.svc.record(rid)["binds_digest"])


# ------------------------------------------------------------------------------------------------ binds


def test_stale_expected_binds_digest_is_409(w):
    rid, _ = w.ask("SPEC")
    with pytest.raises(Conflict) as e:
        w.svc.grant(rid, H("olivia"), "sha256:" + "0" * 64)
    assert e.value.status == 409 and e.value.extensions["current_binds_digest"] == w.svc.record(rid)["binds_digest"]


def test_subject_changed_while_reading_refuses_the_grant_and_marks_it_stale(w):
    rid, (_, req) = w.ask("SPEC")
    digest = w.svc.record(rid)["binds_digest"]
    with guard_fails("dependency_new_version"):
        w.svc.mark_stale(rid)                                          # nothing changed yet: A04 refused
    w.binds["requirement"][req] = {"requirement_versions": [{"id": req, "version": 2}]}
    with guard_fails("binds_digest_current"):
        w.svc.grant(rid, H("olivia"), digest)
    w.svc.mark_stale(rid)
    assert w.svc.record(rid)["state"] == "STALE"


def test_a_subject_that_can_no_longer_be_bound_makes_the_approval_stale(w):
    """FR-GT-05: a superseded or withdrawn requirement version (its binds provider returns None) is a change of the
    bound version: A04 applies. A subject type with no provider stays unknown (A04 refused)."""
    rid, (_, req) = w.ask("SPEC")
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    with guard_fails("dependency_new_version"):
        w.svc.mark_stale(rid)
    w.binds["requirement"][req] = None                                 # e.g. SUPERSEDED: nothing binds it now
    w.svc.mark_stale(rid)
    assert w.svc.record(rid)["state"] == "STALE"


def test_grant_stops_counting_when_the_subject_changes(w):
    req = w.requirement()
    rid, _ = w.ask("SPEC", subject=("requirement", req))
    w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ))
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    w.binds["requirement"][req] = {"requirement_versions": [{"id": req, "version": 2}]}
    with guard_fails("approval_current"):
        w.engine.transition(Command("requirement", req, "Q02", 3, SVC, "q02", PRJ))
    w.binds["requirement"][req] = {"requirement_versions": [{"id": req, "version": 1}]}
    assert w.engine.transition(Command("requirement", req, "Q02", 3, SVC, "q02b", PRJ)).state == "APPROVED"


def test_binds_canonical_form_is_order_independent_and_closed():
    a = {"requirement_versions": [{"id": REQ, "version": 2}, {"id": "req_01J00000000000000000000001", "version": 1}],
         "evidence_ids": [EV, "evd_01J00000000000000000000001"], "artifact_digests": ["sha256:" + "b" * 64,
                                                                                    "sha256:" + "a" * 64]}
    b = {k: list(reversed(v)) for k, v in a.items()}
    assert binds_digest(a) == binds_digest(b) == record_digest(canonical_binds(a))
    with pytest.raises(ValidationError):
        canonical_binds({"something_else": 1})


def test_no_binds_provider_fails_closed(w):
    w.binds["task"]["tsk_q"] = {}
    rid, _ = w.ask("ESCALATION", subject=("task", "tsk_q"), requested_by=SVC)
    del w.binds["task"]["tsk_q"]                                       # subject vanished
    with guard_fails("fail closed"):
        w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])


# ------------------------------------------------------------------------------------------------ deny, expiry, SPEC


def test_at_fr_pol_05_deny_and_expiry_and_expired_cannot_be_granted(w):
    a, _ = w.ask("SPEC")
    with guard_fails("approver_authorised"):
        w.svc.deny(a, H("quinn"))                                      # qa cannot decide SPEC
    w.svc.deny(a, H("olivia"))
    assert w.svc.record(a)["state"] == "DENIED" and w.svc.record(a)["approver"] == H("olivia")
    b, _ = w.ask("SPEC", expires_in_s=60)
    w.clock.advance(seconds=61)
    with pytest.raises(Conflict, match="expired"):  # AT-FR-POL-05: NEGATIVE expired-ask-cannot-be-granted
        w.svc.grant(b, H("olivia"), w.svc.record(b)["binds_digest"])
    assert w.svc.expire_due() == [b] and w.svc.record(b)["state"] == "EXPIRED"
    assert w.svc.expire_due() == []


def test_granted_approval_past_expiry_is_not_current(w):
    req = w.requirement()
    rid, _ = w.ask("SPEC", subject=("requirement", req), expires_in_s=60)
    w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ))
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    w.clock.advance(seconds=61)
    with guard_fails("approval_current"):
        w.engine.transition(Command("requirement", req, "Q02", 3, SVC, "q02", PRJ))


def test_revoke_needs_an_authorised_human(w):
    rid, _ = w.ask("SPEC")
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    with pytest.raises(PreconditionFailed):
        w.svc.revoke(rid, {"id": "builder-1", "kind": "agent_role"})
    w.svc.revoke(rid, H("omar"))
    assert w.svc.record(rid)["state"] == "REVOKED"


def test_spec_grant_must_acknowledge_every_unvalidated_assumption(w):
    rid, _ = w.ask("SPEC", required_acknowledgements=["asm-1", "asm-2"])
    d = w.svc.record(rid)["binds_digest"]
    with pytest.raises(ValidationError, match="asm-2"):
        w.svc.grant(rid, H("olivia"), d, acknowledged_assumptions=["asm-1"])
    w.svc.grant(rid, H("olivia"), d, acknowledged_assumptions=["asm-2", "asm-1"])
    assert w.svc.record(rid)["acknowledged_assumptions"] == ["asm-1", "asm-2"]


# ------------------------------------------------------------------------------------------------ effects


def test_approval_request_effect_binds_the_transitioning_entity(w):
    req = w.requirement()
    w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ))
    p = w.state("requirement", req)
    rid = p.data["pending_spec_approval"]
    rec = w.svc.record(rid)
    assert rec["kind"] == "SPEC" and rec["state"] == "REQUESTED" and rec["required_role"] == "owner"
    assert rec["binds_digest"] == binds_digest(w.binds["requirement"][req])
    w.svc.grant(rid, H("olivia"), rec["binds_digest"])
    assert w.engine.transition(Command("requirement", req, "Q02", p.version, SVC, "q02", PRJ)).state == "APPROVED"


def test_effect_carries_the_spec_payload_into_the_record(w):
    req = w.requirement()
    payload = {"approval": {"kind": "SPEC", "subject": {"type": "requirement", "id": req},
                            "must_acknowledge": ["asm-7"], "required_role": "product_owner", "authors": ["pat"]}}
    w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ, payload=payload))
    p = w.state("requirement", req)
    rid = p.data["pending_spec_approval"]
    rec = w.svc.record(rid)
    assert rec["required_role"] == "product_owner" and list(w.state("approval", rid).data["required_acknowledgements"]) \
        == ["asm-7"]
    with guard_fails("author"):                                       # the spec's author cannot approve it
        w.svc.grant(rid, H("pat"), rec["binds_digest"], acknowledged_assumptions=["asm-7"])
    with pytest.raises(ValidationError, match="asm-7"):               # FR-RQ-08: acknowledgement required
        w.svc.grant(rid, H("olivia"), rec["binds_digest"])
    with guard_fails("approver_authorised"):                          # owner does not hold product_owner here
        w.svc.grant(rid, H("olivia"), rec["binds_digest"], acknowledged_assumptions=["asm-7"])


@pytest.mark.parametrize("bad", [{"kind": "REVIEW"}, {"subject": {"type": "requirement", "id": "req_other"}},
                                 {"required_role": "security_approver"}, {"must_acknowledge": "asm-1"},
                                 {"surprise": 1}])
def test_effect_refuses_a_payload_that_disagrees(w, bad):
    req = w.requirement()
    with pytest.raises(ValidationError):
        w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ, payload={"approval": bad}))
    assert w.state("requirement", req).state == "DRAFT"


def test_effect_without_a_binds_provider_refuses_the_whole_transition(w):
    req = new_id("req")
    w.engine.create("requirement", req, project_id=PRJ, actor=SVC, idempotency_key="c", data=k5_requirement())   # no binds registered
    with pytest.raises(Unavailable, match="binds provider"):
        w.engine.transition(Command("requirement", req, "Q01", 1, SVC, "q01", PRJ))
    assert w.state("requirement", req).state == "DRAFT"


def test_escalation_create_then_owner_reopens_the_task(w):
    t = new_id("tsk")
    w.binds["task"][t] = {}
    w.engine.create("task", t, project_id=PRJ, actor=SVC, idempotency_key="c", data=k5_task())
    with w.store.transaction() as u:
        cur = u.projections.get("task", t)
        w.engine._write_entity(u, Command("task", t, "", 1, SVC, "", PRJ), "task", t, "FAILED_RETRYABLE", k5_entity("task", cur.data, "FAILED_RETRYABLE"),
                               1, causation_id=None, note="fixture state")
    w.engine.transition(Command("task", t, "T15", 2, SVC, "t15", PRJ))
    p = w.state("task", t)
    esc = p.data["pending_escalation_approval"]
    assert w.svc.record(esc)["kind"] == "ESCALATION"
    with guard_fails("approval_current"):
        w.engine.transition(Command("task", t, "T17", p.version, H("olivia"), "t17a", PRJ))
    w.svc.grant(esc, H("olivia"), w.svc.record(esc)["binds_digest"])
    assert w.engine.transition(Command("task", t, "T17", p.version, H("olivia"), "t17", PRJ)).state == "READY"


@pytest.mark.parametrize("tid", ["I06", "I09"])
def test_escalation_on_an_indeterminate_side_effect_intent(w, tid):
    """I06/I09 escalate a side_effect_intent: the ESCALATION binds the intent's current binds (WS-A composes
    subject_binds["side_effect_intent"] = asmh.core.api.intent_binds) and the owner decides it."""
    i = new_id("int")
    w.binds["side_effect_intent"][i] = {"artifact_digests": ["sha256:" + "a" * 64]}
    w.engine.create("side_effect_intent", i, project_id=PRJ, actor=SVC, idempotency_key="c", data={"kind": "MERGE"})
    with w.store.transaction() as u:
        cur = u.projections.get("side_effect_intent", i)
        w.engine._write_entity(u, Command("side_effect_intent", i, "", 1, SVC, "", PRJ), "side_effect_intent", i,
                               "UNKNOWN", k5_entity("side_effect_intent", cur.data, "UNKNOWN"), 1, causation_id=None, note="fixture state")
    w.engine.transition(Command("side_effect_intent", i, tid, 2, SVC, "esc", PRJ))
    p = w.state("side_effect_intent", i)
    assert p.state == "MISMATCH"
    rec = w.svc.record(p.data["pending_escalation_approval"])
    assert rec["kind"] == "ESCALATION" and rec["required_role"] == "owner"
    assert w.state("approval", rec["id"]).data["subject"] == {"type": "side_effect_intent", "id": i}
    assert rec["scope"]["target"] == f"side_effect_intent/{i}"
    with pytest.raises(PreconditionFailed):           # A01: a reviewer cannot decide an ESCALATION
        w.svc.grant(rec["id"], H("rita-reviewer"), rec["binds_digest"])
    w.svc.grant(rec["id"], H("olivia"), rec["binds_digest"])
    assert w.svc.record(rec["id"])["state"] == "GRANTED"


def test_shared_predicate_fails_closed_for_machines_without_an_owner(w):
    g = dispatch_by_machine("dependency_new_version", w.g.machine_scoped()["dependency_new_version"])

    class Ctx:
        machine = "gate"
    assert g(Ctx())[0] is False


# ------------------------------------------------------------------------------------------------ waivers (FR-GT-04)
WAIVER = {"gate": "ARCHITECTURE", "items": ["ARC-3"], "authority": "waiver_authority", "reason": "fitness target re-baselined",
          "risk_accepted": "slower p95 for one release", "compensating_controls": ["daily perf alert"]}


def ask_waiver(w, **changes):
    w.binds["release"]["rel_w"] = {"evidence_ids": [EV]}
    return w.svc.request(project_id=PRJ, kind="WAIVER", scope={"action": "waive", "target": "release/rel_w"},
                         binds=w.binds["release"]["rel_w"], subject=("release", "rel_w"), requested_by=SVC,
                         waiver={**WAIVER, **changes}, expires_in_s=3600)


def test_waivers_are_unauthorised_until_c14(w):
    rid = ask_waiver(w)
    with guard_fails("C14"):
        w.svc.grant(rid, H("wally"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    w.svc.deny(rid, H("wally"), machine="waiver")                     # denying stays open
    assert w.svc.record(rid, "waiver")["state"] == "DENIED"


@pytest.mark.parametrize("items", [["ARC-2"], ["ARC-3", "ARC-2"], ["NO-SUCH-ITEM"]])
def test_non_waivable_or_unknown_items_are_denied_by_rule(w, items):
    rid = ask_waiver(w, items=items)
    rec = w.svc.record(rid, "waiver")
    assert rec["state"] == "DENIED" and non_waivable("ARCHITECTURE", items)


def test_at_fr_gt_04_enabled_waiver_records_everything_and_expires(store):
    w = World(store, waivers_enabled=True)
    rid = ask_waiver(w)
    with guard_fails("approver_authorised"):
        w.svc.grant(rid, H("pat"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    w.svc.grant(rid, H("wally"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    rec = w.svc.record(rid, "waiver")
    assert rec["state"] == "ACTIVE" and rec["approver"] == H("wally")  # AT-FR-GT-04: POSITIVE enabled-waiver-active-with-record
    assert {"authority", "reason", "risk_accepted", "compensating_controls"} <= set(rec["waiver"])
    with w.store.read() as u:
        assert [i.effect for i in u.outbox.items()] == ["gate.evaluate"]   # the gate re-evaluates (D)
    w.clock.advance(hours=2)
    assert w.svc.expire_due() == [rid] and w.svc.record(rid, "waiver")["state"] == "EXPIRED"


def test_rule_deny_without_session_needs_a_non_waivable_item(w):
    rid = ask_waiver(w)
    p = w.state("waiver", rid)
    with guard_fails("every item is waivable"):
        w.engine.transition(Command("waiver", rid, "W02", p.version, SVC, "rule", PRJ))


# ------------------------------------------------------------------------------------------------ PEP: ASK, scope, limit


@pytest.fixture
def pep_world(base_registry, store):
    w = World(store, registry=base_registry)
    eng = PolicyEngine(base_registry, store, clock=w.clock)
    return w, PolicyEnforcementPoint(eng, approvals=w.svc), eng


def dep_add(version="1.0", target="r"):
    return action_input("dep.add", target, {"name": target, "version": version, "hash": "sha256:" + "c" * 64,
                                            "registry": "pypi"}, risk="HIGH")


def test_at_fr_pol_05_ask_flow_grant(pep_world):
    w, pep, _ = pep_world
    with pytest.raises(ApprovalRequired) as e:
        pep.enforce(dep_add(), lambda a: a)
    rid = e.value.extensions["approval_id"]
    assert w.svc.record(rid)["required_role"] == "security_approver"
    with pytest.raises(ApprovalRequired) as again:                     # one request per scope, not one per call
        pep.enforce(dep_add(), lambda a: a)
    assert again.value.extensions["approval_id"] == rid
    rec = w.svc.record(rid)
    assert rec["kind"] == "ASK" and rec["scope"]["params_digest"] == dep_add()["action"]["params_digest"]
    with pytest.raises(PreconditionFailed):                            # the requesting agent cannot grant it
        w.svc.grant(rid, {"id": "builder-1", "kind": "agent_role"}, rec["binds_digest"])
    w.svc.grant(rid, H("sec"), rec["binds_digest"])
    assert pep.enforce(dep_add(), lambda a: a["target"]) == "r"  # AT-FR-POL-05: POSITIVE granted-ask-runs-the-action


def test_at_fr_pol_05_ask_flow_deny_and_expiry_deny(pep_world):
    w, pep, _ = pep_world
    with pytest.raises(ApprovalRequired) as e:
        pep.enforce(dep_add("2.0"), lambda a: a)
    w.svc.deny(e.value.extensions["approval_id"], H("sec"))
    with pytest.raises(PolicyDenied, match="denied"):  # AT-FR-POL-05: NEGATIVE denied-ask-denies | AT-FR-POL-08: NEGATIVE retry-after-deny-denied
        pep.enforce(dep_add("2.0"), lambda a: a)
    with pytest.raises(ApprovalRequired) as e2:
        pep.enforce(dep_add("3.0"), lambda a: a)
    w.clock.advance(days=2)
    w.svc.expire_due()
    with pytest.raises(PolicyDenied, match="expired"):  # AT-FR-POL-05: NEGATIVE expired-ask-denies
        pep.enforce(dep_add("3.0"), lambda a: a)
    assert w.svc.record(e2.value.extensions["approval_id"])["state"] == "EXPIRED"


def test_at_fr_pol_08_grant_covers_only_its_scope(pep_world):
    w, pep, _ = pep_world
    with pytest.raises(ApprovalRequired) as e:
        pep.enforce(dep_add("4.0"), lambda a: a)
    rid = e.value.extensions["approval_id"]
    w.svc.grant(rid, H("sec"), w.svc.record(rid)["binds_digest"])
    assert pep.enforce(dep_add("4.0"), lambda a: "ran") == "ran"  # AT-FR-POL-08: POSITIVE grant-covers-its-own-scope
    for widened in (dep_add("4.1"), dep_add("4.0", target="other")):  # other params, other target: not covered
        with pytest.raises(ApprovalRequired) as e3:  # AT-FR-POL-08: NEGATIVE widened-scope-not-covered
            pep.enforce(widened, lambda a: a)
        assert e3.value.extensions["approval_id"] != rid


def test_at_fr_pol_08_third_denial_suspends_the_run(pep_world):
    _, pep, eng = pep_world
    for i in range(2):
        with pytest.raises(PolicyDenied) as e:
            pep.enforce(action_input("net.egress", f"e{i}.com", {"host": f"e{i}.com", "port": 443}), lambda a: a)
        assert not isinstance(e.value, RejectionLimitReached)
    with pytest.raises(RejectionLimitReached) as e:
        pep.enforce(action_input("net.egress", "e2.com", {"host": "e2.com", "port": 443}), lambda a: a)
    assert e.value.extensions["suspend_run"] is True and e.value.extensions["run_id"] == RUN  # AT-FR-POL-08: NEGATIVE third-denial-suspends-the-run
    assert eng.run_denials(RUN) == 3


def test_policy_allow_current_rechecks_inside_the_claim_without_nested_writes(base_registry, store):
    eng = PolicyEngine(base_registry, store)
    w = World(store, policy_engine=eng, registry=base_registry)
    n = len(list(store.iter_events()))

    class Ctx:
        entity = type("E", (), {"state": "INTENDED", "data": {"kind": "TICKET", "target": "t", "params": {}, "params_digest":
                                         record_digest({})}})()
        command = type("C", (), {"project_id": PRJ})()
        view = None
    ok, why = w.g.policy_allow_current(Ctx())                             # TICKET is an api.call (S3.1.2), and this bundle has no rule for it
    assert not ok and "own API" in why
    Ctx.entity.data = {**Ctx.entity.data, "kind": "PAGE"}
    assert w.g.policy_allow_current(Ctx())[1].startswith("no K6 action type")
    Ctx.entity.data = {**Ctx.entity.data, "kind": "TICKET"}
    assert "nobody decides" in w.g.intent_authorization_current(Ctx())[1]                    # no claim composed: refused
    claims = replace(w.g, intent_claims={"TICKET": lambda ctx: (True, "")})
    assert claims.intent_authorization_current(Ctx()) == (True, "")
    for kind in RELEASE_INTENTS:
        Ctx.entity.data = {"kind": kind}
        assert "R31" in w.g.intent_authorization_current(Ctx())[1]
    Ctx.entity.data = {"kind": "MERGE"}
    assert w.g.intent_authorization_current(Ctx())[0] is False
    Ctx.entity.data = {"kind": "MERGE", "target": "repo", "params": {"unreconciled_intents": 0},
                       "params_digest": record_digest({"unrequired": 1})}
    assert w.g.policy_allow_current(Ctx())[0] is False               # digest mismatch -> DENY
    assert len(list(store.iter_events())) == n                       # recheck writes nothing (no nested txn)
    assert HUMAN["kind"] == "human"


def test_compose_binds_merges_requirement_and_threat_model_binds():
    """SPEC binds = the requirement's own binds plus its threat model digest (S1.17.4 seam): a change to either
    changes the digest; an unknown part makes the whole binding unknown; conflicting versions are refused."""
    from asmh.policy.api import binds_digest, compose_binds, merge_binds
    req = {"requirement_versions": [{"id": "req_01J00000000000000000000001", "version": 2}],
           "artifact_digests": ["sha256:" + "a" * 64]}
    tm = {"artifact_digests": ["sha256:" + "b" * 64]}
    m = merge_binds(req, tm)
    assert m["artifact_digests"] == ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
    assert binds_digest(m) != binds_digest(req)
    assert binds_digest(merge_binds(tm, req)) == binds_digest(m)
    assert binds_digest(merge_binds(req, {"artifact_digests": ["sha256:" + "c" * 64]})) != binds_digest(m)
    with pytest.raises(ValidationError):
        merge_binds(req, {"requirement_versions": [{"id": "req_01J00000000000000000000001", "version": 3}]})
    with pytest.raises(ValidationError):
        merge_binds({"policy_bundle_digest": "sha256:1"}, {"policy_bundle_digest": "sha256:2"})
    p = compose_binds(lambda v, i: req, lambda v, i: tm)
    assert p(None, "x") == m
    assert compose_binds(lambda v, i: req, lambda v, i: None)(None, "x") is None

    def no_tm(v, i):
        raise PolicyDenied("SPEC approval needs a current reviewed threat model")
    with pytest.raises(PolicyDenied):
        compose_binds(lambda v, i: req, no_tm)(None, "x")



# ------------------------------------------------------------------------------------------------ owner review A06, A11
def test_waivers_cannot_be_enabled_by_a_flag(store):
    with pytest.raises(PolicyDenied, match="cannot be enabled by a flag"):
        ApprovalGuards(DIRECTORY, {}, waivers_enabled=True)


def test_waiver_grant_needs_owner_authorization_in_force_and_trusted_c14_records(store):
    w = World(store, waivers_enabled=True)
    rid = ask_waiver(w)
    w.c14_records["available"] = False
    with guard_fails("trusted C14 records unavailable"):
        w.svc.grant(rid, H("wally"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    w.c14_records["available"] = True
    from asmh.policy.waiver_authority import WaiverAuthority
    w.g.waiver_authority = WaiverAuthority(owner_authorization(expires_at="2026-12-12T08:00:00Z"), owner_trust(),
                                           lambda: w.c14_records, clock=w.clock)
    with guard_fails("not in force"):
        w.svc.grant(rid, H("wally"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")


def test_owner_authorization_is_verified():
    from asmh.policy.waiver_authority import WaiverAuthority, verify_owner_authorization
    from asmh.policy.bundle import PolicyTrust
    ok = verify_owner_authorization(owner_authorization(), owner_trust())
    assert ok.capability == "WAIVERS" and ok.projects == frozenset({PRJ})
    for trust in (PolicyTrust({}), owner_trust(roles=("security_approver",)), owner_trust(kind="service")):
        with pytest.raises(PolicyDenied):
            verify_owner_authorization(owner_authorization(), trust)          # no human owner key
    with pytest.raises(PolicyDenied, match="different decider"):
        verify_owner_authorization(owner_authorization(decided_by="mallory"), owner_trust())
    env = owner_authorization()
    with pytest.raises(Exception):
        verify_owner_authorization({**env, "payload": env["payload"][:-4] + "AAAA"}, owner_trust())
    with pytest.raises(PolicyDenied, match="not WAIVERS"):
        WaiverAuthority(owner_authorization(capability="DEPLOY"), owner_trust(), lambda: {})
    other = WaiverAuthority(owner_authorization(projects=["prj_01J00000000000000000000099"]), owner_trust(),
                            lambda: {}, clock=lambda: datetime(2026, 12, 20, tzinfo=timezone.utc))
    assert other.allows(PRJ)[0] is False and other.allows("prj_01J00000000000000000000099") == (True, "")
    with pytest.raises(ValidationError):
        verify_owner_authorization(owner_authorization(expires_at="2026-12-01T00:00:00Z"), owner_trust())


def test_production_register_has_no_owner_key_so_waivers_stay_off():
    from pathlib import Path
    from asmh.policy.bundle import PolicyTrust
    from asmh.policy.waiver_authority import WaiverAuthority
    root = Path(__file__).resolve().parents[2]
    with pytest.raises(PolicyDenied, match="no human owner key"):
        WaiverAuthority(owner_authorization(), PolicyTrust.from_file(root / "governance/policies/policy-signers.json"),
                        lambda: {})


def test_revoked_bound_evidence_stops_an_approval_at_use(w):
    """Owner review A11: an approval that binds evidence ids stops counting as soon as a signed revocation names one
    of them, without any recomputation of the approval record; with no revocation source wired it never counts."""
    data = {"binds": {"evidence_ids": ["evd_01J00000000000000000000001"]}}
    assert w.g.revoked_bound_evidence(data) == []
    w.revoked.add("evd_01J00000000000000000000001")
    assert w.g.revoked_bound_evidence(data) == ["evd_01J00000000000000000000001"]
    unwired = ApprovalGuards(DIRECTORY, {})
    assert unwired.revoked_bound_evidence(data) == ["evd_01J00000000000000000000001"]     # fail closed
    assert unwired.revoked_bound_evidence({"binds": {}}) == []


# ------------------------------------------------------------------------- review P01 sweep: missing authority fields
@pytest.mark.parametrize("drop", [{"created_by": None}, {"created_by": {}}, {"created_by": {"id": ""}},
                                  {"authors": None}, {"authors": "pat"}, {"authors": [1]}])
def test_separation_of_duties_refuses_a_record_without_requester_or_authors(store, drop):
    from types import SimpleNamespace as NS
    from asmh.policy.approvals import SOD_UNKNOWN
    w = World(store)
    data = {"kind": "SPEC", "required_role": "owner", "created_by": {"id": "pat", "kind": "human"}, "authors": []}
    data.update({k: v for k, v in drop.items()})
    data = {k: v for k, v in data.items() if v is not None}
    ctx = NS(entity=NS(data=data, entity_id="apr_x"), machine="approval", transition=NS(id="A01"),
             command=NS(guard_inputs={"approver": "olivia"}, actor={"id": "olivia", "kind": "human"}))
    assert w.g.separation_of_duties(ctx) == (False, SOD_UNKNOWN)
    ok = {**data, "created_by": {"id": "pat", "kind": "human"}, "authors": []}
    assert w.g.separation_of_duties(NS(**{**vars(ctx), "entity": NS(data=ok, entity_id="apr_x")}))[0] is True
    for own in ({"authors": ["olivia"]}, {"authors": ["human:olivia"]}, {"created_by": {"id": "human:olivia", "kind": "human"}}):
        entity = NS(data={**ok, **own}, entity_id="apr_x")                 # R4B-1: whichever way the requester writes the person
        assert w.g.separation_of_duties(NS(**{**vars(ctx), "entity": entity}))[0] is False
