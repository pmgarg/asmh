"""S1.9.2 protected test store: tier 2 visibility matrix, access log, SR-15 admission (differential vs reference
kernel), TEST_REVIEW for critical requirements, STALE on a new requirement version, opaque manifest."""
from __future__ import annotations

import copy
import itertools
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, bytes_digest
from asmh.schemas import k5
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore, sr15_problems

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import semantic as S  # noqa: E402

REQ = "req_01J00000000000000000000001"
REQ2 = "req_01J00000000000000000000002"
CRIT, CRIT2, CRIT_B = f"{REQ}.AC1", f"{REQ}.AC2", f"{REQ2}.AC1"
PROJECT = "prj_01J00000000000000000000001"
JOB = "tsk_01J00000000000000000000001"
BODY = b"def test_submit(client):\n    assert client.post('/expenses', json={'amount': 5}).status_code == 201\n"
AGENTS = [{"id": r, "kind": "agent_role"} for r in ("builder", "planner", "semantic_judge", "test_author", "verifier")]
OTHER_SERVICE = {"id": "asmh-scheduler", "kind": "service"}
ALICE = {"id": "usr_alice", "kind": "human"}
MALLORY = {"id": "usr_mallory", "kind": "human"}


def clock():
    clock.n += 1
    return f"2026-12-12T10:{clock.n // 60 % 60:02d}:{clock.n % 60:02d}Z"


clock.n = 0


def roles(uid):
    return {"usr_alice": ("reviewer",), "usr_mallory": ("builder_owner",)}.get(uid, ())


def store():
    return ProtectedTestStore(PROJECT, clock, human_roles=roles)


def obligation(criteria=(CRIT, CRIT2), polarity="POSITIVE", oid="TO-SUBMIT"):
    return {"id": oid, "level": "INTEGRATION", "interfaces": ["POST /expenses"], "criteria": list(criteria), "tier": 2,
            "contract": {"polarity": polarity}}


def ptest(criterion=CRIT, polarity="POSITIVE", body=BODY, mode="IN_PROCESS", req=REQ, oid="TO-SUBMIT", **over):
    t = {"artifact_type": "ProtectedTest", "schema_version": "1.0.0-draft.3", "project_id": PROJECT, "version": 1,
         "created_at": "2026-12-12T10:00:00Z", "produced_by": {"principal": {"id": "test_author", "kind": "agent_role"}},
         "obligation_id": oid, "criterion": criterion, "requirement": {"id": req, "version": 1},
         "interface": "POST /expenses", "mode": mode,
         "contract": {"preconditions": ["empty ledger"], "inputs": {"amount": 5},
                      "trigger": {"kind": "CALL", "ref": "POST /expenses"}, "expected": {"outputs": {"status": 201}},
                      "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 201}],
                      "polarity": polarity, "cleanup": []},
         "body": {"language": "python", "content_digest": bytes_digest(body), "entry": "test_submit"},
         "authoring": {"job_task_id": JOB, "inputs_digest": "sha256:" + "1" * 64, "saw_candidate": False},
         "status": "PROPOSED"}
    t.update(over)
    return t


def admit(s, t=None, ob=None, approved=(CRIT, CRIT2, CRIT_B), critical=False, body=BODY):
    return s.admit(CONTROLLER, t or ptest(), body, obligation=ob or obligation(), approved_criteria=approved,
                   critical=critical)


# ------------------------------------------------------------------ tier visibility matrix (K3 section 8)
def test_controller_admits_and_reads():
    s = store()
    h = admit(s)
    assert h.startswith("t_") and len(h) == 14
    assert s.read_body(CONTROLLER, h, purpose="run level-2 suite") == BODY
    assert s.status(h) == "ACCEPTED" and s.usable_for_pass(h)


@pytest.mark.parametrize("who", AGENTS + [OTHER_SERVICE, MALLORY, ALICE])
def test_only_controller_writes(who):
    """Proves AT-FR-VR-22 (variant unauthorized_changes): a write to the protected test store by anyone but the controller is rejected and logged."""
    s = store()
    with pytest.raises(PolicyDenied):  # AT-FR-VR-22: NEGATIVE non-controller-store-write-refused
        s.admit(who, ptest(), BODY, obligation=obligation(), approved_criteria=[CRIT], critical=False)
    assert s.access_log()[-1].allowed is False and s.access_log()[-1].action == "admit"


@pytest.mark.parametrize("who", AGENTS + [OTHER_SERVICE, MALLORY, {"id": "asmh-verification-controller", "kind": "agent_role"}])
def test_agents_judges_and_unapproved_humans_never_read(who):
    s = store()
    h = admit(s)
    for call in (lambda: s.read_body(who, h, purpose="look"),
                 lambda: s.manifest(who, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="look"),
                 lambda: s.criterion_subset(who, CRIT, purpose="look")):
        with pytest.raises(PolicyDenied):
            call()
    assert [r.allowed for r in s.access_log()[1:]] == [False, False, False]


def test_approved_human_reads_but_cannot_take_in_process_copy():
    s = store()
    h = admit(s)
    assert s.read_body(ALICE, h, purpose="TEST_REVIEW") == BODY
    assert s.manifest(ALICE, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="audit")
    with pytest.raises(PolicyDenied):
        s.criterion_subset(ALICE, CRIT, purpose="copy")


def test_role_claim_in_request_is_not_trusted():
    s = ProtectedTestStore(PROJECT, clock)          # no trusted role records: nobody is a reviewer
    h = admit(s)
    with pytest.raises(PolicyDenied):
        s.read_body(ALICE, h, purpose="TEST_REVIEW")


def test_in_process_runner_gets_one_criterion_only():
    s = store()
    h1 = admit(s)
    h2 = admit(s, ptest(criterion=CRIT2, body=b"x = 2\n"), body=b"x = 2\n")
    h3 = admit(s, ptest(criterion=CRIT, mode="BLACK_BOX", body=b"bb\n"), body=b"bb\n")
    sub = s.criterion_subset(CONTROLLER, CRIT, purpose="in-process run for criterion AC1")
    assert set(sub) == {h1} and h2 not in sub and h3 not in sub


# ------------------------------------------------------------------ access log (FR-VR-04)
def test_every_access_logged_with_principal_purpose_digest_time():
    s = store()
    h = admit(s)
    s.read_body(CONTROLLER, h, purpose="p1")
    with pytest.raises(PolicyDenied):
        s.read_body(AGENTS[0], h, purpose="p2")
    log = s.access_log()
    assert [(r.principal, r.action, r.purpose, r.allowed) for r in log] == [
        ("service:asmh-verification-controller", "admit", "protected_test.submit", True),
        ("service:asmh-verification-controller", "read_body", "p1", True),
        ("agent_role:builder", "read_body", "p2", False)]
    assert all(r.suite_digest.startswith("sha256:") and r.at.endswith("Z") for r in log)
    assert log[1].suite_digest == s.suite_digest()
    assert s.verify_log() == []


def test_access_without_purpose_refused_and_logged():
    s = store()
    h = admit(s)
    with pytest.raises(ValidationError):
        s.read_body(CONTROLLER, h, purpose="  ")
    assert s.access_log()[-1].allowed is False and s.access_log()[-1].purpose == "(none)"


def test_log_tampering_detected():
    s = store()
    h = admit(s)
    s.read_body(CONTROLLER, h, purpose="p1")
    s.read_body(CONTROLLER, h, purpose="p2")
    for mutate in (lambda log: log.pop(1),
                   lambda log: log.__setitem__(1, log[1].__class__(**{**log[1].__dict__, "allowed": False})),
                   lambda log: log.__setitem__(2, log[2].__class__(**{**log[2].__dict__, "purpose": "other"}))):
        t = copy.deepcopy(s)
        mutate(t._log)
        assert t.verify_log()


# ------------------------------------------------------------------ SR-15 admission
@pytest.mark.parametrize("mutate,reason", [
    (lambda t: t["contract"].pop("cleanup", None), "contract lacks cleanup"),
    (lambda t: t["contract"].pop("preconditions"), "contract lacks preconditions"),
    (lambda t: t["contract"].__setitem__("assertions", []), "no assertions"),
    (lambda t: t["contract"]["assertions"].append({"subject": "t", "operator": "WITHIN_TOLERANCE", "expected": 1}),
     "WITHIN_TOLERANCE without tolerance"),
    (lambda t: t["authoring"].__setitem__("saw_candidate", True), "author saw candidate code"),
    (lambda t: t.__setitem__("criterion", f"{REQ}.AC9"), "not in its obligation"),
])
def test_sr15_refusals(mutate, reason):
    s, t = store(), ptest()
    mutate(t)
    with pytest.raises(PolicyDenied) as e:
        admit(s, t, approved=(CRIT, CRIT2, f"{REQ}.AC9"))
    assert any(reason in i for i in e.value.extensions["issues"])
    assert s.suite_digest() == store().suite_digest()          # nothing stored


def test_negative_obligation_needs_negative_test():
    with pytest.raises(PolicyDenied):
        admit(store(), ob=obligation(polarity="NEGATIVE"))
    assert admit(store(), ptest(polarity="NEGATIVE"), ob=obligation(polarity="NEGATIVE"))


def test_criterion_must_be_in_approved_requirement_version():
    with pytest.raises(PolicyDenied) as e:
        admit(store(), approved=(CRIT2,))
    assert any("APPROVED requirement" in i for i in e.value.extensions["issues"])


def test_body_digest_obligation_and_requirement_binding():
    with pytest.raises(PolicyDenied):
        admit(store(), body=BODY + b"#")
    with pytest.raises(PolicyDenied):
        admit(store(), ob=obligation(oid="TO-OTHER"))
    with pytest.raises(PolicyDenied):
        admit(store(), ptest(req=REQ2))


def test_agent_cannot_set_derived_status():
    with pytest.raises(ValidationError):
        admit(store(), ptest(status="ACCEPTED"))


def test_schema_enforced():
    t = ptest()
    t["mode"] = "WHITE_BOX"
    with pytest.raises(ValidationError):
        admit(store(), t)


def test_append_only():
    """Proves AT-FR-VR-22 (variant unauthorized_changes): an admitted protected test is never overwritten (append-only)."""
    s = store()
    admit(s)
    with pytest.raises(Conflict):  # AT-FR-VR-22: NEGATIVE admitted-protected-test-overwrite-refused
        admit(s)


_MUTATIONS = [lambda t: t["contract"].pop("cleanup", None), lambda t: t["contract"].pop("trigger", None),
              lambda t: t["contract"].pop("expected", None), lambda t: t["contract"].__setitem__("assertions", []),
              lambda t: t["contract"]["assertions"].append({"subject": "x", "operator": "WITHIN_TOLERANCE", "expected": 0}),
              lambda t: t["authoring"].__setitem__("saw_candidate", True), lambda t: t["authoring"].pop("saw_candidate", None),
              lambda t: t.__setitem__("criterion", CRIT_B), lambda t: t["contract"].__setitem__("polarity", "NEGATIVE")]


@settings(max_examples=600, derandomize=True, deadline=None)
@given(muts=st.lists(st.sampled_from(range(len(_MUTATIONS))), max_size=4, unique=True),
       ob_polarity=st.sampled_from(["POSITIVE", "NEGATIVE"]), with_ob=st.booleans(),
       approved=st.sampled_from([None, (CRIT,), (CRIT2,), (CRIT, CRIT_B)]))
def test_sr15_equals_reference_kernel(muts, ob_polarity, with_ob, approved):
    t = ptest()
    for i in muts:
        _MUTATIONS[i](t)
    ob = obligation(polarity=ob_polarity) if with_ob else None
    assert sr15_problems(t, ob, approved) == S.sr15_protected_test(t, ob, approved)


# ------------------------------------------------------------------ critical requirements and STALE
def review(h, state="GRANTED", kind="TEST_REVIEW", approver=ALICE, *, body=BODY, req=REQ, version=1, binds=None):
    from asmh.core.api import bytes_digest
    from asmh.policy.api import binds_digest
    b = binds if binds is not None else {"requirement_versions": [{"id": req, "version": version}],
                                         "artifact_digests": [bytes_digest(body)]}
    return {"id": "apr_01J00000000000000000000001", "kind": kind, "state": state, "approver": approver, "subject": h,
            "binds": b, "binds_digest": binds_digest(b)}


def test_critical_needs_granted_human_test_review():
    s = store()
    h = admit(s, critical=True)
    assert s.status(h) == "PROPOSED" and not s.usable_for_pass(h)
    for bad in (review(h, state="REQUESTED"), review(h, kind="REVIEW"), review(h, approver=AGENTS[0]),
                review("t_000000000000")):
        with pytest.raises(PolicyDenied):
            s.record_review(CONTROLLER, h, bad)
    with pytest.raises(PolicyDenied):
        s.record_review(AGENTS[1], h, review(h))
    s.record_review(CONTROLLER, h, review(h))
    assert s.status(h) == "ACCEPTED" and s.usable_for_pass(h)
    m = s.manifest(CONTROLLER, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="P07")
    assert m["tests"][0]["critical_reviewed"] is True


def test_review_on_non_critical_refused():
    s = store()
    h = admit(s)
    with pytest.raises(ValidationError):
        s.record_review(CONTROLLER, h, review(h))


def test_new_requirement_version_makes_tests_stale_until_rereview():
    s = store()
    h1 = admit(s, critical=True)
    s.record_review(CONTROLLER, h1, review(h1))
    h2 = admit(s, ptest(criterion=CRIT_B, req=REQ2, body=b"b\n"), ob=obligation(criteria=(CRIT_B,)), body=b"b\n")
    assert s.requirement_changed(CONTROLLER, REQ, 2) == [h1]
    assert s.status(h1) == "STALE" and not s.usable_for_pass(h1)
    assert s.status(h2) == "ACCEPTED" and s.usable_for_pass(h2)
    m = s.manifest(CONTROLLER, suite_id="s1", version=2, created_at="2026-12-12T10:00:00Z", purpose="P07")
    assert [t["handle"] for t in m["tests"]] == [h2]
    with pytest.raises(PolicyDenied):
        s.requirement_changed(AGENTS[0], REQ2, 2)
    with pytest.raises(PolicyDenied, match="not bound"):
        s.record_review(CONTROLLER, h1, review(h1))                  # bound to the superseded version 1
    s.record_review(CONTROLLER, h1, review(h1, version=2))
    assert s.status(h1) == "ACCEPTED"


def test_test_review_must_bind_this_tests_body_and_current_requirement_version():
    """S1.17.11 STR-08: the store checks the approval's binding itself, like every other GRANTED reader."""
    from asmh.core.api import bytes_digest
    s = store()
    h = admit(s, critical=True)
    bad = [review(h, body=b"another body\n"),                          # a review of another test text
           review(h, req=REQ2),                                         # of another requirement
           review(h, version=2),                                        # of a version not in force
           review(h, binds={}),                                         # binds nothing
           {**review(h), "binds": None},
           {**review(h), "binds_digest": "sha256:" + "0" * 64},         # binding altered after the grant
           review(h, binds={"requirement_versions": [{"id": REQ, "version": 1}],
                            "artifact_digests": [bytes_digest(BODY), "sha256:" + "9" * 64]})]   # binds a non-current artefact
    for a in bad:
        with pytest.raises(PolicyDenied):
            s.record_review(CONTROLLER, h, a)
        assert s.status(h) == "PROPOSED" and not s.usable_for_pass(h)
    assert s.review_binding_problems(h, review(h)) == []
    s.record_review(CONTROLLER, h, review(h))
    assert s.status(h) == "ACCEPTED"


def test_same_version_does_not_stale():
    s = store()
    h = admit(s)
    assert s.requirement_changed(CONTROLLER, REQ, 1) == [] and s.status(h) == "ACCEPTED"


# ------------------------------------------------------------------ manifest
def test_manifest_is_opaque_and_schema_valid():
    s = store()
    hs = [admit(s), admit(s, ptest(criterion=CRIT2, body=b"y\n"), body=b"y\n")]
    m = s.manifest(CONTROLLER, suite_id="suite-1", version=1, created_at="2026-12-12T10:00:00Z", purpose="P07")
    k5().validate("artifacts/protected-suite-manifest.schema.json", m)
    assert sorted(t["handle"] for t in m["tests"]) == sorted(hs)
    text = repr(m)
    assert "client.post" not in text and "test_submit" not in text and "TO-SUBMIT" not in text
    assert m["digest"] == s.suite_digest()
    assert m["requirement_versions"] == [{"id": REQ, "version": 1}]


def test_empty_manifest_and_unknown_handle():
    s = store()
    with pytest.raises(NotFound):
        s.manifest(CONTROLLER, suite_id="s", version=1, created_at="2026-12-12T10:00:00Z", purpose="P07")
    with pytest.raises(NotFound):
        s.read_body(CONTROLLER, "t_000000000000", purpose="p")


def test_suite_digest_changes_with_content():
    digests = set()
    s = store()
    digests.add(s.suite_digest())
    for i, b in zip(range(3), itertools.cycle([b"a\n", b"b\n", b"c\n"])):
        admit(s, ptest(body=b, criterion=[CRIT, CRIT2, CRIT][i], version=i + 1), body=b)
        digests.add(s.suite_digest())
    assert len(digests) == 4
