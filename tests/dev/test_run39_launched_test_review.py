"""Run 39 (A, composed cp50): a protected test with ``launch.settings`` (CR-0020) got TEST_REVIEW DENIED at binding,
"the test's launch configuration ... is not bound", because the submit-time review request (review_request_port) bound
only the body digest and the requirement version while the store's review_binding_problems and review_binds_now require
the launch configuration digest too. The request is now built from the store's own facts (review_facts, which carries the
launch and binds it), so a launched test is requested, granted by a human reviewer and bound end to end; re-requests
after a requirement change carry the launch as well; the operator's facts name the same binds."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import Conflict, bytes_digest, thaw
from asmh.verify import launch as L
from asmh.verify.api import ProtectedTestJobs, protected_test_binds, review_request_port
from asmh.verify.jobs import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_service as TVS
from tests.dev.test_cr0020_launch_configuration import PORT
from tests.dev.test_verify_protected_store import clock, roles
from tests.dev.test_verify_test_jobs import BUDGET, Plane, compilation

BODY = b"import os\n\n\ndef test_port():\n    assert os.environ['ASMH_TARGET_PORT'] == '9090'\n"
LAUNCH = {"settings": {"PORT": "9090"}}


class Launched:
    def __init__(self):
        self.pl = Plane()
        p = self.pl.p
        self.crit = f"{self.pl.rid}.AC1"
        conf = [dict(PORT, criteria=[self.crit])]
        comp = compilation(p.prj, self.pl.rid, [("TO-PORT", 2, [self.crit])])
        comp["test_obligations"][0]["launch_settings"] = ["PORT"]
        comp["configuration"] = conf
        self.store = ProtectedTestStore(p.prj, clock, human_roles=roles)
        rec = TVS.ptest(self.crit, BODY, "TO-PORT")
        rec.update(project_id=p.prj, requirement={"id": self.pl.rid, "version": 1}, mode="BLACK_BOX",
                   launch=copy.deepcopy(LAUNCH))
        self.test = rec
        self.handle = self.store.admit(CONTROLLER, rec, BODY, critical=True, approved_criteria=[self.crit],
                                       obligation={"id": "TO-PORT", "criteria": [self.crit], "tier": 2,
                                                   "contract": {"polarity": "POSITIVE"}, "launch_settings": ["PORT"]},
                                       configuration=conf)
        self.pl.stores[p.prj] = self.store
        fixture, IF.protected_tests = IF.protected_tests, lambda *a, **k: None   # this test's own launched test only
        try:
            IF.manual_design(p, comp)
        finally:
            IF.protected_tests = fixture
        p.cp.subject_binds["protected_test"] = protected_test_binds(lambda pid: self.pl.stores.get(pid))
        self.jobs = ProtectedTestJobs(p.eng, p.clock.iso, BUDGET, lambda pid: self.pl.stores.get(pid),
                                      approvals=p.approvals)

    def request(self, test=None):
        return review_request_port(self.pl.p.approvals, lambda pid: self.pl.stores.get(pid))(
            self.pl.p.prj, self.handle, test or self.test, {})


@pytest.fixture
def w():
    return Launched()


DIGEST = L.launch_configuration_digest(LAUNCH["settings"])


def test_a_launched_test_is_requested_granted_and_bound_end_to_end(w):
    rid = w.request()
    rec = w.pl.p.approvals.record(rid)
    assert rec["binds"]["artifact_digests"] == [bytes_digest(BODY), DIGEST]       # reviewed with the body
    assert rec["binds"]["requirement_versions"] == [{"id": w.pl.rid, "version": 1}]
    assert w.store.review_binding_problems(w.handle, rec) == []
    assert w.jobs.bind_reviews(w.pl.p.prj) == [{"handle": w.handle, "approval": rid, "action": "REQUESTED"}]
    w.pl.p.grant(rid, IF.REVIEWER)                     # B's binds_digest_current reads review_binds_now: same binds
    assert w.jobs.bind_reviews(w.pl.p.prj) == [{"handle": w.handle, "approval": rid, "action": "BOUND"}]
    assert w.store.usable_for_pass(w.handle)
    assert w.store.obligation_status(CONTROLLER, purpose="P07", obligation_ids=["TO-PORT"]) == {"TO-PORT": "READY"}


def test_the_request_is_built_from_the_admitted_test_never_the_callers_copy(w):
    stripped = {k: v for k, v in w.test.items() if k != "launch"}       # a caller that dropped the launch
    rec = w.pl.p.approvals.record(w.request(stripped))
    assert DIGEST in rec["binds"]["artifact_digests"]
    other = dict(w.test, body=dict(w.test["body"], content_digest="sha256:" + "0" * 64))
    with pytest.raises(Conflict):
        w.request(other)


def test_a_requirement_change_re_requests_with_the_launch_and_the_operator_sees_the_same_binds(w):
    a = w.request()
    w.pl.p.grant(a, IF.REVIEWER)
    assert w.jobs.bind_reviews(w.pl.p.prj)[0]["action"] == "BOUND"
    w.store.requirement_changed(CONTROLLER, w.pl.rid, 2)                      # STALE until re-reviewed
    (b,) = w.jobs.bind_reviews(w.pl.p.prj)
    assert b["action"] == "REQUESTED_NEW"
    binds = w.pl.p.approvals.record(b["approval"])["binds"]
    assert binds["artifact_digests"] == [bytes_digest(BODY), DIGEST]
    assert binds["requirement_versions"] == [{"id": w.pl.rid, "version": 2}]
    f = w.store.review_facts(CONTROLLER, w.handle, purpose="t")
    assert f["binds"] == thaw(binds) and f["launch"] == LAUNCH and f["launch_configuration_digest"] == DIGEST
    assert f["binds"] == w.store.review_binds_now(CONTROLLER, w.handle, purpose="t")


def test_a_default_launch_test_still_binds_the_body_only():
    pl = Plane()
    from tests.dev.test_verify_test_jobs import _critical
    s, h = _critical(pl)
    f = s.review_facts(CONTROLLER, h, purpose="t")
    assert "launch" not in f and len(f["binds"]["artifact_digests"]) == 1


@pytest.mark.parametrize("accepted", [True, False])
@pytest.mark.parametrize("change", ["dropped", "narrowed"])
def test_a_test_the_new_design_cannot_launch_is_replaced(w, accepted, change):
    """FR-07-5: the obligation keeps its id when only the startup settings change. The old test stayed READY, or its granted
    review was refused at every step; no new test was ever ordered."""
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView
    pl, prj = w.pl, w.pl.p.prj
    pl.p.grant(w.request(), IF.REVIEWER)
    if accepted:
        assert w.jobs.bind_reviews(prj)[0]["action"] == "BOUND"
    with pl.p.store.read() as u:
        rec = current_design_record(ReadView(u), prj)
    comp = copy.deepcopy(thaw(rec.data)["content"])
    if change == "dropped":
        comp["test_obligations"][0].pop("launch_settings")
        comp["configuration"] = []
    else:
        comp["configuration"][0]["range"] = {"min": 1024, "max": 8999}
    fixture, IF.protected_tests = IF.protected_tests, lambda *a, **k: None
    try:
        IF.manual_design(pl.p, comp, rid=rec.entity_id, version=rec.version, review=False)
        assert not [a for a in w.jobs.order_missing(prj) if a["action"] == "RETIRED"]      # nobody accepted this design yet
        with pl.p.store.read() as u:
            IF.review_design(pl.p, current_design_record(ReadView(u), prj))
    finally:
        IF.protected_tests = fixture
    acts = w.jobs.order_missing(prj)
    assert [a["handle"] for a in acts if a["action"] == "RETIRED"] == [w.handle]
    assert [a["obligation"] for a in acts if a["action"] == "ORDERED"] == ["TO-PORT"]
    assert not w.store.usable_for_pass(w.handle) and w.jobs.bind_reviews(prj) == []
    assert not [a for a in w.jobs.order_missing(prj) if a["action"] in ("RETIRED", "ORDERED")]


def test_a_new_design_with_the_same_settings_keeps_the_test(w):
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView
    w.pl.p.grant(w.request(), IF.REVIEWER)
    w.jobs.bind_reviews(w.pl.p.prj)
    with w.pl.p.store.read() as u:
        rec = current_design_record(ReadView(u), w.pl.p.prj)
    comp = dict(copy.deepcopy(thaw(rec.data)["content"]), version=2)
    fixture, IF.protected_tests = IF.protected_tests, lambda *a, **k: None
    try:
        IF.manual_design(w.pl.p, comp, rid=rec.entity_id, version=rec.version)
    finally:
        IF.protected_tests = fixture
    assert w.jobs.order_missing(w.pl.p.prj) == [] and w.store.usable_for_pass(w.handle)
