"""CR-0021 (B part, owner-approved 2026-12-16 16:17 UTC; condition 6 and 9).

* An ambiguity, conflict or exclusion about a part of the original request is resolved only by the owner: an ASK
  approval for the `owner` role on subject ("request_resolution", <record id>), decided by a human holding `owner`.
  The evaluation operator, agents, services, the requester and every other role are refused.
* The decision binds the resolution record, request and part digests (C's provider); any change makes it stale.
* The SPEC approval binds the coverage report digest (C's requirement_binds artifact_digests): a stale report makes
  the SPEC approval not current and its grant refused.
Real transition engine, approval guards and service; the binds providers stand in for workstream C's."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.core.api import Command, ReadView, ValidationError
from asmh.policy.api import (EVAL_OPERATOR_ACTOR, EVAL_OPERATOR_ID, OWNER_RESOLUTION_KIND, OWNER_RESOLUTION_ROLE,
                             OWNER_RESOLUTION_SUBJECTS, Directory)
from tests.dev.policy_fixtures import PRJ
from tests.dev.test_approvals import DIRECTORY, World, guard_fails, H, store  # noqa: F401

DIR = Directory({**DIRECTORY.principals, EVAL_OPERATOR_ID: {"kind": "evaluation_operator", "roles": []}})
RES = "art_01J00000000000000000000021"
REQUEST_D, PART_D, RECORD_D = ("sha256:" + c * 64 for c in "abc")
ELICITATION = {"id": "tsk_01J00000000000000000000021", "kind": "service"}


@pytest.fixture
def w(store):  # noqa: F811
    w = World(store, directory=DIR)
    w.binds["request_resolution"] = {RES: {"artifact_digests": [RECORD_D, REQUEST_D, PART_D]}}
    tbl = w.binds["request_resolution"]
    w.g.subject_binds["request_resolution"] = lambda view, sid: tbl.get(sid)
    return w


def ask(w, *, requested_by=ELICITATION, **kw):
    return w.svc.request(project_id=PRJ, kind=kw.pop("kind", "ASK"), scope={"action": "request.resolve",
                                                                           "target": f"request_resolution/{RES}"},
                         binds=w.binds["request_resolution"][RES], subject=("request_resolution", RES),
                         requested_by=requested_by, **kw)


def resolved(w):
    with w.store.read() as u:
        return w.g.owner_resolution_current(ReadView(u), PRJ, RES)


def test_names_agreed_with_c():
    assert OWNER_RESOLUTION_SUBJECTS == {"request_resolution"}
    assert (OWNER_RESOLUTION_KIND, OWNER_RESOLUTION_ROLE) == ("ASK", "owner")


def test_the_owner_resolves_a_request_part_bound_to_the_current_digests(w):
    rid = ask(w)
    assert w.svc.record(rid)["required_role"] == "owner"                 # the default role for ASK
    assert resolved(w) == (False, "no owner resolution bound to the current request, part and resolution digests")
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    assert w.svc.record(rid)["state"] == "GRANTED" and resolved(w) == (True, "")


@pytest.mark.parametrize("who", ["sec", "pat", "quinn", "rita", "wally"])
def test_every_other_human_role_is_refused(w, who):
    rid = ask(w)
    with guard_fails("only the owner resolves"):
        w.svc.grant(rid, H(who), w.svc.record(rid)["binds_digest"])
    assert w.svc.record(rid)["state"] == "REQUESTED" and not resolved(w)[0]


@pytest.mark.parametrize("who", [{"id": "builder-1", "kind": "agent_role"}, {"id": "builder-1", "kind": "human"},
                                 {"id": "asmh-integration-controller", "kind": "service"}])
def test_agents_and_services_are_refused_even_holding_owner(w, who):
    rid = ask(w)
    p = w.state("approval", rid)
    cmd = Command("approval", rid, "A01", p.version, dict(who), f"A01:{p.version}", PRJ,
                  guard_inputs={"approver": who["id"], "expected_binds_digest": p.data["binds_digest"]})
    with guard_fails("only the owner|agent, a service"):
        w.engine.transition(cmd)
    assert not resolved(w)[0]


def test_the_evaluation_operator_is_refused(w):
    rid = ask(w)
    p = w.state("approval", rid)
    for tid, gi in (("A01", {"expected_binds_digest": p.data["binds_digest"]}), ("A02", {"session": True})):
        cmd = Command("approval", rid, tid, p.version, dict(EVAL_OPERATOR_ACTOR), f"{tid}:{p.version}", PRJ,
                      guard_inputs={"approver": EVAL_OPERATOR_ID, **gi})
        with guard_fails("evaluation operator never resolves a request part"):
            w.engine.transition(cmd)
    assert w.svc.record(rid)["state"] == "REQUESTED"


def test_the_requester_is_refused_even_as_owner(w):
    rid = ask(w, requested_by=H("olivia"))
    with guard_fails("requester"):
        w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    w.svc.grant(rid, H("omar"), w.svc.record(rid)["binds_digest"])      # another owner may
    assert resolved(w)[0]


@pytest.mark.parametrize("bad", [{"kind": "SPEC"}, {"kind": "ESCALATION"}, {"required_role": "security_approver"},
                                 {"required_acknowledgements": ["asm-1"]}])
def test_a_resolution_request_of_another_shape_is_refused(w, bad):
    with pytest.raises(ValidationError):
        ask(w, **bad)


def test_a_resolution_must_bind_its_record_digest(w):
    for binds in ({"artifact_digests": []}, {}):
        w.binds["request_resolution"][RES] = binds
        with pytest.raises(ValidationError):
            ask(w)
    w.binds["request_resolution"][RES] = {"artifact_digests": [RECORD_D]}    # C's shape: one digest over the record
    rid = ask(w)
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    assert resolved(w)[0]


@pytest.mark.parametrize("change", ["request", "part", "record", "gone"])
def test_a_changed_request_part_or_resolution_makes_the_decision_stale(w, change):
    rid = ask(w)
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])
    assert resolved(w)[0]
    if change == "gone":
        del w.binds["request_resolution"][RES]                          # C's provider: None when stale
    else:
        new = "sha256:" + "d" * 64
        i = {"record": 0, "request": 1, "part": 2}[change]
        ds = list(w.binds["request_resolution"][RES]["artifact_digests"])
        ds[i] = new
        w.binds["request_resolution"][RES] = {"artifact_digests": ds}
    assert not resolved(w)[0]
    rid2 = None if change == "gone" else ask(w)
    if rid2 is not None:                                                 # a stale request cannot be granted either
        stale = w.svc.record(rid2)["binds_digest"]
        w.binds["request_resolution"][RES] = {"artifact_digests": [RECORD_D, REQUEST_D, PART_D]}
        with guard_fails("superseded digest"):
            w.svc.grant(rid2, H("olivia"), stale)


def test_a_stale_coverage_report_makes_the_spec_approval_not_current(w):
    """C's requirement_binds carries record_digest(coverage report) in artifact_digests (or None when the report is
    for another request or requirement version). The approval service needs nothing more: any change is a new binds
    digest, so the grant is refused and approval_current(SPEC) turns false."""
    req = w.requirement()
    cov = "sha256:" + "e" * 64
    w.binds["requirement"][req] = {"requirement_versions": [{"id": req, "version": 1}],
                                   "artifact_digests": ["sha256:" + "f" * 64, cov]}
    rid, _ = w.ask("SPEC", subject=("requirement", req))
    w.svc.grant(rid, H("olivia"), w.svc.record(rid)["binds_digest"])

    def current():
        with w.store.read() as u:
            return w.g.approval_current(NS(arg="SPEC", machine="requirement", entity=NS(entity_id=req),
                                           view=ReadView(u)))[0]
    assert current()
    w.binds["requirement"][req] = {**w.binds["requirement"][req],
                                   "artifact_digests": ["sha256:" + "f" * 64, "sha256:" + "0" * 64]}
    assert not current()                                                 # a new coverage report: not current
    del w.binds["requirement"][req]
    assert not current()                                                 # provider None (stale report): not current
