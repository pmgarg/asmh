"""CR-0137 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-RL-06, AT-FR-POL-06: the control plane's side of a person's signed yes
to a deployment (asmh/sched/release_permits.py), and the owner's word on a lost source history (CR-0130). What the deployer does with the signature:
tests/dev/test_deploy_service.py; both together with real releases: tests/dev/test_release_pipeline.py.

Real: the owner's inbox, the signature, the log, the approval service with its guards. STAND-IN: the release itself (its manifest, its parameters and what its approval binds are
given by hand). Trusts: the owners' register, the approval service. Untrusted: the files. Probed: no signature, another person, another project, each named part changed, a
release that changed after the question, a signature whose hours are over, a yes that was given without a signature, a withdrawal."""
from __future__ import annotations

import json
import shlex
from datetime import timedelta
from itertools import pairwise
from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView, ValidationError, new_id
from asmh.release.api import approves
from asmh.sched import release_permits as RP
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_late_owner_operations import Inbox, later_machines
from tests.dev.test_phase2_research import plane, records  # noqa: F401
from tests.dev.test_phase2_research_sources import desk  # noqa: F401
from tests.dev.test_phase5_research import research  # noqa: F401

FILE, POLICY = "sha256:" + "a" * 64, "sha256:" + "7" * 64
OWNER = {"id": "olivia", "kind": "human"}


class Asked:
    """A composed plane whose release `rel` waits for a yes, and the owner's inbox."""
    made = {"authors": [new_id("run")], "reviewers": ["quinn"]}

    def __init__(self, f, root, monkeypatch):
        self.f, self.cp, self.box, self.rel = f, f.cp, Inbox(f, root), new_id("rel")
        self.binds = {"requirement_versions": [], "artifact_digests": [FILE], "evidence_ids": [new_id("evd")]}
        self.params, self.state, revoked = {"release_id": self.rel, "authorisation": 1}, "READY_FOR_PRODUCTION_APPROVAL", set()
        self.manifest = {"release_id": self.rel, "artifacts": [{"digest": FILE}]}
        guards = f.cp.approval_guards
        monkeypatch.setitem(guards.subject_binds, "release", lambda view, i: self.binds if i == self.rel else None)
        monkeypatch.setattr(guards, "revoked_evidence", lambda: revoked)
        monkeypatch.setattr(RP, "manifest_of", lambda view, rid: self.manifest)
        monkeypatch.setattr(f.cp.release_machine, "params", lambda view, rel, kind: dict(self.params))
        with f.cp.store.transaction() as u:
            from asmh.core.api import projection
            u.projections.put(projection("release", self.rel, self.state, 1, {"project_id": f.prj}), expected_version=0)
        bundle = SimpleNamespace(ref=lambda: {"version": "1", "digest": POLICY})
        monkeypatch.setattr(f.cp, "policy_engine", SimpleNamespace(registry=SimpleNamespace(active=lambda: (bundle, None))))
        self.permits = RP.ReleasePermits(f.cp, f.prj)
        f.cp.release_paths[f.prj] = SimpleNamespace(permits=self.permits, signed_only=True)
        self.approval = self.asks()

    def asks(self):
        return self.cp.approvals.request(project_id=self.f.prj, kind="RELEASE", scope={"action": "release.promote", "target": self.rel}, binds=self.binds,
                                         subject=("release", self.rel), requested_by={"id": "asmh-release-controller", "kind": "service"}, **self.made)

    def question(self):
        """The command that the owner is shown, as its target."""
        self.box.ops.step(self.f.prj)
        rows = json.loads((self.box.dir / "questions.json").read_text()).get("releases", [])
        return [dict(w.split("=", 1) for flag, w in pairwise(shlex.split(r["sign"])) if flag == "--target") for r in rows]

    def of(self):
        with self.cp.store.read() as u:
            return self.permits.of(ReadView(u), self.rel, "RELEASE")

    def state_of(self):
        with self.cp.store.read() as u:
            return u.projections.get("approval", self.approval).state


@pytest.fixture
def asked(plane, tmp_path, monkeypatch):  # noqa: F811
    later_machines(monkeypatch)
    f = plane(phase=5, enabled_phase=5)
    f.new_product()
    return Asked(f, tmp_path, monkeypatch)


def test_the_owner_signs_what_is_shown_and_the_signature_goes_with_the_order(asked):
    (target,) = asked.question()
    assert target == {**approves("PRODUCTION", asked.manifest, asked.params, approval_id=asked.approval, binds=asked.binds, policy=POLICY, reviewers=["quinn"]), "reason": "TEXT"}
    assert asked.of() is None
    for what, bad in asked.box.refused_forms("RELEASE_APPROVAL", "approve", target):
        assert "refused" in asked.box.put(bad) and asked.state_of() == "REQUESTED", what
    for part in (*approves("PRODUCTION", asked.manifest, asked.params, approval_id="", binds=asked.binds, policy=POLICY, reviewers=["quinn"]), "more"):
        assert "refused" in asked.box.give("RELEASE_APPROVAL", "approve", {**target, part: "x"}) and asked.state_of() == "REQUESTED", part
    signed = asked.box.sign("RELEASE_APPROVAL", "approve", target)
    assert "applied" in asked.box.put(signed) and asked.state_of() == "GRANTED"
    assert asked.of() == {"signed": signed, "binds": {**asked.of()["binds"], **asked.binds}} and asked.question() == []
    assert "single use" in asked.box.put(signed)


def test_the_person_signs_who_may_not_approve(asked):
    """FR-POL-06, CR-0137: who reviewed a change or asked for the approval stands in what is signed, so the deployer does not need the control plane's word for it."""
    say = lambda **a: RP.kept_apart({"authors": [], "reviewers": [], "created_by": {"id": "asmh-release-controller", "kind": "service"}, **a})  # noqa: E731
    assert say() == [] and say(authors=[new_id("run"), "carl"], reviewers=["quinn"], created_by={"id": "vera", "kind": "human"}) == ["carl", "quinn", "vera"]
    sign = lambda who: approves("PRODUCTION", asked.manifest, asked.params, approval_id="a", binds=asked.binds, policy=POLICY, reviewers=who)["reviewers"]  # noqa: E731
    assert sign([]) == "nobody" and sign(["Quinn ", "human:vera", "quinn"]) == "quinn;vera"
    with pytest.raises(ValidationError, match="semicolon"):
        sign(["quinn;olivia"])


def test_a_yes_without_a_signature_goes_on_nowhere_and_is_signed_by_the_same_person(asked):
    """What a session of the control plane granted is no permission for the deployer: the guard says what is missing."""
    with asked.cp.store.read() as u:
        digest = u.projections.get("approval", asked.approval).data["binds_digest"]
    asked.cp.approvals.grant(asked.approval, OWNER, digest)

    def missing():
        with asked.cp.store.read() as u:
            return asked.permits.missing(ReadView(u), asked.rel, "RELEASE")
    assert "no person's signature approves this RELEASE" in missing()
    (target,) = asked.question()
    assert "applied" in asked.box.give("RELEASE_APPROVAL", "approve", target) and missing() is None


def test_a_signature_ends_with_its_hours_and_with_any_change_of_the_release(asked, monkeypatch):
    (target,) = asked.question()
    assert "applied" in asked.box.give("RELEASE_APPROVAL", "approve", target) and asked.of() is not None
    asked.params["authorisation"] = 2                                     # it goes there a second time: the person is asked again
    assert asked.of() is None and asked.question()[0]["intent"] != target["intent"]
    asked.params["authorisation"] = 1
    assert asked.of() is not None
    now = asked.box.ops.now
    monkeypatch.setattr(asked.box.ops, "now", lambda: now() + timedelta(hours=2))
    assert asked.of() is None
    monkeypatch.undo()


def test_the_owner_takes_a_yes_back(asked):
    (target,) = asked.question()
    assert "applied" in asked.box.give("RELEASE_APPROVAL", "approve", target)
    assert "refused" in asked.box.give("RELEASE_APPROVAL", "withdraw", {"approval": new_id("apr"), "reason": "x"}) and asked.of() is not None
    assert "applied" in asked.box.give("RELEASE_APPROVAL", "withdraw", {"approval": asked.approval, "reason": "a fault was found"})
    assert asked.of() is None and asked.state_of() == "REVOKED"
    asked.approval = asked.asks()                                         # a request that waits is denied by the same word
    assert "applied" in asked.box.give("RELEASE_APPROVAL", "withdraw", {"approval": asked.approval, "reason": "not this one"}) and asked.state_of() == "DENIED"


def test_the_word_on_a_lost_source_history_is_kept_for_the_build_service(asked):
    """CR-0130: it changes nothing here. The build service reads the signature itself (tests/dev/test_source_proof.py)."""
    target = {"history": "hst_" + "1" * 32, "trust": "sha256:" + "2" * 64, "reason": "the disk was lost"}
    assert "refused" in asked.box.give("SOURCE_HISTORY", "begin", {**target, "more": "x"})
    signed = asked.box.sign("SOURCE_HISTORY", "begin", target)
    assert "applied" in asked.box.put(signed)
    with asked.cp.store.read() as u:
        kept = [p.data for p in u.projections.list("record:owner_operation") if p.data["capability"] == "SOURCE_HISTORY"]
    assert [json.loads(json.dumps(k["envelope"], default=dict)) for k in kept] == [json.loads(json.dumps(signed))]
