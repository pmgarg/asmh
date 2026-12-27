"""CR-0079 (P2C-05): a question about a dependency is answered by the registered security approver, a person who is not the owner; unknown licences
stay a question, prohibited ones stay refused, and no agent, service or other key answers. One real store and plane, the real signing round."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, PolicyDenied, ValidationError, record_digest, thaw
from asmh.evals import approval_review as AR
from asmh.evals.reviewers import (EVALUATION_SERVICE, INDEPENDENT_VERIFIER, OWNER_APPROVER, SECURITY_APPROVER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh, load_credential)
from asmh.policy.api import Directory
from tests.dev import test_dep_controller as TDC
from tests.dev import test_integration_flow as F
from tests.dev.test_cp23_trial_requirement_review import _confirm, _owner
from tests.dev.test_p2_internal_review_round_routes import O, Round, dependency_ask

NEHA = "neha-security"


def key(d: Path, identity: str, role: str):
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    f = d / f"{identity}-{role}.json"
    return _provision_ssh(f, identity, role, now=None, passphrase=""), f


@pytest.fixture()
def world(tmp_path):
    p = F.Platform(InMemoryStateStore(), directory=Directory({**F.DIRECTORY.principals, NEHA: {"kind": "human", "roles": ["security_approver"]}}),
                   deployed_phase=2)
    F.to_requirements(p)
    r = Round(p, tmp_path)
    entry, cred = key(tmp_path / "security", NEHA, SECURITY_APPROVER)
    r.port.trust = ReviewerTrust(ReviewerRegister([*({**e, "person": "Olivia O"} for e in r.port.trust.register.entries), {**entry, "person": "Neha N"}]))
    port = AR.ApprovalReviewPort(tmp_path / "unused", r.port.trust, log=lambda s: None)
    assert port.principals[NEHA] == {"kind": "human", "roles": ["security_approver"]}
    return p, r, cred


def state(p, rid):
    return next(a for a in p.listing("approval") if a.entity_id == rid)


def test_the_security_approver_answers_in_the_round_and_the_owners_key_cannot(world, monkeypatch):
    p, r, neha = world
    rid = dependency_ask(p, "security_approver")
    r.turn()
    (w,) = r.port.waiting()
    assert w["signer_roles"] == [SECURITY_APPROVER] and O.no_signer(r.reviews) == []
    signed = r.answer()                                                # the owner signs the round's file: this item is left for the other person
    assert signed == {"signed": [], "left_open": [f"approval/{rid}"]}
    r.turn()
    assert state(p, rid).state == "REQUESTED"
    r.cred = neha
    monkeypatch.setattr(O.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda *_a: "DENY")            # the packet of this test shows no dependency view: it can only be denied
    assert r.answer()["signed"] == [f"approval/{rid}"]
    r.turn()
    a = state(p, rid)
    assert a.state == "DENIED" and thaw(a.data)["approver"]["id"] == NEHA, thaw(a.data)


def test_the_grant_binds_the_exact_view_the_person_was_shown(world, monkeypatch):
    p, r, r.cred = world
    view = {"scope": "product", "closure": [{"ecosystem": "pypi", "name": "asmhlic", "version": "1.0.0", "sha256": "sha256:" + "2" * 64,
                                             "facts": {"versions": {"1.0.0": {"licence": None}}}, "decision": "ASK", "rules": ["UNKNOWN_FACT"]}]}
    vd = record_digest(view)
    p.eng.put_record(AR.VIEW_RECORD.removeprefix("record:"), F.new_id("art"), {"project_id": p.prj, "view": view}, project_id=p.prj,
                     actor={"id": "asmh-dependency-controller", "kind": "service"}, idempotency_key="view-1")
    rid = p.cp.approvals.request(project_id=p.prj, kind="ASK", required_role="security_approver", scope={"action": "dep.admit", "target": "closure",
                                 "params_digest": vd}, subject=("policy_scope", vd), binds={"artifact_digests": [vd]}, authors=["run-1"],
                                 requested_by={"id": "asmh-dependency-controller", "kind": "service"}, expires_in_s=3600)
    p.cp.approval_guards.subject_binds["policy_scope"] = lambda _view, subject: {"artifact_digests": [subject]}      # no policy engine is composed here
    r.turn()
    monkeypatch.setattr(O.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda *_a: "APPROVE")
    r.answer()
    assert '"licence": null' in json.dumps(json.loads(Path(next((r.reviews / "approvals").glob("*/packet.json"))).read_text()))
    r.turn()
    a = thaw(state(p, rid).data)
    assert state(p, rid).state == "GRANTED", r.port.refused
    assert a["approver"]["id"] == NEHA and a["scope"]["params_digest"] == vd


def test_a_file_signed_with_another_key_never_counts(world):
    p, r, neha = world
    rid = dependency_ask(p, "security_approver")
    r.turn()
    packet = json.loads(Path(r.port.waiting()[0]["packet"]).read_text())
    cred, own = load_credential(neha), load_credential(r.cred)
    body = AR.decision_body(packet, "DENY", identity=NEHA, role=SECURITY_APPROVER, key_id=cred.key_id)
    good = AR.sign_decision(body, cred, _confirm)
    assert AR.verify_decision(good, packet, r.port.trust)["verdict"] == "DENY"
    stranger = load_credential(key(r.tmp / "x", "mallory", SECURITY_APPROVER)[1])
    outside = AR.sign_decision(AR.decision_body(packet, "DENY", identity="mallory", role=SECURITY_APPROVER, key_id=stranger.key_id), stranger, _confirm)
    lying = {**good, "body": {**body, "reviewer": {"identity": own.identity, "role": SECURITY_APPROVER, "key_id": own.key_id}}}
    for bad in (outside, lying, {**good, "body": {**body, "verdict": "APPROVE"}}):
        with pytest.raises((PolicyDenied, ValidationError)):
            AR.verify_decision(bad, packet, r.port.trust)
    for who in ({"id": "builder-1", "kind": "agent_role"}, {"id": "asmh-dependency-controller", "kind": "service"}, {"id": own.identity, "kind": "human"}):
        with pytest.raises(AsmhError):                                # nor through the service: an agent, the requester, the owner
            p.cp.approvals.grant(rid, who, packet["binds_digest"])
    assert state(p, rid).state == "REQUESTED"


def test_the_role_alone_answers_nothing_without_a_signed_decision(world):
    """V-UE-05: a session of the API or the command line is no signed decision, whoever holds the role in the directory."""
    p, _r, _neha = world
    rid = dependency_ask(p, "security_approver")
    binds, who = thaw(state(p, rid).data)["binds_digest"], {"id": NEHA, "kind": "human"}
    item = {"decision": "sha256:" + "4" * 64, "item": rid, "verdict": "APPROVE", "signer": NEHA}
    for decide in (lambda: p.cp.approvals.grant(rid, who, binds), lambda: p.cp.approvals.deny(rid, who),
                   lambda: p.cp.approvals.grant(rid, who, binds, decision={**item, "decision": "yes"})):
        with pytest.raises(PolicyDenied, match="signed round only"):
            decide()
    p.cp.directory.principals[NEHA] = {"kind": "human", "roles": ["security_approver", "owner"]}
    with pytest.raises(PolicyDenied, match="needs another person"):                     # one person in both duties, by the directory
        p.cp.approvals.grant(rid, who, binds, decision=item)
    assert state(p, rid).state == "REQUESTED"
    p.cp.directory.principals[NEHA] = {"kind": "human", "roles": ["security_approver"]}
    p.cp.approvals.deny(rid, who, decision={**item, "verdict": "DENY"})                  # the signed answer counts; the round's grant is shown above
    assert state(p, rid).state == "DENIED"


@pytest.mark.parametrize("name", ["Neha-Security", " neha-security", "NEHA-SECURITY "])
def test_the_owner_under_another_spelling_is_still_the_owner(world, name):
    """V-WD-04: the directory's names are compared as the register compares them: without case and outer spaces."""
    p, _r, _neha = world
    rid = dependency_ask(p, "security_approver")
    p.cp.directory.principals[name] = {"kind": "human", "roles": ["owner"]}
    item = {"decision": "sha256:" + "4" * 64, "item": rid, "verdict": "DENY", "signer": NEHA}
    with pytest.raises(PolicyDenied, match="needs another person"):
        p.cp.approvals.deny(rid, {"id": NEHA, "kind": "human"}, decision=item)
    assert state(p, rid).state == "REQUESTED"


@pytest.mark.parametrize("over", [{"status": "REVOKED"}, {"expires_at": "2026-01-01T00:00:00Z"}, None])
def test_a_key_that_no_longer_counts_is_named_at_once(world, tmp_path, over):
    """V-WD-04: a withdrawn or expired key answers nothing, so nobody waits for it: the packet says which role is missing."""
    p, r, _neha = world
    known = r.port.trust.register.entries
    r.port.trust = ReviewerTrust(ReviewerRegister([{**e, **over} if over and e["role"] == SECURITY_APPROVER else e for e in known]))
    port = AR.ApprovalReviewPort(tmp_path / "unused2", r.port.trust, log=lambda s: None)
    assert ("security_approver" in (port.principals.get(NEHA) or {"roles": []})["roles"]) is (over is None)
    rid = dependency_ask(p, "security_approver")
    r.turn()
    (w,) = r.port.waiting()
    assert w["approval"] == rid
    if over is None:
        assert w["signer_roles"] == [SECURITY_APPROVER] and O.no_signer(r.reviews) == []
    else:
        assert w["signer_roles"] == [] and "role security_approver" in w["sign"] and "has not expired" in w["sign"]
        assert "security_approver" in O.no_signer(r.reviews)[0]


@pytest.mark.parametrize("ended", [{"expires_at": "2026-01-01T00:00:00Z"}, {"status": "REVOKED", "revoked_at": "2026-01-01T00:00:00Z", "revocation_reason": "lost"}])
def test_an_owner_whose_key_has_ended_is_still_the_owner(tmp_path, ended):
    """V-WDD-05: while the owner's key was expired or revoked, a second key of the same person answered."""
    tmp_path.chmod(0o700)
    neha, olivia, oscar = (_provision_ssh(tmp_path / f"{who}.json", who, role, now=None, passphrase="") for who, role in (
        (NEHA, SECURITY_APPROVER), ("olivia", OWNER_APPROVER), ("oscar", OWNER_APPROVER)))

    def problem(person, *owners):
        return ReviewerRegister([{**neha, "person": person}, *owners]).security_approver_problem(NEHA)
    old, new = {**olivia, "person": "Olivia O", **ended}, {**oscar, "person": "Oscar P"}
    assert "is the person who holds the owner's key" in problem("Olivia O", old) and "is the person who holds the owner's key" in problem("Olivia O", old, new)
    assert problem("Neha N", old) is None and problem("Neha N", old, new) is None
    assert "does not say which person" in problem("Neha N", {**olivia, **ended}, new)
    assert "names no owner" in problem("Neha N")


@pytest.mark.parametrize("security,owner,why", [
    ("Olivia O", "Olivia O", "is the person who holds the owner's key"), (" olivia o", "Olivia O", "is the person who holds the owner's key"),
    (None, "Olivia O", "does not say which person"), ("Neha N", None, "does not say which person"), ("Neha N", "Olivia O", None)])
def test_the_register_shows_that_another_person_than_the_owner_answers(world, tmp_path, security, owner, why):
    """Two names of one person: the owner could give the exception to themselves with a second key (answer E, CR-0083's field ``person``)."""
    p, r, neha = world
    names, log = {SECURITY_APPROVER: security, OWNER_APPROVER: owner}, []
    bare = [{k: v for k, v in e.items() if k != "person"} for e in r.port.trust.register.entries]
    r.port.trust = ReviewerTrust(ReviewerRegister([{**e, **({"person": names[e["role"]]} if names[e["role"]] else {})} for e in bare]))
    port = AR.ApprovalReviewPort(tmp_path / "unused3", r.port.trust, log=log.append)
    assert (NEHA in port.principals) is (why is None) and (why or "") in "".join(log)
    dependency_ask(p, "security_approver")
    r.turn()
    (w,) = r.port.waiting()
    packet, cred = json.loads(Path(w["packet"]).read_text()), load_credential(neha)
    signed = AR.sign_decision(AR.decision_body(packet, "DENY", identity=NEHA, role=SECURITY_APPROVER, key_id=cred.key_id), cred, _confirm)
    if why is None:
        assert w["signer_roles"] == [SECURITY_APPROVER] and AR.verify_decision(signed, packet, r.port.trust)["verdict"] == "DENY"
        return
    assert w["signer_roles"] == [] and "two different persons" in w["sign"]                   # said at once; nobody waits for a file
    with pytest.raises(PolicyDenied, match=why):
        AR.verify_decision(signed, packet, r.port.trust)


def test_a_change_of_the_policy_is_not_answered_with_this_key(world):
    p, r, _ = world
    dependency_ask(p, "security_approver")
    r.turn()
    packet = json.loads(Path(r.port.waiting()[0]["packet"]).read_text())
    assert AR.signer_roles(packet) == (SECURITY_APPROVER,)
    assert AR.signer_roles({**packet, "approval": {**packet["approval"], "kind": "POLICY_CHANGE"}}) == ()


def test_the_register_keeps_the_duties_apart(tmp_path):
    entry = lambda who, role: key(tmp_path / role, who, role)[0]  # noqa: E731
    sam = entry("sam", SECURITY_APPROVER)
    for other in (OWNER_APPROVER, EVALUATION_SERVICE):
        with pytest.raises(ValidationError, match="security approver"):
            ReviewerRegister([sam, entry("sam", other)])
    for same in ("Sam", " sam", "SAM"):                                 # one person under another spelling
        with pytest.raises(ValidationError, match="security approver"):
            ReviewerRegister([sam, entry(same, OWNER_APPROVER)])
    ReviewerRegister([entry("ada", SECURITY_APPROVER), entry("ada", INDEPENDENT_VERIFIER), _owner(tmp_path / "o")[0]])
    for who in ("claude", "claude ", "asmh-eval-operator", "ASMH-Eval-Operator ", "asmh-evaluation-service"):
        with pytest.raises(PolicyDenied):
            key(tmp_path / "no", who, SECURITY_APPROVER)


env = TDC.env


@pytest.mark.parametrize("licence, answer", [(None, "ASK"), ("LicenseRef-unknown", "ASK"), ("AGPL-3.0-only", "DENY")])
def test_an_unknown_licence_is_asked_and_a_prohibited_one_never(env, licence, answer):  # noqa: F811
    ctl, reg, w, _ = env
    reg.add("asmhlic", "1.0.0", "X = 1\n")
    reg.projects["asmhlic"]["1.0.0"]["licence"] = licence
    lock = [{"name": "asmhlic", "version": "1.0.0"}]
    if answer == "DENY":
        with pytest.raises(TDC.InstallRefused, match="LICENCE_NOT_PERMITTED"):
            ctl.request(lock, root="asmhlic", subject=TDC.AGENT)
        with w.engine.store.read() as u:
            assert u.projections.list("approval") == []                # refused, never put to a person
        return
    out = ctl.request(lock, root="asmhlic", subject=TDC.AGENT)
    rec = w.svc.record(out.approval_id)
    assert out.status == "APPROVAL_REQUIRED" and (rec["kind"], rec["required_role"]) == ("ASK", "security_approver"), out
    assert ctl.request(lock, root="asmhlic", subject=TDC.AGENT).approval_id == out.approval_id                # still a question
