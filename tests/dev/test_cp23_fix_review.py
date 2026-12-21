"""Checkpoint 23 fix wave: the human REQUIREMENT_REVIEW and stakeholder map (C06.7, FR-RQ-13, FR-IN-03).

Findings: full-review-runtime Fruntime-01 (no channel for a real human; reviewer identity and HUMAN label asserted by the
caller), Fruntime-02 (FAIL/UNVERIFIABLE is a silent dead end), full-review-cold Fcold-03 (a decided review whose REVIEW
approval lapsed is never asked again) and Fcold-04 (the DEVELOPMENT label is never read by a qualified path).

What is now true:
* A person decides the review / confirms the map through ``tools/reviewer_cli.py requirement-review`` /
  ``stakeholder-map`` (packets the controller writes, decisions signed with the person's OWN registered key), ingested by
  ``asmh.evals.requirement_review.SignedRequirementReview.step`` through C's ``record_signed_quality_review`` /
  ``record_signed_stakeholder_map``; the SPEC approval is then granted through K4 ``approvals/{id}:grant`` by the bearer
  token's human. The reviewer is the SIGNER; only this path is labelled HUMAN. The in-process caller-named path is
  DEVELOPMENT and refuses HUMAN.
* DEFECTS denies the defective requirements' SPEC approvals (A02 -> Q03 -> DRAFT) and the CR-0016 SPEC_DENIED rework
  (bounded, escalated when exhausted) carries the defects with the reviewer's evidence; the revised set gets a new
  review.
* A decided review whose REVIEW approval lapsed is asked again (same binding) up to MAX_REVIEW_REASKS, then the owner is
  asked through the bounded WaitBounds ESCALATION (project held).
* The qualified trial's completion gate (QualifiedTrialRunner._qualification) re-verifies every gating review and the
  map as owner-signed HUMAN decisions against the reviewer register; DEVELOPMENT or unverifiable ones keep it from DONE.

TRUST ANCHORS (owner standing rule). What the check trusts, and who can write it:
* the reviewer register (ReviewerTrust over governance/reviewers/register.json): written only by the owner (protected
  path, ACTIVE/REVOKED entries; HMAC keys held by the verifier, SSH-ED25519 public keys in the register);
* the signed decision / map confirmation: written by the person holding the key; checked by C for signature, exact
  confirmation phrase, signer role, and binding to the CURRENT review (project, review id, set digest recomputed from
  committed requirements, binding, checklist);
* committed controller records (record:requirement_review, record:stakeholder_map) written only by C's service actor;
  the qualified reader does not trust their ``use`` field: it re-verifies the kept signed decision and compares it with
  the record;
* B's approval states (A01/A02/expiry) and the trusted Directory (approver roles).
Probes in this file:
* ABSENT: no signature / no register composed -> refused (test_forged_or_unauthenticated_decisions_are_refused);
  no review at all -> qualified gate refuses (test_a_development_review_never_satisfies_the_qualified_path);
* EMPTY: an empty signed body, a decision with no verdicts -> refused;
* OLDER COPY (rollback): a correctly signed decision of an EARLIER set (stale review) -> refused at recording; an
  expired REVIEW approval -> re-asked, never silently stuck (test_a_decided_review_whose_approval_lapsed_is_asked_again);
* ALTERED TOGETHER WITH ITS OWN METADATA: verdicts edited after signing, signer identity swapped in the body, a record
  relabelled HUMAN with a valid signature of another review attached -> refused / not qualified;
* ALTERNATE PATH/ROUTE: the in-process ``record_quality_review``/``record_stakeholder_map`` with ``use="HUMAN"`` and a
  caller-named principal -> refused (PolicyDenied); a key that is not in the register or REVOKED -> refused; a
  non-owner key for the map -> refused.

Pre-fix evidence (run on the unchanged tree 59e8ba2, see the commit message): every test below failed there:
test_signed_cli_channel_end_to_end: ImportError asmh.evals.requirement_review (no channel; reviewer_cli has no
requirement-review command); test_forged_or_unauthenticated_decisions_are_refused: "DID NOT RAISE PolicyDenied"
for use="HUMAN"; test_fail_goes_back_for_revision_then_a_new_review_reaches_spec: SPEC approval stayed REQUESTED
(assert 'REQUESTED' == 'DENIED'); test_a_decided_review_whose_approval_lapsed_is_asked_again: ensure_quality_review
returned [] (no re-ask); test_a_development_review_never_satisfies_the_qualified_path: ImportError
qualified_review_problems.
"""
from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, ReadView, ValidationError, thaw
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, ReviewerRegister, ReviewerTrust,
                                  load_credential, provision)
from tests.dev.test_cp22d_requirement_review import all_pass, draft, smap
from tests.dev.test_integration_flow import OWNER, Platform, crit, to_requirements

ROOT_TOKEN = "t-olivia"


def _confirm(summary: str) -> str:
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


@pytest.fixture
def keys(tmp_path):
    """olivia (the directory owner) with her own OWNER_APPROVER key; rita (not in the register's owner role) with an
    INDEPENDENT_VERIFIER key; mallory with a key that is NOT registered."""
    out = {}
    entries = []
    files = {}
    for who, role in (("olivia", OWNER_APPROVER), ("rita", INDEPENDENT_VERIFIER), ("mallory", OWNER_APPROVER)):
        f = tmp_path / "keys" / f"{who}.json"
        if who == "olivia":
            # CR-0029: olivia's one OWNER_APPROVER key is the synthetic SSH-ED25519 key that also signs her projects'
            # data admissions (k5_fixtures; a register holds one ACTIVE key per identity and role, and a data admission
            # is verified with the register alone, so it cannot be an HMAC key)
            from tests.dev.k5_fixtures import synthetic_owner_credential_file, synthetic_owner_key
            entry, cred = synthetic_owner_key(who)
            entries.append(entry)
            out[who], files[who] = cred, synthetic_owner_credential_file(who)
            continue
        entries.append(provision(f, who, role))
        out[who], files[who] = load_credential(f), f
    trust = ReviewerTrust(ReviewerRegister(entries[:2]), [out["olivia"], out["rita"]])
    return SimpleNamespace(cred=out, trust=trust, files=files)


@pytest.fixture
def p(keys):
    s = InMemoryStateStore()
    yield _platform(s, keys)
    s.close()


def _platform(store, keys):
    """The plane with the owner's reviewer register composed (ControlPlane.reviewer_trust -> C's reviewer_trust)."""
    p = Platform(store)
    p.cp.reviewer_trust = p.req.reviewer_trust = keys.trust
    return p


def _submitted(p, n=1, map_=True):
    elic = to_requirements(p)
    if map_:
        p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rids = [draft(p, elic, title=f"Approve expense {i}", key=f"d{i}") for i in range(n)]
    for i, rid in enumerate(rids):
        assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                                 idempotency_key=f"s{i}") == "PROPOSED"
    return elic, rids


def _review_approval(p):
    return sorted((a for a in p.listing("approval") if a.data.get("kind") == "REVIEW"
                   and (a.data.get("subject") or {}).get("type") == "requirement_review"),
                  key=lambda a: a.data["created_at"])


def _sign_review(p, cred, verdicts=None, packet=None):
    from asmh.req.api import review_decision_body, sign_review_decision
    packet = packet or p.req.quality_review_packet(p.prj)
    v = verdicts or {i: {"verdict": "PASS", "evidence": f"read {i}"} for i in packet["items"]}
    body = review_decision_body(packet, v, identity=cred.identity, role=cred.role, key_id=cred.key_id)
    return sign_review_decision(body, cred, _confirm)


# --------------------------------------------------------------------------------------- Fruntime-01 channel

def test_signed_cli_channel_end_to_end(p, keys, tmp_path):
    """A real person: the owner confirms the stakeholder map and decides the review with reviewer_cli and her own key;
    the controller ingests both (reviewer = signer, use HUMAN); the SPEC approval is granted through K4 with the
    bearer token's authenticated principal; the qualified reader accepts the evidence."""
    from asmh.api.compose import build_api
    from asmh.evals.requirement_review import SignedRequirementReview
    from asmh.policy.api import HumanToken
    from asmh.req.api import qualified_review_problems
    import sys
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli

    rr = SignedRequirementReview(p.cp, tmp_path / "reviews", log=lambda m: None)
    elic = to_requirements(p)
    mp = rr.propose_map(p.prj, smap())
    assert reviewer_cli.main(["stakeholder-map", "--packet", str(mp), "--out", str(mp.with_name("stakeholder-map.json")),
                              "--credential-file", str(keys.files["olivia"])], confirm=_confirm) == 0
    rid = draft(p, elic, title="Approve expense", key="d1")
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key="s1") \
        == "PROPOSED"
    done = rr.step(p.prj)
    m = thaw(p.proj("record:stakeholder_map", p.prj).data)
    assert m["use"] == "HUMAN" and m["recorded_by"] == {"id": "olivia", "kind": "human"}, done
    assert m["authentication"]["path"] == "SIGNED_REVIEWER_KEY"
    (ra,) = _review_approval(p)
    pf = tmp_path / "reviews" / p.prj / ra.data["subject"]["id"] / "packet.json"
    packet = json.loads(pf.read_text())
    verdicts = [f"{i}=PASS:read the statement and criteria for {i}" for i in packet["items"]]
    assert reviewer_cli.main(["requirement-review", "--packet", str(pf), "--out", str(pf.with_name("decision.json")),
                              "--credential-file", str(keys.files["olivia"]), *sum((["--verdict", v] for v in verdicts),
                                                                                  [])], confirm=_confirm) == 0
    out = rr.step(p.prj)
    rv = thaw(p.proj("record:requirement_review", ra.data["subject"]["id"]).data)
    assert rv["status"] == "DECIDED" and rv["outcome"] == "PASS" and rv["use"] == "HUMAN", out
    assert rv["reviewer"] == {"id": "olivia", "kind": "human"}
    assert p.state("approval", ra.entity_id) == "GRANTED"
    assert p.proj("approval", ra.entity_id).data["approver"]["id"] == "olivia"
    spec = p.proj("requirement", rid).data["pending_spec_approval"]
    app = build_api(p.eng, verify_token={ROOT_TOKEN: HumanToken("olivia", project_roles={p.prj: frozenset({"owner"})})}.get,
                    approvals=p.cp.approvals, requirements=p.cp.requirements)
    resp = app.handle("POST", f"/v1/projects/{p.prj}/approvals/{spec}:grant",
                      headers={"Authorization": f"Bearer {ROOT_TOKEN}", "Idempotency-Key": "grant-spec-1"},
                      body={"expected_binds_digest": p.proj("approval", spec).data["binds_digest"]})
    assert resp.status == 202, resp.body
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", rid) == "APPROVED"
    with p.store.read() as u:
        assert qualified_review_problems(ReadView(u), p.prj, keys.trust) == []


def test_forged_or_unauthenticated_decisions_are_refused(p, keys):
    """The caller-named principal can never say HUMAN; a signed decision must verify against the register and answer
    exactly the current review; the stakeholder map only with the owner's key."""
    _, (rid,) = _submitted(p)
    assert thaw(p.proj("record:stakeholder_map", p.prj).data)["use"] == "DEVELOPMENT"     # caller-named: never HUMAN
    # ALTERNATE ROUTE: the in-process path with a HUMAN label (the probe's consistent forgery)
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer={"id": "olivia", "kind": "human"}, verdicts=all_pass([rid]),
                                    use="HUMAN", idempotency_key="forged")
    with pytest.raises(PolicyDenied):
        p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, use="HUMAN", idempotency_key="forged-map")
    from asmh.req.api import (review_decision_body, sign_review_decision, sign_stakeholder_map, stakeholder_map_body,
                              stakeholder_map_packet)
    good = _sign_review(p, keys.cred["olivia"])
    # ALTERED TOGETHER WITH ITS OWN METADATA: verdict edited after signing; signer swapped in the body
    edited = json.loads(json.dumps(good))
    item = edited["body"]["items"][0]
    edited["body"]["verdicts"][item] = {"verdict": "PASS", "evidence": "edited"}
    from asmh.req.signed_review import confirmation_phrase
    edited["confirmation"]["phrase"] = confirmation_phrase(edited["body"])     # consistent with its own content
    swapped = json.loads(json.dumps(good))
    swapped["body"]["reviewer"] = {**swapped["body"]["reviewer"], "identity": "rita"}
    swapped["confirmation"]["phrase"] = confirmation_phrase(swapped["body"])
    # ALTERNATE KEY: not in the register
    unregistered = _sign_review(p, keys.cred["mallory"])
    # ABSENT / EMPTY
    absent = {"body": good["body"], "confirmation": good["confirmation"]}
    empty = {"body": {}, "signature": good["signature"]}
    for bad in (edited, swapped, unregistered, absent, empty, None):
        with pytest.raises((PolicyDenied, ValidationError)):
            p.req.record_signed_quality_review(p.prj, bad, idempotency_key="bad")
    assert thaw(_review_record(p)).get("status") == "OPEN"            # nothing recorded by any of them
    # no register composed: fail closed
    saved, p.req.reviewer_trust = p.req.reviewer_trust, None
    with pytest.raises(PolicyDenied):
        p.req.record_signed_quality_review(p.prj, good, idempotency_key="no-trust")
    p.req.reviewer_trust = saved
    # the map only with the owner's key (rita's INDEPENDENT_VERIFIER key is refused when signing)
    mp = stakeholder_map_packet(p.prj, smap())
    with pytest.raises(PolicyDenied):
        stakeholder_map_body(mp, identity="rita", role=INDEPENDENT_VERIFIER, key_id=keys.cred["rita"].key_id)
    forged_map = sign_stakeholder_map(stakeholder_map_body(mp, identity="mallory", role=OWNER_APPROVER,
                                                           key_id=keys.cred["mallory"].key_id),
                                      keys.cred["mallory"], _confirm)
    with pytest.raises(PolicyDenied):
        p.req.record_signed_stakeholder_map(p.prj, forged_map, idempotency_key="forged-map-2")
    # OLDER COPY: a correctly signed decision of the review of an EARLIER set is refused once the set changed
    old_packet = p.req.quality_review_packet(p.prj)
    old = sign_review_decision(review_decision_body(old_packet, {i: {"verdict": "PASS", "evidence": "x"}
                                                                 for i in old_packet["items"]},
                                                    identity="olivia", role=OWNER_APPROVER,
                                                    key_id=keys.cred["olivia"].key_id), keys.cred["olivia"], _confirm)
    m2 = smap()
    m2[0] = {**m2[0], "concerns": ["approve, reject and track expenses"]}
    p.req.record_stakeholder_map(p.prj, m2, recorded_by=OWNER, idempotency_key="map-2")
    with pytest.raises(PolicyDenied):
        p.req.record_signed_quality_review(p.prj, old, idempotency_key="old")
    # the genuine signed decision of the CURRENT review is accepted and labelled HUMAN with the signer as reviewer
    rv, _ = p.req.record_signed_quality_review(p.prj, _sign_review(p, keys.cred["olivia"]), idempotency_key="ok")
    d = thaw(p.proj("record:requirement_review", rv).data)
    assert d["use"] == "HUMAN" and d["reviewer"]["id"] == "olivia"


def _review_record(p):
    (r,) = [x for x in p.listing("record:requirement_review")]
    return r.data


# --------------------------------------------------------------------------------------- Fruntime-02 revision

def test_fail_goes_back_for_revision_then_a_new_review_reaches_spec(p, keys, monkeypatch):
    """FAIL -> the REVIEW approval and the defective requirement's SPEC approval are DENIED (Q03: DRAFT) -> the
    CR-0016 rework task carries the defects with the reviewer's evidence -> the agent revises -> the new set gets a new
    review -> PASS -> SPEC granted. Bounded: the existing rework bound then escalates (MAX_REWORK)."""
    from asmh.sched import design_stage as DSM
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))
    elic, (rid,) = _submitted(p)
    task = {**thaw(elic.data), "id": elic.entity_id}
    (ra,) = _review_approval(p)
    rv, apr = p.req.record_quality_review(p.prj, reviewer=OWNER, idempotency_key="qr1", verdicts=all_pass(
        [rid], **{f"{rid}:verifiable": "FAIL"}))
    spec = p.proj("requirement", rid).data["pending_spec_approval"]
    settle = getattr(p.req, "settle_quality_review", None)
    if settle is None:                                   # the unfixed tree: the conductor only denied the REVIEW
        p.approvals.deny(apr, OWNER)
        done = []
    else:
        done = settle(rv, apr, ra.data["binds_digest"], grant=True)
    assert p.state("approval", apr) == "DENIED" and p.state("approval", spec) == "DENIED", done
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", rid) == "DRAFT"
    (out,) = p.cp.design_stage.step(p.prj)
    assert out.startswith("rework ELICITATION task"), out
    (rw,) = [t for t in p.listing("task") if t.data["kind"] == "ELICITATION" and t.data.get("reason")]
    (why,) = thaw(rw.data["reason"])
    assert why["type"] == "SPEC_DENIED"
    assert why["findings"][rid]["quality_defects"] == [{"defect": "verifiable FAIL",
                                                        "evidence": f"checked {rid}:verifiable"}]
    assert DSM.MAX_REWORK >= 1                          # bounded loop (escalation covered by test_integration_flow)
    p.req.revise_draft(rid, task, {"title": "Approve expense 0",
                                   "statement": "A manager can approve a pending expense within 2 working days.",
                                   "kind": "FUNCTIONAL", "priority": "MANDATORY",
                                   "acceptance_criteria": [crit()],
                                   "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                                   "assumption_ids": []})
    assert not p.proj("requirement", rid).data.get("quality_defects")
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                             idempotency_key="resubmit") == "PROPOSED"
    new = [a for a in _review_approval(p) if a.state == "REQUESTED"]
    assert len(new) == 1 and new[0].data["subject"]["id"] != rv                # a new review of the revised set
    rv2, apr2 = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr2")
    p.req.settle_quality_review(rv2, apr2, new[0].data["binds_digest"], grant=True)
    spec2 = p.proj("requirement", rid).data["pending_spec_approval"]
    p.grant(spec2, OWNER)
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", rid) == "APPROVED"


# --------------------------------------------------------------------------------------- Fcold-03 expiry

def test_a_decided_review_whose_approval_lapsed_is_asked_again(p, keys):
    _, (rid,) = _submitted(p)
    rv, apr = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr")
    # a crash here (between the decision and the grant): the REVIEW approval lapses
    p.clock.advance(days=2)
    p.cp.approvals.expire_due()
    assert p.state("approval", apr) == "EXPIRED"
    out = p.cp.requirements.ensure_quality_review(p.prj)                 # the maintenance job re-asks
    assert out and out[0].startswith(f"opened requirement review {rv}"), out
    live = [a for a in _review_approval(p) if a.state == "REQUESTED"]
    assert len(live) == 1 and live[0].data["binds_digest"] == p.proj("approval", apr).data["binds_digest"]
    # the reviewer answers the new request with the same decision; SPEC is then grantable
    rv_, apr2 = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr-again")
    assert (rv_, apr2) == (rv, live[0].entity_id)
    p.req.settle_quality_review(rv, apr2, live[0].data["binds_digest"], grant=True)
    from asmh.req.api import spec_quality_problem
    with p.store.read() as u:
        assert spec_quality_problem(ReadView(u), rid) is None
    spec = p.proj("requirement", rid).data["pending_spec_approval"]
    p.grant(spec, OWNER)
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", rid) == "APPROVED"


def test_repeatedly_lapsing_review_is_escalated_to_the_owner_once(p, keys):
    import asmh.req.api as req_api
    MAX_REVIEW_REASKS = getattr(req_api, "MAX_REVIEW_REASKS", 3)
    _, (rid,) = _submitted(p)
    rv, apr = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr")
    outs = []
    for _ in range(MAX_REVIEW_REASKS + 1):
        p.clock.advance(days=2)
        p.cp.approvals.expire_due()
        outs.append(p.cp.requirements.ensure_quality_review(p.prj))
    assert all(o and o[0].startswith("opened requirement review") for o in outs[:MAX_REVIEW_REASKS]), outs
    assert outs[-1] and outs[-1][0].startswith("escalated:"), outs
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION" and a.state == "REQUESTED"]
    assert len(esc) == 1 and p.proj("project", p.prj).data["on_hold"]
    assert p.cp.requirements.ensure_quality_review(p.prj)[0].startswith("escalated:")   # held: asked once
    assert len([a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]) == 1
    assert not [a for a in _review_approval(p) if a.state == "REQUESTED"]


# --------------------------------------------------------------------------------------- Fcold-04 qualified path

def test_a_development_review_never_satisfies_the_qualified_path(p, keys):
    """A DEVELOPMENT (caller-named) review and map, a HUMAN-relabelled record carrying another review's valid
    signature, or no review at all, never pass the qualified trial's completion gate; the signed one does."""
    from asmh.evals.production import QualifiedTrialRunner
    from asmh.req.api import qualified_review_problems
    from asmh.req import review as RV
    runner = SimpleNamespace(cp=p.cp, test_review=SimpleNamespace(problems=lambda pid: []), trust_of=lambda: keys.trust)
    gate = lambda: QualifiedTrialRunner._qualification(runner, p.prj)            # noqa: E731
    _, (rid,) = _submitted(p)
    assert any("stakeholder map not qualified" in x for x in gate())             # DEVELOPMENT map
    rv, apr = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="dev")
    probs = gate()
    assert any(f"requirement review {rv} not qualified" in x and "DEVELOPMENT" in x for x in probs), probs
    # consistent forgery: relabel the DEVELOPMENT record HUMAN/SIGNED with a valid signature of ANOTHER review
    other = _sign_review(p, keys.cred["olivia"], packet={**p.req.quality_review_packet(p.prj), "review_id": "art_other"})
    rec = thaw(p.proj("record:requirement_review", rv).data)
    cur = p.proj("record:requirement_review", rv)
    p.eng.put_record(RV.QUALITY_RECORD, rv, {**{k: v for k, v in rec.items() if k != "project_id"}, "use": "HUMAN",
                                             "authentication": {"path": "SIGNED_REVIEWER_KEY", "signed": other}},
                     project_id=p.prj, actor={"id": "asmh-requirements", "kind": "service"},
                     idempotency_key="relabel", expected_version=cur.version)
    assert any(f"requirement review {rv} not qualified" in x for x in gate())
    with p.store.read() as u:
        assert qualified_review_problems(ReadView(u), p.prj, keys.trust)


def test_absent_review_and_signed_review_on_the_qualified_gate(keys):
    from asmh.req.api import qualified_review_problems
    s = InMemoryStateStore()
    p = _platform(s, keys)
    elic = to_requirements(p)
    with p.store.read() as u:
        assert any("no stakeholder map" in x for x in qualified_review_problems(ReadView(u), p.prj, keys.trust))
    from asmh.req.api import sign_stakeholder_map, stakeholder_map_body, stakeholder_map_packet
    signed_map = sign_stakeholder_map(stakeholder_map_body(stakeholder_map_packet(p.prj, smap()), identity="olivia",
                                                           role=OWNER_APPROVER, key_id=keys.cred["olivia"].key_id),
                                      keys.cred["olivia"], _confirm)
    p.req.record_signed_stakeholder_map(p.prj, signed_map, idempotency_key="map")
    rid = draft(p, elic, title="Approve expense", key="d1")
    p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key="s1")
    rv, apr = p.req.record_signed_quality_review(p.prj, _sign_review(p, keys.cred["olivia"]), idempotency_key="qr")
    (ra,) = _review_approval(p)
    p.req.settle_quality_review(rv, apr, ra.data["binds_digest"], grant=True)
    with p.store.read() as u:
        assert qualified_review_problems(ReadView(u), p.prj, keys.trust) == []
    # the key is REVOKED in the register afterwards: the kept signature no longer qualifies
    revoked = ReviewerTrust(ReviewerRegister([{**e, "status": "REVOKED"} if e["identity"] == "olivia" else e
                                              for e in keys.trust.register.entries]),
                            [keys.cred["olivia"], keys.cred["rita"]])
    with p.store.read() as u:
        assert qualified_review_problems(ReadView(u), p.prj, revoked)
    s.close()
