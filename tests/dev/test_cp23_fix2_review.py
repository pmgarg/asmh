"""Checkpoint 23 fix wave 2 (second review pass, area runtime-verify): the requirement review's human channel, its
liveness on the composed trial, and the owner's dispositions.

* P2-RV-01: with no stakeholder map nobody was asked; the held SPEC approvals were dropped from `pending_human` and the
  run ended STALLED silently. Now the missing map is a person's pending item (C's ``review_needs``, read by the
  conductor itself), a bounded WaitBounds wait on the plane clock escalated to the owner, production stages the map
  packet from the discovery report (``SignedRequirementReview.step``), the signed-file ingest is the
  ``signed_requirement_review`` maintenance job of a plane with ``requirement_review_dir``, and the qualified runner
  refuses ``requirement_review=None``.
* Fruntime-02: after a FAIL an unchanged "revision" was never resubmitted (STALLED REQUIREMENTS). On the real composed
  path a revision now resubmits (new set digest, new review, PASS, the project moves on), and an unrevised rework is
  escalated to the owner (bounded: the owner's GRANT allows one more rework round; DENY is durable).
* P2-RV-02: one role rule (the decider holds the role the REVIEW ask is requested for), checked BEFORE recording; a
  refused file is refused, a recorded one is consumed, never reported refused.
* P2-RV-03: a signed decision answers exactly the ask named in its packet, once (the file is consumed); a revocation
  is the owner's decision (never re-asked by itself, never re-granted from an old file); the owner re-opens it.
* P2-RV-04: the VERIFIER_CAPABILITY_GAP escalation has a disposition (DENY: an ELICITATION revision task with the
  reason; GRANT: the owner's change, listed as their pending work) and the agents are told up front.
* P3-RV-07: an owner DENY of an escalation is durable (no re-ask; listed; the owner re-opens it).
* P3-RV-08: a qualified trial takes only signed requirement reviews (a scripted one is refused when made) and refuses a
  project already holding development review evidence before any round.

Failing-before evidence (unfixed tree d6a8bcb, the reviewer's probes /tmp/w23-p2-probe/runtime-verify/ re-run here):
  test_p2_rq_composed_liveness::test_unattended_run_without_map_or_reviewer -> `outcome STALLED REQUIREMENTS rounds 4`,
  `pending_human []`; test_p2_rq_composed_evidence::test_fail_verdict_full_trial -> `outcome STALLED REQUIREMENTS
  rounds 6`, `pending_human []`, `escalations []`; test_p2_rq_reviewer_role_signer -> `record: DECIDED PASS HUMAN
  rita`, `refused.txt: ... A01: guard failed`; test_p2_rq_revoke_replay -> `step 2: ['granted apr_... by olivia']`;
  test_p2_rq_escalation_decisions::test_owner_denies_the_escalation -> each DENY tick re-escalated
  (`[('..','DENIED'),('..','REQUESTED')]`). The tests below assert the opposite of each (they fail on d6a8bcb at the
  line marked BEFORE).

Trust anchors (owner standing rule): what each check trusts and who writes it.
* the role rule: the trusted directory's human roles (owner) and the REVIEW ask's `required_role` (B, committed);
* the ask binding: the committed REVIEW approval (B) and the signed body (register-verified, the person) -- ABSENT ask
  (none open: refused), EMPTY (ask None in the body: refused), OLDER COPY (the decision of an expired / revoked ask:
  refused), CONSISTENT FORGERY (a body re-pointed at the new ask without a new signature: the signature fails),
  ALTERNATE ROUTE (the conductor's signed path verifies the same way);
* the map wait / escalations: the committed wait record (control plane), the owner's ESCALATION decision (A01/A02 by
  a human owner), the plane clock;
* the proposed map: the discovery report (the agent) is only a PROPOSAL; nothing is recorded until the owner signs.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, thaw
from tests.dev.test_cp23_fix_review import _review_approval, _sign_review, _submitted, keys, p  # noqa: F401
from tests.dev.test_cp22d_requirement_review import all_pass
from tests.dev.test_integration_flow import OWNER, stakeholder_map
from tests.dev.test_cp23_bounded_waits import SVC

RITA = {"id": "rita", "kind": "human"}          # directory role `reviewer` (not the REVIEW ask's `owner`)


def _esc(p, state=None):
    return [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
            and (state is None or a.state == state)]


def _release(p):
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)


# --------------------------------------------------------------------------------------------- P2-RV-02 role rule
def test_a_signer_without_the_asks_role_is_refused_before_anything_is_recorded(p, keys, tmp_path):
    from asmh.evals.requirement_review import SignedRequirementReview
    _, (rid,) = _submitted(p)
    rr = SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None)
    rr.step(p.prj)
    (ra,) = _review_approval(p)
    assert ra.data["required_role"] == "owner"
    d = tmp_path / "rv" / p.prj / ra.data["subject"]["id"]
    packet = json.loads((d / "packet.json").read_text())
    (d / "decision.json").write_text(json.dumps(_sign_review(p, keys.cred["rita"], packet=packet)))
    out = rr.step(p.prj)
    rec = thaw(p.proj("record:requirement_review", ra.data["subject"]["id"]).data)
    assert rec["status"] == "OPEN" and "reviewer" not in rec, rec          # BEFORE: DECIDED PASS HUMAN rita
    assert any("['owner'] role" in x and "refused" in x for x in out), out
    assert "['owner'] role" in (d / "refused.txt").read_text()
    # the in-process stand-in path: the same rule
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer=RITA, verdicts=all_pass([rid]), idempotency_key="qr")
    # the owner then decides it: recorded, settled, and the file is consumed (not reported refused)
    (d / "refused.txt").unlink()
    (d / "decision.json").write_text(json.dumps(_sign_review(p, keys.cred["olivia"], packet=packet)))
    out = rr.step(p.prj)
    assert any(x.startswith(f"granted {ra.entity_id} by olivia") for x in out), out
    assert not (d / "decision.json").exists() and not (d / "refused.txt").exists()
    assert any(x.name.startswith("decision.json.ingested-") for x in d.iterdir())


# --------------------------------------------------------------------------------------------- P2-RV-03 ask binding
def _decided_by_olivia(p, keys, tmp_path):
    from asmh.evals.requirement_review import SignedRequirementReview
    _, (rid,) = _submitted(p)
    rr = SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None)
    rr.step(p.prj)
    (ra,) = _review_approval(p)
    d = tmp_path / "rv" / p.prj / ra.data["subject"]["id"]
    packet = json.loads((d / "packet.json").read_text())
    assert packet["ask"] == ra.entity_id
    old = _sign_review(p, keys.cred["olivia"], packet=packet)
    (d / "decision.json").write_text(json.dumps(old))
    assert any(x.startswith("granted") for x in rr.step(p.prj))
    return rr, ra, d, old


def test_an_owner_revocation_is_never_undone_by_the_old_signed_decision(p, keys, tmp_path):
    rr, ra, d, old = _decided_by_olivia(p, keys, tmp_path)
    p.cp.approvals.revoke(ra.entity_id, OWNER)
    assert p.cp.requirements.ensure_quality_review(p.prj) == []            # not a lapse: not re-asked by itself
    (d / "decision.json").write_text(json.dumps(old))                     # the older copy put back
    rr.step(p.prj)
    assert [a.state for a in _review_approval(p)] == ["REVOKED"]          # BEFORE: a new ask GRANTED by olivia
    (need,) = p.cp.requirements.review_needs(p.prj)
    assert need["kind"] == "REQUIREMENT_REVIEW_REVOKED" and need["approval"] == ra.entity_id
    # only a human owner re-opens it; the re-opened ask is answered only by a NEW decision signed for it
    with pytest.raises(PolicyDenied):
        p.cp.requirements.reopen_quality_review(p.prj, by=RITA)
    rid, ask = p.cp.requirements.reopen_quality_review(p.prj, by=OWNER)
    assert ask != ra.entity_id and p.state("approval", ask) == "REQUESTED"
    out = rr.step(p.prj)
    assert any("answers ask" in x for x in out), out                      # the replayed old file: refused
    packet = json.loads((d / "packet.json").read_text())
    assert packet["ask"] == ask
    # CONSISTENT FORGERY: the old body re-pointed at the new ask without a new signature
    forged = json.loads(json.dumps(old))
    forged["body"]["ask"] = ask
    with pytest.raises(PolicyDenied):
        p.cp.requirements.record_signed_quality_review(p.prj, forged, idempotency_key="forged")
    (d / "decision.json").write_text(json.dumps(_sign_review(p, keys.cred["olivia"], packet=packet)))
    assert any(x.startswith(f"granted {ask} by olivia") for x in rr.step(p.prj))
    assert p.cp.requirements.review_needs(p.prj) == []


def test_an_expired_ask_needs_a_new_signed_decision(p, keys, tmp_path):
    rr, ra, d, old = _decided_by_olivia(p, keys, tmp_path)
    # the grant is withdrawn by expiry of a NEW ask: simulate a lapse of the granted approval through STALE / expiry
    p.cp.approvals.revoke(ra.entity_id, OWNER)
    rid, ask = p.cp.requirements.reopen_quality_review(p.prj, by=OWNER)
    p.clock.advance(days=2)
    p.cp.approvals.expire_due()
    assert p.state("approval", ask) == "EXPIRED"
    (new,) = [x for x in p.cp.requirements.ensure_quality_review(p.prj)]   # a lapse: re-asked (bounded)
    assert "opened requirement review" in new
    ask2 = [a.entity_id for a in _review_approval(p) if a.state == "REQUESTED"][0]
    (d / "decision.json").write_text(json.dumps(old))                     # OLDER COPY of the first ask's decision
    out = rr.step(p.prj)
    assert any("answers ask" in x for x in out) and p.state("approval", ask2) == "REQUESTED", out
    # ABSENT ask: with no open ask nothing answers (the record is kept as it was)
    with pytest.raises(PolicyDenied):
        p.cp.requirements.record_signed_quality_review(p.prj, old, idempotency_key="again")


# --------------------------------------------------------------------------------------------- P3-RV-07 DENY durable
def _escalated_review(p):
    _, (rid,) = _submitted(p)
    p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr")
    for _ in range(4):
        p.clock.advance(days=2)
        p.cp.approvals.expire_due()
        out = p.cp.requirements.ensure_quality_review(p.prj)
    (esc,) = _esc(p, "REQUESTED")
    return esc, out


def test_an_owner_deny_of_an_escalation_is_durable_and_only_the_owner_reopens_it(p, keys):
    from asmh.evals.conductor import Conductor
    esc, out = _escalated_review(p)
    assert out and out[0].startswith("escalated")
    p.cp.approvals.deny(esc.entity_id, OWNER)
    _release(p)
    for _ in range(3):
        p.cp.requirements.ensure_quality_review(p.prj)
        p.cp.waits.reask_lapsed(p.prj)
    assert [a.state for a in _esc(p)] == ["DENIED"]                       # BEFORE: DENIED + a new REQUESTED each tick
    assert not p.proj("project", p.prj).data.get("on_hold")
    (d,) = p.cp.waits.denied(p.prj)
    key = d["key"]
    assert key.startswith("requirement-review:")
    assert d["escalation"] == esc.entity_id
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), wait=lambda s: None)
    assert any(x.get("kind") == "OWNER_DENIED_ESCALATION" for x in c.pending_human())   # visible, never silent
    with pytest.raises(PolicyDenied):
        p.cp.reopen_wait(p.prj, key, actor=RITA)
    assert p.cp.reopen_wait(p.prj, key, actor=OWNER)["action"] == "REOPENED"
    assert p.cp.waits.denied(p.prj) == []
    assert p.cp.requirements.ensure_quality_review(p.prj)[0].startswith("opened requirement review")


def test_a_generic_wait_deny_is_held_without_a_reask(p):
    from tests.dev.test_cp23_fix_core import _wb
    from tests.dev.test_integration_flow import to_implementation
    to_implementation(p)
    w = _wb(p, max_rounds=1)
    b = w.observe(p.prj, "merge:B", "WAIT-class refusal B")
    p.approvals.deny(b["escalation"], OWNER)
    _release(p)
    assert w.held(p.prj, "merge:B") and w.observe(p.prj, "merge:B", "x")["action"] == "DENIED"
    assert len(_esc(p, "REQUESTED")) == 0 and w.reask_lapsed(p.prj) == []


# --------------------------------------------------------------------------------------------- P2-RV-01 the map
def test_production_stages_the_map_packet_and_ingests_the_owners_signature_as_a_job(p, keys, tmp_path):
    from asmh.req.api import stakeholder_map_problems
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli
    from tests.dev.test_cp23_fix_review import _confirm
    _submitted(p, map_=False)
    (need,) = p.cp.requirements.review_needs(p.prj)
    assert need["kind"] == "STAKEHOLDER_MAP"                              # BEFORE: nothing (AttributeError)
    p.cp.requirement_review_dir = tmp_path / "rv"
    jobs = p.cp.maintenance(p.prj)
    assert "signed_requirement_review" in jobs.jobs
    jobs.jobs["signed_requirement_review"].fn()
    mp = json.loads((tmp_path / "rv" / p.prj / "stakeholder-map-packet.json").read_text())
    assert stakeholder_map_problems(mp["map"]) == [] and p.proj("record:stakeholder_map", p.prj) is None
    signed = reviewer_cli.stakeholder_map(keys.cred["olivia"], mp, confirm=_confirm)
    (tmp_path / "rv" / p.prj / "stakeholder-map.json").write_text(json.dumps(signed))
    jobs.jobs["signed_requirement_review"].fn()
    assert p.proj("record:stakeholder_map", p.prj).data["use"] == "HUMAN"
    assert not (tmp_path / "rv" / p.prj / "stakeholder-map.json").exists()  # consumed once
    assert p.cp.requirements.review_needs(p.prj) == [] and _review_approval(p)


def test_a_missing_map_is_a_bounded_wait_escalated_to_the_owner(p, keys):
    from asmh.req.service import MAP_WAIT
    _submitted(p, map_=False)                                             # Q01 runs ensure_quality_review: the wait starts
    assert (p.cp.waits.record(p.prj, MAP_WAIT) or {}).get("status") == "WAITING"   # BEFORE: no wait at all
    with p.cp.store.read() as u:
        seq = u.events.last_seq()
    for _ in range(5):
        assert p.cp.requirements.ensure_quality_review(p.prj) == []       # nothing written between start and bound
    with p.cp.store.read() as u:
        assert u.events.last_seq() == seq                                 # never mistaken for progress
    p.clock.advance(hours=5)
    assert "WAIT_ESCALATED" in p.cp.requirements.ensure_quality_review(p.prj)[0]
    (esc,) = _esc(p, "REQUESTED")
    assert p.proj("project", p.prj).data["on_hold"]


def test_the_unattended_trial_without_a_map_waits_for_a_person_not_stalled(monkeypatch):
    import tests.dev.test_integration_flow as T
    from asmh.req.service import RequirementsService
    monkeypatch.setattr(T, "TrialRequirementReviewer", lambda p, op: op)
    monkeypatch.setattr(RequirementsService, "record_stakeholder_map", lambda self, *a, **k: 0)
    store = InMemoryStateStore()
    try:
        p, rec, op, _ = T.trial(store, rounds=12, conductor_opts={"human_wait_s": 0})
        assert rec.final_state == "REQUIREMENTS"
        assert rec.outcome == "AWAITING_HUMAN", rec.outcome                # BEFORE: STALLED, pending_human []
        assert any(x.get("kind") == "STAKEHOLDER_MAP" for x in rec.pending_human), rec.pending_human
    finally:
        store.close()


def _runner_world():
    from tests.dev import test_production_runner as PR
    from tests.dev.test_trial_results import _ready, _ten, proto
    return PR, PR.World(_ten(_ready(proto())))


def test_the_qualified_runner_refuses_without_the_signed_review_channel():
    PR, w = _runner_world()
    from asmh.evals import production as P
    for bad in (None, SimpleNamespace(cp=w.cp), SimpleNamespace(cp=object(), step=lambda pid: [])):
        with pytest.raises(PolicyDenied, match="signed requirement review"):   # BEFORE: accepted (None = no channel)
            P.QualifiedTrialRunner(**{**PR._kw(w), "requirement_review": bad})
    P.QualifiedTrialRunner(**PR._kw(w))                                     # bound to its own plane: composed


def test_a_qualified_trial_never_takes_a_scripted_requirement_review(p, keys):
    """P3-RV-08: the conductor of a qualified trial refuses an unsigned decision when it is made (the review stays open:
    the trial waits for the person instead of spending its run); the signed one is taken."""
    from asmh.evals.conductor import Conductor, HumanDecision
    _, (rid,) = _submitted(p)
    (ra,) = _review_approval(p)
    a = {**thaw(ra.data), "id": ra.entity_id}
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), wait=lambda s: None,
                  signed_requirement_reviews=True)
    out = c._decide_requirement_review(a, HumanDecision(grant=True, principal=dict(OWNER),
                                                        verdicts=all_pass([rid])))
    assert out.startswith(f"left open {ra.entity_id}") and "SIGNED" in out
    assert p.proj("record:requirement_review", ra.data["subject"]["id"]).data["status"] == "OPEN"
    out = c._decide_requirement_review(a, HumanDecision(grant=True, principal=dict(OWNER),
                                                        signed=_sign_review(p, keys.cred["olivia"])))
    assert out.startswith(f"granted {ra.entity_id} by olivia"), out


def test_a_trial_project_holding_development_review_evidence_is_refused_before_any_round():
    PR, w = _runner_world()
    pid = "prj_" + "0" * 26
    w.cp.engine.put_record("requirement_review", "art_" + "1" * 26,
                           {"status": "DECIDED", "use": "DEVELOPMENT", "project_id": pid}, project_id=pid,
                           actor={"id": "asmh-control-plane", "kind": "service"}, idempotency_key="dev")
    with pytest.raises(PolicyDenied, match="development requirement-review evidence"):
        w.runner._development_reviews("t", pid)
    w.runner._development_reviews("t", "prj_" + "9" * 26)                # none: nothing refused


# --------------------------------------------------------------------------------------------- P2-RV-04 NFR gap
def _gap_world(decision):
    from tests.dev.test_cr0022_capability_gap import World, in_design, unroutable, tasks, _records
    from tests.dev.test_design_stage import NOW
    from asmh.sched import design_stage as DS
    w = World()
    in_design(w)
    rid, _ = w.design(unroutable(w))
    made = []

    def escalate(pid, payload):
        made.append(w.grant("ESCALATION", rid, "sha256:" + "e" * 64, state="REQUESTED"))
        return made[-1]
    ctl = DS.DesignStageController(w.engine, SimpleNamespace(request=lambda **kw: "apr_x"), lambda: NOW,
                                   escalate=escalate)
    ctl.step(w.prj)
    (g,) = _records(w)
    assert g.data["approval"] == made[0]
    assert not any("capability gap" in x for x in ctl.step(w.prj)) and not tasks(w)   # undecided: nothing
    w.patch("approval", made[0], state=decision)
    return w, ctl, tasks, _records


def test_an_owner_deny_of_a_capability_gap_opens_a_revision_task_with_the_reason():
    w, ctl, tasks, records = _gap_world("DENIED")
    out = ctl.step(w.prj)
    assert any("owner DENIED: revision task" in x for x in out), out       # BEFORE: [] (nothing read the decision)
    (t,) = tasks(w)
    assert t.data["kind"] == "ELICITATION"
    (r,) = t.data["reason"]
    assert r["type"] == "VERIFIER_CAPABILITY_GAP_DENIED" and r["findings"]["gaps"]
    assert records(w)[0].data["disposition"] == "REVISION_TASK"
    assert not any("capability gap" in x for x in ctl.step(w.prj)) and len(tasks(w)) == 1   # once


def test_an_owner_grant_of_a_capability_gap_is_the_owners_listed_change():
    w, ctl, tasks, records = _gap_world("GRANTED")
    ctl.step(w.prj)
    assert records(w)[0].data["disposition"] == "OWNER_CHANGE" and not tasks(w)
    (need,) = ctl.human_needs(w.prj)
    assert need["kind"] == "VERIFIER_CAPABILITY_GAP_OWNER_CHANGE"


def test_agents_are_told_up_front_that_phase_1_cannot_verify_nfr_targets():
    from asmh.context.task_context import DELIVERABLES, NFR_PHASE1_RULE
    assert NFR_PHASE1_RULE in DELIVERABLES["ELICITATION"] and NFR_PHASE1_RULE in DELIVERABLES["DESIGN"]


# --------------------------------------------------------------------------------------------- Fruntime-02 composed
from tests.dev.test_integration_flow import evidence  # noqa: E402,F401 (fixtures of the composed trial)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401


class _FailThenPass:
    """The DEVELOPMENT reviewer stand-in of the scripted trial (TrialRequirementReviewer's principal and evidence),
    deciding the FIRST requirement review with one FAIL verdict and every later review all PASS."""

    def __init__(self, inner, p, fails=1):
        self.inner, self.p, self.decided, self.fails = inner, p, [], fails

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def decide(self, a):
        from asmh.evals.conductor import HumanDecision
        subj = a.get("subject") or {}
        if a.get("kind") != "REVIEW" or subj.get("type") != "requirement_review":
            return self.inner.decide(a)
        items = list(self.p.proj("record:requirement_review", subj["id"]).data["items"])
        v = {i: {"verdict": "PASS", "evidence": f"checked {i}"} for i in items}
        if not self.decided:
            for rid in sorted({i.split(":")[0] for i in items if not i.startswith("SET:")})[:self.fails]:
                v[f"{rid}:verifiable"] = {"verdict": "FAIL", "evidence": "no observable outcome"}
        self.decided.append(subj["id"])
        return HumanDecision(grant=True, principal=dict(OWNER), verdicts=v)


def _revising_script(first_rework_revises=None):
    """TRIAL_SCRIPT, with the ELICITATION rework (a task whose reason is SPEC_DENIED) REVISING each denied requirement
    (the same title, a new statement), as the rework context asks. The first ELICITATION drafts and reports as usual,
    then improves every draft AFTER its report, as the real agent of paid run 51895543022 did: each draft links that
    report, which the rework's own task has not. `first_rework_revises`: how many denied requirements the first rework
    revises (default: all)."""
    import tests.dev.test_integration_flow as T

    def again(drafts, words):
        return [("requirement.draft", "artifact", dict(d, statement=d["statement"].rstrip(".") + words)) for d in drafts]

    reworks = []

    def elicitation(p, t):
        usual = T.TRIAL_SCRIPT["ELICITATION"](p, t)
        drafts = [d for kind, _ref, d in usual if kind == "requirement.draft"]
        reason = [r for r in (thaw(t.data).get("reason") or ()) if r.get("type") == "SPEC_DENIED"]
        if not reason:
            return usual + again(drafts, ", as the request states.")
        titles = {p.proj("requirement", rid).data["title"] for r in reason for rid in r.get("findings") or {}}
        if t.entity_id not in reworks:
            reworks.append(t.entity_id)
        denied = [d for d in drafts if d["title"] in titles]
        if first_rework_revises is not None and reworks[0] == t.entity_id:
            denied = denied[:first_rework_revises]
        return again(denied, ", observable as stated in its criteria.") + [
            ("elicitation_report.submit", "artifact", {"report": T.elicitation_report(p.prj)})]
    return {**T.TRIAL_SCRIPT, "ELICITATION": elicitation}


def _composed(evidence, base_registry, tmp_path, human, script=None, rounds=30, **kw):
    from tests.dev.test_integration_flow import TRIAL_SCRIPT, trial
    store = InMemoryStateStore()
    out = trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True,
                policy_registry=base_registry, human=human, script=script or TRIAL_SCRIPT,
                conductor_opts={"human_wait_s": 0}, **kw)
    return store, out


def test_a_revised_requirement_is_resubmitted_and_reviewed_again_on_the_composed_trial(evidence, base_registry,
                                                                                       tmp_path):
    """Fruntime-02 end to end on the real composed path (no monkeypatched controller): FAIL -> SPEC denied -> the
    rework task revises the requirement -> the operator resubmits it -> a NEW review of the new set -> PASS -> every
    requirement APPROVED and the project past REQUIREMENTS."""
    from tests.dev.test_cp23_requirement_review_flow import reviews
    port = []
    store, (p, rec, op, _) = _composed(evidence, base_registry, tmp_path,
                                       lambda op: port.append(_FailThenPass(op.inner, op.p)) or port[0],
                                       script=_revising_script())
    try:
        by_id = {r.entity_id: r for r in reviews(p)}
        rv = [by_id[i] for i in port[0].decided]                           # in the order they were decided
        assert [r.data.get("outcome") for r in rv] == ["DEFECTS", "PASS"], [r.data.get("outcome") for r in rv]
        assert rv[0].data["set_digest"] != rv[1].data["set_digest"]
        # paid run 51895543022: a revision by the rework's task keeps the report its draft links. BEFORE: "a revision
        # cannot drop ['elicitation_report']"
        assert all(r.data.get("elicitation_report") for r in p.listing("requirement"))
        assert all(r.state == "APPROVED" for r in p.listing("requirement")), \
            [(r.entity_id[-6:], r.state) for r in p.listing("requirement")]
        assert rec.final_state not in ("INTAKE", "DISCOVERY", "REQUIREMENTS"), (rec.outcome, rec.final_state)
    finally:
        store.close()


def test_a_rework_that_leaves_one_failed_requirement_unrevised_gets_another_rework(evidence, base_registry, tmp_path):
    """Paid run 51895543022: a rework answered only part of the failed requirements. The denials of the others no longer
    bound the set's new automated review, so nothing was opened, nobody was asked and the trial ended STALLED. Now the
    unrevised one keeps its denial and gets the next (bounded) rework."""
    from tests.dev.test_cp23_requirement_review_flow import reviews
    from asmh.sched.design_stage import REWORK_RECORD
    port = []
    store, (p, rec, op, _) = _composed(evidence, base_registry, tmp_path,
                                       lambda op: port.append(_FailThenPass(op.inner, op.p, fails=2)) or port[0],
                                       script=_revising_script(first_rework_revises=1), rounds=60)
    try:
        assert len(p.listing("requirement")) >= 2
        assert len([r for r in p.listing(f"record:{REWORK_RECORD}") if r.data["kind"] == "ELICITATION"]) == 2
        by_id = {r.entity_id: r for r in reviews(p)}
        assert [by_id[i].data.get("outcome") for i in port[0].decided] == ["DEFECTS", "PASS"]
        assert all(r.state == "APPROVED" for r in p.listing("requirement")), \
            [(r.entity_id[-6:], r.state) for r in p.listing("requirement")]
        assert rec.final_state not in ("INTAKE", "DISCOVERY", "REQUIREMENTS"), (rec.outcome, rec.final_state)
    finally:
        store.close()


def test_an_unrevised_rework_is_escalated_to_the_owner_on_the_composed_trial(evidence, base_registry, tmp_path):
    """Fruntime-02, bounded: the scripted rework leaves the denied requirement unchanged. Before: STALLED REQUIREMENTS
    with nothing pending. Now the stage is escalated to the owner (project held, ESCALATION open: the trial waits for a
    person); the owner's GRANT (hold released) opens one more rework round."""
    from tests.dev.test_cp23_requirement_review_flow import _Port
    from asmh.sched.design_stage import REWORK_RECORD
    store, (p, rec, op, _) = _composed(evidence, base_registry, tmp_path, lambda op: _Port(op.inner, op.p, "FAIL"))
    try:
        assert rec.final_state == "REQUIREMENTS"
        (esc,) = _esc(p, "REQUESTED")                                      # BEFORE: escalations []
        assert rec.outcome == "AWAITING_HUMAN" and any(x.get("approval") == esc.entity_id
                                                       for x in rec.pending_human), (rec.outcome, rec.pending_human)
        assert p.proj("project", p.prj).data["on_hold"]
        n = len(p.listing(f"record:{REWORK_RECORD}"))
        p.cp.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])
        _release(p)
        out = p.cp.design_stage.step(p.prj)
        assert any(x.startswith("rework ELICITATION task") for x in out), out
        assert len(p.listing(f"record:{REWORK_RECORD}")) == n + 1
        gens = sorted(int(r.data.get("generation", 0)) for r in p.listing(f"record:{REWORK_RECORD}"))
        assert gens[0] == 0 and gens[-1] > 0, gens                         # a new owner generation, its own bound
    finally:
        store.close()
