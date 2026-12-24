"""Checkpoint 22 full review, area verify (full-review-verify.md, Fverify-01..08): regression tests asserting the correct
behaviour on the production path. Each was written from the reviewer's probe (/tmp/w22-full-probe/verify/) and fails on
the unfixed code (078be72) for the reason named in its docstring.

* Fverify-03 (P1, FR-VR-06): only protected tests ``usable_for_pass`` run at level 2/3, on the merge tree and in system
  verification (ProtectedTestStore.criterion_subset / blackbox_subset). A critical test without a granted TEST_REVIEW
  (PROPOSED: awaiting review, or DENIED) or a STALE one never decides T12. In development runs the CR-0012 operator's
  rule-based TEST_REVIEW stands in for the human one (CR-0024, owner 2026-12-17 02:37 UTC "label development runs as
  weaker"): the test becomes usable and the review is recorded AUTOMATED_RULE, which qualification refuses.
* Fverify-01 (P2, K2 P12): the system evidence reader is bound to the current system request and integrated candidate.
* Fverify-02 (P2, FR-TG-12): a MERGE intent that ends ABORTED sends its request back to be authorised under a NEW
  intent (bounded, then an incident escalates); a crash between submit_intent and the AUTHORISED record never binds the
  request to the dead intent.
* Fverify-04 (P3): a judge revocation by another registry instance counts at once.
* Fverify-05 (P3): an undecided merge-tree verification is a WAIT, re-verified (bounded), not a candidate failure.
* Fverify-06 (P3): a RELEASE / STAGING_DEPLOY approval that binds nothing is not current.
* Fverify-08 (P3): an integration return is counted before T20, and a T20 a crash interrupted is finished.
"""
from __future__ import annotations

import dataclasses
import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, TransitionEngine, record_digest, thaw
from asmh.sched.integration.controller import (INTEGRATION_CONTROLLER, MAX_ABORTED_INTENTS, IntegrationController,
                                               refusal_kind)
from asmh.sched.integration.worker import MAX_J03_RUNS, RETURN_RECORD, IntegrationWorker
from asmh.verify.api import ProtectedTestStore
from asmh.verify.integration import IntegrationVerification, integration_status, j03_undecided
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR
from tests.dev import test_integration_controller as TIC
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_protected_store as T
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import b  # noqa: F401 (the composed build-verification fixture)
from tests.dev.test_verify_system import outcomes, s  # noqa: F401 (the system-verification fixture)
from tests.dev.test_verify_service import needs_grader

PRJ = TIC.PRJ


# ================================================================== Fverify-03: unusable tests never decide
def test_only_tests_usable_for_a_pass_are_handed_out_for_a_run():
    """Unfixed: criterion_subset/blackbox_subset filtered only disputed tests, so the PROPOSED critical test and the STALE
    test were in the subsets (assert on the first `not in`)."""
    s = T.store()
    ok = T.admit(s)                                                       # non-critical: ACCEPTED, usable
    crit = T.admit(s, T.ptest(criterion=T.CRIT2, body=T.BODY + b"\n"), body=T.BODY + b"\n", critical=True)
    bb_body = T.BODY + b"# black box\n"
    bb = T.admit(s, T.ptest(criterion=T.CRIT2, body=bb_body, mode="BLACK_BOX"), body=bb_body, critical=True)
    assert s.status(crit) == s.status(bb) == "PROPOSED" and not s.usable_for_pass(crit)
    assert crit not in s.criterion_subset(CONTROLLER, T.CRIT2, purpose="level 2")
    assert bb not in s.blackbox_subset(CONTROLLER, T.CRIT2, purpose="level 2")
    assert ok in s.criterion_subset(CONTROLLER, T.CRIT, purpose="level 2")
    # a DENIED review leaves the test unreviewed: still never run
    f = s.review_facts(CONTROLLER, crit, purpose="t")
    with pytest.raises(PolicyDenied):
        s.record_review(CONTROLLER, crit, {"id": "apr_d", "kind": "TEST_REVIEW", "state": "DENIED", "subject": crit,
                                           "approver": T.ALICE, "binds": f["binds"],
                                           "binds_digest": record_digest(f["binds"])})
    assert crit not in s.criterion_subset(CONTROLLER, T.CRIT2, purpose="level 2")
    # a new requirement version makes every test of it STALE: none is run until reviewed/re-authored
    s.requirement_changed(CONTROLLER, T.REQ, 2)
    assert s.status(ok) == "STALE"
    assert s.criterion_subset(CONTROLLER, T.CRIT, purpose="level 2") == {}
    assert s.blackbox_subset(CONTROLLER, T.CRIT2, purpose="level 2") == {}


def test_a_development_rule_based_review_stands_in_and_is_recorded_as_such():
    """CR-0024 (owner 2026-12-17 02:37 UTC): in an evaluation project the operator's rule-based TEST_REVIEW makes the
    critical test usable for the development run, recorded AUTOMATED_RULE (never a human semantic review); a human
    review is recorded HUMAN."""
    s = T.store()
    h = T.admit(s, critical=True)
    s.operator_allowed = lambda pid: True
    f = s.review_facts(CONTROLLER, h, purpose="t")
    s.record_review(CONTROLLER, h, {"id": "apr_op", "kind": "TEST_REVIEW", "state": "GRANTED", "subject": h,
                                    "approver": EVAL_OPERATOR, "binds": f["binds"],
                                    "binds_digest": record_digest(f["binds"])})
    assert s.usable_for_pass(h) and h in s.criterion_subset(CONTROLLER, T.CRIT, purpose="level 2")
    assert s.semantic_review(h) == "AUTOMATED_RULE"
    assert next(t for t in s.inventory(CONTROLLER, purpose="t") if t["handle"] == h)["semantic_review"] == \
        "AUTOMATED_RULE"


def _critical_blackbox(b):  # noqa: F811
    store = ProtectedTestStore(b.p.prj, lambda: "2026-12-13T10:00:00Z")
    rec = TVS.ptest(b.crit, TVI.BB_TEST, "TO-ADD")
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1}, mode="BLACK_BOX")
    h = store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=True, approved_criteria=[b.crit],
                    obligation={"id": "TO-ADD", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})
    b.store = store
    b.verifier.store = store
    return store, h


@needs_grader
def test_an_unreviewed_critical_test_never_decides_t12(b):  # noqa: F811
    """Unfixed: level 2 ran the PROPOSED test, signed its PASS and T12 succeeded (worker action T12, task SUCCEEDED).
    Now nothing decides the obligation: T12 is refused and the verification side's gap is re-verified (REVERIFY)."""
    store, h = _critical_blackbox(b)
    assert store.status(h) == "PROPOSED" and not store.usable_for_pass(h)
    b.design([("TO-ADD", 1, [b.crit])])                                   # a tier-1 obligation
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED", act
    assert act["route"]["action"] == "REVERIFY" and act["route"]["undecided"] == ["TO-ADD"], act
    assert b.p.state("task", b.task) == "VERIFYING"
    task = thaw(b.p.proj("task", b.task).data)
    observed = [o for x in task.get("superseded_obligation_sets") or () for o in x.get("observed") or ()]
    assert not [o for o in observed if o.get("obligation_id") == "TO-ADD" and o.get("outcome") == "PASS"]


@needs_grader
def test_the_same_test_decides_once_the_development_review_granted_it(b):  # noqa: F811
    """The dev-mode path stays open: after the operator's rule-based review the same test decides T12, and the store
    records the review as AUTOMATED_RULE (qualification refuses it; CR-0024 C2)."""
    store, h = _critical_blackbox(b)
    store.operator_allowed = lambda pid: True
    f = store.review_facts(CONTROLLER, h, purpose="t")
    store.record_review(CONTROLLER, h, {"id": "apr_op", "kind": "TEST_REVIEW", "state": "GRANTED", "subject": h,
                                        "approver": EVAL_OPERATOR, "binds": f["binds"],
                                        "binds_digest": record_digest(f["binds"])})
    b.design([("TO-ADD", 1, [b.crit])])
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act
    assert store.semantic_review(h) == "AUTOMATED_RULE"


# ================================================================== Fverify-01: P12 bound to request and candidate
def _put_request(s, rid, at):  # noqa: F811
    s.p.eng.put_record("verification_request", rid, {
        "subject": {"machine": "project", "id": s.p.prj}, "transition_id": "P10", "event_id": "evt_" + rid[-6:],
        "scope": "system", "run_id": None, "enqueued_at": at, "by": CONTROLLER["id"]},
        project_id=s.p.prj, actor=dict(CONTROLLER), idempotency_key=f"req:{rid}")


def _put_baseline(s, sha, seq):  # noqa: F811
    s.p.eng.put_record("verified_baseline", f"art_01J000000000000000000BASE{seq}", {
        "commit": sha, "tree": "0" * 40, "verified_commit": sha, "target_branch": "main", "evidence": ["x"],
        "sequence": seq}, project_id=s.p.prj, actor=dict(INTEGRATION_CONTROLLER), idempotency_key=f"base:{seq}")


@needs_grader
def test_system_evidence_of_an_older_candidate_or_request_is_not_current(s):  # noqa: F811
    """Unfixed: after a newer verified baseline and a newer P10 request the old PASS record still read ["PASS"]."""
    req1 = "art_01J0000000000000000000REQ1"
    _put_request(s, req1, "2026-12-13T00:00:00Z")
    kw = s.sjobs({"request_id": req1, "subject": {"machine": "project", "id": s.p.prj}})
    rec = s.sys.verify(s.p.prj, req1, **kw)
    assert rec["outcome"] == "PASS" and outcomes(s) == ["PASS"]          # current request, current candidate
    # a newer P10 request (the project re-entered VERIFICATION), not served yet
    _put_request(s, "art_01J0000000000000000000REQ2", "2099-01-01T00:00:00Z")
    got = outcomes(s)
    assert "NOT_CURRENT_REQUEST" in got and "NOT_CURRENT_CANDIDATE" not in got, got
    # and a newer integrated candidate (another merge commit reconciled as the latest verified baseline)
    _repo2, sha2 = TVS.make_repo(s.repo.parent / "second", TVS.GOOD.replace("a + b", "a + b + 0"))
    _put_baseline(s, sha2, 1)
    got = outcomes(s)
    assert {"NOT_CURRENT_REQUEST", "NOT_CURRENT_CANDIDATE"} <= set(got), got


@needs_grader
def test_system_evidence_of_a_superseded_baseline_alone_is_not_current(s):  # noqa: F811
    req1 = "art_01J0000000000000000000REQ1"
    _put_request(s, req1, "2026-12-13T00:00:00Z")
    _put_baseline(s, s.sha, 1)
    rec = s.sys.verify(s.p.prj, req1, **s.sjobs({"request_id": req1, "subject": {"machine": "project", "id": s.p.prj}}))
    assert rec["candidate"] == s.sha and outcomes(s) == ["PASS"]
    _repo2, sha2 = TVS.make_repo(s.repo.parent / "second", TVS.GOOD.replace("a + b", "a + b + 0"))
    _put_baseline(s, sha2, 2)
    assert outcomes(s) == ["NOT_CURRENT_CANDIDATE", "PASS"]


# ================================================================== Fverify-02: aborted MERGE intents
@pytest.fixture
def w(tmp_path):
    return TIC.World(tmp_path)


def _worker(w, **kw):
    return IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=kw.pop("job_of", lambda t: None),
                             clock=lambda: "2026-12-12T10:00:00Z", **kw)


def _merged_on_main(w, ca):
    out = subprocess.run(["git", "-C", str(w.repo.host.repo), "merge-base", "--is-ancestor", ca, "main"],
                         capture_output=True, env=TIC.ENV)
    return out.returncode == 0


@needs_grader
def test_a_refused_claim_sends_the_request_back_and_a_new_intent_merges(w):
    """Unfixed: the worker reported INTENT_ABORTED every round, the request stayed AUTHORISED on the dead intent and
    authorise() raised Conflict (assert on the REAUTHORISE action)."""
    t = TIC.task()
    ca = w.repo.commit("a", TIC.A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    assert w.integrate(mr).outcome == "PASS"
    iid = w.ctl.authorise(mr)
    good = list(w.facts.evidence[t])
    w.facts.evidence[t] = [dict(e, current=False) for e in good]           # retired before the claim
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == w.repo.main
    w.facts.evidence[t] = [dict(e, id=e["id"] + "x") for e in good]         # re-verified: current PASS again
    (a,) = _worker(w).work(PRJ)
    assert a["action"] == "REAUTHORISE" and a["intent"] == iid, a
    m = w.ctl.requests[mr]
    assert m.status == "AWAITING_VERIFICATION" and m.intent is None and "ABORTED" in m.refusal[0]
    (a,) = _worker(w).work(PRJ)
    assert a["action"] == "AUTHORISED" and a["intent"] != iid, a
    w.d.drain()
    assert w.intent_state(a["intent"]) in ("CONFIRMED", "RECONCILED")
    (a,) = _worker(w).work(PRJ)
    assert a["action"] == "MERGED", a
    assert _merged_on_main(w, ca)


@needs_grader
def test_a_crash_between_the_intent_and_the_authorised_record_does_not_kill_the_merge(w, monkeypatch):
    """Unfixed: the next authorise() reused the idempotency key, got the ABORTED intent back and recorded the request
    AUTHORISED on it (assert `a["intent"] != aborted`)."""
    t = TIC.task()
    ca = w.repo.commit("a", TIC.A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    assert w.integrate(mr).outcome == "PASS"
    real_put = type(w.ctl)._put

    def crash(self, m, note):
        if note == "authorised":
            raise SystemExit("crash after submit_intent, before the AUTHORISED record")
        return real_put(self, m, note)
    monkeypatch.setattr(type(w.ctl), "_put", crash)
    with pytest.raises(SystemExit):
        w.ctl.authorise(mr)
    monkeypatch.setattr(type(w.ctl), "_put", real_put)                      # restart
    w.d.drain()                                                             # recovery: I01 refuses, I08 aborts it
    with w.store.read() as u:
        (aborted,) = [p.entity_id for p in u.projections.list("side_effect_intent") if p.state == "ABORTED"]
    (a,) = _worker(w).work(PRJ)
    assert a["action"] == "AUTHORISED" and a["intent"] != aborted, a
    w.d.drain()
    (a,) = _worker(w).work(PRJ)
    assert a["action"] == "MERGED", a
    assert _merged_on_main(w, ca)


@needs_grader
def test_aborted_intents_are_bounded_then_escalated(w):
    t = TIC.task()
    ca = w.repo.commit("a", TIC.A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    assert w.integrate(mr).outcome == "PASS"
    good = list(w.facts.evidence[t])
    acts = []
    for i in range(MAX_ABORTED_INTENTS):
        w.facts.evidence[t] = [dict(e, id=f"{e['id']}{i}") for e in good]   # current PASS at authorisation ...
        if i == 0:
            w.ctl.authorise(mr)
        else:
            (a,) = _worker(w).work(PRJ)
            assert a["action"] == "AUTHORISED", a
        w.facts.evidence[t] = [dict(e, current=False) for e in good]         # ... retired before every claim
        w.d.drain()
        (a,) = _worker(w).work(PRJ)
        acts.append(a["action"])
    assert acts == ["REAUTHORISE"] * (MAX_ABORTED_INTENTS - 1) + ["ESCALATED"], acts
    assert w.ctl.requests[mr].status == "INTENT_ABORTED"
    assert [x["kind"] for x in w.incidents] == ["MERGE_INTENT_ABORTED"]
    assert _worker(w).work(PRJ) == []                                       # closed: nothing retried around I01
    assert w.repo.host.head("main") == w.repo.main


# ================================================================== Fverify-05: undecided merge tree is a WAIT
def _iv(outcome, run_outcome, **over):
    rec = {"candidate": "c" * 40, "target_branch": "main", "target_revision": "h" * 40, "outcome": outcome,
           "tree": "t" * 40, **over}
    return IntegrationVerification(rec, run_outcome)


def test_an_undecided_merge_tree_is_a_wait_and_a_failed_one_is_plan():
    """Unfixed: a FAIL record of an UNVERIFIABLE run (DISK_UNOBSERVED) was J03_FAILED -> PLAN."""
    host = SimpleNamespace(head=lambda br: "h" * 40)
    ok, why = integration_status(_iv("FAIL", "UNVERIFIABLE"), host, candidate="c" * 40)
    assert (ok, why.code, refusal_kind(why)) == (False, "J03_UNDECIDED", "WAIT")
    ok, why = integration_status(_iv("FAIL", "PASS"), host, candidate="c" * 40)        # e.g. an unobserved obligation
    assert (why.code, refusal_kind(why)) == ("J03_UNDECIDED", "WAIT")
    for run_outcome in ("FAIL", None):                                    # a FAIL/ERROR result; an old record
        ok, why = integration_status(_iv("FAIL", run_outcome), host, candidate="c" * 40)
        assert (why.code, refusal_kind(why)) == ("J03_FAILED", "PLAN")
    assert not j03_undecided(_iv("CONFLICT", None)) and not j03_undecided(_iv("PASS", "PASS"))


def test_an_undecided_merge_tree_is_verified_again_bounded_then_refused(w, monkeypatch):
    """Unfixed: the first undecided verification refused the request (PLAN) at once (assert on the first WAITING)."""
    import asmh.sched.integration.worker as W
    t = TIC.task()
    ca = w.repo.commit("a", TIC.A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    runs = []

    def fake_verify(host, service, *, project_id, version, created_at, merge_request, task_id, candidate,
                    target_branch, plan, builder, candidate_run, verifying_run, expected=None, **_scope):
        runs.append(version)
        rec = {"artifact_type": "IntegrationVerification", "project_id": project_id, "version": version,
               "created_at": created_at, "produced_by": {"principal": dict(CONTROLLER)},
               "merge_request": merge_request, "task": task_id, "candidate": candidate, "target_branch": target_branch,
               "target_revision": host.head(target_branch), "tree": "t" * 40, "outcome": "FAIL"}
        return IntegrationVerification(rec, "UNVERIFIABLE")
    monkeypatch.setattr(W, "verify_merge_tree", fake_verify)
    wk = _worker(w, job_of=lambda tid: {"plan": None, "builder": TIC.BUILDER})
    acts = [wk.work(PRJ)[0] for _ in range(MAX_J03_RUNS)]
    assert [a["action"] for a in acts] == ["WAITING"] * MAX_J03_RUNS, acts
    assert all("decided nothing against the candidate" in a["reason"] for a in acts), acts
    assert runs == list(range(1, MAX_J03_RUNS + 1))                       # each a new version, counted
    (a,) = wk.work(PRJ)
    assert a["action"] == "REFUSED" and "stayed undecided" in a["reasons"][0], a
    assert w.ctl.requests[mr].status == "REFUSED" and len(runs) == MAX_J03_RUNS


# ================================================================== Fverify-08: return counted before T20
@needs_grader
def test_a_crash_at_t20_is_finished_next_round_and_counted_once(b, tmp_path, monkeypatch):  # noqa: F811
    """Unfixed: T20 came before the return record; a crash at T20 left the request REFUSED with no record, which the
    worker never looks at again, so the task stayed SUCCEEDED (assert on the next round's RETURNED_TO_PLANNING)."""
    from tests.dev.test_run29_merge_and_verify_paths import host_with
    b.design()
    b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) == "SUCCEEDED"
    ctl = IntegrationController(host_with(tmp_path, b), TIC.Facts().checks(), engine=b.p.eng, project_id=b.p.prj,
                                open_incident=[].append)
    ctl.checks = dataclasses.replace(ctl.checks, task=lambda tid: {"state": b.p.state("task", tid)})
    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty)], check=True, capture_output=True)
    wk = IntegrationWorker(lambda pid: ctl, b.verifier, job_of=lambda tid: None, clock=b.p.clock.iso,
                           candidate_source_of=lambda tid: empty)
    ctl.request(b.task, {"source_branch": "task/x", "target_branch": "main", "commit": "e" * 40}, requester=TIC.BUILDER)
    real = type(b.p.eng).transition

    def crash(self, cmd, *a, **kw):
        if cmd.transition_id == "T20":
            raise SystemExit("crash at T20")
        return real(self, cmd, *a, **kw)
    monkeypatch.setattr(type(b.p.eng), "transition", crash)
    with pytest.raises(SystemExit):
        wk.work(b.p.prj)
    monkeypatch.setattr(type(b.p.eng), "transition", real)                 # restart
    assert b.p.state("task", b.task) == "SUCCEEDED"
    (a,) = wk.work(b.p.prj)
    assert a["action"] == "RETURNED_TO_PLANNING" and a["transition"] == "T20", a
    assert b.p.state("task", b.task) == "INVALIDATED"
    with b.p.eng.store.read() as u:
        assert len(list(u.projections.list(f"record:{RETURN_RECORD}"))) == 1
    assert wk.work(b.p.prj) == []


# ================================================================== Fverify-04: revocation seen by every instance
def test_a_revocation_by_another_registry_instance_counts_at_once(tmp_path):
    """Unfixed: the other instance kept (True, "") after the revocation."""
    from tests.dev.test_judges import JUDGE, Clock, calibrate, registry
    clk = Clock()
    writer = registry(engine=TransitionEngine(SqliteStateStore(tmp_path / "j.db"), guards={}, effects={}), clock=clk)
    a = calibrate(writer)
    reader = registry(engine=TransitionEngine(SqliteStateStore(tmp_path / "j.db"), guards={}, effects={}), clock=clk)
    assert reader.calibrated("j04", JUDGE)
    writer.revoke(a, "regression found by production sampling")
    assert reader.qualification("j04", JUDGE) == (False, "current qualification is REVOKED")
    # the reader numbers its next record after the writer's newest one
    seqs = [r.seq for r in reader.records()]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    rid = reader.revoke(a, "again")
    assert reader.get(rid).seq == max(seqs) + 1


# ================================================================== Fverify-06: approvals must bind the release
def test_a_release_approval_that_binds_nothing_is_not_current():
    """Unfixed: approval_current(...) == [] and production readiness had no RELEASE approval reason."""
    from asmh.gates.api import CurrentVersions, ItemEvidence, production_readiness
    from asmh.gates.approvals import approval_current
    from tests.dev.test_gate_readiness import CAT, REL, approval, evals
    changed = CurrentVersions({"req_01J0000000000000000000000Z": 9}, {"sha256:" + "f" * 64}, set(),
                              "sha256:" + "9" * 64)
    for kind in ("RELEASE", "STAGING_DEPLOY"):
        p = approval_current(approval(kind=kind, binds={}), kind, REL, changed)
        assert any("binds no artifact digest" in x for x in p) and any("binds no evidence" in x for x in p), p
    l5 = [ItemEvidence("evd_01J000000000000000000000L5", "STAGING", "L5", "PASS", "CURRENT", True,
                       "asmh-verification-controller")]
    r = production_readiness(CAT, REL, evals("READY_FOR_PRODUCTION_APPROVAL"), current=changed,
                             release_approval=approval(kind="RELEASE", binds={}), staging_level5_evidence=l5)
    assert not r.ready and any("RELEASE approval" in x and "binds no" in x for x in r.reasons), r


def test_without_an_integrated_candidate_a_system_record_is_not_current():
    """The system reader helpers on an empty view (no request, no baseline, no SUCCEEDED build): not current."""
    from asmh.verify.system import latest_system_request, not_current_system_record

    class V:
        def projections(self, _t):
            return []
    assert latest_system_request(V(), PRJ) is None
    assert not_current_system_record(V(), PRJ, {"request_id": "r", "candidate": "c"}) == ["NOT_CURRENT_CANDIDATE"]
