"""Checkpoint 30 (worker V06's finding; D7 task B): when the merge target moves after a candidate's own tree was reviewed,
the MERGE_CANDIDATE session of the NEW merge tree waits on a human judged review of that tree's source (CR-0017: the
review binds the exact snapshot, so a new merge tree needs a new review). That session is UNVERIFIABLE only because the
review is still REQUESTED. compare_sessions used to report "passed alone, not PASS merged" as a mandatory
REGRESSION_AFTER_INTEGRATION defect ticket, which only a human can close (a LATER PASS session plus a QA decision), so the
merge stalled although nothing regressed.

Now a candidate whose only non-PASS reasons are checks awaiting a human review is not a regression: no ticket, the
session stays UNVERIFIABLE (never PASS, nothing merges) and is validated again once the human decided
(judged_review_decided). A real regression (a definite failure, or an unverified result with another cause) still opens
the ticket, also when a review is pending at the same time. The same rule covers PACKAGING (compare_sessions is shared).
"""
from __future__ import annotations

import copy

from asmh.verify import journeys as J
from asmh.verify.manifest import RuntimeManifestRegistry
from asmh.verify.product_runtime import compare_sessions
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ProductValidationService
from tests.dev.test_product_validation import AGENT, CLOCK, ENV, PROJECT, QA, REQV, ROLES, RPV, SEP, SIM_MANIFEST, Snap

REVIEW = {"id": "src-review", "criteria": [], "mandatory": True, "channel": "API", "actions": [],
          "oracle": {"type": "JUDGED", "family": "code-review",
                     "checklist": [{"item": "no hard-coded secret", "critical": True}]},
          "corroborate": [{"op": "source"}]}
MANIFEST = copy.deepcopy(SIM_MANIFEST)
MANIFEST["checks"] = [REVIEW]
MANIFEST["profile"]["oracles"] = ["STATE_MODEL", "JUDGED"]


class SourceJudge:
    """The judge port as HumanJudgedReview answers it: a decided human verdict for a reviewed snapshot, otherwise the
    open REVIEW request (unqualified, with the approval id): the check stays UNVERIFIABLE."""

    def __init__(self, decided: dict[str, str]):
        self.decided = decided                       # snapshot commit -> human verdict of the critical item

    def bind(self, snapshot):
        def judge(check, observations):
            v = self.decided.get(snapshot.commit)
            if v is None:
                return {"qualified": False, "review": f"rev-{snapshot.commit}", "approval": f"apr-{snapshot.commit}",
                        "reason": "awaiting a human review of the source (approval apr-x); phase 1 has no qualified judge"}
            return {"qualified": True, "items": {"no hard-coded secret": v}}
        return judge


def service(judge: SourceJudge, faults=None):
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(MANIFEST["journeys"] + MANIFEST["checks"], QA)
    reg.register(MANIFEST, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))

    def run(snapshot, m, packaged):
        p = RPV.SimProduct(RPV.SAMPLE_PRODUCT, set((faults or {}).get(snapshot.commit, ())), packaged=packaged)
        obs = J.validate(m, p.act, judge.bind(snapshot))
        return obs, J.derive_product_verdict(obs, m), SEP, f"art:{snapshot.commit}:{packaged}", []
    return ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()), runner=run)


def classes(s, sess):
    return {s.tickets[t].record["class"] for t in sess.record["defect_tickets"]}


def test_a_merge_tree_awaiting_its_source_review_is_not_a_regression():
    # the candidate's own tree was reviewed (PASS); the target moved, so the merge tree is a new, unreviewed snapshot
    s = service(SourceJudge({"cand": "PASS"}))
    sess = s.validate(Snap("tree2"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert sess.record["comparisons"]["candidate_alone"]["verdict"] == "PASS"
    assert sess.verdict == "UNVERIFIABLE"                     # never PASS while the review is pending: nothing merges
    assert "REGRESSION_AFTER_INTEGRATION" not in classes(s, sess)   # AT-CP30-B: NEGATIVE pending-review-is-no-regression
    assert not s.open_mandatory_defects("tree2")              # no ticket only a human could close: the merge does not stall


def test_once_the_human_decides_the_merge_tree_passes_without_a_ticket_to_close():
    judge = SourceJudge({"cand": "PASS"})
    s = service(judge)
    s.validate(Snap("tree2"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    judge.decided["tree2"] = "PASS"                           # the human reviewed the merge tree's source
    sess = s.validate(Snap("tree2"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert sess.verdict == "PASS" and sess.record["defect_tickets"] == []
    # the merge check authorises on the PASS session: no ticket from the pending phase is left for a human to close
    assert s.validation_ok("tree2", "MERGE_CANDIDATE", REQV, ENV)
    assert s.merge_check(REQV, ENV)("t1", "tree2")[0] is True


def test_a_real_regression_still_opens_the_ticket_even_with_a_review_pending():
    # merge tree breaks a journey (definite FAIL) AND waits on its source review: the regression is reported
    s = service(SourceJudge({"cand": "PASS"}), faults={"tree2": ["BROKEN_OP:list_expenses"]})
    sess = s.validate(Snap("tree2"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert sess.verdict == "FAIL"
    assert "REGRESSION_AFTER_INTEGRATION" in classes(s, sess)       # AT-CP30-B: POSITIVE real-regression-opens-ticket
    # the human found the merge tree's source FAILS the checklist: a definite failure, a regression
    s2 = service(SourceJudge({"cand": "PASS", "tree3": "FAIL"}))
    sess2 = s2.validate(Snap("tree3"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert "REGRESSION_AFTER_INTEGRATION" in classes(s2, sess2)


def test_compare_sessions_excuses_only_reasons_of_checks_awaiting_a_human_review():
    base = {"verdict": "PASS", "reasons": []}
    pending = "check src-review: NOT_RUN (UNVERIFIABLE) no judge qualified: awaiting a human review"
    only_pending = {"verdict": "UNVERIFIABLE", "reasons": [pending], "awaiting_review": [pending]}
    assert compare_sessions(base, only_pending, "INTEGRATION") == []
    assert compare_sessions(base, only_pending, "PACKAGING") == []
    # another unverified cause next to the pending review: still a regression (fail closed)
    mixed = {"verdict": "UNVERIFIABLE", "reasons": [pending, "journey J-add: NOT_RUN (UNVERIFIABLE) missing"],
             "awaiting_review": [pending]}
    assert [d["class"] for d in compare_sessions(base, mixed, "INTEGRATION")] == ["REGRESSION_AFTER_INTEGRATION"]
    # an unverified result with no recorded pending review is a regression as before
    bare = {"verdict": "UNVERIFIABLE", "reasons": [pending]}
    assert [d["class"] for d in compare_sessions(base, bare, "PACKAGING")] == ["PACKAGING_DIFFERENCE"]
    # a claimed pending review cannot excuse a definite FAIL
    forged = {"verdict": "FAIL", "reasons": [pending], "awaiting_review": [pending]}
    assert [d["class"] for d in compare_sessions(base, forged, "INTEGRATION")] == ["REGRESSION_AFTER_INTEGRATION"]
    # a reason claimed as pending that the session does not carry excuses nothing
    stray = {"verdict": "UNVERIFIABLE", "reasons": ["check x: NOT_RUN (UNVERIFIABLE) other"], "awaiting_review": [pending]}
    assert len(compare_sessions(base, stray, "INTEGRATION")) == 1
