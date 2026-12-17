"""Run 39 (A's composed trial 8c99b33): requirements with specification prohibitions made every merge REFUSED for good:
merge_checks' constraint graph had no evaluator ("P13/FR-RQ-09 ... UNEVALUATED"), and the MERGE_CANDIDATE session was
UNVERIFIABLE while the human source review (CR-0017) was still REQUESTED, and nothing re-ran it once decided.

* ``ProductValidation.prohibition_review(task_id, tree)`` is the phase 1 ``constraint_graph_of``: CR-0017 decides that a
  prohibition is checked by a human judged review of the source, so it reads the JUDGED source-review checks of the CURRENT
  MERGE_CANDIDATE session of exactly that tree: all PASS -> None; FAIL or no such check -> "FAIL: ..."; otherwise
  "AWAITING_HUMAN_REVIEW: ...";
* a session that ended with a judged review still REQUESTED records it (``judged_pending``); ``awaiting_review`` makes the
  integration worker wait instead of authorising (which would refuse for good), and ``judged_review_decided`` makes
  ``validate_merge_tree`` run the session again once the human decided."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.verify.product_loop import ProductValidation
from asmh.verify.product_validation import ProductValidationService, Session

TREE, OTHER = "a" * 40, "b" * 40


def judged(cid, prohibition, source=True, mandatory=True):
    return {"id": cid, "mandatory": mandatory, "oracle": {"type": "JUDGED", "family": "code-review", "checklist": [
        {"item": f"no {prohibition}", "critical": True, "prohibition": prohibition}]},
            "corroborate": [{"op": "source"}] if source else []}


def session(verdicts, tree=TREE, pending=(), verdict=None):
    rec = {"stage": "MERGE_CANDIDATE", "binding": {"artifact": tree},
           "checks": [{"id": k, "verdict": v} for k, v in verdicts.items()],
           "verdict": verdict or ("PASS" if all(v == "PASS" for v in verdicts.values()) else "UNVERIFIABLE")}
    return Session("pvs-1", rec, 1, "sha256:m", "sha256:e", tuple(pending))


class Judge:
    def __init__(self, live=()):
        self.live = set(live)

    def live_requests(self, project_id):
        return sorted(self.live)


def pv(prohibitions, checks, sess, live=()):
    p = ProductValidation.__new__(ProductValidation)
    p.judge = Judge(live)
    p._view = lambda fn: ("prj_x", sorted(prohibitions))
    p.requirements = lambda pid: SimpleNamespace(digest="sha256:r")
    p.environment = lambda pid: {}
    p.registry = lambda pid: SimpleNamespace(active=lambda d: None if checks is None else SimpleNamespace(
        digest="sha256:m", manifest={"checks": checks, "journeys": []}))
    p.service = lambda pid: SimpleNamespace(current=lambda tree, stage, req, env: sess if sess is not None and
                                            sess.record["binding"]["artifact"] == tree else None)
    return p


def test_no_prohibition_needs_no_review():
    assert pv([], None, None).prohibition_review("tsk_1", TREE) is None


def test_every_prohibition_reviewed_pass_on_this_tree_passes():
    p = pv(["P1", "P2"], [judged("rev", "P1"), judged("rev2", "P2")], session({"rev": "PASS", "rev2": "PASS", "x": "PASS"}))
    assert p.prohibition_review("tsk_1", TREE) is None


@pytest.mark.parametrize("checks,sess,want", [
    ([judged("rev", "P1")], session({"rev": "UNVERIFIABLE"}), "AWAITING_HUMAN_REVIEW"),          # undecided
    ([judged("rev", "P1")], session({"rev": "PASS"}, tree=OTHER), "AWAITING_HUMAN_REVIEW"),     # decided on another tree
    ([judged("rev", "P1")], None, "AWAITING_HUMAN_REVIEW"),                                     # no session yet
    ([judged("rev", "P1")], session({"rev": "FAIL"}), "FAIL"),                                   # the human said FAIL
    ([judged("rev", "P9")], session({"rev": "PASS"}), "FAIL"),                                   # no check names P1
    ([judged("rev", "P1", source=False)], session({"rev": "PASS"}), "FAIL"),                     # not a source review
    ([judged("rev", "P1", mandatory=False)], session({"rev": "PASS"}), "FAIL"),                  # optional check
    ([judged("rev", "P1")], session({}), "AWAITING_HUMAN_REVIEW"),                               # check never ran
    (None, session({"rev": "PASS"}), "AWAITING_HUMAN_REVIEW"),                                   # no ACTIVE manifest
])
def test_anything_short_of_a_pass_review_of_this_tree_refuses_or_waits(checks, sess, want):
    why = pv(["P1"], checks, sess).prohibition_review("tsk_1", TREE)
    assert why is not None and why.startswith(want + ":"), why


def test_a_session_waits_while_its_source_review_is_requested_and_is_rerun_once_decided():
    s = session({"rev": "UNVERIFIABLE"}, pending=("apr_1",))
    assert pv(["P1"], [], s, live=("apr_1",)).awaiting_review("prj_x", s) == ["apr_1"]
    assert pv(["P1"], [], s, live=()).awaiting_review("prj_x", s) == []                 # decided: nothing to wait for
    svc = ProductValidationService.__new__(ProductValidationService)
    svc.project_id = "prj_x"
    svc.judge = Judge(live=("apr_1",))
    assert not svc.judged_review_decided(s)                                             # still REQUESTED: keep it
    svc.judge = Judge(live=())
    assert svc.judged_review_decided(s)                                                 # decided: validate again
    assert not svc.judged_review_decided(session({"rev": "PASS"}, pending=("apr_1",)))  # a PASS session stands
    assert not svc.judged_review_decided(session({"rev": "FAIL"}, verdict="FAIL"))      # awaited nothing
    svc.judge = None
    assert not svc.judged_review_decided(s)                                             # no judge: never reruns
