"""Checkpoint 19 section 11, S1.9.6: the verification levels a task selects decide its T12, and level 4 has its phase 1
fallback (LLD C13.4; capability-availability.yaml calibrated_judge: phase 4, fallback HUMAN_REVIEW).

Before: level 3 (mutation) and level 4 (semantic) results named no obligation, so they reached neither the obligation
set nor the signed evidence, and T12 ignored them: a HIGH risk task passed T12 with level 3 NOT_RUN and level 4
UNVERIFIABLE. Level 3 also only ran in-process protected tests, while tier 2 obligations are verified black-box.

Now: every selected level 3, 4 or 5 result that is not PASS is an unresolved gap of the run (T12 refused by
no_unresolved_gap); level 3 runs the black-box protected tests against each mutant; level 4 asks ONE human REVIEW bound
to the frozen candidate and its criteria (the same HumanJudgedReview the CR-0017 prohibition check uses). While that
review is open the task waits (no defect report, no T10, no re-verification); once a human with the reviewer role
decides, the same request is verified again and the verdict decides level 4. The merge tree and system verification do
not ask a second semantic review (level 4 is decided on the task's own candidate)."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ReadView, thaw
from asmh.verify.api import HumanJudgedReview
from asmh.verify.build_jobs import awaited_reviews_open
from asmh.verify.failure_route import awaiting_semantic_review
from asmh.verify.integration import merge_tree_passes
from asmh.verify.service import (LEVEL4_AWAITING_PREFIX, LEVEL4_PENDING, CheckResult, FrozenCandidate,
                                 VerificationPlan, VerifierService, level4_check, level_gaps, without_level4)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_service import needs_grader

ROLES = {"rita": {"reviewer"}, "olivia": {"owner"}}
RITA, OLIVIA = {"id": "rita", "kind": "human"}, {"id": "olivia", "kind": "human"}
OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}
CRIT = "req_01J00000000000000000000001.AC1"


# ------------------------------------------------------------------ the rules (no executor)
def test_selected_levels_3_to_5_that_do_not_pass_are_gaps_and_passing_level_1_and_level_2_are_not():
    rs = [CheckResult(1, "build", "PASS", None), CheckResult(2, "h", "FAIL", "TEST_FAILED", "", "TO-A", CRIT),
          CheckResult(3, "mutation", "FAIL", "MUTATION_SCORE_LOW"), CheckResult(4, "semantic", "UNVERIFIABLE",
                                                                                   LEVEL4_PENDING),
          CheckResult(5, "level-5", "UNVERIFIABLE", "NOT_RUN")]
    g = level_gaps(rs)
    assert len(g) == 3 and [x.split("level ")[2][0] for x in g] == ["3", "4", "5"]
    assert g[1].startswith(LEVEL4_AWAITING_PREFIX)
    assert level_gaps([CheckResult(3, "mutation", "PASS", None), CheckResult(4, "semantic", "PASS", None)]) == ()
    # merge tree / system: only level 4 is left to the task's own T12
    assert without_level4(g + ("unsupported claim: x",)) == (g[0], g[2], "unsupported claim: x")


def test_a_high_risk_run_is_never_pass_on_the_merge_tree_with_a_level_3_gap_but_level_4_is_not_asked_again():
    build = CheckResult(1, "build", "PASS", None)
    ob = CheckResult(2, "h", "PASS", None, "", "TO-A", CRIT, profile="candidate_blackbox")
    exp = [{"id": "TO-A", "kind": "CRITERION", "ref": CRIT, "mandatory": True, "requires_controller_observation": True}]

    def run(*more):
        from asmh.verify.service import VerificationRun
        rs = (build, ob, *more)
        fc = FrozenCandidate("c" * 40, "t" * 40, Path("/nonexistent"), {})
        return VerificationRun(fc, (1, 2, 3, 4), None, rs, level_gaps(rs), {}, "UNVERIFIABLE")
    assert merge_tree_passes(run(CheckResult(3, "mutation", "PASS", None),
                                 CheckResult(4, "semantic", "UNVERIFIABLE", "HUMAN_REVIEW")), exp)
    assert not merge_tree_passes(run(CheckResult(3, "mutation", "UNVERIFIABLE", "NOT_RUN"),
                                     CheckResult(4, "semantic", "PASS", None)), exp)


def test_the_route_waits_only_when_the_open_human_review_is_the_last_open_item():
    w = [{"review": "art_r", "approval": "apr_a"}]
    exp = [{"id": "TO-A", "kind": "CRITERION", "ref": CRIT, "mandatory": True, "requires_controller_observation": True}]
    seen = [{"obligation_id": "TO-A", "evidence_id": "e", "outcome": "PASS", "current": True,
             "channel": "CONTROLLER_OBSERVED", "candidate": "c"}]
    gap = LEVEL4_AWAITING_PREFIX
    obs = {"expected": exp, "observed": seen, "gaps": [gap], "awaiting_review": w}
    assert awaiting_semantic_review(obs) == w
    assert awaiting_semantic_review(dict(obs, gaps=[gap, "unsupported claim: x"])) is None
    assert awaiting_semantic_review(dict(obs, gaps=[gap, "required verification level not passed: level 3 mutation "
                                                         "FAIL MUTATION_SCORE_LOW"])) is None
    assert awaiting_semantic_review(dict(obs, observed=[])) is None                        # undecided obligation
    assert awaiting_semantic_review(dict(obs, observed=[dict(seen[0], outcome="FAIL")])) is None
    assert awaiting_semantic_review(dict(obs, awaiting_review=[])) is None
    assert awaiting_semantic_review(dict(obs, awaiting_review=[{"review": "art_r"}])) is None


# ------------------------------------------------------------------ level 4 through the human review (A + B composed)
@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    x.semantic = HumanJudgedReview(x.p.eng, x.p.approvals, human_roles=lambda i: ROLES.get(i, set()))
    yield x
    x.evidence.close()


def _plan(b, **kw):
    return VerificationPlan(b.task, "IMPLEMENTATION", "HIGH", (b.crit,), ("true",), project_id=b.p.prj, **kw)


def _fc(commit="a" * 40):
    return FrozenCandidate(commit, "b" * 40, Path("/nonexistent"), {"server.py": "sha256:" + "0" * 64})


def _service(b, port=True):
    return VerifierService(None, b.store, Path("/tmp"), semantic_review=b.semantic if port else None)


def test_level_4_without_a_review_port_or_project_stays_unverifiable_never_pass(b):
    assert _service(b, port=False)._level4(_fc(), _plan(b)).failure_class == "HUMAN_REVIEW"
    r = _service(b)._level4(_fc(), VerificationPlan(b.task, "IMPLEMENTATION", "HIGH", (b.crit,), ("true",)))
    assert (r.outcome, r.failure_class) == ("UNVERIFIABLE", "HUMAN_REVIEW")


def test_level_4_asks_one_human_review_bound_to_the_candidate_and_the_verdict_decides(b):
    b.p.cp.subject_binds["judged_review"] = __import__("asmh.verify.api", fromlist=["x"]).judged_review_binds
    svc = _service(b)
    first = svc._level4(_fc(), _plan(b))
    again = svc._level4(_fc(), _plan(b))
    assert first.outcome == "UNVERIFIABLE" and first.failure_class == LEVEL4_PENDING
    assert again.facts == first.facts                                    # one review, one request
    rid, apr = first.facts["review"], first.facts["approval"]
    with b.p.eng.store.read() as u:
        rec = thaw(ReadView(u).projection("record:judged_review", rid).data)
    assert rec["checklist"] == level4_check(_plan(b))["oracle"]["checklist"] and rec["commit"] == "a" * 40
    # never the evaluation operator, a service or a human without the reviewer role
    for who in (OPERATOR, OLIVIA):
        with pytest.raises(PolicyDenied):
            b.semantic.decide(b.p.prj, rid, who, {b.crit: "PASS"})
    b.semantic.decide(b.p.prj, rid, RITA, {b.crit: "PASS"})
    ok = svc._level4(_fc(), _plan(b))
    assert ok.outcome == "PASS", ok
    # another candidate is another review: the verdict never carries over
    other = svc._level4(_fc("c" * 40), _plan(b))
    assert other.failure_class == LEVEL4_PENDING and other.facts["review"] != rid


def test_a_human_fail_verdict_fails_level_4(b):
    svc = _service(b)
    r = svc._level4(_fc(), _plan(b))
    b.semantic.decide(b.p.prj, r.facts["review"], RITA, {b.crit: "FAIL"})
    got = svc._level4(_fc(), _plan(b))
    assert (got.outcome, got.failure_class) == ("FAIL", "SEMANTIC_FAIL")


# ------------------------------------------------------------------ end to end on the composed plane (Docker)
# A candidate whose every mutant the black-box protected test kills (no unused code, no equivalent constants)
STRONG_SERVER = """import http, http.server, json, sys, urllib.parse
sys.path.append("/ws")
from calc import add
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        body = json.dumps({"result": add(int(q["a"][0]), int(q["b"][0]))}).encode()
        self.send_response(http.HTTPStatus.OK)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
"""
ADD_ONLY = "def add(a, b):\n    return a + b\n"
VISIBLE_ADD = "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"


def _high(b):
    b.design()
    b.verifier = dataclasses.replace(b.verifier, semantic_review=b.semantic)
    b.vc.verifier = b.verifier
    base = b.jobs()
    return lambda r: (lambda j: dict(j, plan=dataclasses.replace(j["plan"], risk_class="HIGH")))(base(r))


@needs_grader
def test_a_high_risk_task_with_a_weak_suite_is_refused_at_t12_on_level_3_never_passed_silently(b):
    """The fixture's server has code the protected test never exercises: level 3 runs the black-box test against
    every mutant, the score is below the policy minimum and T12 is refused (before: T12 passed with level 3 NOT_RUN)."""
    job = _high(b)
    (act,) = b.vc.work(b.p.prj, build_job=job)
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T10", act
    assert "level 3 mutation FAIL MUTATION_SCORE_LOW" in str(act["failed"])
    assert b.p.state("task", b.task) == "FAILED_TERMINAL"


@needs_grader
def test_a_high_risk_task_waits_for_the_human_review_then_its_verdict_decides_t12(b, tmp_path):
    """HIGH risk selects levels 3 and 4. Level 3 kills every mutant through the black-box protected test; level 4 waits
    for the human. The waiting run is set aside (no defect report, no T10), the request is not served again while the
    review is open, and after the reviewer's PASS the same request is verified again and T12 succeeds."""
    b.repo, b.sha = TVS.make_repo(tmp_path / "strong", ADD_ONLY, {"server.py": STRONG_SERVER,
                                                                  "tests/test_calc.py": VISIBLE_ADD})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    job = _high(b)
    (act,) = b.vc.work(b.p.prj, build_job=job)
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "AWAITING_HUMAN_REVIEW", act
    d = thaw(b.p.proj("task", b.task).data)
    assert b.p.state("task", b.task) == "VERIFYING" and d.get("obligation_set") is None
    assert "defect_reports" not in d and "last_failure" not in d
    (aside,) = d["superseded_obligation_sets"]
    assert [g for g in aside["gaps"] if "level 3" in g] == []                         # level 3 passed (killed all)
    with b.p.eng.store.read() as u:
        assert awaited_reviews_open(ReadView(u), d) == act["route"]["approvals"]
    assert [a for a in b.vc.work(b.p.prj, build_job=job) if a.get("action") in ("T12", "T12_REFUSED")] == []
    (rid,) = act["route"]["reviews"]
    b.semantic.decide(b.p.prj, rid, RITA, {b.crit: "PASS"})
    (act2,) = b.vc.work(b.p.prj, build_job=job)
    assert act2["action"] == "T12", act2
    assert b.p.state("task", b.task) == "SUCCEEDED"
