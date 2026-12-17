"""Real-model run 30 (actions run 49718242631): the server task passed T12 (every mandatory obligation PASS), but its
merge request was refused "J03: integration verification of the merge tree is FAIL". The cause: ``verify_merge_tree``
set the record's outcome from the whole run's outcome, and a HIGH risk run ends UNVERIFIABLE in phase 1 (level 4
routes to HUMAN_REVIEW, level 3 has no in-process suite to mutate). J03 now decides on the merge tree by the rule T12
uses (``merge_tree_passes``): every mandatory expected obligation observed PASS through the channel it requires, plus
nothing in the run FAILed (rebuild, the merged tree's own full suite, protected tests, mutation) and no unsupported
claim. Without the expected set the strict whole-run rule stays."""
from __future__ import annotations

import dataclasses

import pytest

from asmh.verify.integration import merge_tree_passes, verify_merge_tree
from asmh.verify.service import CheckResult, VerificationRun
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run29_merge_and_verify_paths import host_with
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader


class Run:
    def __init__(self, results, gaps=(), outcome="UNVERIFIABLE"):
        self.results, self.gaps, self.outcome = tuple(results), tuple(gaps), outcome
        self.candidate = type("C", (), {"commit": "c" * 40})()

    def observations(self, ids):
        return VerificationRun.observations(self, ids)


BUILD = CheckResult(1, "build", "PASS", None)
BB = dict(profile="candidate_blackbox")
EXP = [{"id": "TO-A", "kind": "CRITERION", "ref": "x", "mandatory": True, "requires_controller_observation": True},
       {"id": "TO-B", "kind": "CRITERION", "ref": "x", "mandatory": True, "requires_controller_observation": False}]
OK = [BUILD, CheckResult(2, "h1", "PASS", None, "", "TO-A", "c1", **BB),
      CheckResult(2, "h2", "PASS", None, "", "TO-B", "c1", profile="candidate_in_process")]
HUMAN = CheckResult(4, "semantic", "UNVERIFIABLE", "HUMAN_REVIEW")
NO_MUTATION = CheckResult(3, "mutation", "UNVERIFIABLE", "NOT_RUN")


def test_phase1_human_review_and_unrun_mutation_do_not_fail_a_merge_whose_obligations_pass():
    assert merge_tree_passes(Run(OK + [HUMAN, NO_MUTATION]), EXP)


@pytest.mark.parametrize("results,gaps", [
    ([BUILD, CheckResult(2, "h1", "FAIL", "TEST_FAILED", "", "TO-A", "c1", **BB), OK[2]], ()),       # obligation fails
    ([BUILD, OK[2]], ()),                                                                          # TO-A not observed
    ([BUILD, CheckResult(2, "h1", "PASS", None, "", "TO-A", "c1", profile="candidate_in_process"), OK[2]], ()),  # channel
    ([CheckResult(1, "build", "FAIL", "BUILD_ERROR")] + OK[1:], ()),                               # rebuild fails
    (OK[1:], ()),                                                                                  # no rebuild at all
    (OK + [CheckResult(1, "tests/test_x.py", "FAIL", "TEST_FAILED")], ()),                         # merged suite fails
    (OK + [CheckResult(3, "mutation", "FAIL", "MUTATION_SCORE")], ()),                             # mutation fails
    (OK + [CheckResult(1, "tests/test_y.py", "ERROR", "COLLECTION_ERROR")], ()),
    (OK, ("unsupported claim: x",)),                                                               # a claim gap
    ([BUILD, CheckResult(2, "h1", "UNVERIFIABLE", "NOT_RUN", "", "TO-A", "c1", **BB), OK[2]], ()),
])
def test_anything_short_of_the_obligation_rule_fails_the_merge(results, gaps):
    assert not merge_tree_passes(Run(results, gaps), EXP)


def test_without_an_expected_set_the_whole_run_must_pass():
    assert not merge_tree_passes(Run(OK + [HUMAN]), None)
    assert merge_tree_passes(Run(OK, outcome="PASS"), None)
    assert not merge_tree_passes(Run(OK, outcome="PASS"), [])          # an empty build set never passes (INV-14)


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_a_high_risk_task_that_passed_t12_passes_j03_on_its_merge_tree(b, tmp_path):
    """Run 30's shape with the checkpoint 19 rule (S1.9.6): HIGH risk selects levels 3 and 4. Level 3 must PASS on the
    merge tree too (here the black-box protected test kills every mutant); level 4 was decided by the human semantic
    review at the task's own T12 (tests/dev/test_cp19_s196_levels.py), so J03 does not ask it again and the run stays
    UNVERIFIABLE while J03 passes."""
    from tests.dev import test_cp19_s196_levels as S196
    from tests.dev import test_verify_service as TVS
    b.repo, b.sha = TVS.make_repo(tmp_path / "strong", S196.ADD_ONLY, {"server.py": S196.STRONG_SERVER,
                                                                       "tests/test_calc.py": S196.VISIBLE_ADD})
    b.design()
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    job = dict(job, plan=dataclasses.replace(job["plan"], risk_class="HIGH"))
    host = host_with(tmp_path, b)
    kw = dict(project_id=b.p.prj, version=1, created_at="2026-12-16T05:00:00Z", merge_request="art_x", task_id=b.task,
              candidate=b.sha, target_branch="main", plan=job["plan"], builder=job["builder"],
              candidate_run=job["candidate_run"], verifying_run="run_01J00000000000000000000099")
    iv = verify_merge_tree(host, b.verifier, expected=job["expected"], **kw)
    assert iv.run_outcome == "UNVERIFIABLE" and iv.outcome == "PASS", iv.results
    assert [r.outcome for r in iv.results if r.level == 3] == ["PASS"]
    strict = verify_merge_tree(host, b.verifier, **kw)                   # the old rule refused exactly this merge
    assert strict.outcome == "FAIL"
