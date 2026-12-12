"""S1.9.6 (FR-VR-05, AT-FR-VR-05 level 3 part): level 3 mutation testing of the tier 2 suite, enforced threshold, and
level 4 routing to HUMAN_REVIEW until the calibrated judge capability (phase 4). Docker runs use the real isolated
executor (never skipped in CI)."""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from asmh.verify import mutation as MU
from asmh.verify.policy import POLICY
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerifierService

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_verify_service import BUILDER, C1, C2, GOOD, PROJECT, make_repo, needs_grader, plan, ptest  # noqa: E402

STRONG = {C1: b"from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n\n\ndef test_add_neg():\n    assert add(-2, 1) == -1\n",
          C2: b"from calc import mul\n\n\ndef test_mul():\n    assert mul(3, 4) == 12\n"}
WEAK = {C1: b"from calc import add\n\n\ndef test_add():\n    assert add(0, 0) == 0\n",
        C2: b"from calc import mul\n\n\ndef test_mul():\n    assert mul(1, 1) in (0, 1, 2)\n"}


def store_with(bodies):
    s = ProtectedTestStore(PROJECT, lambda: "2026-12-12T10:00:00Z")
    for n, (crit, body) in enumerate(sorted(bodies.items())):
        oid = f"TO-{n}"
        s.admit(CONTROLLER, ptest(crit, body, oid), body, critical=False, approved_criteria=[C1, C2],
                obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    return s


def run(tmp_path, bodies, calc=GOOD, **kw):
    repo, sha = make_repo(tmp_path, calc)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), store_with(bodies), tmp_path / "work")
    return svc.verify(repo=repo, commit=sha, plan=plan(risk_class="HIGH", **kw), builder=BUILDER, candidate_run="run_a",
                      verifying_run="run_v")


# ------------------------------------------------------------------ mutant generation (pure)
SRC = ("def f(a, b, flag=True):\n    if a < b and not flag:\n        return a + 1\n    x = a * 2\n    x += b\n"
       "    return x == 3 or a is None\n")


def test_every_operator_is_generated_and_each_mutant_changes_one_site():
    ms = MU.generate_mutants({"pkg/m.py": SRC}, max_mutants=100)
    assert {m.operator for m in ms} == {"AOR", "ROR", "LCR", "BCR", "CRP", "NEG", "RET"}
    base = ast.dump(ast.parse(SRC))
    for m in ms:
        assert ast.dump(ast.parse(m.source)) != base and m.path == "pkg/m.py"
    assert [m.id for m in ms] == [f"M{i:03d}" for i in range(len(ms))]


def test_generation_is_deterministic_and_capped_across_files():
    files = {f"p/m{i}.py": SRC for i in range(5)}
    a, b = MU.generate_mutants(files, 12), MU.generate_mutants(dict(reversed(list(files.items()))), 12)
    assert [(m.path, m.line, m.operator, m.source) for m in a] == [(m.path, m.line, m.operator, m.source) for m in b]
    assert len(a) == 12 and len({m.path for m in a}) == 5                  # evenly spaced: every file is sampled


def test_test_files_and_unparseable_files_are_never_mutated():
    files = {"tests/test_x.py": SRC, "x_test.py": SRC, "conftest.py": SRC, "bad.py": "def (:\n", "README.md": "a + b"}
    assert MU.generate_mutants(files) == []
    with pytest.raises(ValueError):
        MU.generate_mutants({"a.py": SRC}, 0)


def test_outcome_rules_fail_closed():
    m = MU.Mutant("M000", "a.py", 1, "AOR", "x", "")
    th = POLICY["verifier_min_mutation_score"]
    assert MU.mutation_outcome([], th).outcome == "UNVERIFIABLE"
    assert MU.mutation_outcome([(m, "UNVERIFIABLE")] * 3, th).outcome == "UNVERIFIABLE"
    r = MU.mutation_outcome([(m, "KILLED")] * 7 + [(m, "SURVIVED")] * 3, th)
    assert (r.score, r.outcome) == (0.7, "PASS")
    r = MU.mutation_outcome([(m, "KILLED")] * 6 + [(m, "SURVIVED")] * 4, th)
    assert (r.outcome, r.failure_class) == ("FAIL", "MUTATION_SCORE_LOW") and len(r.survivors) == 4
    assert MU.mutation_outcome([(m, "KILLED")] * 9 + [(m, "UNVERIFIABLE")], th).outcome == "UNVERIFIABLE"
    assert MU.mutation_outcome([(m, "KILLED")] * 9 + [(m, "frobnicate")], th).outcome == "UNVERIFIABLE"


# ------------------------------------------------------------------ level 3 in the verifier (Docker)
@needs_grader
def test_strong_suite_passes_level_3_and_level_4_routes_to_human_review(tmp_path):
    r = run(tmp_path, STRONG)
    l3 = [x for x in r.results if x.level == 3]
    assert len(l3) == 1 and l3[0].outcome == "PASS", l3
    l4 = [x for x in r.results if x.level == 4]
    assert [(x.outcome, x.failure_class) for x in l4] == [("UNVERIFIABLE", "HUMAN_REVIEW")]
    assert r.outcome == "UNVERIFIABLE"                     # never PASS while level 4 waits for a human


@needs_grader
def test_weak_suite_below_threshold_blocks_pass(tmp_path):
    r = run(tmp_path, WEAK)
    l3 = [x for x in r.results if x.level == 3][0]
    assert (l3.outcome, l3.failure_class) == ("FAIL", "MUTATION_SCORE_LOW"), l3
    assert r.outcome == "FAIL"


@needs_grader
def test_data_can_only_raise_the_mutation_threshold(tmp_path):
    lowered = run(tmp_path / "a", WEAK, min_mutation_score=0.0)
    assert [x.outcome for x in lowered.results if x.level == 3] == ["FAIL"]
    raised = run(tmp_path / "b", STRONG, min_mutation_score=1.5)            # impossible value: never PASS, never a crash
    assert [(x.outcome, x.failure_class) for x in raised.results if x.level == 3] == [("UNVERIFIABLE", "NOT_RUN")]


@needs_grader
def test_suite_failing_on_the_original_is_unverifiable_not_a_kill_count(tmp_path):
    r = run(tmp_path, STRONG, calc=GOOD.replace("a * b", "a + b"))
    l3 = [x for x in r.results if x.level == 3][0]
    assert (l3.outcome, l3.failure_class) == ("UNVERIFIABLE", "NOT_RUN")
