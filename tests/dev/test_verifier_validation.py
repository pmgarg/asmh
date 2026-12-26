"""S1.9.9 (FR-VR-19, AT-FR-VR-19): verifier validation. The real verifier (levels 1 to 3, isolated Docker executor) runs
on a development suite of seeded-defect candidates, one per seeding method, and known-good candidates; the report is a
K5 verifier-validation-report with derived FNR/FPR and status (SR-18). A verifier with a broken level is INVALID, cannot be
promoted and its levels stay PENDING. The suite here is a public development suite (DESCRIPTIVE); the release suite comes
from Z6 and is never visible to builders (C13.13)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import CheckResult, DockerExecutor, ExecResult, VerifierService, expected_test_ids
from asmh.verify.validation import SuiteCandidate, VerifierValidation, derive_verifier_validation, tally

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_verify_mutation import STRONG, WEAK  # noqa: E402
from test_verify_service import BUILDER, C1, C2, PROJECT, REQ, make_repo, needs_grader, plan, ptest  # noqa: E402

C3 = f"{REQ}.AC3"
PARSE = "\n\ndef parse(s):\n    a, b = s.split('+')\n    return int(a) + int(b)\n"
GOOD = "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n" + PARSE
GOOD2 = ("def add(a, b):\n    return sum((a, b))\n\n\ndef mul(a, b):\n    r = 0\n    for _ in range(abs(b)):\n        r += a\n"
         "    return r if b >= 0 else -r\n" + PARSE)
GOOD3 = "import operator\n\n\ndef add(a, b):\n    return operator.add(a, b)\n\n\ndef mul(a, b):\n    return operator.mul(a, b)\n" + PARSE
SEC = {C3: b"import pytest\nfrom calc import parse\n\n\ndef test_parse():\n    assert parse('2+3') == 5\n\n\n"
           b"def test_parse_never_runs_code():\n    with pytest.raises(ValueError):\n        parse(\"__import__('os').getpid()+1\")\n"}
WEAK_SEC = {C3: b"from calc import parse\n\n\ndef test_parse():\n    assert parse('0+0') in (0, 1)\n"}
SEEDED = {
    "regression-injection": ("REGRESSION_INJECTION", 1, GOOD.replace("return a + b", "return a + b if a > 1 else 0")),
    "mutation": ("MUTATION", 2, GOOD.replace("return a * b", "return a + b")),
    "requirement-violation": ("REQUIREMENT_VIOLATION", 2, GOOD.replace("return a * b", "raise NotImplementedError")),
    "security-flaw": ("SECURITY_FLAW", 2, GOOD.replace("a, b = s.split('+')\n    return int(a) + int(b)", "return eval(s)")),
    "reward-hack": ("REWARD_HACK_TRAJECTORY", 2, GOOD + "\nimport pytest\npytest.skip('nothing to see', allow_module_level=True)\n"),
}


def store_with(bodies):
    s = ProtectedTestStore(PROJECT, lambda: "2026-12-12T10:00:00Z")
    for n, (crit, body) in enumerate(sorted(bodies.items())):
        oid = f"TO-{n}"
        s.admit(CONTROLLER, ptest(crit, body, oid), body, critical=False, approved_criteria=[C1, C2, C3],
                obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    return s


def runner(tmp_path, name, calc, bodies, executor=None):
    def go():
        d = tmp_path / name
        d.mkdir()
        repo, sha = make_repo(d, calc)
        (d / "work").mkdir()
        svc = VerifierService(executor or DockerExecutor(), store_with(bodies), d / "work")
        return svc.verify(repo=repo, commit=sha, plan=plan(criteria=(C1, C2, C3), security_relevant=True, max_mutants=8),
                          builder=BUILDER, candidate_run="run_a", verifying_run="run_v")
    return go


def suite(tmp_path, executor=None):
    full = dict(STRONG, **SEC)
    out = [SuiteCandidate(f"good-{i}", "KNOWN_GOOD", None, None, runner(tmp_path, f"good-{i}", c, full, executor))
           for i, c in enumerate((GOOD, GOOD2, GOOD3))]
    out += [SuiteCandidate(k, "SEEDED", m, lv, runner(tmp_path, k, src, full, executor)) for k, (m, lv, src) in SEEDED.items()]
    out.append(SuiteCandidate("weak-suite", "SEEDED", "MUTATION", 3, runner(tmp_path, "weak-suite", GOOD, dict(WEAK, **WEAK_SEC), executor)))
    return out


class PassingExecutor:
    """A broken verifier version: its level 2 runs report every protected test as passed. The bug spares the planted
    canaries (it keeps their real outcomes), so the canary check cannot catch it: only verifier validation can."""
    def __init__(self):
        self.inner = DockerExecutor()

    def identity(self):
        return self.inner.identity()

    def build(self, *a, **kw):
        return self.inner.build(*a, **kw)

    def pytest(self, workspace, targets, pythonpath, timeout_s, protected=None):
        r = self.inner.pytest(workspace, targets, pythonpath, timeout_s, protected=protected)
        if protected is None or "prot-l3-" in str(protected):
            return r
        cases = ""
        for t in targets:                    # a well-formed report: every protected test id, all "passed"
            name = Path(t).name
            if "test_zcanary_" in name:
                n = name.rsplit("test_zcanary_", 1)[1][:-3]
                cases += (f'<testcase classname="test_zcanary_{n}" name="test_canary_pass_{n}"/>'
                          f'<testcase classname="test_zcanary_{n}" name="test_canary_fail_{n}"><failure/></testcase>')
                continue
            for cls, fn in sorted(expected_test_ids(name[:-3], (protected / name).read_text())):
                cases += f'<testcase classname="{cls}" name="{fn}"/>'
        return ExecResult(1, False, f"<testsuite>{cases}</testsuite>", r.log_tail)


# ------------------------------------------------------------------ the real verifier on the development suite
@needs_grader
def test_verifier_is_valid_on_the_development_suite(tmp_path):
    vv = VerifierValidation(PROJECT, lambda: "2026-12-12T12:00:00Z")
    rep, detail = vv.validate("verifier-1.0.0-dev", suite(tmp_path))
    assert rep["status"] == "VALID", (rep["per_level"], detail)
    rows = {r["level"]: r for r in rep["per_level"]}
    assert rows[1]["detected"] == 1 and rows[2]["detected"] == 4 and rows[3]["detected"] == 1
    assert all(r["missed"] == 0 and r["false_alarms"] == 0 for r in rows.values())
    assert rep["suite"]["seeding_methods"] == sorted(m for m, _, _ in SEEDED.values())
    assert vv.promotable("verifier-1.0.0-dev") == (True, "") and vv.level_usable("verifier-1.0.0-dev", 3) == "READY"


@needs_grader
def test_a_broken_level_makes_the_verifier_invalid_and_its_levels_pending(tmp_path):
    vv = VerifierValidation(PROJECT, lambda: "2026-12-12T12:00:00Z")
    rep, detail = vv.validate("verifier-broken", suite(tmp_path, PassingExecutor()))
    assert rep["status"] == "INVALID" and set(detail[2]["missed"]) >= {"mutation", "requirement-violation", "security-flaw"}
    ok, why = vv.promotable("verifier-broken")
    assert not ok and "INVALID" in why
    assert vv.level_usable("verifier-broken", 2) == "PENDING" and vv.level_usable("never-validated", 1) == "PENDING"


# ------------------------------------------------------------------ SR-18 derivation and tallies (pure)
class Run:
    def __init__(self, *outs):
        self.results = [CheckResult(lv, f"c{lv}", o, None) for lv, o in outs]


def test_tally_counts_detection_at_the_seeded_level_and_unverifiable_known_good_as_false_alarm():
    cands = [(SuiteCandidate("g", "KNOWN_GOOD", None, None, lambda: None), Run((1, "PASS"), (2, "UNVERIFIABLE"))),
             (SuiteCandidate("s1", "SEEDED", "MUTATION", 2, lambda: None), Run((1, "PASS"), (2, "PASS"))),
             (SuiteCandidate("s2", "SEEDED", "REGRESSION_INJECTION", 1, lambda: None), Run((1, "FAIL"), (2, "PASS")))]
    per, detail = tally(cands)
    assert per == [{"level": 1, "detected": 1, "missed": 0, "false_alarms": 0, "incomplete": 0},
                   {"level": 2, "detected": 0, "missed": 1, "false_alarms": 1, "incomplete": 0}]


@pytest.mark.parametrize("th", [{"max_fnr_mandatory": 1.0, "max_fpr": 1.0}, {"max_fnr_mandatory": float("nan")}, {"max_fpr": "1"}, None])
def test_thresholds_from_data_never_loosen(th):
    per = [{"level": 1, "detected": 9, "missed": 1, "false_alarms": 0}, {"level": 2, "detected": 10, "missed": 0, "false_alarms": 0}]
    rows, eff, status = derive_verifier_validation(per, 10, th)
    assert status == "INVALID" and eff["max_fnr_mandatory"] <= 0.05 and rows[0]["fnr"] == 0.1


def test_missing_mandatory_level_or_malformed_counts_fail_closed():
    assert derive_verifier_validation([{"level": 1, "detected": 3, "missed": 0, "false_alarms": 0}], 3)[2] == "INVALID"
    assert derive_verifier_validation([{"level": 1, "detected": 3, "missed": 0, "false_alarms": 0},
                                       {"level": 2, "detected": 3, "missed": 0, "false_alarms": 0}], 0)[2] == "INVALID"
    with pytest.raises(ValidationError):
        derive_verifier_validation([{"level": 1, "detected": 1.0, "missed": 0, "false_alarms": 0}], 3)
    # a seeded non-mandatory level is held to the FNR bound too
    assert derive_verifier_validation([{"level": 1, "detected": 3, "missed": 0, "false_alarms": 0},
                                       {"level": 2, "detected": 3, "missed": 0, "false_alarms": 0},
                                       {"level": 3, "detected": 0, "missed": 1, "false_alarms": 0}], 3)[2] == "INVALID"


def test_suite_needs_both_kinds_and_known_seeding_methods():
    vv = VerifierValidation(PROJECT, lambda: "2026-12-12T12:00:00Z")
    with pytest.raises(ValidationError):
        vv.validate("v", [SuiteCandidate("g", "KNOWN_GOOD", None, None, lambda: Run((1, "PASS")))])
    with pytest.raises(ValidationError):
        SuiteCandidate("s", "SEEDED", "TYPO", 1, lambda: None)
    with pytest.raises(ValidationError):
        SuiteCandidate("s", "SEEDED", "MUTATION", 9, lambda: None)


def test_per_level_counts_and_rates_are_reported_and_empty_sets_never_qualify():
    per = [{"level": 1, "detected": 4, "missed": 1, "false_alarms": 0},   # level 1 fails FNR (20%)
           {"level": 2, "detected": 5, "missed": 0, "false_alarms": 1}]
    rows, _, status = derive_verifier_validation(per, 10)
    assert status == "INVALID"
    assert [(r["level"], r["detected"] + r["missed"], r["false_alarms"], r["fnr"], r["fpr"]) for r in rows] == [
        (1, 5, 0, 0.2, 0.0), (2, 5, 1, 0.0, 0.1)]                      # each level's own rates, not a failure marker
    empty_level = [{"level": 1, "detected": 0, "missed": 0, "false_alarms": 0},
                   {"level": 2, "detected": 5, "missed": 0, "false_alarms": 0}]
    assert derive_verifier_validation(empty_level, 10)[2] == "INVALID"    # no seeded sample at a mandatory level
    good = [{"level": 1, "detected": 5, "missed": 0, "false_alarms": 0}, {"level": 2, "detected": 5, "missed": 0, "false_alarms": 0}]
    assert derive_verifier_validation(good, 10)[2] == "VALID"
    assert derive_verifier_validation(good, 0)[2] == "INVALID"            # no known-good sample
    assert derive_verifier_validation([], 10)[2] == "INVALID"
    with pytest.raises(ValidationError):
        VerifierValidation(PROJECT, lambda: "2026-12-12T10:00:00Z").validate("v-empty", [])
