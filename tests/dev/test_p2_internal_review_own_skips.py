"""Internal review of phase 2, P2C-09: a native product's own test that skips itself is told to its builder, by name and reason.

The verdict does not change: a skipped test is no evidence, so level 1 stays UNVERIFIABLE and no T12 follows. Before, the task simply ended (T10)
and nobody who could change the test heard of it."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.verify import flow as FLOW
from asmh.verify.native_verify import NativeToolchain, own_tests_skipped, skipped_reason
from asmh.verify.recovery import rule_labels
from asmh.verify.service import CheckResult, freeze, level_gaps, own_test_failures
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_native_verify import git, needs_native
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader

NAMES = ["needs_gpu", "needs_network"]
CMAKE = ('cmake_minimum_required(VERSION 3.20)\nproject(t LANGUAGES CXX)\nenable_testing()\nadd_executable(a a.cpp)\nadd_test(NAME works COMMAND a)\n'
         'add_test(NAME needs_gpu COMMAND a gpu)\nset_tests_properties(needs_gpu PROPERTIES SKIP_RETURN_CODE 77)\n')
FILES = {"CMakeLists.txt": CMAKE, "a.cpp": "int main(int c, char**) { return c > 1 ? 77 : 0; }\n",
         "build.sh": 'set -e\ncmake -S . -B "$ASMH_BUILD_OUT/b" >/dev/null\ncmake --build "$ASMH_BUILD_OUT/b" >/dev/null\nmkdir -p "$ASMH_BUILD_OUT/dist"\n'
                     'tar -czf "$ASMH_BUILD_OUT/dist/p.tgz" -C "$ASMH_BUILD_OUT/b" a\n',
         "install.sh": 'mkdir -p "$PREFIX/bin"; tar -xzf "$ARTIFACT" -C "$PREFIX/bin"\n',
         "run-tests.sh": 'cd "$ASMH_BUILD_OUT/b" && ctest --output-junit "$ASMH_BUILD_OUT/junit.xml"\n'}
NATIVE = {"build_command": ["sh", "build.sh"], "artifact": "dist/p.tgz", "install_script": "install.sh", "test_command": ["sh", "run-tests.sh"]}


def skipped_row():
    return CheckResult(1, "own-tests", "UNVERIFIABLE", "NOT_RUN", skipped_reason(NAMES, 3), facts={"cases": 3, "skipped": NAMES})


def test_only_a_suite_that_is_undecided_by_its_own_skips_is_told_and_it_stays_a_gap():
    row = skipped_row()
    (told,) = own_tests_skipped([CheckResult(1, "build", "PASS", None), row])
    assert told["failure_class"] == "OWN_TEST_SKIPPED" and all(n in told["detail"] for n in NAMES) and "2 of 3 tests were skipped" in told["detail"]
    assert level_gaps([row]) and own_test_failures([row]) == []                            # no T12 with it, and never called a failure
    for other in (CheckResult(1, "own-tests", "UNVERIFIABLE", "NOT_RUN", "no command"), CheckResult(1, "own-tests", "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", ""),
                  CheckResult(1, "own-tests", "FAIL", "TEST_FAILED", "", facts={"skipped": NAMES}), CheckResult(1, "own-tests", "PASS", None, facts={"skipped": []}),
                  CheckResult(2, "h", "UNVERIFIABLE", "NOT_RUN", "", facts={"skipped": NAMES})):
        assert own_tests_skipped([other]) == []
    assert [x["label"] for x in rule_labels(["OWN_TEST_SKIPPED"])] == ["TEST_ASSERTION"] and rule_labels(["NOT_RUN"]) == []


def test_a_long_list_of_skipped_tests_fits_the_defect_report():
    text = skipped_reason([f"a very long test name {i} " * 20 + "\n" for i in range(40)], 41)
    assert len(text) <= 560 and "40 of 41" in text and "\n" not in text and "and 35 more" in text


@needs_native
def test_ctest_names_the_skipped_test_and_a_suite_without_it_passes(tmp_path):
    def own(d, files):
        repo = d / "repo"
        repo.mkdir(parents=True)
        for k, v in files.items():
            (repo / k).write_text(v)
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "c")
        with NativeToolchain().open(freeze(repo, git(repo, "rev-parse", "HEAD"), d / "snap"), NATIVE) as s:
            ok, why, _ = s.build()
            assert ok, why
            return s.own_tests()
    outcome, cls, detail, facts = own(tmp_path / "a", FILES)
    assert (outcome, cls, facts["skipped"]) == ("UNVERIFIABLE", "NOT_RUN", ["needs_gpu"]) and "1 of 2 tests were skipped: needs_gpu" in detail
    assert own(tmp_path / "b", {**FILES, "CMakeLists.txt": CMAKE[:CMAKE.index("add_test(NAME needs_gpu")]})[0] == "PASS"


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_the_builder_gets_one_defect_report_that_names_the_skipped_tests(b, tmp_path, monkeypatch):
    """Composed route; the run's own-test row is replaced by the one a native suite with skips gives."""
    b.repo, b.sha = TVS.make_repo(tmp_path / "own", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0},
                                                               "tests/test_calc.py": "from calc import add\n\n\ndef test_a():\n    assert add(1, 1) == 3\n"})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    b.design()
    monkeypatch.setattr(FLOW, "own_test_failures", lambda _rs: [])
    monkeypatch.setattr(FLOW, "own_tests_skipped", lambda _rs: own_tests_skipped([skipped_row()]))
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13" and act["route"]["own_tests"] == ["own-tests"], act
    d = thaw(b.p.proj("task", b.task).data)
    assert d["last_failure"]["observed"] == ["OWN_TEST_SKIPPED"] and b.p.state("task", b.task) == "FAILED_RETRYABLE"
    with b.p.eng.store.read() as u:
        rec = thaw(u.projections.get("record:defect_report", d["defect_reports"]["reports"][0]["report_id"]).data)
    assert "UNVERIFIABLE" in rec["observed_behaviour"] and all(n in rec["observed_behaviour"] for n in NAMES)
