"""C08.2/C08.3 coverage maps and conservative change-impact analysis (phase 2 w1, S2.1.2, FR-RU-02, AT-FR-RU-02).

Recall is measured, not asserted by construction: every seeded change is committed to a real fixture repository, its
test suite is RUN at the changed commit, and every test whose outcome changed must be in the selected set."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from asmh.repo.api import Change, CoverageMap, analyse, build_index, diff_change
from asmh.schemas.registry import k5
from tests.dev.repo_fixture import DEEP_CHAIN, SEEDED, commit_change, git, make_repo, run_tests, traced_coverage

PRJ = "prj_01J00000000000000000000000"
BY = {"principal": {"id": "asmh-repository-indexer", "kind": "service"}}
SCHEMA = "artifacts/impact-analysis-report.schema.json"


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    root = tmp_path_factory.mktemp("chain-base")
    commit = make_repo(root, DEEP_CHAIN)
    ix = build_index(root, commit)
    cov = CoverageMap(commit, traced_coverage(root))
    outcomes = run_tests(root)
    assert set(outcomes.values()) == {"passed"} and len(outcomes) == 5
    return root, commit, ix, cov, outcomes


def _clone(base_root: Path, tmp: Path) -> Path:
    dst = tmp / "work"
    shutil.copytree(base_root, dst)
    return dst


def _report(ix, change, **kw):
    r = analyse(ix, change, project_id=PRJ, produced_by=BY, **kw)
    k5().validate(SCHEMA, r)
    return r


@pytest.mark.parametrize("name,path,old,new", SEEDED, ids=[s[0] for s in SEEDED])
def test_seeded_change_selects_every_truly_affected_test(base, tmp_path, name, path, old, new):
    root0, commit, ix, cov, before = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, path, old, new)
    after = run_tests(root)
    truly = {t for t in before if after.get(t) != before[t]}
    assert truly, f"seed {name} must change some test outcome"
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root)
    selected = set(rep["affected"]["tests"])
    missed = truly - selected
    assert not missed, (name, missed, rep["verification_scope"], rep["uncertainty"])
    if rep["completeness"] == "APPROXIMATE":
        assert rep["verification_scope"] in ("EXPANDED", "FULL_SUITE")


def test_recall_over_all_seeded_changes_is_at_least_95_percent(base, tmp_path):
    """AT-FR-RU-02 aggregate: recall of truly affected tests over the seeded set (target >= 95%, TBC)."""
    root0, commit, ix, cov, before = base
    found = total = 0
    selected_sizes = []
    for i, (name, path, old, new) in enumerate(SEEDED):
        root = tmp_path / f"r{i}"
        shutil.copytree(root0, root)
        head = commit_change(root, path, old, new)
        after = run_tests(root)
        truly = {t for t in before if after.get(t) != before[t]}
        rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root)
        found += len(truly & set(rep["affected"]["tests"]))
        total += len(truly)
        selected_sizes.append(len(rep["affected"]["tests"]))
    assert total > 0 and found / total >= 0.95
    # selection is not the trivial full suite for every change (it is useful, not just safe)
    assert min(selected_sizes) < len(before)


def test_seeded_deep_chain_from_configuration_to_behaviour_is_fully_found(base, tmp_path):
    root0, commit, ix, cov, _ = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "config/app.yaml", "max_depth: 3", "max_depth: 1")
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root)
    a = rep["affected"]
    chain = ["app/settings.py::max_depth", "app/parser.py::parse", "app/protocol.py::handle",
             "app/state.py::Machine.feed", "app/service.py::process"]
    assert set(chain) <= set(a["symbols"]), set(chain) - set(a["symbols"])
    assert "config/app.yaml#parser.max_depth" in a["config_keys"]
    assert "tests/test_service.py::test_start_runs" in a["tests"]
    assert rep["closure"]["fixpoint"] is True and rep["closure"]["depth_reached"] >= len(chain)


def test_complete_analysis_selects_and_unrelated_tests_are_not_run(base, tmp_path):
    root0, commit, ix, cov, _ = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "app/report.py", "rjust", "ljust")
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root)
    assert rep["completeness"] == "COMPLETE" and rep["verification_scope"] == "SELECTED"
    assert rep["affected"]["tests"] == ["tests/test_report.py::test_width"]


def test_missing_coverage_makes_the_result_approximate_and_expanded(base, tmp_path):
    root0, commit, ix, _, _ = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "app/report.py", "rjust", "ljust")
    rep = _report(ix, diff_change(root, commit, head), root=root)
    assert rep["completeness"] == "APPROXIMATE" and rep["verification_scope"] == "EXPANDED"
    assert {"kind": "MISSING_COVERAGE", "location": "app/report.py",
            "expansion": "no coverage map: tests of its component"} in rep["uncertainty"]


def test_stale_index_forces_the_full_suite(base, tmp_path):
    root0, commit, ix, cov, before = base
    root = _clone(root0, tmp_path)
    mid = commit_change(root, "app/report.py", "rjust", "ljust")
    head = commit_change(root, "app/parser.py", "too deep", "too deep!")
    rep = _report(ix, diff_change(root, mid, head), coverage=cov, root=root)
    assert rep["index_fresh"] is False
    assert rep["completeness"] == "APPROXIMATE" and rep["verification_scope"] == "FULL_SUITE"
    assert set(rep["affected"]["tests"]) == set(before)


def test_stale_coverage_for_a_changed_file_is_missing_coverage(base, tmp_path):
    root0, commit, ix, cov, _ = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "app/report.py", "rjust", "ljust")
    ix2 = build_index(root, head)            # fresh index of the new base; the coverage map is older
    head2 = commit_change(root, "app/report.py", "ljust", "center")
    rep = _report(ix2, diff_change(root, head, head2), coverage=cov, root=root)
    assert any(u["kind"] == "MISSING_COVERAGE" and u["location"] == "app/report.py" for u in rep["uncertainty"])
    assert rep["verification_scope"] == "EXPANDED"


def test_cost_limit_hit_is_full_suite(base, tmp_path):
    root0, commit, ix, cov, before = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "config/app.yaml", "max_depth: 3", "max_depth: 1")
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root, cost_limit=3)
    assert rep["closure"] == {**rep["closure"], "cost_limit_hit": True, "fixpoint": False}
    assert rep["verification_scope"] == "FULL_SUITE" and set(rep["affected"]["tests"]) == set(before)


def test_safety_critical_component_is_full_suite(base, tmp_path):
    root0, commit, ix, cov, before = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "app/report.py", "rjust", "ljust")
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root, safety_critical=["app"])
    assert rep["verification_scope"] == "FULL_SUITE"


def test_dynamic_dispatch_and_external_interfaces_are_uncertain(tmp_path):
    root = tmp_path / "dyn"
    commit = make_repo(root, {
        "svc/handlers.py": "def on_a(x):\n    return x + 1\n\n\ndef on_b(x):\n    return x - 1\n\n\n"
                           "TABLE = {'a': on_a, 'b': on_b}\n",
        "svc/dispatch.py": "from svc.handlers import TABLE\n\n\ndef run(kind, x):\n    return TABLE[kind](x)\n",
        "svc/api.py": "from svc.dispatch import run\n\n\n@app.post('/run')\ndef endpoint(kind, x):\n"
                      "    return run(kind, x)\n",
        "tests/test_api.py": "from svc.api import endpoint\n\n\ndef test_endpoint():\n    assert endpoint('a', 1)\n",
    })
    ix = build_index(root, commit)
    head = commit_change(root, "svc/handlers.py", "return x + 1", "return x + 2")
    cov = CoverageMap(commit, {"tests/test_api.py::test_endpoint": {"svc/handlers.py": [2], "svc/dispatch.py": [5],
                                                                     "svc/api.py": [7]}})
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root)
    kinds = {u["kind"] for u in rep["uncertainty"]}
    assert "DYNAMIC_DISPATCH" in kinds and "EXTERNAL_INTERFACE" in kinds
    assert "svc/dispatch.py::run" in rep["affected"]["symbols"] and "HTTP:POST /run" in rep["affected"]["interfaces"]
    assert rep["completeness"] == "APPROXIMATE" and rep["verification_scope"] == "EXPANDED"
    assert "tests/test_api.py::test_endpoint" in rep["affected"]["tests"]


def test_unparsed_file_mentioning_an_affected_name_is_a_dependent(tmp_path):
    root = tmp_path / "unp"
    commit = make_repo(root, {"lib/core.py": "def compute(x):\n    return x\n",
                              "scripts/use.rb": "require 'x'\ncompute(1)\n",
                              "tests/test_core.py": "from lib.core import compute\n\n\ndef test_c():\n"
                                                    "    assert compute(1) == 1\n"})
    ix = build_index(root, commit)
    head = commit_change(root, "lib/core.py", "return x", "return x * 2")
    rep = _report(ix, diff_change(root, commit, head), root=root)
    assert "scripts/use.rb" in rep["affected"]["files"]
    assert any(u["kind"] == "UNPARSED_FILE" and u["location"] == "scripts/use.rb" for u in rep["uncertainty"])


def test_requirement_trace_links_select_their_tests(base, tmp_path):
    root0, commit, ix, cov, _ = base
    root = _clone(root0, tmp_path)
    head = commit_change(root, "app/report.py", "rjust", "ljust")
    rep = _report(ix, diff_change(root, commit, head), coverage=cov, root=root,
                  trace={"req_01J00000000000000000000001": {"implemented_by": ["app/report.py"],
                                                             "verified_by": ["acceptance/test_report_width.py"]}})
    assert rep["affected"]["requirements"] == ["req_01J00000000000000000000001"]
    assert "acceptance/test_report_width.py" in rep["affected"]["tests"]


def test_schema_refuses_approximate_with_selected_scope(base, tmp_path):
    root0, commit, ix, cov, _ = base
    rep = analyse(ix, Change(commit, commit, {"app/report.py": {3}}), project_id=PRJ, produced_by=BY, root=root0)
    bad = {**rep, "completeness": "APPROXIMATE", "verification_scope": "SELECTED"}
    with pytest.raises(Exception):
        k5().validate(SCHEMA, bad)
    stale = {**rep, "index_fresh": False, "completeness": "APPROXIMATE", "verification_scope": "EXPANDED"}
    with pytest.raises(Exception):
        k5().validate(SCHEMA, stale)


def test_diff_change_reports_base_lines(tmp_path):
    root = tmp_path / "d"
    c1 = make_repo(root, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    c2 = commit_change(root, "a.py", "y = 2\n", "")
    ch = diff_change(root, c1, c2)
    assert ch.lines == {"a.py": {2}}
    (root / "b.py").write_text("q = 1\n")
    git(root, "add", "b.py")
    git(root, "commit", "-qm", "add")
    c3 = git(root, "rev-parse", "HEAD")
    assert diff_change(root, c2, c3).lines == {"b.py": {1}}     # an added file: the insertion point
