"""S0.3.1 (FR-EV-06), S0.3.2 (FR-EV-09), S0.3.3 (FR-EV-05, FR-EV-02 mandatory controls), S0.3.8 (FR-EV-12).
Builder tests. Toy tasks are own code and run as local subprocesses; the real brownfield tasks run third-party code
and are validated only by tools/build_eval_registry.py inside the offline runner container (CI job eval-corpus)."""
import json
import pathlib
import textwrap

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError
from asmh.evals.corpus import (SCENARIOS, check_corpus, corpus_summary, load_corpus, load_task, spec_coverage)
from asmh.evals.scoring import multi_step_scores, project_metrics
from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, SealedStore, SetRegistry
from asmh.evals.validity import FLAKE_RUNS, check_validity, classify_failed_attempt, task_digest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "evals/corpus"


# ---------------------------------------------------------------- toy task builder
def toy(tmp, name="toy-task", steps=2, sol=None, tests=None, instr=None, extra_toml="", start_files=None):
    r = tmp / name
    (r / "start").mkdir(parents=True)
    for f, body in (start_files or {"README.md": "toy\n"}).items():
        (r / "start" / f).write_text(body)
    sol = sol or {1: {"calc.py": "def add(a, b):\n    return a + b\n"},
                  2: {"calc.py": "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n"}}
    tests = tests or {
        1: {"test_add.py": "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"},
        2: {"test_mul.py": "from calc import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n"}}
    instr = instr or {1: "Add `add(a, b)` [B1].", 2: "Add `mul(a, b)` [B2]."}
    entries = []
    for n in range(1, steps + 1):
        (r / "instructions").mkdir(exist_ok=True)
        (r / "instructions" / f"step-{n}.md").write_text(instr[n])
        for f, body in sol[n].items():
            (r / "solution" / f"step-{n}").mkdir(parents=True, exist_ok=True)
            (r / "solution" / f"step-{n}" / f).write_text(body)
        for f, body in tests[n].items():
            (r / "tests" / f"step-{n}").mkdir(parents=True, exist_ok=True)
            (r / "tests" / f"step-{n}" / f).write_text(body)
            for line in body.splitlines():
                if line.startswith("def test_"):
                    tid = f"step-{n}/{f}::{line[4:line.index('(')]}"
                    kind = "p2p" if "p2p" in tid else "f2p"
                    entries.append(f'[[test]]\nid = "{tid}"\nstep = {n}\nkind = "{kind}"\nbehaviours = ["B{n}"]\n')
    (r / "tests" / "tests.toml").write_text("\n".join(entries))
    setting = "MULTI_STEP" if steps > 1 else "SINGLE_STEP"
    (r / "task.toml").write_text(textwrap.dedent(f"""\
        id = "{name}"
        title = "toy"
        setting = "{setting}"
        set = "TRAINING"
        scenario_tags = ["GREENFIELD_SAAS"]
        brownfield = false
        steps = {steps}
        project_metrics = ["BUILD_SUCCESS", "REQUIREMENT_COVERAGE"]
        {extra_toml}
        [start]
        kind = "dir"
        [run]
        timeout_s = 60
        pythonpath = ["."]
        """))
    return r


# ---------------------------------------------------------------- S0.3.2 validity pipeline
def test_toy_task_is_valid(tmp_path):
    v = check_validity(load_task(toy(tmp_path)), tmp_path / "cache")
    assert v.status == "VALID", v.problems
    assert v.flake_runs == FLAKE_RUNS and v.manifest_validity()["f2p_fail_before"] is True


def test_f2p_passing_before_change_is_invalid(tmp_path):
    r = toy(tmp_path, start_files={"calc.py": "def add(a, b):\n    return a + b\n"})
    v = check_validity(load_task(r), tmp_path / "cache")
    assert v.status == "INVALID" and any("passes before the change" in p for p in v.problems)


def test_reference_breaking_earlier_step_is_invalid(tmp_path):
    sol = {1: {"calc.py": "def add(a, b):\n    return a + b\n"},
           2: {"calc.py": "def add(a, b):\n    return 0\n\n\ndef mul(a, b):\n    return a * b\n"}}
    v = check_validity(load_task(toy(tmp_path, sol=sol)), tmp_path / "cache")
    assert v.status == "INVALID" and not v.steps[1].earlier_steps_pass_after


def test_flaky_test_removed_and_step_without_stable_f2p_invalid(tmp_path):
    counter = tmp_path / "runs.txt"                    # alternates pass/fail across the repeated reference runs
    flaky = ("import pathlib\nfrom calc import add\n\n"
             f"C = pathlib.Path({str(counter)!r})\n\n"
             "def test_add():\n    n = int(C.read_text()) if C.exists() else 0\n    C.write_text(str(n + 1))\n"
             "    assert add(2, 3) == 5 and n % 2 == 1\n")
    v = check_validity(load_task(toy(tmp_path, steps=1, tests={1: {"test_add.py": flaky}})), tmp_path / "cache")
    assert v.steps[0].flaky == ["step-1/test_add.py::test_add"]
    assert v.status == "INVALID" and any("no stable fail-to-pass" in p for p in v.problems)


def test_fewer_than_five_flake_runs_refused(tmp_path):
    with pytest.raises(ValidationError):
        check_validity(load_task(toy(tmp_path)), tmp_path / "cache", flake_runs=4)


def test_unstated_behaviour_detected(tmp_path):
    t = load_task(toy(tmp_path, instr={1: "Add `add` (no marker).", 2: "Add `mul` [B2]."}))
    assert spec_coverage(t) == ["step-1/test_add.py::test_add: behaviours ['B1'] not stated in the instruction"]


def test_failed_attempt_classification(tmp_path):
    v = check_validity(load_task(toy(tmp_path)), tmp_path / "cache")
    assert classify_failed_attempt(v, {"x": "failed"}) == "MODEL_ERROR"
    assert classify_failed_attempt(v, {"x": "missing"}) == "INFRASTRUCTURE"
    assert classify_failed_attempt(v, {"x": "failed"}, infra_error=True) == "INFRASTRUCTURE"
    v.status = "INVALID"
    assert classify_failed_attempt(v, {"x": "failed"}) == "TASK_DEFECT"


# ---------------------------------------------------------------- S0.3.1 package rules and corpus composition
@pytest.mark.parametrize("extra,msg", [
    ('[start]\nkind = "git"\nurl = "https://example.com/x"\ncommit = "x"\ntree = "y"', "git start"),
])
def test_git_start_rules(tmp_path, extra, msg):
    r = toy(tmp_path)
    s = (r / "task.toml").read_text().replace('[start]\nkind = "dir"', extra)
    (r / "task.toml").write_text(s)
    with pytest.raises(ValidationError) as e:
        load_task(r)
    assert any(msg in i for i in e.value.extensions["issues"])


def test_brownfield_must_run_in_docker(tmp_path):
    r = toy(tmp_path)
    (r / "task.toml").write_text((r / "task.toml").read_text().replace("brownfield = false", "brownfield = true"))
    with pytest.raises(ValidationError) as e:
        load_task(r)
    assert any("isolation must be 'docker'" in i for i in e.value.extensions["issues"])


def test_step_without_f2p_and_setting_mismatch_refused(tmp_path):
    r = toy(tmp_path)
    (r / "tests/tests.toml").write_text((r / "tests/tests.toml").read_text().replace('kind = "f2p"', 'kind = "p2p"'))
    (r / "task.toml").write_text((r / "task.toml").read_text().replace("MULTI_STEP", "SINGLE_STEP"))
    with pytest.raises(ValidationError) as e:
        load_task(r)
    issues = " ".join(e.value.extensions["issues"])
    assert "no fail-to-pass test" in issues and "MULTI_STEP if and only if" in issues


def test_task_metadata_immutable(tmp_path):
    t = load_task(toy(tmp_path))
    with pytest.raises(TypeError):
        t.run["timeout_s"] = 1
    with pytest.raises(TypeError):
        t.start["kind"] = "git"


def test_real_corpus_composition_and_spec_coverage():
    tasks = load_corpus(CORPUS)
    assert check_corpus(tasks) == []
    s = corpus_summary(tasks)
    assert s["tasks"] == 11 and s["brownfield"] >= 6 and s["multi_step"] >= 3
    assert all(s["scenarios"][k] for k in SCENARIOS)
    for t in tasks:
        assert spec_coverage(t) == [], t.id
        if t.brownfield:
            assert t.run["isolation"] == "docker" and t.start["kind"] == "git"


def test_corpus_rules_refuse_small_or_greenfield_only(tmp_path):
    tasks = load_corpus(CORPUS)
    green = [t for t in tasks if not t.brownfield]
    p = check_corpus(green)
    assert any("10 to 20" in x for x in p) and any("existing repositories" in x for x in p)


def test_stored_registry_matches_corpus_files():
    """The registry was built by the validity pipeline from exactly these task files (full rebuild: CI eval-corpus)."""
    reg = json.loads((ROOT / "evals/registry/registry.json").read_text())
    tasks = {t.id: t for t in load_corpus(CORPUS)}
    assert {e["task_id"] for e in reg["tasks"]} == set(tasks)
    for e in reg["tasks"]:
        assert e["task_digest"] == task_digest(tasks[e["task_id"]]), e["task_id"]
        assert e["validity"]["status"] == "VALID" and e["manifest"]["validity"]["status"] == "VALID"


# ---------------------------------------------------------------- S0.3.3 sealed store and set registry
@pytest.fixture
def store(tmp_path):
    (tmp_path / "z6").mkdir()
    (tmp_path / "z6" / "hidden.py").write_text("secret")
    log = AccessLog(tmp_path / "log.jsonl")
    return SealedStore(tmp_path / "z6", log), log


@pytest.mark.parametrize("who", ["asmh-selection", "asmh-optimiser", "agent:builder", "agent:qa", "anyone"])
def test_sealed_store_denies_and_logs(store, who):
    s, log = store
    with pytest.raises(PolicyDenied):
        s.read(who, "hidden.py")
    assert log.entries()[-1]["granted"] is False and log.verify() == []


def test_sealed_store_grants_service_and_refuses_traversal(store):
    s, log = store
    assert s.read(EVALUATION_SERVICE, "hidden.py") == b"secret"
    with pytest.raises(PolicyDenied):
        s.read(EVALUATION_SERVICE, "../log.jsonl")
    assert [e["granted"] for e in log.entries()] == [True, False]


@pytest.mark.parametrize("mutate", ["edit", "delete_middle", "reorder"])
def test_access_log_tamper_detected(store, mutate):
    s, log = store
    for who in ("agent:builder", EVALUATION_SERVICE, "asmh-selection"):
        try:
            s.read(who, "hidden.py")
        except PolicyDenied:
            pass
    lines = log.path.read_text().splitlines()
    if mutate == "edit":
        lines[0] = lines[0].replace('"granted": false', '"granted": true')
    elif mutate == "delete_middle":
        del lines[1]
    else:
        lines[0], lines[1] = lines[1], lines[0]
    log.path.write_text("\n".join(lines) + "\n")
    assert log.verify() != []


def test_sealed_set_used_once_and_never_for_iteration(tmp_path):
    log = AccessLog(tmp_path / "log.jsonl")
    reg = SetRegistry(tmp_path / "sets.json", log)
    reg.register("TRAINING-1", "TRAINING", ["a", "b"])
    reg.register("SEALED-1", "SEALED", ["c"])
    with pytest.raises(Conflict):
        reg.register("VALIDATION-1", "VALIDATION", ["b"])            # task in two sets
    with pytest.raises(PolicyDenied):
        reg.iteration_tasks("asmh-optimiser", ["TRAINING-1", "SEALED-1"])
    with pytest.raises(ValidationError):
        reg.iteration_tasks("asmh-optimiser", ["NOPE"])
    with pytest.raises(PolicyDenied):
        reg.use_for_final_comparison("asmh-optimiser", "SEALED-1", "cmp-1", ["asmh"])
    assert reg.use_for_final_comparison(EVALUATION_SERVICE, "SEALED-1", "cmp-1", ["asmh", "bon"]) == ["c"]
    with pytest.raises(Conflict):
        reg.use_for_final_comparison(EVALUATION_SERVICE, "SEALED-1", "cmp-2", ["asmh"])
    again = SetRegistry(tmp_path / "sets.json", log)                  # persisted across restart
    assert again.sets["SEALED-1"].state == "RETIRED" and again.audit() == []
    with pytest.raises(Conflict):
        again.use_for_final_comparison(EVALUATION_SERVICE, "SEALED-1", "cmp-3", ["asmh"])


def test_audit_detects_registry_reset(tmp_path):
    log = AccessLog(tmp_path / "log.jsonl")
    reg = SetRegistry(tmp_path / "sets.json", log)
    reg.register("SEALED-1", "SEALED", ["c"])
    reg.use_for_final_comparison(EVALUATION_SERVICE, "SEALED-1", "cmp-1", ["asmh"])
    d = json.loads((tmp_path / "sets.json").read_text())
    d["sets"][0].update(state="AVAILABLE", used_by=None)                   # someone "un-retires" the set
    (tmp_path / "sets.json").write_text(json.dumps(d))
    assert SetRegistry(tmp_path / "sets.json", log).audit() != []


def test_stored_sets_match_registry():
    sets = json.loads((ROOT / "evals/registry/sets.json").read_text())["sets"]
    reg = json.loads((ROOT / "evals/registry/registry.json").read_text())
    by = {s["kind"]: set(s["tasks"]) for s in sets}
    for e in reg["tasks"]:
        assert e["task_id"] in by[e["set"]]
    assert all(s["state"] == "AVAILABLE" for s in sets if s["kind"] == "SEALED")


# ---------------------------------------------------------------- S0.3.8 multi-step and project scoring
def test_multi_step_scores_and_regression(tmp_path):
    t = load_task(toy(tmp_path))
    a, m = "step-1/test_add.py::test_add", "step-2/test_mul.py::test_mul"
    good = multi_step_scores(t, {1: {a: "passed"}, 2: {a: "passed", m: "passed"}})
    assert good["whole_sequence_success"] and good["per_step_success_rate"] == 1.0
    assert good["cumulative_regression"] == [] and good["cumulative_regression_rate"] == 0.0
    bad = multi_step_scores(t, {1: {a: "passed"}, 2: {a: "failed", m: "passed"}})
    assert bad["cumulative_regression"] == [{"test": a, "passed_after_step": 1, "broken_at_step": 2}]
    assert bad["cumulative_regression_rate"] == 1.0 and not bad["whole_sequence_success"]
    assert bad["per_step_success"] == {1: True, 2: True}


def test_project_metrics(tmp_path):
    t = load_task(toy(tmp_path))
    a, m = "step-1/test_add.py::test_add", "step-2/test_mul.py::test_mul"
    pm = project_metrics(t, {a: "passed", m: "failed"}, build_ok=True, interface_ok=None, repo_suite_ok=None)
    assert pm["REQUIREMENT_COVERAGE"] == 0.5 and pm["COMPLETE_PRODUCT_SUCCESS"] is False
    assert pm["REPO_INTEGRATION"] is None                                  # greenfield: not applicable
    pm = project_metrics(t, {a: "passed", m: "passed"}, build_ok=False, interface_ok=True, repo_suite_ok=True)
    assert pm["COMPLETE_PRODUCT_SUCCESS"] is False                         # build must succeed too
