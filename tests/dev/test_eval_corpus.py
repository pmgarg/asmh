"""S0.3.1 (FR-EV-06), S0.3.2 (FR-EV-09), S0.3.3 (FR-EV-05, FR-EV-02 mandatory controls), S0.3.8 (FR-EV-12).
Builder tests. Toy tasks are own code and run as local subprocesses; the real brownfield tasks run third-party code
and are validated only by tools/build_eval_registry.py inside the offline runner container (CI job eval-corpus)."""
import concurrent.futures
import dataclasses
import json
import multiprocessing
import os
import pathlib
import re
import sqlite3
import subprocess
import textwrap
from pathlib import Path

import pytest
from test_grader_isolation import _grader_ready

from asmh.core.api import Conflict, PolicyDenied, ValidationError
from asmh.evals.corpus import (SCENARIOS, check_corpus, corpus_summary, load_corpus, load_task, materialise_start,
                               spec_coverage)
from asmh.evals.scoring import multi_step_scores, project_metrics
from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, HmacAuthenticator, SealedStore, SetRegistry
from asmh.evals.validity import (FLAKE_RUNS, admission, admitted_tests, relevance_review, run_repo_suite, check_validity,
                                 classify_failed_attempt, task_digest)

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "evals/corpus"


# ---------------------------------------------------------------- toy task builder
DEFAULT_MISSING = {1: ["calc"], 2: ["calc.mul"]}


def toy(tmp, name="toy-task", steps=2, sol=None, tests=None, instr=None, extra_toml="", start_files=None,
        expected_missing=None):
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
    em = DEFAULT_MISSING if expected_missing is None else expected_missing
    for n, syms in em.items():
        if n <= steps:
            entries.append(f'[[expected_missing]]\nstep = {n}\nsymbols = {syms!r}\n'.replace("'", '"'))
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
    assert v.status == "INVALID" and any("is passed before the change" in p for p in v.problems)


# IR11: only behavioural failures and missing implementations are fail-before evidence
@pytest.mark.parametrize("body, outcome", [
    ("from calc import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n", "missing_implementation"),
    ("import calc\n\ndef test_mul():\n    assert calc.mul(2, 3) == 6\n", "missing_implementation"),
])
def test_missing_implementation_is_valid_fail_before(tmp_path, body, outcome):
    t = load_task(toy(tmp_path, tests={1: {"test_add.py": "from calc import add\n\ndef test_add():\n"
                                                          "    assert add(2, 3) == 5\n"}, 2: {"test_mul.py": body}}))
    v = check_validity(t, tmp_path / "cache")
    assert v.status == "VALID", v.problems
    assert v.steps[1].details["before"]["step-2/test_mul.py::test_mul"] == outcome


@pytest.mark.parametrize("body, outcome", [
    ("import calc_helpers_dependency\n\ndef test_mul():\n    pass\n", "unexpected_missing"),  # undeclared dependency
    ("from calc import div\n\ndef test_mul():\n    assert div(6, 3) == 2\n", "unexpected_missing"),  # undeclared symbol
    ("def test_mul():\n    assert mull(2, 3) == 6\n", "error"),                  # NameError: a test defect
    ("def test_mul(:\n    pass\n", "collection_error"),                       # syntax error in the test
    ("import pytest\n\n@pytest.mark.skip\ndef test_mul():\n    pass\n", "skipped"),
    ("import pytest\n\n@pytest.fixture\ndef fx():\n    raise RuntimeError('x')\n\ndef test_mul(fx):\n"
     "    pass\n", "error"),
])
def test_non_behavioural_fail_before_is_invalid(tmp_path, body, outcome):
    t = load_task(toy(tmp_path, tests={1: {"test_add.py": "from calc import add\n\ndef test_add():\n"
                                                          "    assert add(2, 3) == 5\n"}, 2: {"test_mul.py": body}}))
    v = check_validity(t, tmp_path / "cache")
    assert v.status == "INVALID"
    assert any(f"is {outcome} before the change" in p for p in v.problems), v.problems


def test_flaky_start_state_test_is_excluded_everywhere(tmp_path):
    counter = tmp_path / "count"
    flaky = ("import pathlib\n\ndef test_add_flaky():\n"
             f"    p = pathlib.Path({str(counter)!r})\n"
             "    n = int(p.read_text()) if p.exists() else 0\n    p.write_text(str(n + 1))\n"
             "    assert n % 2 == 1\n")
    t = load_task(toy(tmp_path, tests={1: {"test_add.py": "from calc import add\n\ndef test_add():\n"
                                                          "    assert add(2, 3) == 5\n", "test_flk.py": flaky},
                                       2: {"test_mul.py": "from calc import mul\n\ndef test_mul():\n"
                                                          "    assert mul(2, 3) == 6\n"}}))
    v = check_validity(t, tmp_path / "cache")
    assert "step-1/test_flk.py::test_add_flaky" in v.steps[0].flaky
    assert "step-1/test_flk.py::test_add_flaky" not in admitted_tests(t, v)
    assert set(admitted_tests(t, v)) == {"step-1/test_add.py::test_add", "step-2/test_mul.py::test_mul"}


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
    assert classify_failed_attempt(v, {"x": "missing"}) == "MODEL_ERROR"              # P0A: a candidate can cause it
    assert classify_failed_attempt(v, {"x": "infrastructure"}) == "INFRASTRUCTURE"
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
    assert "no fail-to-pass test" in issues and "SINGLE_STEP task has exactly one step" in issues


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


# ---------------------------------------------------------------- S0.3.3 sealed store and set registry (IR09, IR10)
KEY = b"k" * 32


def auth():
    return HmacAuthenticator(KEY)


def svc():
    return auth().issue(EVALUATION_SERVICE)


@pytest.fixture
def store(tmp_path):
    (tmp_path / "z6").mkdir()
    (tmp_path / "z6" / "hidden.py").write_text("secret")
    log = AccessLog(tmp_path / "log.jsonl")
    return SealedStore(tmp_path / "z6", log, auth()), log


@pytest.mark.parametrize("who", ["asmh-selection", "asmh-optimiser", "agent:builder", "agent:qa", "anyone"])
def test_sealed_store_denies_other_authenticated_identities_and_logs(store, who):
    s, log = store
    with pytest.raises(PolicyDenied):
        s.read(auth().issue(who), "hidden.py")
    assert log.entries()[-1]["granted"] is False and log.verify() == []


@pytest.mark.parametrize("cred", [EVALUATION_SERVICE, "v1.asmh-evaluation-service.9999999999.forged",
                                  HmacAuthenticator(b"x" * 32).issue(EVALUATION_SERVICE),
                                  HmacAuthenticator(KEY, clock=lambda: 0).issue(EVALUATION_SERVICE, ttl_s=1)])
def test_identity_strings_forged_wrong_key_or_expired_tokens_refused(store, cred):
    s, log = store
    with pytest.raises(PolicyDenied):
        s.read(cred, "hidden.py")
    assert log.entries()[-1]["identity"] == "unauthenticated"


def test_sealed_store_grants_service_and_refuses_traversal(store):
    s, log = store
    assert s.read(svc(), "hidden.py") == b"secret"
    with pytest.raises(PolicyDenied):
        s.read(svc(), "../log.jsonl")
    assert [e["granted"] for e in log.entries()] == [True, False]


@pytest.mark.parametrize("mutate", ["edit", "delete_middle", "reorder"])
def test_access_log_tamper_detected(store, mutate):
    s, log = store
    for who in ("agent:builder", EVALUATION_SERVICE, "asmh-selection"):
        try:
            s.read(auth().issue(who), "hidden.py")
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


def test_access_log_concurrent_appends_keep_chain(tmp_path):
    log = AccessLog(tmp_path / "log.jsonl")
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda i: AccessLog(tmp_path / "log.jsonl").append("x", "read", str(i), False), range(64)))
    assert len(log.entries()) == 64 and log.verify() == []


def registry(tmp_path):
    return SetRegistry(tmp_path / "sets.sqlite", auth())


def test_sealed_set_used_once_and_never_for_iteration(tmp_path):
    reg = registry(tmp_path)
    reg.register(svc(), "TRAINING-1", "TRAINING", ["a", "b"])
    reg.register(svc(), "SEALED-1", "SEALED", ["c"])
    with pytest.raises(Conflict):
        reg.register(svc(), "VALIDATION-1", "VALIDATION", ["b"])            # task in two sets
    with pytest.raises(PolicyDenied):
        reg.register(auth().issue("asmh-optimiser"), "VALIDATION-2", "VALIDATION", ["z"])
    with pytest.raises(PolicyDenied):
        reg.iteration_tasks(auth().issue("asmh-optimiser"), ["TRAINING-1", "SEALED-1"])
    with pytest.raises(ValidationError):
        reg.iteration_tasks(auth().issue("asmh-optimiser"), ["NOPE"])
    with pytest.raises(PolicyDenied):
        reg.reserve_final(auth().issue("asmh-optimiser"), "SEALED-1", "cmp-1", ["asmh"])
    with pytest.raises(PolicyDenied):
        reg.reserve_final(EVALUATION_SERVICE, "SEALED-1", "cmp-1", ["asmh"])     # a bare identity string
    r = reg.reserve_final(svc(), "SEALED-1", "cmp-1", ["asmh", "bon"])
    assert r.tasks == ("c",)
    with pytest.raises(Conflict):
        reg.reserve_final(svc(), "SEALED-1", "cmp-2", ["asmh"])
    reg.complete_final(svc(), r, "sha256:" + "1" * 64)
    again = registry(tmp_path)                                               # persisted across restart
    assert again.get("SEALED-1").state == "RETIRED" and again.audit() == []
    with pytest.raises(Conflict):
        again.reserve_final(svc(), "SEALED-1", "cmp-3", ["asmh"])


def test_two_preinstantiated_registries_cannot_both_consume(tmp_path):
    a, b = registry(tmp_path), registry(tmp_path)                            # both created before any use
    a.register(svc(), "SEALED-1", "SEALED", ["c"])
    assert b.get("SEALED-1").state == "AVAILABLE"
    a.reserve_final(svc(), "SEALED-1", "cmp-a", ["asmh"])
    with pytest.raises(Conflict):
        b.reserve_final(svc(), "SEALED-1", "cmp-b", ["asmh"])               # no stale cached AVAILABLE


def _race(path, key, n):
    reg = SetRegistry(path, HmacAuthenticator(key))
    cred = HmacAuthenticator(key).issue(EVALUATION_SERVICE)
    try:
        reg.reserve_final(cred, "SEALED-1", f"cmp-{n}", ["asmh"])
        return "won"
    except Conflict:
        return "lost"


def test_concurrent_consumption_threads_and_processes_single_winner(tmp_path):
    registry(tmp_path).register(svc(), "SEALED-1", "SEALED", ["c"])
    regs = [registry(tmp_path) for _ in range(16)]
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        res = list(ex.map(lambda i: _race(tmp_path / "sets.sqlite", KEY, i), range(16)))
    assert res.count("won") == 1 and len(regs) == 16
    registry(tmp_path).register(svc(), "SEALED-2", "SEALED", ["d"])
    ctx = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(6, mp_context=ctx) as ex:
        res = list(ex.map(_race2, [str(tmp_path / "sets.sqlite")] * 12, range(12)))
    assert res.count("won") == 1
    assert registry(tmp_path).audit() == []


def _race2(path, n):
    reg = SetRegistry(Path(path), HmacAuthenticator(KEY))
    try:
        reg.reserve_final(HmacAuthenticator(KEY).issue(EVALUATION_SERVICE), "SEALED-2", f"cmp-{n}", ["asmh"])
        return "won"
    except Conflict:
        return "lost"


def test_crash_after_reservation_never_returns_set(tmp_path):
    reg = registry(tmp_path)
    reg.register(svc(), "SEALED-1", "SEALED", ["c"])
    reg.reserve_final(svc(), "SEALED-1", "cmp-1", ["asmh"])
    del reg                                                                  # process dies before completing
    again = registry(tmp_path)
    assert again.get("SEALED-1").state == "RESERVED" and again.audit() == []
    assert again.recover(svc()) == ["SEALED-1"]
    s = again.get("SEALED-1")
    assert s.state == "RETIRED" and s.used_by["outcome"] == "ABORTED"
    with pytest.raises(Conflict):
        again.reserve_final(svc(), "SEALED-1", "cmp-2", ["asmh"])
    assert again.audit() == []


def test_crash_inside_transaction_changes_nothing(tmp_path, monkeypatch):
    reg = registry(tmp_path)
    reg.register(svc(), "SEALED-1", "SEALED", ["c"])

    def boom(*a, **k):
        raise OSError("disk gone")
    monkeypatch.setattr(SetRegistry, "_event", staticmethod(boom))
    with pytest.raises(OSError):
        reg.reserve_final(svc(), "SEALED-1", "cmp-1", ["asmh"])
    monkeypatch.undo()
    assert reg.get("SEALED-1").state == "AVAILABLE" and reg.audit() == []


def test_contaminated_set_is_burnt(tmp_path):
    reg = registry(tmp_path)
    reg.register(svc(), "SEALED-1", "SEALED", ["c", "d"])
    reg.mark_contaminated(svc(), "SEALED-1", "hidden tests public")
    with pytest.raises(Conflict):
        reg.reserve_final(svc(), "SEALED-1", "cmp-1", ["asmh"])
    with pytest.raises(Conflict):
        reg.register(svc(), "SEALED-2", "SEALED", ["c"])                     # cannot be sealed again
    with pytest.raises(Conflict):
        reg.register(svc(), "TRAINING-9", "TRAINING", ["d"])
    reg.register(svc(), "PUBLIC_DEV-1", "PUBLIC_DEV", ["c", "d"])
    assert reg.iteration_tasks(auth().issue("asmh-optimiser"), ["PUBLIC_DEV-1"]) == ["c", "d"]
    assert reg.audit() == []


def test_audit_detects_registry_reset_and_event_edits(tmp_path):
    reg = registry(tmp_path)
    reg.register(svc(), "SEALED-1", "SEALED", ["c"])
    r = reg.reserve_final(svc(), "SEALED-1", "cmp-1", ["asmh"])
    reg.complete_final(svc(), r, "sha256:" + "1" * 64)
    db = sqlite3.connect(tmp_path / "sets.sqlite")
    db.execute("UPDATE sets SET state = 'AVAILABLE', used_by = NULL")      # someone "un-retires" the set
    db.commit()
    assert registry(tmp_path).audit() != []
    db.execute("UPDATE sets SET state = 'RETIRED'")
    db.execute("DELETE FROM events WHERE seq = 2")
    db.commit()
    assert registry(tmp_path).audit() != []


def test_repository_corpus_refuses_sealed_tasks(tmp_path):
    d = toy(tmp_path)
    t = (d / "task.toml").read_text()
    (d / "task.toml").write_text(re.sub(r'set = "\w+"', 'set = "SEALED"', t))
    with pytest.raises(ValidationError) as e:
        load_task(d)
    assert any("Z6 store outside the repository" in i for i in e.value.extensions["issues"])


def test_stored_sets_match_registry():
    sets = json.loads((ROOT / "evals/registry/sets.json").read_text())["sets"]
    reg = json.loads((ROOT / "evals/registry/registry.json").read_text())
    by = {s["id"]: s for s in sets}
    assert by["SEALED-1"]["state"] == "CONTAMINATED" and "IR09" in by["SEALED-1"]["used_by"]["contamination"]
    assert not [s for s in sets if s["kind"] == "SEALED" and s["state"] == "AVAILABLE"]
    kinds = {s["kind"]: set(s["tasks"]) for s in sets if s["state"] != "CONTAMINATED"}
    for e in reg["tasks"]:
        assert e["task_id"] in kinds[e["set"]]


# ---------------------------------------------------------------- S0.3.8 multi-step and project scoring (IR13)
A_, M_ = "step-1/test_add.py::test_add", "step-2/test_mul.py::test_mul"


def test_multi_step_scores_and_regression(tmp_path):
    t = load_task(toy(tmp_path))
    adm = [A_, M_]
    good = multi_step_scores(t, {1: {A_: "passed"}, 2: {A_: "passed", M_: "passed"}}, adm)
    assert good["strict_sequence_success"] and good["final_state_success"] and not good["recovered"]
    assert good["per_step_success_rate"] == 1.0 and good["cumulative_regression"] == []
    bad = multi_step_scores(t, {1: {A_: "passed"}, 2: {A_: "failed", M_: "passed"}}, adm)
    assert bad["cumulative_regression"] == [{"test": A_, "passed_after_step": 1, "broken_at_step": 2}]
    assert bad["cumulative_regression_rate"] == 1.0 and not bad["strict_sequence_success"]
    assert not bad["final_state_success"] and bad["per_step_success"] == {1: True, 2: True}


def test_intermediate_failure_then_recovery_is_not_strict_success(tmp_path):
    t = load_task(toy(tmp_path))
    r = multi_step_scores(t, {1: {A_: "failed"}, 2: {A_: "passed", M_: "passed"}}, [A_, M_])
    assert r["final_state_success"] and r["recovered"]
    assert not r["strict_sequence_success"] and not r["whole_sequence_success"]
    assert r["per_step_success"] == {1: False, 2: True}


def test_regression_then_repair_is_recovered_not_strict(tmp_path):
    t = load_task(toy(tmp_path, steps=3, sol={1: {"calc.py": "def add(a, b):\n    return a + b\n"},
                                               2: {"m.py": "def mul(a, b):\n    return a * b\n"},
                                               3: {"s.py": "def sub(a, b):\n    return a - b\n"}},
                      tests={1: {"test_add.py": "from calc import add\n\ndef test_add():\n    assert add(1, 1) == 2\n"},
                             2: {"test_mul.py": "from m import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n"},
                             3: {"test_sub.py": "from s import sub\n\ndef test_sub():\n    assert sub(3, 1) == 2\n"}},
                      instr={1: "[B1]", 2: "[B2]", 3: "[B3]"}))
    s3 = "step-3/test_sub.py::test_sub"
    m3 = "step-2/test_mul.py::test_mul"
    r = multi_step_scores(t, {1: {A_: "passed"}, 2: {A_: "failed", m3: "passed"},
                              3: {A_: "passed", m3: "passed", s3: "passed"}}, [A_, m3, s3])
    assert r["recovered"] and not r["strict_sequence_success"] and r["cumulative_regression"]


def test_flaky_excluded_tests_never_count(tmp_path):
    t = load_task(toy(tmp_path, tests={
        1: {"test_add.py": "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"},
        2: {"test_mul.py": "from calc import mul\n\ndef test_mul():\n    assert mul(2, 3) == 6\n\n"
                           "def test_mul_flaky():\n    assert mul(1, 1) == 1\n"}}))
    flaky = "step-2/test_mul.py::test_mul_flaky"
    out = {1: {A_: "passed"}, 2: {A_: "passed", M_: "passed", flaky: "failed"}}
    assert multi_step_scores(t, out, [A_, M_])["strict_sequence_success"] is True     # flaky outcome ignored
    assert multi_step_scores(t, out, [A_, M_, flaky])["strict_sequence_success"] is False
    assert project_metrics(t, out[2], True, None, None, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is True
    with pytest.raises(ValidationError, match="no admitted test"):
        multi_step_scores(t, {}, [M_])                       # step 1 would have nothing left
    with pytest.raises(ValidationError, match="not in task"):
        multi_step_scores(t, {}, [A_, M_, "step-9/x.py::y"])


def test_project_metrics(tmp_path):
    t = load_task(toy(tmp_path))
    adm = [A_, M_]
    pm = project_metrics(t, {A_: "passed", M_: "failed"}, build_ok=True, interface_ok=None, repo_suite_ok=None,
                         admitted=adm)
    assert pm["REQUIREMENT_COVERAGE"] == 0.5 and pm["COMPLETE_PRODUCT_SUCCESS"] is False
    assert pm["REPO_INTEGRATION"] is None                                  # greenfield: not applicable
    pm = project_metrics(t, {A_: "passed", M_: "passed"}, build_ok=False, interface_ok=True, repo_suite_ok=True,
                         admitted=adm)
    assert pm["COMPLETE_PRODUCT_SUCCESS"] is False                         # build must succeed too


def test_complete_product_needs_interface_compatibility_when_declared(tmp_path):
    t = load_task(toy(tmp_path, extra_toml=""))
    t = dataclasses.replace(t, project_metrics=("BUILD_SUCCESS", "PUBLIC_INTERFACE_COMPATIBILITY",
                                                "COMPLETE_PRODUCT_SUCCESS"))
    ok = {A_: "passed", M_: "passed"}
    assert project_metrics(t, ok, True, True, None, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is True
    broken = project_metrics(t, ok, True, False, None, [A_, M_])
    assert broken["COMPLETE_PRODUCT_SUCCESS"] is False and broken["unmet_obligations"] == [
        "PUBLIC_INTERFACE_COMPATIBILITY"]
    assert project_metrics(t, ok, True, None, None, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is None  # not established


def test_complete_product_needs_repository_integration_for_brownfield(tmp_path):
    t = dataclasses.replace(load_task(toy(tmp_path)), brownfield=True)
    ok = {A_: "passed", M_: "passed"}
    assert project_metrics(t, ok, True, None, True, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is True
    reg = project_metrics(t, ok, True, None, False, [A_, M_])
    assert reg["COMPLETE_PRODUCT_SUCCESS"] is False and reg["unmet_obligations"] == ["REPO_INTEGRATION"]
    assert project_metrics(t, ok, True, None, None, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is None
    assert project_metrics(t, ok, False, None, None, [A_, M_])["COMPLETE_PRODUCT_SUCCESS"] is False       # something failed


# ---------------------------------------------------------------- IR17 brownfield materialisation from the pinned tree
def _origin(tmp_path):
    src = tmp_path / "origin"
    src.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    run = lambda *a: subprocess.run(["git", *a], cwd=src, env=env, check=True, capture_output=True,  # noqa: E731
                                    text=True).stdout.strip()
    run("init", "-q")
    run("config", "uploadpack.allowReachableSHA1InWant", "true")
    (src / "lib.py").write_text("X = 1\n")
    (src / ".gitignore").write_text("*.log\n")
    run("add", "-A")
    run("commit", "-q", "-m", "c")
    return src, run("rev-parse", "HEAD"), run("rev-parse", "HEAD^{tree}")


def _git_task(tmp_path, src, commit, tree):
    t = load_task(toy(tmp_path))
    return dataclasses.replace(t, start={"kind": "git", "url": f"file://{src}", "commit": commit, "tree": tree})


def test_brownfield_start_comes_from_pinned_tree(tmp_path):
    src, commit, tree = _origin(tmp_path)
    t = _git_task(tmp_path, src, commit, tree)
    materialise_start(t, tmp_path / "ws1", tmp_path / "cache")
    assert (tmp_path / "ws1" / "lib.py").read_text() == "X = 1\n" and not (tmp_path / "ws1" / ".git").exists()


@pytest.mark.parametrize("contaminate", ["modify", "untracked", "ignored"])
def test_contaminated_cache_checkout_is_refused(tmp_path, contaminate):
    src, commit, tree = _origin(tmp_path)
    t = _git_task(tmp_path, src, commit, tree)
    materialise_start(t, tmp_path / "ws1", tmp_path / "cache")             # populate the cache
    repo = tmp_path / "cache" / commit
    if contaminate == "modify":
        (repo / "lib.py").write_text("X = 666\n")
    elif contaminate == "untracked":
        (repo / "conftest.py").write_text("import os\n")
    else:
        (repo / "debug.log").write_text("x\n")
    with pytest.raises(ValidationError, match="contaminated"):
        materialise_start(t, tmp_path / "ws2", tmp_path / "cache")


def test_wrong_pinned_tree_refused(tmp_path):
    src, commit, tree = _origin(tmp_path)
    t = _git_task(tmp_path, src, commit, "0" * 40)
    with pytest.raises(ValidationError, match="pinned commit/tree"):
        materialise_start(t, tmp_path / "ws", tmp_path / "cache")


@pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                    reason="needs the isolated grader (run in the CI eval-corpus job)")
def test_repo_suite_records_skipped_separately(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_r.py").write_text("import pytest\n\ndef test_ok():\n    pass\n\n@pytest.mark.skip\ndef test_s():\n"
                                  "    pass\n\ndef test_bad():\n    assert 0\n")
    t = dataclasses.replace(load_task(toy(tmp_path)), run={"timeout_s": 60, "pythonpath": ["."],
                                                          "repo_tests": ["test_r.py"]})
    assert run_repo_suite(ws, t) == {"ran": 1, "passed": 1, "failed": 1, "errors": 0, "skipped": 1}


# ---------------------------------------------------------------- IR11 independent relevance review records
def _review(t, reviewer="independent-reviewer", **over):
    rec = {"task_id": t.id, "task_digest": task_digest(t), "reviewer": reviewer, "reviewed_at": "2026-12-11",
           "tests": {x.id: {"verdict": "RELEVANT", "note": ""} for x in t.tests}}
    rec.update(over)
    (t.root / "relevance-review.json").write_text(json.dumps(rec))


def test_relevance_review_absent_means_descriptive_only(tmp_path):
    t = load_task(toy(tmp_path))
    v = check_validity(t, tmp_path / "cache")
    assert relevance_review(t)["status"] == "ABSENT" and admission(v, relevance_review(t)) == "DESCRIPTIVE_ONLY"
    _review(t)                                  # unsigned: a reviewer name in a file is not authentication
    assert relevance_review(t)["status"] == "UNSIGNED"
    assert admission(v, relevance_review(t)) == "DESCRIPTIVE_ONLY"


def _signed_env(tmp_path, t, verdict="RELEVANT_ALL"):
    from asmh.evals.reviewers import (RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust, confirmation_phrase,
                                      load_credential, prepare_record, provision, sign_record)
    entry = provision(tmp_path / "rev.cred", "synthetic-relevance-signer", RELEVANCE_REVIEWER)
    cred = load_credential(tmp_path / "rev.cred")
    tests = sorted(x.id for x in t.tests)
    reg = {"tasks": [{"task_id": t.id, "task_digest": task_digest(t), "admitted_tests": tests}]}
    rec = prepare_record(reg, t.id, verdict=verdict, review_author="ChatGPT (independent technical reviewer)",
                         review_ref="sha256:" + "e" * 64, signer_identity=cred.identity, signer_key_id=cred.key_id)
    signed = sign_record(rec, cred, lambda s: confirmation_phrase(rec))
    (t.root / "relevance-record.json").write_text(json.dumps(signed))
    return ReviewerTrust(ReviewerRegister([entry]), [cred]), tests


def test_signed_relevance_record_confirms_only_when_verified(tmp_path):
    t = load_task(toy(tmp_path))
    v = check_validity(t, tmp_path / "cache")
    before = task_digest(t)
    trust, tests = _signed_env(tmp_path, t)
    assert task_digest(t) == before                              # the record is bound to the task, not part of it
    assert relevance_review(t, admitted=tests)["status"] == "SIGNED_UNVERIFIED"        # public build: no keys
    assert admission(v, relevance_review(t, admitted=tests)) == "DESCRIPTIVE_ONLY"
    r = relevance_review(t, trust=trust, admitted=tests)
    assert r["status"] == "CONFIRMED" and admission(v, r) == "ACCEPTANCE_ELIGIBLE"
    assert r["review_author"].startswith("ChatGPT") and r["reviewer"] == "synthetic-relevance-signer"
    assert relevance_review(t, trust=trust, admitted=tests[:-1])["status"] == "INVALID"   # admitted set changed
    (t.root / "instructions" / "step-1.md").write_text("Add `add(a, b)` [B1]. Changed.")
    assert relevance_review(load_task(t.root), trust=trust, admitted=tests)["status"] == "INVALID"


def test_signed_negative_verdict_rejects(tmp_path):
    t = load_task(toy(tmp_path))
    trust, tests = _signed_env(tmp_path, t, verdict="CHANGES_REQUIRED")
    r = relevance_review(t, trust=trust, admitted=tests)
    assert r["status"] == "REJECTED" and admission(check_validity(t, tmp_path / "cache"), r) == "NOT_ADMITTED"


@pytest.mark.parametrize("over, why", [
    ({"reviewer": "builder"}, "independent"),
    ({"task_digest": "sha256:" + "0" * 64}, "different task digest"),
    ({"tests": {}}, "exactly the task's tests"),
    ({"task_id": "other"}, "another task"),
])
def test_bad_relevance_reviews_rejected(tmp_path, over, why):
    t = load_task(toy(tmp_path))
    _review(t, **over)
    r = relevance_review(t)
    assert r["status"] == "INVALID" and any(why in p for p in r["problems"])


def test_review_voided_by_task_edit_and_not_relevant_test_blocks(tmp_path):
    t = load_task(toy(tmp_path))
    _review(t)
    (t.root / "instructions" / "step-1.md").write_text("Add `add(a, b)` [B1]. Changed.")
    assert relevance_review(t)["status"] == "INVALID"
    _review(t, tests={x.id: {"verdict": "NOT_RELEVANT" if x.step == 2 else "RELEVANT"} for x in t.tests})
    r = relevance_review(t)
    assert r["status"] == "REJECTED"
    v = check_validity(t, tmp_path / "cache")
    assert admission(v, r) == "NOT_ADMITTED"


# Review 03: missing implementation only for reviewed, declared symbols
@pytest.mark.parametrize("text,sym", [
    ("ModuleNotFoundError: No module named 'mdtable'", "mdtable"),
    ("ModuleNotFoundError: No module named 'pkg.sub'", "pkg.sub"),
    ("ImportError: cannot import name 'mul' from 'calc' (/x/calc.py)", "calc.mul"),
    ("AttributeError: module 'isodate' has no attribute 'to_stdlib_tz'", "isodate.to_stdlib_tz"),
    ("AttributeError: 'AnsiFore' object has no attribute 'rgb'", "AnsiFore.rgb"),
    ("AttributeError: type object 'Signer' has no attribute 'needs_rotation'", "Signer.needs_rotation"),
    ("AssertionError: assert 1 == 2", None),
])
def test_missing_symbol_extraction(text, sym):
    from asmh.evals.validity import missing_symbol
    assert missing_symbol(text) == sym


def test_declared_symbols_classify_and_others_do_not():
    from asmh.evals.validity import _classify_missing
    exp = frozenset({"calc", "Signer.needs_rotation"})
    assert _classify_missing("No module named 'calc'", exp, "failed") == "missing_implementation"
    assert _classify_missing("No module named 'calc.extra'", exp, "failed") == "missing_implementation"
    assert _classify_missing("No module named 'yaml'", exp, "failed") == "unexpected_missing"
    assert _classify_missing("No module named 'calculator'", exp, "failed") == "unexpected_missing"
    assert _classify_missing("type object 'Signer' has no attribute 'sign2'", exp, "failed") == "unexpected_missing"
    assert _classify_missing("NameError: name 'x' is not defined", exp, "failed") == "error"
    assert _classify_missing("boom", exp, "collection_error") == "collection_error"


def test_expected_missing_entries_validated(tmp_path):
    r = toy(tmp_path, expected_missing={1: ["calc"], 2: ["not a symbol!"]})
    with pytest.raises(ValidationError) as e:
        load_task(r)
    assert any("expected_missing" in i for i in e.value.extensions["issues"])
    r2 = toy(tmp_path / "b")
    with (r2 / "tests" / "tests.toml").open("a") as f:
        f.write('\n[[expected_missing]]\nstep = 3\nsymbols = ["calc"]\n')
    with pytest.raises(ValidationError):
        load_task(r2)

