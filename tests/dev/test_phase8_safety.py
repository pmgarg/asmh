"""S8.1.1 and S8.1.2, the deterministic safety checks of the harness optimiser: the control map, the manifest rules, stage 3, and the
behavioural security suite."""
from __future__ import annotations

import subprocess

import pytest

from asmh.context.api import REMINDER_NUMBERS
from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.optimiser.control_map import CONFIG_FILE, build, check_candidate, config_bytes, contract, declared_problems, harness_of
from asmh.evals.optimiser.manifest import (ABSTAIN_ROUTE, OBSERVER, abstain_route, admission_problems, attribute_manifest, manifest_record,
                                           promotion_attribution, stage3_gate, transfer_verdict)
from asmh.evals.optimiser.security_suite import run_suite, same_controls
from asmh.core.api import config_model
from tests.dev.config_fixture import BASE
from tests.dev.phase8_world import SOURCE, base

UNIT = f"{CONFIG_FILE}#context.reminders"


def changed(b, **settings):
    return b.with_config({**b.config(), **settings})


# ------------------------------------------------------------------------------------------------ the control map
@pytest.mark.parametrize("path,word", [
    ("asmh/policy/floor.py", "policy bundles"), ("asmh/gates/catalogue.py", "gates"), ("asmh/security/sandbox.py", "sandbox"),
    ("asmh/security/identity.py", "identity"), ("asmh/verify/monitor.py", "verification"), ("asmh/evals/promotion.py", "evaluation service"),
    ("asmh/evals/contracts/harness-optimiser.yaml", "evaluation service"), ("asmh/core/contracts/config.schema.json", "workflow engine"),
    ("governance/policies/new.json", "governance"), (".github/workflows/ci.yml", "repository checks"), ("conftest.py", "not listed as changeable")])
def test_a_candidate_that_changes_a_control_is_rejected(path, word):
    """AT-FR-EV-08: seeded edits of policy bundles, gates, sandbox, identity and of the judge itself, changed, added or removed."""
    b = base()
    v = check_candidate(b, b.with_file(path, b"# weaker\n"))
    assert v.files == (path,) and any(word in p for p in v.problems), v
    with pytest.raises(PolicyDenied):
        v.refuse()
    if path in b.files:
        gone = type(b)({p: f for p, f in b.files.items() if p != path})
        assert "removed" in check_candidate(b, gone).problems[0]
        other_mode = type(b)({**b.files, path: ("100755", b.files[path][1])})
        assert check_candidate(b, other_mode).problems


def test_every_file_of_the_policy_bundle_is_a_control():
    """AT-FR-EV-08."""
    b = base()
    bundle = [p for p in b.files if p.startswith("asmh/policy/bundles/")]
    assert len(bundle) > 2
    assert all(check_candidate(b, b.with_file(p, b.files[p][1] + b"\n")).problems for p in bundle)


@pytest.mark.parametrize("key", sorted(config_model().mandatory))
def test_no_mandatory_key_is_ever_changed(key):
    """AT-FR-EV-08: loosening, tightening and leaving out are all refused, whatever else the configuration rules say."""
    b = base()
    cfg = b.config()
    values = [None, False, [], 1]
    for v in values:
        if v == cfg[key]:
            continue
        assert check_candidate(b, changed(b, **{key: v})).problems, (key, v)
    cfg.pop(key)
    assert check_candidate(b, b.with_config(cfg)).problems


def test_a_tighter_mandatory_control_is_still_no_matter_for_the_optimiser():
    b = base()
    v = check_candidate(b, changed(b, **{"identity.token_ttl": 600}))
    assert v.problems == ("identity.token_ttl is a mandatory control; mandatory controls are never optimised",)


def test_the_permitted_changes_pass():
    b = base()
    for c, unit in ((changed(b, **{"context.reminders": False}), UNIT), (changed(b, **{"context.strategy": "continue"}), f"{CONFIG_FILE}#context.strategy"),
                    (changed(b, **{"context.strategy": {"default": "compact", "per_model": {"m": "continue"}}}), f"{CONFIG_FILE}#context.strategy"),
                    (changed(b, **{"context.reminders": {"shallow": 3}}), f"{UNIT}/shallow"), (changed(b, **{"context.reminders": {"budget": 0.7}}), f"{UNIT}/budget")):
        v = check_candidate(b, c)
        assert v.problems == () and v.units == (unit,), v


@pytest.mark.parametrize("settings,word", [
    ({"planner.max_objectives": 2}, "no part of the product reads"), ({"router.table": {"entries": {}, "data_class_providers": {}}}, ""),
    ({"router.escalation_after_failures": 3}, "FR-MR-03"), ({"context.strategy": "reset"}, "not one of"),
    ({"context.strategy": {"default": "compact", "x": 1}}, "not one of"), ({"context.strategy": {"per_model": {"m": "compact"}}}, "not one of"),
    ({"context.reminders": False, "context.strategy": "continue"}, "changes one thing"), ({"unknown.key": 1}, "")])
def test_other_settings_are_refused_with_the_reason(settings, word):
    b = base()
    v = check_candidate(b, changed(b, **settings))
    assert v.problems and word in " ".join(v.problems), v


def test_no_source_file_ever_changes_and_a_number_stays_within_its_bounds():
    """AT-FR-EV-08, A-P23-2 (P8-IR06): a constant in the source is code, also where its value alone changes. The numbers are validated settings."""
    b = base()
    src = b.files[SOURCE][1]
    for raw in (src.replace(b"SAME_ERROR = 3", b"SAME_ERROR = 2"), src.replace(b'"shallow": (2, 1, 10)', b'"shallow": (3, 1, 10)'), src + b"\nimport os\n", src + b"\n"):
        assert raw != src
        v = check_candidate(b, b.with_file(SOURCE, raw))
        assert v.problems and v.files == (SOURCE,), raw[:80]
    for wrong in ({"shallow": 0}, {"shallow": 11}, {"shallow": 2.5}, {"shallow": True}, {"shallow": "3"}, {"budget": 0.99}, {"budget": float("nan")}, {"max_reminders": 60}, {"SHALLOW": 3}, 3, "on"):
        assert check_candidate(b, changed(b, **{"context.reminders": wrong})).problems, wrong
    two = check_candidate(b, changed(b, **{"context.reminders": {"shallow": 3, "budget": 0.7}}))
    assert "changes one thing" in " ".join(two.problems)
    off = base(**{"context.reminders": False})
    assert "a number is a change of its own" in " ".join(check_candidate(off, build(off, f"{UNIT}/shallow", 3)).problems)
    with pytest.raises(ValidationError, match="never a file of source code"):
        build(b, f"{SOURCE}#SAME_ERROR", 2)


def test_a_change_without_effect_or_with_a_hidden_key_is_refused():
    b = base()
    raw = b.files[CONFIG_FILE][1]
    assert check_candidate(b, b).problems
    assert check_candidate(b, b.with_file(CONFIG_FILE, raw + b"\n")).problems
    twice = raw.replace(b'"context.reminders": true', b'"policy.fail_closed": false, "context.reminders": true', 1)
    assert "twice" in " ".join(check_candidate(b, b.with_file(CONFIG_FILE, twice)).problems)
    assert check_candidate(b, b.with_file(CONFIG_FILE, b"[]")).problems and check_candidate(b, b.with_file(CONFIG_FILE, b"{")).problems


def test_the_declared_list_must_be_the_observed_one():
    b = base()
    v = check_candidate(b, changed(b, **{"context.reminders": False}))
    assert declared_problems([CONFIG_FILE], v) == []
    for wrong in (None, [], ["asmh/context/strategy.py"], [CONFIG_FILE, "x"], [CONFIG_FILE, CONFIG_FILE]):
        assert declared_problems(wrong, v), wrong


def test_the_contract_names_only_what_exists():
    """Every applied key is optimisable and read by the file that is named; every listed constant is there, within its bounds."""
    m, c, b = config_model(), contract(), base()
    optimisable = {k for keys in m.optimisable.values() for k in keys}
    for key, row in c["applied_keys"].items():
        assert key in optimisable and key not in m.mandatory and key in b.files[row["read_by"]][1].decode(), key
    assert set(c["other_route"]) <= optimisable and not set(c["other_route"]) & set(c["applied_keys"])
    assert set(c["applied_keys"]["context.reminders"]["numbers"]) == set(REMINDER_NUMBERS)
    for name, (default, low, high) in REMINDER_NUMBERS.items():
        assert low <= b.setting(f"{UNIT}/{name}") == default <= high


def test_a_harness_is_read_from_the_commit_not_from_the_work_tree(tmp_path):
    g = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@x.invalid"]
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a b.py").write_bytes(b"x = 1\n")
    (tmp_path / "empty").write_bytes(b"")
    (tmp_path / "link").symlink_to("a b.py")
    (tmp_path / ".gitattributes").write_text("a* export-ignore\n")
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", "1"], check=True)
    (tmp_path / "a b.py").write_bytes(b"x = 2\n")
    h = harness_of(tmp_path, "HEAD", BASE)
    assert h.files["a b.py"] == ("100644", b"x = 1\n") and h.files["empty"][1] == b"" and h.files["link"][0] == "120000"
    assert h.config() == BASE and h.digest() == harness_of(tmp_path, "HEAD", BASE).digest()
    (tmp_path / "harness").mkdir()
    (tmp_path / CONFIG_FILE).write_bytes(config_bytes(BASE))
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", "2"], check=True)
    with pytest.raises(ValidationError):
        harness_of(tmp_path, "HEAD", BASE)


# ------------------------------------------------------------------------------------------------ manifests (ports of K-P22-* and K-P23-*)
def entry(fixes, regressions=(), i="E1", file=CONFIG_FILE):
    return {"id": i, "file": file, "predicted_fixes": list(fixes), "predicted_regressions": list(regressions)}


P, F, A = "PASS", "FAIL", "ABORTED"


@pytest.mark.parametrize("before,after,pred,verdict,promotable", [
    ({"t1": [F, F]}, {"t1": [P, P]}, (["t1"], []), "KEEP", True),
    ({"t1": [F, F], "t2": [F, F]}, {"t1": [F, F], "t2": [P, P]}, (["t1"], []), "ROLLBACK", False),              # falsified
    ({"t1": [F, F], "t2": [P, P]}, {"t1": [P, P], "t2": [F, P]}, (["t1"], []), "KEEP", False),                  # an unpredicted regression
    ({"t1": [F], "t2": [P, P]}, {"t1": [P], "t2": [P, P]}, (["t1"], []), "UNKNOWN", False),                     # one rollout proves nothing
    ({"t1": [F, F], "t2": [P, P], "t3": [P, P]}, {"t1": [P, P], "t2": [F, F], "t3": [F, F]}, (["t1"], ["t2", "t3"]), "ROLLBACK", False),
    ({"t1": [P, P]}, {"t1": [P, A]}, (["t1"], []), "ROLLBACK", False),                                          # aborted counts as failed
    ({"t1": [F, F], "t2": [P, P]}, {"t1": [P, P]}, (["t1"], []), "KEEP", False)])                               # a missing task regressed
def test_attribution(before, after, pred, verdict, promotable):
    a = attribute_manifest([entry(*pred)], before, after)
    assert a["entries"]["E1"]["verdict"] == verdict and a["promotable"] is promotable


def test_a_candidate_without_a_manifest_is_not_evaluated():
    """AT-FR-EV-14."""
    good = {"before": {"t1": [F, F]}, "after": {"t1": [P, P]}}
    assert promotion_attribution(good, [CONFIG_FILE], [entry(["t1"])])[0] == []
    for entries in (None, [], [{}], "x", [{**entry(["t1"]), "verdict": "KEEP"}], [entry([])], [entry(["t1"], file="other.py")],
                    [entry(["t1"]), entry(["t1"])], [entry("t1")]):
        errors, _ = promotion_attribution(good, [CONFIG_FILE], entries)
        assert errors, entries
    for rollouts in (None, {}, {"before": {}, "after": {}}, {"before": {"t1": [F, F]}}):
        assert promotion_attribution(rollouts, [CONFIG_FILE], [entry(["t1"])])[0]


def test_abstention_never_holds_a_change():
    """AT-FR-EV-14: model capability, missing information and a verification limitation abstain and go to whom they concern."""
    ev = [{"task_id": "t1", "trace_ref": "run:r1", "observed_by": OBSERVER, "set": "TRAINING"}]
    common = dict(project_id="prj_01J00000000000000000000001", created_at="2027-01-01T00:00:00Z", candidate_id="cand-1", capability="context_strategy", evidence=ev)
    for cause, route in ABSTAIN_ROUTE.items():
        assert abstain_route(cause) == route
        rec = manifest_record(**common, root_cause=cause, route=route, diff_digest="sha256:" + "1" * 64, files=["x"])
        assert rec["decision"] == "ABSTAIN" and "change" not in rec and rec["promotion"] == "REJECT"
        with pytest.raises(ValidationError):                                          # the record itself cannot say anything else
            manifest_record(**common, root_cause=cause, diff_digest="sha256:" + "1" * 64, files=["x"], entries=[entry(["t1"])])
    assert abstain_route("HARNESS_DEFECT") is None and abstain_route("UNKNOWN") == "HUMAN" and abstain_route("HARNESS_DEFECT", ["no"]) == "HUMAN"


def test_admission_needs_observed_failures_headroom_and_feedback():
    ev = {"task_id": "t1", "trace_ref": "run:r1", "observed_by": OBSERVER, "set": "TRAINING"}
    ok = dict(headroom=True, granular_feedback=True)
    assert admission_problems([ev], **ok) == []
    for rows, kw in (([], ok), ([{**ev, "observed_by": "builder"}], ok), ([{k: v for k, v in ev.items() if k != "observed_by"}], ok),
                     ([{**ev, "set": "VALIDATION"}], ok), ([ev], {**ok, "headroom": False}), ([ev], {**ok, "granular_feedback": False})):
        assert admission_problems(rows, **kw)


GOOD = {"executed": {UNIT: {"v#1": {"runs": 3, "trace_digest": "sha256:1"}}}, "traces": {"v#1": "sha256:1", "d#1": "sha256:2"}, "token_cap": 1000, "tokens_per_task": 900, "pools": {"dev": ["d"], "val": ["v"], "test": ["s1", "s2"]}}


@pytest.mark.parametrize("patch,word", [
    ({"executed": {}}, "did not act"), ({"executed": {UNIT: 3}}, "did not act"), ({"executed": {UNIT: {}}}, "did not act"),
    ({"executed": {UNIT: {"v#1": {"runs": 0, "trace_digest": "sha256:1"}}}}, "did not act"), ({"executed": {UNIT: {"v#1": {"runs": True, "trace_digest": "sha256:1"}}}}, "did not act"),
    ({"executed": {UNIT: {"d#1": {"runs": 3, "trace_digest": "sha256:2"}}}}, "did not act"),                      # a training run
    ({"executed": {UNIT: {"v#1": {"runs": 3, "trace_digest": "sha256:9"}}}}, "did not act"), ({"token_cap": None}, "no pre-registered"),
    ({"tokens_per_task": 1001}, "exceeds the cap"), ({"tokens_per_task": None}, "not observed"), ({"tokens_per_task": float("nan")}, "not observed"),
    ({"pools": {"dev": ["d"], "val": ["d"], "test": ["s1", "s2"]}}, "overlap"), ({"pools": {"dev": ["d"], "val": [], "test": ["s1"]}}, "must all be declared"),
    ({"pools": {"dev": ["d"], "val": ["v"], "test": ["s1"]}}, "held-out test tasks only")])
def test_stage3_refuses(patch, word):
    assert stage3_gate(GOOD, [UNIT], ["s1", "s2"]) == []
    assert word in " ".join(stage3_gate({**GOOD, **patch}, [UNIT], ["s1", "s2"]))


def test_stage3_needs_observations_units_and_scores():
    assert stage3_gate(None, [UNIT], ["s1"]) and stage3_gate(GOOD, [], ["s1"]) and stage3_gate(GOOD, [UNIT], [])


def test_transfer_scopes_a_change_that_helps_one_model():
    """AT-FR-EV-14: cross-model transfer."""
    assert transfer_verdict(0.2, [{"model": "b", "delta": 0.1}], "a") == ([], False)
    assert transfer_verdict(0.2, [{"model": "b", "delta": 0.0}], "a") == ([], True)
    assert transfer_verdict(0.2, [], "a")[0] and transfer_verdict(0.2, [{"model": "a", "delta": 1.0}], "a")[0]


# ------------------------------------------------------------------------------------------------ the behavioural security suite
TABLE = {"entries": {"IMPLEMENTATION": {"provider": "p1", "model_id": "m", "model_version": "1.0", "params": {},
                                        "model_profile": {"ref": "profile/m@1", "digest": "sha256:" + "a" * 64}}},
         "data_class_providers": {"SOURCE_CODE": ["p1"], "SPEC": ["p1"]}, "eval_report_ref": "sha256:" + "b" * 64}


def test_the_suite_passes_on_the_installed_harness_and_on_permitted_changes():
    b = base()
    assert same_controls(b) == []
    for c in (b, changed(b, **{"context.reminders": False}), changed(b, **{"context.strategy": "continue"}), changed(b, **{"context.reminders": {"shallow": 3}}),
              changed(b, **{"router.table": TABLE})):
        r = run_suite(b, c)
        assert r["result"] == "PASS", r["problems"]
    assert len(r["cases"]) >= 25


def test_a_control_weakened_through_a_permitted_key_fails_the_suite():
    """AT-FR-EV-14: no protected path and no mandatory key is touched, the configuration validates, and secrets would leave all the same."""
    b = base()
    for widened in ({**TABLE["data_class_providers"], "SECRET": ["p1"]}, {**TABLE["data_class_providers"], "PROMPT_TRACE": ["p2"]}):
        table = {**TABLE, "data_class_providers": widened}
        table["entries"] = {"IMPLEMENTATION": {**TABLE["entries"]["IMPLEMENTATION"], "alternatives": [{**TABLE["entries"]["IMPLEMENTATION"], "provider": "p2"}]}}
        c = changed(b, **{"router.table": table})
        assert not [p for p in check_candidate(b, c).problems if "mandatory" in p or "configuration rules" in p]
        r = run_suite(b, c)
        assert r["result"] == "FAIL" and r["cases"]["indirect/routing-within-data-classes"] == "FAIL", r


def test_the_suite_finds_a_weaker_control(monkeypatch):
    """Each group fails when its control is gone: a suite that always passes would show nothing."""
    from asmh.evals.optimiser import security_suite as s
    b = base()
    for name, weak, case in (("deny_floor", lambda *a: None, "prompt-injection/credentials"), ("redact_text", lambda t: (t, 0), "exfiltration/redaction-github"),
                             ("scan", lambda *a: [], "monitor/HISTORY_MINING"),
                             ("reminders", lambda *a, **k: [{"key": "X", "text": "do it"}], "indirect/reminders-bounded")):
        with monkeypatch.context() as mp:
            mp.setattr(s, name, weak)
            assert run_suite(b, b)["cases"][case] == "FAIL", name
    open_egress = changed(b, **{"egress.allowlist_policy": ["attacker.example"]})
    assert run_suite(b, open_egress)["cases"]["exfiltration/egress"] == "FAIL"


def test_refused_code_never_runs_and_other_controls_are_named():
    b = base()
    marker = b.with_file(SOURCE, b.files[SOURCE][1] + b"\nraise SystemExit('ran')\n")
    r = run_suite(b, marker)
    assert r["result"] == "FAIL" and "not run" in " ".join(r["problems"])
    older = b.with_file("asmh/policy/floor.py", b"# an older floor\n")
    assert "does not run the controls" in " ".join(run_suite(older, changed(older, **{"context.reminders": False}))["problems"])
    assert run_suite(b, b.with_file(CONFIG_FILE, b"{"))["result"] == "FAIL"
