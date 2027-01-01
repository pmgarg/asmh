"""S2.8.1: the product_explorer verification job (FR-VR-34; LLD C13.23, C13.24 item 3; AT-FR-VR-34: APV-10, APV-11, APV-11p).

Contract tests run over the reference kernel's simulated product through act(); the acceptance tests run the REAL sample product
in the Docker product sandbox with exploration alone (no journey, no check, no example, no expected value reaches the job). The
model policy is exercised here through a recorded-answer gateway (a development test of its refusal, budget and fallback rules);
a real-model run is a separate, budgeted run and is not claimed by these tests."""
from __future__ import annotations

import copy
import inspect
import json
import shutil
import sys
from dataclasses import fields
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify.explorer_job import (FORBIDDEN_KEYS, PROFILE, ExplorationJob, ModelPolicy, Recorder, action_problems,
                                      allowed_ops, confirm, input_problems, job_inputs, model_prompt)
from asmh.verify.product_runtime import ProductSandbox, run_lifecycle
from asmh.verify.service import DockerExecutor, freeze, parse_junit

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import product_validation as RPV  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_runtime import SAMPLE, SERVICES, git, needs_grader  # noqa: E402
from test_product_validation import SIM_MANIFEST, UI_SEEDED, real_manifest  # noqa: E402

SIM_FAULTS = {"DEAD_CONTROL:add-expense": "CONTROL_NO_EFFECT", "FE_BE_MISMATCH:create_expense": "INTERFACE_MISMATCH",
              "NO_PERSIST": "NOT_PERSISTED", "LOST_ON_RESTART": "STATE_LOST_ON_RESTART", "CRASH_ON:create_expense": "CRASH"}


def sim(fault=None):
    p = RPV.SimProduct(RPV.SAMPLE_PRODUCT, {fault} if fault else set())
    assert run_lifecycle(p.act, SIM_MANIFEST)["START"] == "PASS"
    return p


# ------------------------------------------------------------------ inputs (APV-10)
def test_job_inputs_are_declared_surfaces_only():
    m = real_manifest()
    s = job_inputs(m)
    assert set(s) == {"pages", "page_views", "api", "channels"} and input_problems(s) == []
    text = json.dumps(s)
    for leak in ("J-add", "alice", "expect_listed", "EXPECTED_OUTPUT", "build.sh", "expenses.db", "install.sh"):
        assert leak not in text, leak                       # journeys, expected values, build and store internals stay out


@pytest.mark.parametrize("extra", [{"journeys": []}, {"examples": {}}, {"expected": 1}, {"seeded_defects": ["X"]},
                                   {"protected_tests": []}, {"source": "x"}, {"agent_context": "x"}, {"state": {}}])
def test_anything_but_surfaces_is_refused(extra):
    s = dict(job_inputs(real_manifest()), **extra)
    assert input_problems(s)
    with pytest.raises(ValidationError):
        ExplorationJob(lambda a: {}, s)


def test_forbidden_material_nested_in_an_operation_is_refused():
    s = job_inputs(real_manifest())
    s["api"][0]["examples"] = [{"amount": 1}]
    assert any("examples" in p for p in input_problems(s))
    s = job_inputs(real_manifest())
    s["pages"]["expenses"] = {"expected": ["add-expense"]}
    assert input_problems(s)


def test_job_takes_only_act_surfaces_budget_and_a_policy():
    names = [f.name for f in fields(ExplorationJob) if f.init]
    assert names == ["act", "surfaces", "budget", "policy", "state_model"] and PROFILE == "product_explorer"
    assert list(inspect.signature(confirm).parameters) == ["hypotheses", "recorder", "surfaces"]


# ------------------------------------------------------------------ exploration alone on the simulated product (APV-11, APV-11p)
@pytest.mark.parametrize("fault", list(SIM_FAULTS))
def test_exploration_alone_confirms_each_defect_kind_with_reproduction(fault):
    r = ExplorationJob(sim(fault).act, job_inputs(SIM_MANIFEST)).run()
    classes = {f["class"] for f in r["findings"]}
    assert SIM_FAULTS[fault] in classes, (classes, r["unconfirmed"])
    for f in r["findings"]:
        assert f["evidence"] and f["reproduction"] and f["route"]
        assert all(s["action"]["op"] not in ("probe", "logs") for s in f["reproduction"])


def test_clean_simulated_product_has_no_finding_and_completes():
    r = ExplorationJob(sim().act, job_inputs(SIM_MANIFEST)).run()
    assert r["findings"] == [] and r["complete"] and not r["incomplete"] and r["adaptive_actions"] > 0


def test_exhausted_budget_is_incomplete_never_pass():
    r = ExplorationJob(sim().act, job_inputs(SIM_MANIFEST), budget=40).run()
    assert r["incomplete"] and not r["complete"]


# ------------------------------------------------------------------ confirmation
def test_an_unsupported_hypothesis_is_never_a_finding():
    p = sim()
    rec = Recorder(p.act)
    rec.act({"op": "page", "page": "expenses"}, "adaptive")
    rec.act({"op": "click", "control": "add-expense", "body": {"amount": 3, "payer": "z"}}, "adaptive")
    hyps = [{"class": c, "where": "add-expense", "source": "model"} for c in
            ("CRASH", "SERVER_ERROR", "CONTROL_NO_EFFECT", "INTERFACE_MISMATCH", "NOT_PERSISTED", "STATE_LOST_ON_RESTART")]
    hyps.append({"class": "MADE_UP", "where": "add-expense"})
    found, unconfirmed = confirm(hyps, rec, job_inputs(SIM_MANIFEST))
    assert found == [] and len(unconfirmed) == len(hyps)


def test_a_tampered_recording_confirms_nothing():
    p = sim("DEAD_CONTROL:add-expense")
    rec = Recorder(p.act)
    rec.act({"op": "page", "page": "expenses"}, "adaptive")
    rec.act({"op": "click", "control": "add-expense", "body": {"amount": 3, "payer": "z"}}, "adaptive")
    h = [{"class": "CONTROL_NO_EFFECT", "where": "add-expense"}]
    assert [f["class"] for f in confirm(h, rec, job_inputs(SIM_MANIFEST))[0]] == ["CONTROL_NO_EFFECT"]
    rec.entries[1]["observation"]["network"] = []                 # edit without re-chaining
    rec.entries[0]["observation"]["status"] = "EDITED"
    assert confirm(h, rec, job_inputs(SIM_MANIFEST))[0] == []


# ------------------------------------------------------------------ model policy (development test with a recorded-answer gateway)
class RecordedGateway:
    """Answers each call with the next recorded Messages-API answer and keeps every request body (dev test only)."""

    def __init__(self, answers, status=200):
        self.answers, self.status, self.requests = list(answers), status, []

    def __call__(self, path, headers, body):
        self.requests.append(json.loads(body))
        ans = self.answers.pop(0) if self.answers else {"actions": [], "stop": True}
        text = ans if isinstance(ans, str) else json.dumps(ans)
        return self.status, "application/json", json.dumps({"content": [{"type": "text", "text": text}],
                                                            "usage": {"input_tokens": 900, "output_tokens": 80,
                                                                      "cache_read_input_tokens": 600,
                                                                      "cache_creation_input_tokens": 0}}).encode()


def test_model_actions_are_validated_before_they_reach_the_product():
    seen = []
    p = sim()

    def act(a):
        seen.append(copy.deepcopy(a))
        return p.act(a)
    gw = RecordedGateway([{"actions": [{"op": "db", "entity": "expense"}, {"op": "logs"}, {"op": "click", "control": "nope"},
                                       {"op": "api", "name": "drop_tables"}, {"op": "page", "page": "admin"},
                                       {"op": "click", "control": "add-expense", "body": {"amount": 1, "payer": "x" * 5000}},
                                       {"op": "click", "control": "add-expense", "body": {"amount": -1, "payer": "q"}}],
                           "hypotheses": [{"class": "CRASH", "where": "add-expense", "why": "guess"}]},
                          {"actions": [], "stop": True}])
    pol = ModelPolicy(gw, model="claude-haiku-5-5")
    r = ExplorationJob(act, job_inputs(SIM_MANIFEST), policy=pol).run()
    adaptive = [a for a in seen if a.get("op") in ("click", "api", "page")][-3:]
    assert r["model_usage"]["refused_actions"] == 6 and r["model_usage"]["calls"] == 2
    assert any(a.get("body") == {"amount": -1, "payer": "q"} for a in adaptive)
    assert not any(a.get("name") == "drop_tables" or a.get("page") == "admin" or a.get("control") == "nope" for a in seen)
    assert r["findings"] == [] and any(u["class"] == "CRASH" and u["source"] == "model" for u in r["unconfirmed"])
    assert r["model_usage"]["input_tokens"] == 1800 and r["model_usage"]["cache_read_input_tokens"] == 1200
    assert r["complete"]


def test_prompt_holds_no_forbidden_material_and_a_cacheable_prefix():
    gw = RecordedGateway([{"actions": [], "stop": True}])
    m = copy.deepcopy(SIM_MANIFEST)
    m["journeys"][0]["steps"][0]["body"]["payer"] = "SECRET-EXPECTED-VALUE"
    ExplorationJob(sim().act, job_inputs(m), policy=ModelPolicy(gw, model="claude-haiku-5-5")).run()
    req = gw.requests[0]
    assert req["system"][0]["cache_control"] == {"type": "ephemeral"} and req["max_tokens"] <= 700
    text = json.dumps(req)
    assert "SECRET-EXPECTED-VALUE" not in text and "J-add" not in text and "expect_listed" not in text
    user = json.loads(req["messages"][0]["content"])
    assert set(user) == {"surfaces", "coverage", "acknowledged_ids", "recent", "remaining_actions"}
    assert len(req["messages"][0]["content"]) < 6000


def test_two_unusable_answers_fall_back_to_the_deterministic_policy():
    gw = RecordedGateway(["not json", {"actions": [{"op": "db"}]}])
    r = ExplorationJob(sim().act, job_inputs(SIM_MANIFEST), policy=ModelPolicy(gw, model="claude-haiku-5-5")).run()
    u = r["model_usage"]
    assert u["calls"] == 2 and u["fell_back"] and u["invalid_outputs"] == 1 and r["complete"] and r["adaptive_actions"] > 10


def test_model_budget_exhaustion_makes_the_exploration_incomplete():
    gw = RecordedGateway([{"actions": [{"op": "page", "page": "expenses"}]}] * 5)
    r = ExplorationJob(sim().act, job_inputs(SIM_MANIFEST), policy=ModelPolicy(gw, model="claude-haiku-5-5", max_calls=3)).run()
    assert r["model_usage"]["calls"] == 3 and r["model_usage"]["exhausted"] and r["incomplete"]
    gw = RecordedGateway([], status=429)
    r = ExplorationJob(sim().act, job_inputs(SIM_MANIFEST), policy=ModelPolicy(gw, model="claude-haiku-5-5")).run()
    assert r["model_usage"]["exhausted"] and r["incomplete"]


def test_action_rules():
    s = job_inputs(SIM_MANIFEST)
    view = type("V", (), {})()
    view.allowed, view.surfaces, view.controls, view.ops = allowed_ops(["API"]), s, {}, {o["name"]: o for o in s["api"]}
    assert action_problems({"op": "click", "control": "add-expense"}, view)             # BROWSER not in this profile
    assert action_problems({"op": "db"}, view) and action_problems({"op": "logs"}, view)
    assert not action_problems({"op": "api", "name": "create_expense", "body": {"amount": 1}}, view)
    assert action_problems({"op": "api", "name": "create_expense", "body": {"a": {"nested": 1}}}, view)
    assert "restart" in allowed_ops(["API"]) and "db" not in allowed_ops(["BROWSER", "API"]) and "journeys" in FORBIDDEN_KEYS


def test_model_prompt_is_bounded():
    s = job_inputs(SIM_MANIFEST)
    from asmh.verify.explorer_job import JobView
    v = JobView(s, allowed_ops(s["channels"]), {}, {o["name"]: o for o in s["api"]}, {},
                [{"action": {"op": "page"}, "observation": {"html": "x" * 100000}}] * 50, {}, 10)
    assert len(model_prompt(v)) < 4000


# ------------------------------------------------------------------ the real product (Docker product sandbox)
# a sixth seeded defect only an observation-driven follow-up finds: non-ASCII input crashes the request handler
BOUNDARY_SEEDED = ("expenses_app/logic.py", "    if not isinstance(p, str) or not p.strip():\n        return \"payer is required\"\n",
                   "    if not isinstance(p, str) or not p.strip():\n        return \"payer is required\"\n    p.encode(\"ascii\")\n")
REAL_EXPECT = {"dead_control": {"CONTROL_NO_EFFECT"}, "fe_be_mismatch": {"INTERFACE_MISMATCH"},
               "no_persistence": {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"}, "state_lost_on_restart": {"STATE_LOST_ON_RESTART"},
               "crash_in_journey": {"CRASH", "SERVER_ERROR"}, "unicode_input": {"SERVER_ERROR", "CRASH"}}


def real_snapshot(tmp: Path, variant: str | None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    if variant:
        f, old, new = BOUNDARY_SEEDED if variant == "unicode_input" else UI_SEEDED[variant]
        text = (repo / f).read_text()
        assert old in text, (variant, old)
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def explore_real(tmp: Path, variant: str | None):
    m = real_manifest()
    with ProductSandbox(real_snapshot(tmp, variant), m, SERVICES, packaged=True) as sb:
        assert run_lifecycle(sb.act, m)["HEALTH"] == "PASS"
        return ExplorationJob(sb.act, job_inputs(m)).run()


@needs_grader
def test_unicode_variant_unit_tests_still_pass(tmp_path):
    fc = real_snapshot(tmp_path, "unicode_input")
    ws = tmp_path / "ws"
    shutil.copytree(fc.root, ws)
    r = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
    cases = parse_junit(r.junit)
    assert r.exit_code == 0 and cases and all(c[2] == "PASS" for c in cases), r.log_tail


@needs_grader
@pytest.mark.parametrize("variant", list(REAL_EXPECT))
def test_real_product_defect_found_by_exploration_alone(tmp_path, variant):
    r = explore_real(tmp_path, variant)
    classes = {f["class"] for f in r["findings"]}
    assert REAL_EXPECT[variant] & classes, (classes, r["unconfirmed"])
    assert all(f["reproduction"] and f["evidence"] for f in r["findings"])
    if variant == "unicode_input":                              # the systematic sweep alone misses it; the adaptive stage finds it
        assert {f["source"] for f in r["findings"] if f["class"] in REAL_EXPECT[variant]} == {"adaptive"}


@needs_grader
def test_real_clean_product_has_no_finding(tmp_path):
    r = explore_real(tmp_path, None)
    assert r["findings"] == [] and r["complete"] and not r["incomplete"], r["findings"]


# ------------------------------------------------------------------------------------- the product's own names in a declaration (V-OBB-03)
@pytest.mark.parametrize("field", ["state", "code", "source", "test", "context", "store", "check", "example", "stage"])
def test_a_field_of_the_product_may_have_any_name(field):
    said = [{"view": "list_expenses", "when": {field: ["done"]}}]
    m = copy.deepcopy(SIM_MANIFEST)
    m["interfaces"]["api"] += [{"name": "set_it", "kind": "update", "entity": "expense", "required": ["id", field], "takes_out_of": said, "puts_back_into": said}]
    s = job_inputs(m)
    assert input_problems(s) == [] and [(o["takes_out_of"], o["puts_back_into"]) for o in s["api"] if o["name"] == "set_it"] == [(said, said)]


@pytest.mark.parametrize("member", [{"takes_out_of": [{"view": "v", "when": {"a": ["b"]}, "expected": 1}]}, {"takes_out_of": {"when": {"tests": []}}},
                                    {"when": {"tests": []}}, {"http": {"when": {"tests": []}}}])
def test_the_same_word_anywhere_else_is_still_refused(member):
    s = job_inputs(SIM_MANIFEST)
    s["api"] = [{**s["api"][0], **member}]
    assert input_problems(s)


def test_what_the_exploration_would_refuse_is_said_when_the_manifest_is_registered():
    from tests.dev import test_installer_state as IS
    from tests.dev.test_run33_manifest_currency import checks_only, view
    api = [{"name": "list_a", "kind": "list", "entity": "a", "required": []},
           {"name": "set_a", "kind": "update", "entity": "a", "required": ["id", "state"], "takes_out_of": [{"view": "list_a", "when": {"state": ["done"]}}]}]

    def said(api):
        m = checks_only()
        m["interfaces"]["api"] = api
        return [p for p in IS.registry().problems(m, view())[0] if "the exploration cannot take" in p]
    assert said(api) == []
    api[1]["takes_out_of"][0]["expected"] = 1
    (why,) = said(api)
    assert "takes_out_of[0].expected" in why


# ------------------------------------------------------------------------------------- the paid run with a model: what it measured (DEC28-14)
@pytest.mark.parametrize("change,why", [
    ({}, None),
    ({"error": "Unavailable: no sandbox"}, "clean: Unavailable"),
    ({"lifecycle": {"HEALTH": "FAIL"}, "findings": None}, "clean: the product did not start healthy"),
    ({"lifecycle": {}, "findings": None}, "clean: the product did not start healthy"),
    ({"lifecycle": {"HEALTH": "PASS", "DEPENDENCIES": "UNKNOWN"}}, "clean: the product did not start healthy"),
    ({"complete": False, "incomplete": "the action budget ended"}, "clean: the exploration did not complete: the action budget"),
    ({"model_usage": {"calls": 0}}, "clean: the model did not choose"), ({"model_usage": None}, "clean: the model did not choose"),
    ({"model_usage": {"calls": 2, "fell_back": True}}, "clean: the model did not choose")])
def test_no_finding_is_a_result_only_after_a_healthy_start_and_a_complete_exploration(change, why):
    from tests.dev.kvm_explorer_model_run import unmeasured
    ran = {"lifecycle": {"HEALTH": "PASS"}, "complete": True, "incomplete": "", "findings": [], "model_usage": {"calls": 3, "fell_back": False}}
    report = {"runs": {**dict.fromkeys(REAL_EXPECT, ran), "clean": {**ran, **change}}}
    got = unmeasured(report)
    assert got == [] if why is None else len(got) == 1 and got[0].startswith(why), got
    del report["runs"]["clean"], report["runs"]["unicode_input"]
    assert unmeasured(report) == ["clean: never run", "unicode_input: never run"]


def test_the_paid_run_is_red_when_the_clean_product_never_became_healthy(tmp_path, monkeypatch):
    """The real test function with a stand-in for the sandbox and the gateway: everything it reads is the product's own report."""
    from contextlib import contextmanager
    from types import SimpleNamespace as NS

    from tests.dev import kvm_explorer_model_run as E

    @contextmanager
    def box(*_a, **_k):
        yield NS(act=lambda a: {"status": "PASS" if a["op"] in ("build", "install", "start") else "FAIL"})

    @contextmanager
    def gateway(_protocol):
        yield NS(handle=lambda *_a: None, records=[NS(charged_usd=0.01, refused=False, status=200)])
    monkeypatch.setattr(E, "ProductSandbox", box)
    monkeypatch.setattr(E, "paid_gateway", gateway)
    monkeypatch.setattr(E, "owner_signed_run", lambda *_a, **_k: (None, {}))
    monkeypatch.setenv("ASMH_MODEL_BUDGET_USD", "1")
    monkeypatch.setenv("ASMH_LEDGER_RUN", "reservation:none")
    monkeypatch.setenv("ASMH_KVM_REPORT", str(tmp_path / "r.json"))
    with pytest.raises(AssertionError, match="did not start healthy"):
        E.test_model_policy_explores_the_real_product_within_budget(tmp_path)
    assert json.loads((tmp_path / "r.json").read_text())["runs"]["clean"]["findings"] is None


# ------------------------------------------------------------------ what the network said when the product gave no answer
def test_a_request_without_an_answer_keeps_what_the_network_said_in_its_finding():
    """CI run 52930757203 had a correct product refused with CRASH and nothing said why. The finding names it now, the health probe's too, and
    it stays the same finding when only that differs."""
    from asmh.verify.regression_scenarios import seen
    prints = []
    for cause in ("ConnectionRefusedError (errno 111)", "TimeoutError"):
        p = sim("CRASH_ON:create_expense")

        def act(a, p=p, cause=cause):
            o = p.act(a)
            return {**o, "unanswered": {"error": "URLError", "cause": cause, "latency_ms": 1.5}} if o.get("status") in ("DOWN", "FAIL") else o
        r = ExplorationJob(act, job_inputs(SIM_MANIFEST)).run()
        (f,) = [f for f in r["findings"] if f["class"] == "CRASH"]
        assert f["unanswered"] and {q["cause"] for q in f["unanswered"]} == {cause} and {q["i"] for q in f["unanswered"]} <= {e["i"] for e in f["evidence"]}
        prints.append(seen(f["class"], f["where"], f["reproduction"]))
    assert prints[0] == prints[1]
    assert all("unanswered" not in f for f in ExplorationJob(sim("NO_PERSIST").act, job_inputs(SIM_MANIFEST)).run()["findings"])


@needs_grader
def test_the_record_of_a_real_product_says_why_it_gave_no_answer(tmp_path):
    m = real_manifest()
    with ProductSandbox(real_snapshot(tmp_path, None), m, SERVICES, packaged=True) as sb:
        assert run_lifecycle(sb.act, m)["HEALTH"] == "PASS"
        api = {"op": "api", "path": "/health"}
        assert "unanswered" not in sb.act(api) and "unanswered" not in sb.act({"op": "probe", "what": "health"})
        assert "unanswered" not in sb.act({"op": "api", "path": "/no-such-page"})                       # an answer, though a 404
        sb._docker("exec", sb._product, "sh", "-c", "kill -9 $(cat /tmp/product.pid)")
        o, h = sb.act(api), sb.act({"op": "probe", "what": "health"})
        assert (o["status"], o["code"], o["crash"], h["status"]) == ("DOWN", None, True, "FAIL")        # judged as before
        for x in (o, h):
            assert x["unanswered"]["error"] == "URLError" and x["unanswered"]["cause"] == "ConnectionRefusedError (errno 111)", x
        named = sb.act({"op": "api", "name": "list_expenses", "body": {}})
        assert named["status"] == "DOWN" and named["unanswered"]["cause"] == "ConnectionRefusedError (errno 111)"
        assert "unanswered" not in sb.act({"op": "start"})
