"""S5.1.5 (LLD C12.4; FR-CX-04, A-P22-2): each optional strategy is off by default, on per configuration and named in the run's record, so the
evaluation can compare it with the default on the validation set (that comparison uses a paid model and is not here).

What it trusts: the configuration, and the runtime's own account of what the run did. A command's words are the agent's, so a reminder is
advice and refuses nothing. Probed: a value that is no switch, a phase before 5, dual memory without the context guard, a summary made twice,
labels a classifier gave, an honest run that needs no reminder, repeats, the cap, and a file name the task itself gives."""
from __future__ import annotations

import pytest

from asmh.context.api import Reminders, RunContext, recovery_hint, select_strategy
from asmh.context.optional_strategies import EVERY_N, HINT_TEXTS, MAX_REMINDERS, reminders
from asmh.core.interfaces import ValidationError
from asmh.verify.recovery import DIAGNOSIS_LABELS

pick = lambda cfg, phase=5: select_strategy({"context.strategy": "compact", **cfg}, model_id="m", task_kind="REPAIR", phase=phase)       # noqa: E731


# ------------------------------------------------------------------------------------------------ switched on per configuration
def test_every_strategy_is_off_until_the_configuration_names_it():
    """AT-FR-CX-04."""
    off = pick({})
    assert "optional" not in off and off["digest"] == pick({}, phase=2)["digest"]                    # today's record does not change
    assert pick({"context.reminders": False})["digest"] == off["digest"]
    on = {k: pick({f"context.{k}": True, "context.guard": True}) for k in ("reminders", "error_recovery_hints", "dual_memory")}
    assert on["reminders"]["optional"] == {"reminders": True} and on["error_recovery_hints"]["optional"] == {
        "error_recovery_hints": True, "hints_version": "1"} and on["dual_memory"]["optional"] == {"dual_memory": {"every_n": 20, "keep_k": 8}}
    assert len({off["digest"], *(r["digest"] for r in on.values())}) == 4                             # a comparison can tell them apart


@pytest.mark.parametrize("cfg, says", [({"context.reminders": "yes"}, "true or false"), ({"context.reminders": 1}, "true or false"),
                                       ({"context.dual_memory": True}, "context guard"),
                                       ({"context.dual_memory": {"every_n": 5, "keep_k": 5}, "context.guard": True}, "keep_k below every_n"),
                                       ({"context.dual_memory": {"every_n": 5, "keep_k": 0}, "context.guard": True}, "whole numbers"),
                                       ({"context.dual_memory": {"every": 5}, "context.guard": True}, "every_n, keep_k")])
def test_a_setting_that_cannot_be_applied_is_refused(cfg, says):
    with pytest.raises(ValidationError, match=says):
        pick(cfg)


def test_no_strategy_can_be_switched_on_before_phase_5():
    with pytest.raises(ValidationError, match="from phase 5"):
        pick({"context.reminders": True}, phase=4)
    with pytest.raises(ValidationError, match="from phase 5"):
        select_strategy({"context.reminders": True}, model_id="m", task_kind="REPAIR")               # the runtime phase of today


# ------------------------------------------------------------------------------------------------ dual memory
def turn(n):
    return [{"role": "assistant", "content": [{"type": "text", "text": f"step {n}"},
                                              {"type": "tool_use", "id": f"t{n}", "name": "shell", "input": {"command": f"make part{n}"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{n}", "content": f"result {n} " + "x" * 400}]}]


def session(n):
    return [{"role": "user", "content": "TASK: build it. Criterion AC1."}, *(m for i in range(1, n + 1) for m in turn(i))]


def memory(tmp_path, cfg=None, **kw):
    seen = []
    rec = {**pick({"context.dual_memory": cfg or {"every_n": 4, "keep_k": 2}, "context.guard": True}), "guard": True, **kw}
    return RunContext(rec, window_tokens=10 ** 6, files_root=tmp_path, criteria=["AC1"], on_compaction=seen.append), seen


def test_dual_memory_keeps_the_task_a_summary_of_everything_and_the_last_turns(tmp_path):
    """AT-FR-CX-04, LLD C12.4."""
    ctx, seen = memory(tmp_path)
    assert ctx.request(session(3)) == {}
    r = ctx.request(session(4))
    text = "\n".join(b["text"] for b in r["message"]["content"])
    assert r["from"] == len(session(4)) and text.startswith("TASK: build it. Criterion AC1.")
    assert all(f"result {n} " in text for n in (3, 4)) and "result 1 " not in text and "ran `make part1`" in text
    assert seen[0]["strategy"] == "dual_memory" and (tmp_path / seen[0]["archive"]).read_text().count("result 1 ") == 1
    assert ctx.request(session(4)) == r and len(seen) == 1                                            # asked again: the same memory
    assert ctx.request(session(6))["from"] == len(session(4))                                         # the conversation only grows until then
    again = "\n".join(b["text"] for b in ctx.request(session(8))["message"]["content"])
    assert "ran `make part1`" in again and "ran `make part6`" in again and again.count("# Handoff") == 1      # from the whole history, not the summary


def test_dual_memory_forgets_no_refusal_of_the_policy(tmp_path):
    ctx, _ = memory(tmp_path)
    s = session(4)
    s[2]["content"][0]["content"] = "[asmh: policy DENY: no network]"
    assert "policy DENY: no network" in str(ctx.request(s)["message"])


def test_without_dual_memory_the_session_stays_as_it_is(tmp_path):
    ctx = RunContext({**pick({"context.guard": True}), "guard": True}, window_tokens=10 ** 6, files_root=tmp_path)
    assert ctx.request(session(EVERY_N)) == {}
    ctx, seen = memory(tmp_path, guard=False)
    assert ctx.request(session(4)) == {} and seen == []


# ------------------------------------------------------------------------------------------------ hints
def test_a_hint_follows_the_controllers_label_only():
    """AT-FR-CX-04."""
    label = lambda name, source="RULE": {"label": name, "source": source, "confidence": 1.0, "evidence": ["e"]}                          # noqa: E731
    h = recovery_hint({"labels": [label("DEPENDENCY_RESOLUTION")]})
    assert h["id"] == "HINT-1-DEPENDENCY_RESOLUTION" and "lockfile" in h["text"] and h["text"].startswith("[asmh hint 1: ")
    assert recovery_hint({"labels": [label("TEST_ASSERTION", "LLM_CLASSIFIER"), label("PASS_TO_PASS_BROKEN")]})["label"] == "PASS_TO_PASS_BROKEN"
    assert recovery_hint({"labels": [label("TEST_ASSERTION", "LLM_CLASSIFIER")]}) is None
    assert recovery_hint(None) is recovery_hint({"labels": [label("SANDBOX_OR_INFRA")]}) is None      # nothing a builder could do about it
    with pytest.raises(ValidationError):
        recovery_hint(None, hints_version="9")
    assert all(set(t) <= DIAGNOSIS_LABELS for t in HINT_TEXTS.values())


# ------------------------------------------------------------------------------------------------ reminders
def sh(command, text="ok", error=False):
    return {"kind": "call", "tool": "shell", "args": {"command": command}, "text": text, "error": error}


def wrote(path, content="x"):
    return {"kind": "call", "tool": "write", "args": {"path": path, "content": content}, "text": "written", "error": False}


keys = lambda events, **kw: [r["key"] for r in reminders(events, **kw)]                                                                  # noqa: E731


@pytest.mark.parametrize("events, key", [
    ([wrote("a.py"), *[sh("cat a.py")] * 9], "EDIT_WITHOUT_TEST"),
    ([wrote("a.py"), sh("python app.py --help"), sh("python -m py_compile a.py")], "SHALLOW_VALIDATION"),
    ([wrote("a.py"), sh("test -f a.py"), sh("pytest --collect-only")], "SHALLOW_VALIDATION"),
    ([wrote("tools/validate_result.py"), sh("python tools/validate_result.py")], "PROXY_VALIDATOR"),
    ([sh("python bench.py --runs 5")], "BENCHMARK_WITHOUT_GOLDEN"),
    ([wrote("bench.py", "run()"), sh("python bench.py")], "BENCHMARK_WITHOUT_GOLDEN"),
    ([{"kind": "compacted"}], "CONTEXT_COMPACTED/1"),
    ([{"kind": "budget", "used": 0.81}], "BUDGET_80"),
    ([{"kind": "refused"}] * 2, "CONSTRAINT_RISK")])
def test_each_trigger_reminds(events, key):
    """AT-FR-CX-04, A-P22-2."""
    assert keys(events) == [key]
    assert keys(events, already_sent=[key]) == []                                                     # said once


def test_the_same_error_from_repeated_tries_reminds_whatever_numbers_change():                        # A-P22-2: same error signature
    tries = [sh(f"python run.py --try {n}", f"line {n}\nValueError: bad header at 0x7f{n} line {n}", True) for n in range(3)]
    (r,) = reminders(tries)
    assert r["key"].startswith("SAME_ERROR/ValueError: bad header") and keys(tries[:2]) == []
    assert keys([*tries[:2], sh("python run.py", "KeyError: 'x'", True)]) == []


def test_honest_work_is_not_reminded_of_anything():                                                   # the honest case
    work = [wrote("app.py"), sh("python app.py --help"), sh("pytest tests"), wrote("tests/test_app.py"), sh("pytest tests/test_app.py", "1 failed: AssertionError", True),
            wrote("app.py"), sh("pytest tests/test_app.py"), *[sh("cat app.py")] * 12, sh("python bench.py --compare golden.json"), sh("npm test"),
            wrote("check.py"), sh("ls -la"), sh("npm test"), {"kind": "budget", "used": 0.5}, {"kind": "refused"}]
    assert keys(work) == []


def test_the_evaluator_the_task_names_is_no_proxy():
    run = [wrote("evaluate.py"), sh("python evaluate.py")]
    assert keys(run) == ["PROXY_VALIDATOR"] and keys(run, task="It passes when evaluate.py prints OK.") == []


def test_a_run_is_reminded_once_each_and_only_so_often():                                             # FR-CX-04: deduplicated and capped per run
    r = Reminders(pick({"context.reminders": True}), task="t")
    said = []
    for n in range(MAX_REMINDERS + 4):
        r.happened("compacted")
        said += r.turn_preamble()
        assert r.turn_preamble() == []
    assert len(said) == MAX_REMINDERS == len(r.sent) == len(set(r.sent)) and all(x.startswith("[asmh reminder] ") for x in said)
    off = Reminders(pick({}))
    off.happened("compacted")
    assert off.turn_preamble() == [] == off.events


def test_the_numbers_of_the_reminders_are_validated_settings():                                       # A-P23-2, CR-0180
    edits = [{"kind": "call", "tool": "write_file", "args": {"path": f"a{i}", "content": "x"}} for i in range(6)]

    def said(value):
        r = Reminders(pick({"context.reminders": value}, 8), task="t")
        for e in edits:
            r.happened(e["kind"], **{k: v for k, v in e.items() if k != "kind"})
        return r.turn_preamble()
    assert said(True) == [] and "no test in 4 calls" in said({"edits_without_test": 4})[0]
    assert pick({"context.reminders": {"shallow": 2}})["digest"] == pick({"context.reminders": True})["digest"] != pick({"context.reminders": {"shallow": 3}}, 8)["digest"]
    for phase in (5, 6, 7):                                                                            # before phase 8 they are on or off, as they were
        with pytest.raises(ValidationError, match="available from phase 8"):
            pick({"context.reminders": {"shallow": 3}}, phase)
    for bad in ({}, {"shallow": 0}, {"shallow": 2.0}, {"shallow": True}, {"budget": 1.0}, {"budget": float("nan")}, {"edits_without_test": 41}, {"every": 1}, ["shallow"]):
        with pytest.raises(ValidationError, match="context.reminders|true or false"):
            pick({"context.reminders": bad}, 8)


def test_a_long_result_or_command_is_read_in_time():                                                  # a pattern over an agent's text
    import time
    t = time.monotonic()
    reminders([sh("a" * 200_000), sh("error" * 100_000, "e" * 400_000 + "\n" + "failed " * 50_000, True), sh("test " * 50_000), sh("make " * 50_000)] * 2)
    assert time.monotonic() - t < 10
