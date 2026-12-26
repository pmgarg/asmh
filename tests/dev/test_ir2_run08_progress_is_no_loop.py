"""Internal review of phases 0 to 2, two findings about the conversation Pi has with the model.

RUN-08 (CR-0075): edit, test, edit, test ... was suspended as a loop on the fourth test run. A new change to a file is progress:
the identical calls before it that change no file no longer count. And LLD C12.3's reminder now stands at the start of the next
model turn, not in tool output, and stays there in every later request.
RUN-04: the pinned route's reasoning effort is sent, and thinking is asked for with a summary (Pi drops a thinking block with
empty text when it sends the conversation again)."""
import json
from types import SimpleNamespace

import pytest

from asmh.adapters.sdk import LaunchRefused
from asmh.adapters.pi.adapter import PiAdapter
from asmh.context.api import LoopDetector, RunLoopMonitor
from tests.dev.test_pi_adapter import PI_LIMITS, Env, pi_image  # noqa: F401 - the fixture

TEST = ("shell", {"command": "python -m pytest -q"})
NAMES = [("edit", "write", "view"), ("edit_file", "write_file", "read_file")]        # in the runtime, in the control plane


def edit(n, name="edit"):
    return name, {"path": "a.py", "old": f"v{n}", "new": f"v{n + 1}"}


def run(d, *calls):
    return [d.observe_tool_call(*c).action for c in calls]


@pytest.mark.parametrize("edits,writes,reads", NAMES)
def test_ten_rounds_of_a_new_change_and_the_same_test_are_no_loop(edits, writes, reads):
    d = LoopDetector()
    for n in range(10):
        change = edit(n, edits) if n % 2 else (writes, {"path": "b.py", "content": str(n)})
        assert run(d, change, TEST, (reads, {"path": "a.py"})) == ["CONTINUE"] * 3, n


def test_the_same_test_without_a_change_between_is_still_a_loop():
    d = LoopDetector()
    assert run(d, edit(0), TEST, TEST, TEST, TEST) == ["CONTINUE"] * 3 + ["WARN", "SUSPEND"]
    d = LoopDetector()                                # other calls between them are no progress
    assert run(d, TEST, ("view", {"path": "a"}), TEST, ("search", {"term": "x"}), TEST, ("shell", {"command": "ls"}),
               TEST)[-1] == "SUSPEND"


def test_a_change_made_before_is_no_progress_and_counts_itself():
    d = LoopDetector()
    a, b = edit(0), edit(1)                            # there and back again
    got = run(d, a, TEST, b, TEST, a, TEST, b, TEST, a, TEST, b, TEST)
    assert "SUSPEND" in got and got.index("SUSPEND") == 9          # the test after the last new change (b): its 4th run
    d = LoopDetector()
    assert run(d, a, a, a, a) == ["CONTINUE", "CONTINUE", "WARN", "SUSPEND"]
    d = LoopDetector()                                # new changes in between do not hide an identical one
    assert run(d, a, edit(2), a, edit(3), a, edit(4), a)[-1] == "SUSPEND"


def shell(command, plane=False):
    return "shell", {"argv": ["/bin/sh", "-c", command]} if plane else {"command": command}


@pytest.mark.parametrize("plane", [False, True])
@pytest.mark.parametrize("change", ["sed -i 's/v{n}/v{m}/' a.py", "sed -E --in-place 's/v{n}/v{m}/' a.py", "cat > b.py <<'EOF'\nx = {n}\nEOF",
                                    "echo {n} >> b.py", "patch -p1 < fix{n}.diff", "git apply fix{n}.diff",
                                    "python3 -c \"open('a.py', 'w').write('{n}')\""])
def test_a_new_edit_through_the_shell_is_progress_too(change, plane):
    d = LoopDetector()
    for n in range(10):
        edit_ = shell(change.format(n=n, m=n + 1), plane)
        assert run(d, edit_, shell("python -m pytest -q 2>&1 | tail -5", plane)) == ["CONTINUE"] * 2, n


def test_a_shell_command_given_before_is_no_progress():
    d = LoopDetector()
    a, b = shell("sed -i s/1/2/ a.py"), shell("sed -i s/2/1/ a.py")      # there and back again
    got = run(d, *[c for _ in range(6) for c in (a, TEST, b, TEST)])
    assert "SUSPEND" in got[:12]
    d = LoopDetector()
    assert run(d, a, a, a, a)[-1] == "SUSPEND"
    d = LoopDetector()                                # a test command that keeps its output in a file is still a test command
    logged = shell("python -m pytest -q > out.txt; tail out.txt")
    assert run(d, *[c for n in range(10) for c in (edit(n), logged)]) == ["CONTINUE"] * 20
    assert run(d, logged, logged, logged)[-1] == "SUSPEND"
    for quiet in ("python -m pytest -q 2>&1", "python -m pytest -q > /dev/null", "grep -rn 'a -> b' src", "ls -i", "test 3 -gt 2"):
        d = LoopDetector()                            # these write nothing
        assert run(d, TEST, TEST, TEST, shell(quiet), TEST)[-1] == "SUSPEND", quiet


def test_a_warning_can_be_given_again_after_progress():
    d = LoopDetector()
    assert run(d, TEST, TEST, TEST, edit(0), TEST, TEST, TEST) == ["CONTINUE"] * 2 + ["WARN"] + ["CONTINUE"] * 3 + ["WARN"]
    assert len(d.turn_preamble()) == 2 and d.turn_preamble() == []


def test_the_control_planes_monitor_follows_the_same_rule():
    m = RunLoopMonitor(SimpleNamespace())
    for n in range(8):
        for tool, params in (edit(n, "edit_file"), TEST):
            assert m.verdict(run_id="run_1", tool=tool, params=params).action == "CONTINUE"


# ------------------------------------------------------------------------------------------------ RUN-04: the settings
EFFORT = {**PI_LIMITS, "reasoning": {"supported": True, "control": "EFFORT_LEVEL", "levels": ["low", "medium", "high"]}}


def settings(profile, params=None):
    return PiAdapter.model_reasoning(SimpleNamespace(model_profile_of=lambda r: profile, route_params_of=lambda r: params), {})


def test_reasoning_follows_the_pinned_profile_and_the_pinned_route():
    assert settings(EFFORT) == {"adaptive_thinking": True}
    assert settings(EFFORT, {"effort": "medium"}) == {"adaptive_thinking": True, "effort": "medium"}
    for other in (PI_LIMITS, {**EFFORT, "reasoning": {"supported": True, "control": "TOKEN_BUDGET"}},
                  {**EFFORT, "reasoning": {"supported": False, "control": "NONE"}}):
        assert settings(other) == {}
        with pytest.raises(LaunchRefused, match="MODEL_EFFORT_UNSUPPORTED"):
            settings(other, {"effort": "medium"})
    with pytest.raises(LaunchRefused, match="MODEL_EFFORT_UNSUPPORTED"):
        settings(EFFORT, {"effort": "extreme"})


def reminders(request: dict) -> list[tuple[int, str]]:
    return [(i, b["text"]) for i, m in enumerate(request["messages"]) if isinstance(m["content"], list) for b in m["content"]
            if b.get("type") == "text" and "[asmh reminder]" in b["text"]]


def test_a_trials_own_route_names_the_effort_of_every_model_a_dispatch_may_name():
    from asmh.router.api import ModelProfiles
    from asmh.security.gateway import Price
    from tests.dev import kvm_real_model_trial as K
    from tests.dev import test_integration_flow as F
    from tests.dev.test_pi_adapter import PROFILE

    def params(profile):
        profiles = ModelProfiles({PROFILE: profile})
        return [e["params"] for e in F.trial_routing(profiles, profile, PROFILE, {})["table"]["entries"].values()]
    for model in K.PRICES:
        said = params(K.documented_profile(model, Price(*K.PRICES[model][:2]), ["SPEC"]))
        assert len(said) == len(F.TASK_KINDS) and all(p == {"effort": "high"} for p in said)
    assert all(p == {} for p in params(F.scripted_profile()))           # a model without effort levels: nothing is named


def test_pi_sends_the_reminder_as_a_turn_of_its_own_and_the_effort_in_every_request(pi_image, tmp_path):  # noqa: F811
    view = {"tools": [{"name": "view", "input": {"path": "calc.py"}}]}
    env = Env(tmp_path, [view, view, view, {"tools": [{"name": "search", "input": {"term": "x"}}]}, {"text": "Done."}])
    env.adapter.model_profile_of = lambda req: EFFORT
    env.adapter.route_params_of = lambda req: {"effort": "medium"}
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        reqs = env.model.requests
        assert len(reqs) == 5, logs
        assert all(r["output_config"] == {"effort": "medium"} and r["thinking"] == {"type": "adaptive", "display": "summarized"}
                   for r in reqs), json.dumps([{k: r.get(k) for k in ("thinking", "output_config")} for r in reqs])
        assert [reminders(r) for r in reqs[:3]] == [[], [], []] and len(reminders(reqs[3])) == 1
        assert reminders(reqs[4]) == reminders(reqs[3])                       # the same place in the later request
        i, _ = reminders(reqs[3])[0]
        kinds = [b["type"] for b in reqs[3]["messages"][i]["content"]]
        assert i == len(reqs[3]["messages"]) - 1 and kinds == ["tool_result", "text"]
        assert not any("asmh reminder" in t for t in env.model.tool_results())
    finally:
        env.close()
