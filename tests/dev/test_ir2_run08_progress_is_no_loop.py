"""Internal review of phases 0 to 2, two findings about the conversation Pi has with the model.

RUN-08 (CR-0075, owner decision 16): edit, test, edit, test ... was suspended as a loop on the fourth test run. Identical calls count
together only while the work is in the same state; blank space, comments, caches, logs and a state the run was in before are no
progress. A change of docstrings, prose numbers or notes alone is progress three times (DEC28). And LLD C12.3's reminder now stands at the start of the next
model turn, not in tool output, and stays there in every later request.
RUN-04: the pinned route's reasoning effort is sent, and thinking is asked for with a summary (Pi drops a thinking block with
empty text when it sends the conversation again)."""
import json
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.adapters.api import EngineRunSink
from asmh.adapters.sdk import LaunchRefused
from asmh.adapters.pi import runtime as R
from asmh.adapters.pi.adapter import PiAdapter
from asmh.context.api import LoopDetector, RunLoopMonitor, WorkState, fingerprint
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


class Work:
    """The runtime's side: the files of a real folder decide."""

    def __init__(self, root):
        self.root, self.d, self.state = root, LoopDetector(), WorkState(root)
        self.write("app.py", "def total(a, b):\n    return a\n")

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def test(self):
        return self.d.observe_tool_call(*TEST, self.state.digest()).action


LOOP = ["CONTINUE", "CONTINUE", "WARN", "SUSPEND"]


def test_every_new_state_of_the_work_is_progress(tmp_path):
    w = Work(tmp_path)
    for n in range(10):
        w.write("app.py", f"def total(a, b):\n    return a + b + {n}\n")
        assert w.test() == "CONTINUE"
        w.write(f"tests/test_{n}.py", "assert 1\n")
        assert w.test() == "CONTINUE"


@pytest.mark.parametrize("rel,text", [
    ("app.py", "def total(a, b):\n    return a  # attempt {n}\n"), ("app.py", "# try {n}\ndef total(a, b):\n\n    return a{pad}\n"),
    ("app.py", "def total(a,{pad} b):\n    return a\n"), ("src/app.ts", "let a = 1; // try {n}\n/* {n} */"),
    ("test.log", "{n}"), ("tmp/x.py", "x = {n}"), (".pytest_cache/v", "{n}"), ("__pycache__/app.pyc", "{n}")])
def test_a_trivial_change_between_identical_calls_does_not_hide_the_loop(tmp_path, rel, text):
    w, got = Work(tmp_path), []
    for n in range(5):
        w.write(rel, text.format(n=n, pad=" " * n))
        got.append(w.test())
    assert got[1:] == LOOP or got[:4] == LOOP, got                       # the first writing of a new file is a new state


def test_the_same_change_by_a_shell_command_or_an_edit_is_seen_the_same(tmp_path):
    """Whatever made it: what the files say decides, so a command that says it writes and writes nothing hides no loop."""
    w = Work(tmp_path)
    got = []
    for n in range(4):
        w.d.observe_tool_call("shell", {"command": f"echo {n} > /dev/shm/x{n}"}, w.state.digest())
        got.append(w.test())
    assert got == LOOP


def test_going_back_and_forth_between_states_is_a_loop(tmp_path):
    w, got = Work(tmp_path), []
    for n in range(8):
        w.write("app.py", f"def total(a, b):\n    return {'ab'[n % 2]}\n")
        w.d.observe_tool_call("edit", {"path": "app.py", "edits": [[2, 2, f"    return {n}"]]}, w.state.digest())      # each call worded anew
        got.append(w.test())
    assert got == ["CONTINUE"] * 4 + ["WARN"] * 2 + ["SUSPEND"] * 2


def test_an_indentation_a_value_or_a_mode_is_a_change(tmp_path):
    w = Work(tmp_path)
    seen = [w.state.digest()]
    for text in ("def total(a, b):\n  return a\n", "def total(a, b):\n  return 'a # 1'\n", "def total(a, b):\n  return 'a # 2'\n"):
        w.write("app.py", text)
        seen.append(w.state.digest())
    (tmp_path / "app.py").chmod(0o755)
    seen.append(w.state.digest())
    (tmp_path / "gone").symlink_to("app.py")
    seen.append(w.state.digest())
    assert len(set(seen)) == len(seen)
    (tmp_path / "gone").unlink()
    assert w.state.digest() == seen[-2]


@pytest.mark.parametrize("trivial", [
    lambda n: ("edit_file", {"path": "a.py", "old": "x = 1", "new": "x = 1" + " " * (n + 1)}),
    lambda n: ("edit_file", {"path": "a.py", "old": "x = 1", "new": f"x = 1  # attempt {n}"}),
    lambda n: ("write_file", {"path": "a.py", "content": f"x = 1\n# attempt {n}\n"}),
    lambda n: ("write_file", {"path": "run.log", "content": f"line {n}"}),
    lambda n: ("write_file", {"path": f"tmp/x{n}.py", "content": "x"})])
def test_the_control_plane_is_not_misled_by_a_trivial_change_either(trivial):
    m = RunLoopMonitor(SimpleNamespace())
    ask = lambda tool, params: m.verdict(run_id="run_1", tool=tool, params=params).action               # noqa: E731
    got = [ask(*c) for n in range(5) for c in (trivial(n), TEST)][1::2]
    assert got[-1] == "SUSPEND", got


def test_the_control_plane_knows_the_changes_of_the_whole_run():
    """Going back and forth with many other calls between: the changes have left the window of twenty calls, not the memory."""
    m = RunLoopMonitor(SimpleNamespace())
    ask = lambda tool, params: m.verdict(run_id="run_1", tool=tool, params=params).action               # noqa: E731
    for k in range(2):
        for n in (0, 1):
            assert ask(*edit(n, "edit_file")) == "CONTINUE"
            for i in range(20):
                assert ask("search", {"pattern": f"{k}{n}{i}"}) == "CONTINUE"
    assert [ask(*c) for c in (TEST, edit(0, "edit_file"), TEST, edit(1, "edit_file"), TEST, TEST)][::2][-1] == "WARN"
    assert ask(*TEST) == "SUSPEND"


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


# ------------------------------------------------------------------------------------- V-UA-01: values without a known ending, comments of every kind, cycles
def both_sides(tmp_path, step, rounds, reads=0, anew=False):
    """(after which round the runtime suspends, the control plane): `step(n)` is the file written before the test call of round n."""
    w, m, first = Work(tmp_path), RunLoopMonitor(SimpleNamespace()), {}
    for n in range(rounds):
        rel, text = step(n)
        change = {"path": rel, "old": f"line {n}", "new": f"line {n}\n{text}"} if anew else {"path": rel, "content": text}
        w.d.observe_tool_call("edit" if anew else "write", change, w.state.digest())
        m.verdict(run_id="r", tool="edit_file" if anew else "write_file", params=change)
        w.write(rel, text)
        for i in range(reads):
            w.d.observe_tool_call("view", {"path": f"{n} {i}"}, w.state.digest())
            m.verdict(run_id="r", tool="read_file", params={"path": f"{n} {i}"})
        if w.test() == "SUSPEND":
            first.setdefault("runtime", n)
        if m.verdict(run_id="r", tool=TEST[0], params=TEST[1]).action == "SUSPEND":
            first.setdefault("plane", n)
    return first.get("runtime"), first.get("plane")


@pytest.mark.parametrize("rel,text", [
    ("requirements.txt", "flask==2.{n}\n"), ("Dockerfile", "FROM python:3.{n}\n"), ("Dockerfile.dev", "FROM a\nEXPOSE 80{n}\n"), ("Makefile", "N={n}\nall:\n"),
    ("Procfile", "web: serve -b :80{n} app\n"), (".env", "LIMIT={n}\n"), ("tests/expected.txt", "total {n}\n"), ("src/logs/x.py", "x = {n}\n"),
    ("a.css", "a {{ color: #00{n} }}\n"), ("a.yml", "color: '#{n}'\n"), ("a.sh", "echo ${{x#{n}}}\n"), ("a.jsx", "<a>http://a.b/{n}</a>\n"),
    ("a.py", 'x = """{n}"""\n'), ("a.py", "print('total : {n}')\n")])
def test_a_new_value_is_progress_in_every_file_of_the_work(tmp_path, rel, text):
    assert both_sides(tmp_path, lambda n: (rel, text.format(n=n)), 10) == (None, None)


@pytest.mark.parametrize("rel,text", [
    ("a.html", "<p>a</p><!-- try {n} -->\n"), ("a.vue", "<!-- {n} --><p/>\n"), ("a.sql", "select 1; -- try {n}\n"), ("a.py", "x = 1  # don't, try {n}\n"),
    ("a.py", "x = 1;# try {n}\n"), ("a.js", "let a = 1;// try {n}\n"),
    ("Dockerfile", "# try {n}\nFROM a\n"), ("Makefile", "# try {n}\nall:\n"), ("a.py", "x{pad}={pad}1\n"),
    ("junit.xml", "<t time='{n}'/>\n"), ("dist/app.js", "{n}")])
def test_no_kind_of_comment_note_or_report_hides_a_loop(tmp_path, rel, text):
    got = both_sides(tmp_path, lambda n: (rel, text.format(n=n, pad=" " * n)), 8)
    assert got == (3, 3), got


# ------------------------------------------------------------------------------------- DEC28: prose, numbers and docstrings
PROSE = [("README.md", "The limit is {n} orders.\n"), ("docs/api.rst", "Version {n}\n"), ("README", "port 80{n}\n"), ("NOTES.md", "tried {w}\n"),
         ("a.py", 'def f():\n    """Answers within {n} seconds."""\n    return 1\n'), ("a.py", '"""Usage: tool --max {n}"""\nx = 1\n')]


@pytest.mark.parametrize("rel,text", PROSE)
def test_a_change_of_prose_numbers_or_docstrings_is_progress_and_a_counter_there_still_ends(tmp_path, rel, text):
    """Three new versions are progress like any other change; a run that changes nothing else is stopped at the fourth test after them."""
    got = both_sides(tmp_path, lambda n: (rel, text.format(n=n, w="abcdefghijklmn"[n])), 14)
    assert got == ((6, 5) if rel == "NOTES.md" else (7, 6)), got                # a new note is no new state of the work, a new file is


@pytest.mark.parametrize("rel,text", PROSE)
def test_such_a_change_between_four_tests_suspends_nothing(tmp_path, rel, text):
    assert both_sides(tmp_path, lambda n: (rel, text.format(n=n, w="abcd"[n])), 4) == (None, None)


@pytest.mark.parametrize("rel,text", PROSE)
def test_after_another_change_new_versions_of_prose_are_progress_again(tmp_path, rel, text):
    """Ten rounds of a new value and, tested too, the page or docstring that says it."""
    w, m = Work(tmp_path), RunLoopMonitor(SimpleNamespace())
    for n in range(10):
        for path, said in (("b.py", f"LIMIT = {n}\n"), (rel, text.format(n=n, w="abcdefghij"[n]))):
            m.verdict(run_id="r", tool="write_file", params={"path": path, "content": said})
            w.write(path, said)
            assert w.test() == m.verdict(run_id="r", tool=TEST[0], params=TEST[1]).action == "CONTINUE", (n, path)


@pytest.mark.parametrize("rel,text", [
    ("cli.py", '"""Usage: tool --max {n}"""\nprint(__doc__)\n'), ("a.py", 'def f():\n    """\n    >>> f()\n    {n}\n    """\n    return 1\n'),
    ("docs/use.md", ">>> f()\n{n}\n")])
def test_a_docstring_or_page_that_the_file_itself_runs_is_a_value(tmp_path, rel, text):
    assert both_sides(tmp_path, lambda n: (rel, text.format(n=n)), 10) == (None, None)


def test_going_back_and_forth_between_two_versions_of_a_page_is_a_loop(tmp_path):
    assert both_sides(tmp_path, lambda n: ("README.md", f"limit {n % 2}\n"), 10)[0] == 6


@pytest.mark.parametrize("states,reads", [(2, 0), (2, 2), (3, 0), (3, 2), (4, 1), (5, 3), (7, 8)])
@pytest.mark.parametrize("anew", [False, True])
def test_a_cycle_longer_than_the_window_is_a_loop(tmp_path, states, reads, anew):
    """The fourth test in a state that was left and come back to, whatever lies between. An edit worded anew is seen by the runtime only."""
    runtime, plane = both_sides(tmp_path, lambda n: ("app.py", f"x = {n % states}\n"), 4 * states, reads, anew)
    assert runtime == 3 * states and (plane is None if anew else plane is not None and plane <= runtime), (runtime, plane)


def test_reading_again_far_apart_in_one_state_is_no_loop():
    """A planner changes nothing and reads a file now and then: calls of one stay are counted in the window, as before."""
    for state in ("s", None):
        d = LoopDetector()
        for k in range(8):
            assert d.observe_tool_call("view", {"path": "a.py"}, state).action == "CONTINUE"
            for i in range(20):
                assert d.observe_tool_call("search", {"term": f"{k} {i}"}, state).action == "CONTINUE"


def test_no_text_an_agent_writes_makes_the_reading_slow():
    """The control plane reads it inside a permission decision (250 ms)."""
    import time

    from asmh.context.loop import meaning
    for piece in ("/*", "<!--", '\\"', "\"'", "`\\", '\n"""x""".f()', '"""', "\n'''", ")", "def ", "class :", "\n", "a  ", "- ", "#"):
        text = piece * (60_000 // len(piece))
        for rel in ("a.py", "a.js", "a.html", "a.sql", "a.sh", "a.css", "a.md"):
            t0 = time.process_time()
            meaning(rel, text)
            assert time.process_time() - t0 < 0.5, (piece, rel)


# ------------------------------------------------------------------------------------- DEC28, second answer: what is shown to be material is never discarded
def with_results(tmp_path, step, result, rounds, *, command="python -m pytest -q", accepted=(), hear=True):
    """(after which round the runtime suspends, the control plane), when every test call also gives a result: `result(n)` = (output, exit code).
    The runtime tells the control plane of a new result, unless not `hear`; in the rounds `accepted` a contract change was accepted."""
    w, m, call = Work(tmp_path), RunLoopMonitor(SimpleNamespace()), ("shell", {"command": command})
    asked = ("shell.run", {"argv": ["bash", "-c", command]})
    first = {}
    for n in range(rounds):
        rel, text = step(n)
        change = {"path": rel, "content": text}
        w.d.observe_tool_call("write", change, w.state.digest())
        m.verdict(run_id="r", tool="write_file", params=change)
        w.write(rel, text)
        if n in accepted:
            w.d.observe_tool_call("view", {"path": str(n)}, w.state.digest())
            w.d.established()
            m.accepted("r", "interface_contract.update")
        if w.d.observe_tool_call(*call, w.state.digest()).action == "SUSPEND":
            first.setdefault("runtime", n)
        if m.verdict(run_id="r", tool=asked[0], params=asked[1]).action == "SUSPEND":
            first.setdefault("plane", n)
        if shown := w.d.observe_result(command, *result(n)):
            if hear:
                m.telemetry("r", [{"name": "asmh.tool", "attributes": {"asmh.tool.name": "loop_progress", "loop_progress.call": fingerprint(*asked),
                                                                       "loop_progress.result": shown}}])
    return first.get("runtime"), first.get("plane")


def doc(n):
    return "a.py", f'def f():\n    """Answers within {n} seconds."""\n    return 1\n'


PROGRESS = {
    "fewer tests fail": lambda n: (f"F..\n{20 - n} failed, {n} passed in 0.{n}s\n", 1),
    "another test fails": lambda n: (f"FAILED t.py::test_{'abcdefghijklmnopqrst'[n]}\n1 failed in 0.1s\n", 1),
    "the program answers otherwise": lambda n: (f"the limit is {'abcdefghijklmnopqrst'[n]}\n", 0),
}


@pytest.mark.parametrize("how", PROGRESS)
def test_a_change_of_prose_that_a_result_shows_to_be_material_is_never_discarded(tmp_path, how):
    """The reviewer's words: "Independently established material changes ... shall not be discarded solely because this limit has been reached."
    Twelve new versions of one docstring, and the same command answers differently after each."""
    assert with_results(tmp_path, doc, PROGRESS[how], 12) == (None, None)


def test_an_accepted_change_of_an_approved_contract_is_never_discarded(tmp_path):
    same = lambda n: ("1 failed in 0.1s\n", 1)                                                                    # noqa: E731
    assert with_results(tmp_path, doc, same, 14) == (7, 6)
    assert with_results(tmp_path / "b", doc, same, 14, accepted=range(2, 14, 3)) == (None, None)


NO_PROOF = {
    "the same result": ("python -m pytest -q", lambda n: ("1 failed in 0.1s\n", 1)),
    "only times, addresses and names of temporary files": (
        "python -m pytest -q", lambda n: (f"1 failed in 0.{n}s\n<object at 0x7f{n}a{n}b2c>\n/tmp/tmpab{n}xy/out\n2026-12-28 07:{n:02}\n", 1)),
    "a traceback that shows the docstring": (
        "python -m pytest -q", lambda n: (f'    def f():\n>       """Answers within {n} seconds."""\nE   assert 0\n1 failed in 0.1s\n', 1)),
    "a command that only shows files": ("cat a.py && git diff | head", lambda n: (f"+ word {'abcdefghijklmnopqrst'[n]}\n", 0)),
    "two results by turns": ("python -m pytest -q", lambda n: ("ok\n", 0) if n % 2 else ("no\n", 1)),
}


@pytest.mark.parametrize("how", NO_PROOF)
def test_what_proves_nothing_does_not_lift_the_limit(tmp_path, how):
    command, result = NO_PROOF[how]
    runtime, plane = with_results(tmp_path, doc, result, 14, command=command)
    assert runtime in (7, 8) and plane in (6, 7, 8), (runtime, plane)


def test_a_reworded_docstring_in_a_traceback_is_the_runs_own_word(tmp_path):
    words = "abcdefghijklmnopqrst"
    got = with_results(tmp_path, lambda n: ("a.py", f'def f():\n    """Try {words[n]}."""\n    return 1\n'),
                       lambda n: (f'E   assert 0\n    """Try {words[n]}."""\n1 failed in 0.1s\n', 1), 14)
    assert got == (7, 6)


def test_a_change_that_nobody_classified_is_counted_anew_after_one_that_was(tmp_path):
    """One new result in round 5; then nothing shows anything and the bound ends the run three versions later."""
    got = with_results(tmp_path, doc, lambda n: (f"{1 + (n < 5)} failed in 0.1s\n", 1), 16)
    assert got == (12, 11), got


def test_the_control_plane_believes_a_result_only_for_a_call_it_saw_and_once():
    d = LoopDetector()
    for n in range(4):
        d.observe_tool_call("write_file", {"path": "README.md", "content": f"limit {n}\n"})
        d.observe_tool_call(*TEST)
    call = fingerprint(*TEST)
    assert not d.hear_result(fingerprint("shell.run", {"argv": ["other"]}), "sha256:a") and not d.hear_result(call, 7)
    assert d.hear_result(call, "sha256:a")
    d.observe_tool_call("write_file", {"path": "README.md", "content": "limit 9\n"})
    d.observe_tool_call(*TEST)
    assert not d.hear_result(call, "sha256:a")


def test_an_identical_call_without_any_change_stays_a_loop_whatever_it_prints(tmp_path):
    w = Work(tmp_path)
    got = []
    for n in range(4):
        got.append(w.test())
        w.d.observe_result("python poll.py", f"answer {'abcd'[n]}\n", 0)
    assert got == LOOP


def through_the_runtime(tmp_path, monkeypatch, check, rounds, accept=()):
    """After which round the run is stopped: the real runtime and the real sink of the control plane, the transport and policy replaced."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(R, "OUTPUTS", tmp_path / "out")
    rt = R.Runtime({"run_id": "r", "task_id": "t", "project_id": "p", "lease_id": "l", "fencing_token": 1, "workspace": str(ws), "token": "x",
                    "control_sock": str(tmp_path / "s"), "workspace_mode": "rw", "proposal_kinds": ["interface_contract.update"], "tools": [*R.T.TOOLS, *R.PT.TOOL_NAMES]})
    monitor, run = RunLoopMonitor(SimpleNamespace()), SimpleNamespace(run_id="r", task_id="t", project_id="p")
    monitor.record = lambda *a, **k: None
    acks, engine = [], SimpleNamespace(put_record=lambda *a, **k: None, store=SimpleNamespace(read=lambda: nullcontext(
        SimpleNamespace(projections=SimpleNamespace(get=lambda *a: None)))))
    sink = EngineRunSink(engine, loops=monitor, admission=lambda r: None, pipeline=SimpleNamespace(
        accept=lambda run, p: {"proposal_id": p["proposal_id"], "status": "ACCEPTED",
                                "committed": {"entity": "InterfaceContract", "id": p["proposal_id"], "version": 1}}))
    monkeypatch.setattr(sink, "_submission_findings", lambda run, p: [])
    decide = {"CONTINUE": "ALLOW", "WARN": "ALLOW", "SUSPEND": "DENY"}
    rt.shim.request_permission = lambda tool, params: {"decision": decide[monitor.verdict(run_id="r", tool=tool, params=params).action]}
    rt.shim.allowed = lambda d: d["decision"] == "ALLOW"
    rt.shim.emit = lambda batch: sink.telemetry(None, run, {"spans": batch})
    rt.shim.propose = lambda kind, target, body, **k: acks.append(sink.prepare("proposals", run, {
        "kind": kind, "body": body, "proposal_id": k["proposal_id"], "idempotency_key": k["idempotency_key"]})) or acks[-1]
    monkeypatch.setattr(R.PT, "check_call", lambda *a: [])
    (ws / "check.py").write_text(check)
    for n in range(rounds):
        assert not rt.tool("write", {"path": "a.py", "content": doc(n)[1]})["isError"]
        if n in accept:
            assert "ACCEPTED" in rt.tool(R.PT.TOOL_NAMES[0], {"kind": "interface_contract.update", "body": {"n": n}, "target": {"id": str(n)}})["text"]
        text = rt.tool("shell", {"command": f"{sys.executable} check.py"})["text"]
        if "LOOP_DETECTED" in text or "DENY" in text:
            return n
        assert "exit code" in text, text
    return None


SAME = "print('1 failed')\n"
OTHER = "import re\nn = int(re.search(r'within (\\d+)', open('a.py').read())[1])\nprint(12 - n, 'failed')\nraise SystemExit(1)\n"


def test_the_runtime_and_the_control_plane_never_stop_a_run_whose_results_show_progress(tmp_path, monkeypatch):
    assert through_the_runtime(tmp_path, monkeypatch, OTHER, 12) is None


def test_the_runtime_and_the_control_plane_still_stop_a_run_whose_results_stay_the_same(tmp_path, monkeypatch):
    assert through_the_runtime(tmp_path, monkeypatch, SAME, 12) == 6


def test_a_contract_change_the_control_plane_accepted_keeps_the_run_going(tmp_path, monkeypatch):
    assert through_the_runtime(tmp_path, monkeypatch, SAME, 12, accept=range(2, 12, 3)) is None
