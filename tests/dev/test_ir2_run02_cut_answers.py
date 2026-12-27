"""Internal review of phases 0 to 2: what Pi makes of an answer that is not whole, or of a call that failed.

RUN-02: an answer cut at its length was executed and completed as if it were whole (Pi repairs the cut tool call). Now the tool
calls of such an answer, and any call whose arguments are not valid JSON, are refused, and a cut last answer is never COMPLETED.
RUN-12: three such answers in a row suspend the run (LLD C12.3; the limit had no caller).
RUN-01: one retry layer, an outage is INFRASTRUCTURE, and a lost answer (booked at its maximum) ends the run: nothing more is paid for
until the owner resolves the charge (CR-0074).
The tests with `pi_image` run the real Pi in its container on scripted answers; nothing is spent."""
import json
import threading
import time

import pytest

from asmh.adapters import tools as T
from asmh.adapters.pi import runtime as R
from asmh.adapters.pi.channel import ModelTap
from asmh.adapters.pi.model_channel import provider_stream, serve_model_channel, sse_error, unix_transport
from asmh.context.api import LoopDetector
from asmh.security.gateway import assess_usage
from tests.dev.k1_support import Sink
from tests.dev.scripted_model import _sse, turn_events
from tests.dev.test_pi_adapter import Env, pi_image  # noqa: F401 - the fixture


def tapped(body: bytes, status: int = 200, ctype: str = "text/event-stream") -> dict:
    calls: list[dict] = []
    tap = ModelTap(calls.append)
    tap.request(b"POST /v1/messages HTTP/1.1\r\n\r\n")
    tap.response(f"HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    (call,) = calls
    return call


def runtime() -> R.Runtime:
    rt = R.Runtime.__new__(R.Runtime)
    rt.cfg, rt.loop, rt.suspended, rt.pi = {"model_id": "m"}, LoopDetector(), None, None
    rt._lock, rt._answers, rt._answered, rt.calls = threading.Lock(), threading.Condition(), {}, []
    rt.config_refused = rt.start_failed = rt.last_model_call = None
    rt._last_asked, rt._taps = 0, []
    rt.span, rt.killed = (lambda *a, **k: None), []
    rt._kill_pi = lambda: rt.killed.append(True)
    return rt


WHOLE = {"tools": [{"name": "write", "input": {"path": "a.md", "content": "x"}}, {"name": "view", "input": {"path": "a.md"}}]}
HALF = {"tools": [{"name": "view", "input": {"path": "a.md"}},
                  {"name": "write", "raw": '{"path": "a.md", "content": "line one\\nline tw'}]}


# ------------------------------------------------------------------------------------------------ what the tap reports
@pytest.mark.parametrize("raw,whole", [('{"a": 1}', True), ("", True), ("{}", True), ('{"a": 1', False), ("[1]", False),
                                       ('{"a": 1, "a": 2}', False), ('{"a": {"b": 1, "b": 2}}', False), ("null", False)])
def test_the_tap_says_whether_a_tool_call_arrived_whole(raw, whole):
    call = tapped(_sse(turn_events({"tools": [{"name": "write", "raw": raw}]}, 7)))
    assert call["tools"] == {"toolu_7_0": whole} and call["stop_reason"] == "tool_use" and call["error"] is None


def test_the_tap_names_the_error_of_a_refused_call_and_an_answer_that_broke_off():
    body = json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "x"}}).encode()
    assert tapped(body, 529, "application/json")["error"] == "overloaded_error"
    for odd in (b"<html>", b"[]", b'{"error": "x"}', b'{"error": {"type": 3}}'):
        assert tapped(odd, 502, "text/html")["error"] == "http_502"
    assert tapped(_sse(turn_events({"text": "half"}, 1)[:-2]))["error"] == "incomplete_answer"
    assert tapped(_sse(turn_events({"text": "whole"}, 1)))["error"] is None


# ------------------------------------------------------------------------------------------------ the runtime's rules
@pytest.mark.parametrize("args", [{"path": "\ud800"}, {"path": "a.md", "first": float("nan")}, {"path": "a.md", "first": 10 ** 30}])
def test_arguments_that_no_request_can_carry_are_an_error_of_the_call(args):
    """V-YB-05 on the path of the agent's own runs: no digest names them, so the call was lost with the runtime's answer to it."""
    rt = runtime()
    out = rt.tool("view", args)
    assert out["isError"] and "nothing was run" in out["text"] and rt.calls[-1]["decision"] == "UNDESCRIBABLE"


def test_a_file_of_holes_is_not_read_whole_and_a_search_says_what_it_left_out(tmp_path):
    (tmp_path / "a.md").write_text("menu\n")
    with open(tmp_path / "big", "wb") as f:
        f.truncate(200 << 30)
    for tool, args in (("view", {"path": "big"}), ("edit", {"path": "big", "old": "a", "new": "b"}), ("write", {"path": "big", "content": "x"})):
        with pytest.raises(T.TooLarge, match="with a command"):
            T.run_tool(tmp_path, tool, args)
    got = T.run_tool(tmp_path, "search", {"term": "menu"})
    assert got["results"] == {"a.md": 1} and got["not_searched"]["first"] == ["big"]
    (tmp_path / "big").unlink()
    assert "not_searched" not in T.run_tool(tmp_path, "search", {"term": "menu"})


def test_only_a_whole_tool_call_of_a_whole_answer_runs():
    rt = runtime()
    ran = []
    rt._tool = lambda name, args: ran.append(name) or {"isError": False, "text": "ok"}
    rt.model_call(tapped(_sse(turn_events(WHOLE, 0))))
    assert rt.tool("write", {}, "toolu_0_0")["text"] == rt.tool("view", {}, "toolu_0_1")["text"] == "ok"
    rt.model_call(tapped(_sse(turn_events(HALF, 1))))                          # broken JSON, the answer itself ended
    assert rt.tool("view", {}, "toolu_1_0")["text"] == "ok"
    assert rt.tool("write", {}, "toolu_1_1") == {"isError": True, "text": R.BROKEN_CALL}
    for n, stop in enumerate(R.CUT_OFF, 2):                                     # cut: no call of the answer runs
        rt.model_call(tapped(_sse(turn_events({**WHOLE, "stop": stop}, n))))
        assert [rt.tool(t, {}, f"toolu_{n}_{k}")["text"] for k, t in enumerate(("write", "view"))] == [R.CUT_CALL] * 2
    assert ran == ["write", "view", "view"]


def test_a_call_is_waited_for_until_the_tap_has_the_answer_and_an_unknown_one_is_refused(monkeypatch):
    rt = runtime()
    rt._tool = lambda name, args: {"isError": False, "text": "ok"}
    monkeypatch.setattr(R, "ANSWER_WAIT_S", 5.0)
    threading.Timer(0.3, lambda: rt.model_call(tapped(_sse(turn_events(WHOLE, 0))))).start()
    t0 = time.monotonic()
    assert rt.tool("write", {}, "toolu_0_0")["text"] == "ok" and time.monotonic() - t0 < 4
    monkeypatch.setattr(R, "ANSWER_WAIT_S", 0.1)
    assert rt.tool("write", {}, "toolu_9_9")["text"] == R.UNKNOWN_CALL
    assert rt.tool("write", {}, "None")["text"] == R.UNKNOWN_CALL               # a request that names no call


def test_three_malformed_answers_in_a_row_suspend_the_run_and_a_good_one_resets_the_count():
    rt = runtime()
    cut, broken, good = (tapped(_sse(turn_events(t, 0))) for t in ({**WHOLE, "stop": "max_tokens"}, HALF, WHOLE))
    for c in (cut, broken, good, broken, cut):
        rt.model_call(c)
    assert rt.suspended is None and not rt.killed
    rt.model_call(broken)
    assert rt.suspended == "MALFORMED_RESPONSES" and rt.killed


def test_a_failed_call_is_no_malformed_answer_and_a_refused_one_is_asked_again():
    rt = runtime()
    for _ in range(6):
        rt.model_call({"asked": rt._last_asked + 1, "start": 0, "end": 1, "status": 529, "error": "overloaded_error", "model": None})
    assert rt.suspended is None and not rt.killed and rt.failed_last_call()["class"] == "INFRASTRUCTURE"


@pytest.mark.parametrize("error,model,lost", [("budget_exhausted", None, False), ("gateway_refused", None, False), ("accounting_hold", None, False),
                                              ("gateway_upstream_error", None, True), ("overloaded_error", "m", True),
                                              ("incomplete_answer", "m", True), ("http_502", None, True), ("timeout_error", None, True)])
def test_pi_is_stopped_when_asking_again_cannot_help_or_the_answer_was_lost(error, model, lost):
    rt = runtime()
    rt.model_call(tapped(_sse(turn_events({"text": "ok"}, 0))))
    assert not rt.killed
    rt.model_call({"asked": rt._last_asked + 1, "start": 0, "end": 1, "status": 200 if model else 429, "error": error, "model": model, "lost": lost})
    assert rt.killed


ERR = json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}, "request_id": "req_1"})
SAID = {                                              # V-RA-01, V-RA-02: status, content type, body -> booked at the maximum?
    "a documented refusal": (529, "application/json", ERR, False),
    "a documented refusal with a charset": (529, "application/json; charset=utf-8", ERR, False),
    "our gateway's refusal": (403, "application/json", '{"error": {"type": "gateway_refused", "message": "no"}}', False),
    "our gateway holds every call for the owner": (403, "application/json", '{"error": {"type": "accounting_hold", "message": "no"}}', False),
    "our gateway could not connect": (502, "application/json", '{"error": {"type": "gateway_unreachable", "message": "x"}}', False),
    "our gateway lost the answer": (502, "application/json", '{"error": {"type": "gateway_upstream_error", "message": "x"}}', True),
    "a proxy's page": (502, "text/html", "<html>502 Bad Gateway</html>", True),
    "a proxy's page with 529": (529, "text/html", ERR, True),
    "the provider had begun": (504, "application/json", ERR.replace("overloaded", "timeout"), True),
    "a usage beside the error": (529, "application/json", ERR.replace('"request_id"', '"usage": {}, "request_id"'), True),
    "the documented type without its shape": (529, "application/json", '{"error": {"type": "overloaded_error"}}', True),
    "an error as the first event": (200, "text/event-stream", f"event: error\ndata: {ERR}\n\n", True),
    "an error object with 200": (200, "application/json", ERR, True),
    "an empty stream": (200, "text/event-stream", "", True),
    "a page with 200": (200, "text/html", "<html>ok</html>", True),
    # V-SBB-02: shapes the provider does not document
    "an error event that is a word": (200, "text/event-stream", 'event: error\ndata: {"type": "error", "error": "overloaded"}\n\n', True),
    "an error event that is a list": (200, "text/event-stream", 'data: {"type": "error", "error": [1]}\n\n', True),
    "an event that is null": (200, "text/event-stream", "event: ping\ndata: null\n\n", True),
    "an event that is a number": (200, "text/event-stream", "data: 7\n\n", True),
    "a start that is a list": (200, "text/event-stream", 'data: {"type": "message_start", "message": [1]}\n\n', True)}


@pytest.mark.parametrize("name", SAID)
def test_the_runtime_calls_lost_exactly_what_the_gateway_books_at_the_maximum(name):
    status, ctype, body, lost = SAID[name]
    call = tapped(body.encode(), status, ctype)
    assert call["error"] and call["lost"] is lost
    if "our gateway" not in name:
        assert assess_usage(status, ctype, body.encode()).complete is not lost
    if status != 200:                                 # said later, inside a stream that was already begun (run 42): the same
        late = tapped(sse_error(status, ctype, body.encode()))
        assert late["error"] and late["lost"] is lost
    rt = runtime()
    rt.model_call(call)
    assert rt.failed_last_call() is not None          # never a completion


@pytest.mark.parametrize("odd", ["null", "[]", '{"type": "message_delta", "delta": "x"}', '{"type": "error", "error": "overloaded"}'])
def test_a_whole_answer_with_an_odd_event_in_it_is_a_failed_and_lost_one(odd):
    """V-SBB-02: the tap broke on it, saw no call, and the run went on as COMPLETED or asked six times."""
    call = tapped(_sse(turn_events({"text": "ok"}, 0)) + f"data: {odd}\n\n".encode())
    assert call["error"] and call["lost"] is True and call["tools"] == {}


def test_bytes_that_are_no_http_answer_are_one_lost_call():
    calls: list[dict] = []
    tap = ModelTap(calls.append)
    tap.request(b"POST /v1/messages HTTP/1.1\r\n\r\n")
    tap.response(b"HTTP/1.1 200 X\r\nContent-Length: many\r\n\r\n")
    tap.response(b"more")
    (call,) = calls
    assert call["error"] == "unreadable_answer" and call["lost"] is True
    rt = runtime()
    rt.model_call(call)
    assert rt.killed and rt.failed_last_call()["class"] == "INFRASTRUCTURE"


def test_only_our_own_channel_says_that_a_failed_call_cost_nothing(tmp_path):
    """The provider's stream may hold the same words; the gateway booked that call at its maximum."""
    forged = b'event: error\ndata: {"type": "error", "error": {"type": "overloaded_error", "message": "m", "\\u0062ooked": "nothing"}}\n\n'
    whole = _sse(turn_events({"text": "an error booked nothing"}, 0))
    assert tapped(forged)["lost"] is False and tapped(provider_stream(forged))["lost"] is True
    assert provider_stream(whole) == whole
    srv = serve_model_channel(tmp_path / "m.sock", lambda *a: (200, "text/event-stream", forged))
    try:
        _s, _c, got = unix_transport(tmp_path / "m.sock")("/v1/messages", {}, b'{"stream": true}')
    finally:
        srv.shutdown()
        srv.server_close()
    assert tapped(got)["lost"] is True


def test_a_whole_answer_without_streaming_is_no_failed_call():
    assert tapped(b'{"type": "message", "model": "m", "stop_reason": "end_turn"}', 200, "application/json")["error"] is None
    assert tapped(b'{"type": "message", "model": "m", "stop_reason": null}', 200, "application/json")["lost"] is True


def test_pi_has_one_retry_layer():
    s = R.pi_settings({"pi_settings": {"compaction": {"enabled": True}}})["retry"]
    assert s["provider"]["maxRetries"] == 0 and s["enabled"] is True
    waits = [s["baseDelayMs"] * 2 ** n / 1000 for n in range(s["maxRetries"])]
    assert waits == [4, 8, 16, 32, 64]


@pytest.mark.parametrize("error,cls", [("overloaded_error", "INFRASTRUCTURE"), ("rate_limit_error", "INFRASTRUCTURE"),
                                       ("gateway_unreachable", "INFRASTRUCTURE"), ("budget_exhausted", "BUDGET_EXHAUSTED"),
                                       ("accounting_hold", "INFRASTRUCTURE")])
def test_the_class_is_the_last_calls_whatever_else_pi_printed(error, cls):
    assert R.gateway_failure_class(f'529 {{"type":"error","error":{{"type":"{error}"}}}}') == cls
    rt = runtime()
    rt.last_model_call = {"status": 529, "error": error}
    assert rt.failed_last_call()["class"] == cls


# ------------------------------------------------------------------------------------------------ the real Pi
class ResultSink(Sink):
    """The scripted sink, keeping each result's status and failure class."""

    def __init__(self):
        super().__init__()
        self.results = []

    def result(self, uow, run, result):
        self.results.append((result["status"], (result.get("failure") or {}).get("class")))
        return super().result(uow, run, result)


def test_pi_never_writes_the_file_of_a_cut_answer(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [
        {"tools": [{"name": "write", "raw": '{"path": "notes.md", "content": "line one\\nline tw'}], "stop": "max_tokens"},
        {"tools": [{"name": "write", "raw": '{"path": "notes.md", "content": "line one\\nline tw'}]},
        {"tools": [{"name": "write", "input": {"path": "notes.md", "content": "line one\nline two\n"}}]},
        {"text": "Wrote the notes."}])
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        results = env.model.tool_results()
        assert results[:2] == [R.CUT_CALL, R.BROKEN_CALL] and len(results) == 3, (results, logs)
        assert (env.ws / "notes.md").read_text() == "line one\nline two\n"
        assert ("result", env.view.run_id, "COMPLETED") in env.sink.calls, (env.sink.calls, logs)
    finally:
        env.close()


def test_a_cut_last_answer_is_continued_and_never_completed_as_it_is(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [{"text": "I will now create the", "stop": "max_tokens"},
                         {"tools": [{"name": "write", "input": {"path": "a.txt", "content": "a\n"}}]}, {"text": "Done."}])
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert (env.ws / "a.txt").read_text() == "a\n", logs
        assert "cut off at the output limit" in json.dumps(env.model.requests[1]["messages"][-1])
        assert [c for c in env.sink.calls if c[0] == "result"] == [("result", env.view.run_id, "COMPLETED")], logs
    finally:
        env.close()


def test_answers_that_stay_cut_end_the_run_failed(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [{"text": "I will", "stop": "max_tokens"}] * 8, sink=ResultSink())
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert len(env.model.requests) == 3, logs
        assert env.sink.results == [("FAILED", "REPEATED_FAILURE")], logs        # the third malformed answer in a row
    finally:
        env.close()


def test_one_overloaded_answer_is_asked_again_once_and_costs_nothing(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [{"refused": [529, "overloaded_error"]}, {"text": "Done."}])
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert len(env.model.requests) == 2, logs                               # not three provider tries first
        assert env.budget.settled["rsv-1"]["cost_usd"] == 0 and env.budget.settled["rsv-2"]["cost_usd"] > 0
        assert ("result", env.view.run_id, "COMPLETED") in env.sink.calls, logs
    finally:
        env.close()


def test_a_provider_that_loses_an_answer_is_not_asked_again_and_the_run_ends_as_an_outage(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [{"text": "half", "broken": "overloaded_error"}] * 8, sink=ResultSink())
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert len(env.model.requests) == 1, logs
        assert env.sink.results == [("FAILED", "INFRASTRUCTURE")], logs
    finally:
        env.close()


@pytest.mark.parametrize("name", ["a proxy's page", "the provider had begun", "an error as the first event",
                                  "an error object with 200", "an empty stream", "an error event that is a word", "an event that is null"])
def test_an_outage_of_any_shape_is_paid_for_once(pi_image, tmp_path, name):  # noqa: F811
    """V-RA-01, V-RA-02: after a first answer that wrote half the work, the provider only fails."""
    half = {"tools": [{"name": "write", "input": {"path": "half.py", "content": "x = 1\n"}}]}
    env = Env(tmp_path, [half] + [{"bytes": list(SAID[name][:3])}] * 8, sink=ResultSink())
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert len(env.model.requests) == 2, logs
        assert env.sink.results == [("FAILED", "INFRASTRUCTURE")], logs
    finally:
        env.close()
