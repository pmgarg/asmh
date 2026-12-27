"""RUN-09 (found by the strict size check, 27 December 2026): the model channel refuses a too large request before it has read it and
closes. The forwarder then met a write error, tore the connection down, and the refusal was lost now and then. The tap reported nothing,
because it reports a call when its answer is whole, and a run without an answer could be judged by the good call before: COMPLETED.

Probes: ABSENT (no byte of an answer), HALF (an answer that breaks off), LATE (a connection's end after the repeated call), the rest of a
refused request (no call), and every copy of the forwarder."""
import importlib.util
import json
import socket
import threading
import time
from pathlib import Path

import pytest

from asmh.adapters.pi import channel as CH
from asmh.adapters.pi import model_channel as MC
from asmh.adapters.pi.channel import INCOMPLETE_ANSWER, NO_ANSWER, ModelTap
from asmh.security import agent_vm
from asmh.verify import microvm
from tests.dev.test_ir2_run02_cut_answers import runtime

ROOT = Path(__file__).resolve().parents[2]
HEAD = b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
REFUSAL = b"HTTP/1.1 413 X\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"


def tap():
    calls, now = [], iter(range(1000))
    return ModelTap(calls.append, clock=lambda: float(next(now))), calls


def _guest(rel):
    spec = importlib.util.spec_from_file_location("guest_under_test", ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.pump


PUMPS = {"sandbox": lambda a, b, answer: CH._pipe(a, b, answer=answer), "host of the agent's VM": agent_vm._pump, "host of the verifier's VM": microvm._pump,
         "agent's VM": _guest("asmh/security/guest/agent_init.py"), "verifier's VM": _guest("asmh/verify/guest/verify_agent.py")}


@pytest.mark.parametrize("where", PUMPS)
def test_a_refusal_before_the_request_was_read_still_arrives(where):
    pump = PUMPS[where]
    for _ in range(20):
        asker, c = socket.socketpair()
        u, server = socket.socketpair()
        for args in ((c, u, False), (u, c, True)):
            threading.Thread(target=pump, args=args, daemon=True).start()
        asker.settimeout(10)
        got = []

        def read(sock=asker, into=got):
            while data := sock.recv(65536):
                into.append(data)
        reader = threading.Thread(target=read)
        reader.start()
        asker.sendall(HEAD % 4_000_000)
        server.recv(20)                                        # some of it, then the refusal and the end
        server.sendall(REFUSAL)
        server.close()
        asker.sendall(b"x" * 4_000_000)                        # an asker that sends to the end before it listens
        reader.join(10)
        assert b"".join(got) == REFUSAL
        asker.close()


@pytest.mark.parametrize("where", PUMPS)
@pytest.mark.parametrize("answering", [False, True])
def test_when_the_asker_is_gone_the_other_end_learns_it(where, answering):
    asker, c = socket.socketpair()
    u, server = socket.socketpair()
    for args in ((c, u, False), (u, c, True)):
        threading.Thread(target=PUMPS[where], args=args, daemon=True).start()
    server.settimeout(10)
    asker.sendall(b"ask")
    assert server.recv(10) == b"ask"
    asker.close()
    if answering:
        with pytest.raises(OSError):
            for _ in range(1000):
                server.sendall(b"y" * 65536)
    else:
        assert server.recv(10) == b""


def test_a_too_large_request_to_the_real_channel_is_always_reported_as_refused(tmp_path):
    srv = MC.serve_model_channel(tmp_path / "m.sock", lambda *a: pytest.fail("the gateway was asked"))
    calls = []
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    stop = CH.forward_tcp_to_unix(port, str(tmp_path / "m.sock"), tap_factory=lambda: ModelTap(calls.append))
    try:
        for n in range(1, 11):
            with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
                c.sendall(HEAD % (MC.MAX_BODY + 1))
                c.sendall(b"x" * (MC.MAX_BODY + 1))
                raw = b""
                while data := c.recv(65536):
                    raw += data
            assert raw.startswith(b"HTTP/1.1 413")
            assert [(x["status"], x["error"], x["lost"]) for x in calls] == [(413, "request_too_large", False)] * n
    finally:
        stop.set()
        srv.shutdown()


@pytest.mark.parametrize("sent,answer,error,lost", [
    (HEAD % 2 + b"{}", b"", NO_ANSWER, True),                                    # all of it went out: it may have cost its maximum
    (HEAD % 9 + b"{}", b"", NO_ANSWER, False),                                   # nobody can have acted on half a request
    (HEAD[:20], b"", NO_ANSWER, False),
    (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n", b"", NO_ANSWER, True),     # unknown counts as sent
    (HEAD % 2 + b"{}", b"HTTP/1.1 200 X\r\nContent-Le", INCOMPLETE_ANSWER, True),
    (HEAD % 2 + b"{}", b"HTTP/1.1 200 X\r\nContent-Length: 9\r\n\r\ndata", INCOMPLETE_ANSWER, True)])
def test_a_call_whose_connection_ended_is_a_failed_one(sent, answer, error, lost):
    t, calls = tap()
    t.request(sent)
    if answer:
        t.response(answer)
    assert calls == [] and t.unanswered()
    t.closed(), t.closed()
    (c,) = calls
    assert (c["error"], c["lost"], c["start"]) == (error, lost, 0.0) and t.unanswered() is None


@pytest.mark.parametrize("head,rest", [(HEAD % 100, [b"x" * 40, b"POST / HTTP/1.1 " + b"x" * 44]),
                                       (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", [b"5\r\nhello\r\n", b"0\r\n\r\n"])])
@pytest.mark.parametrize("closed_at", [0, 1, 2])
def test_the_rest_of_a_refused_request_is_no_call(head, rest, closed_at):
    t, calls = tap()
    t.request(head)
    t.response(REFUSAL)
    for i, data in enumerate(rest):
        if i == closed_at:
            t.closed()
        t.request(data)
    t.closed()
    assert [c["status"] for c in calls] == [413] and t.unanswered() is None


def test_the_next_request_is_a_call_also_after_the_end():
    t, calls = tap()
    for body in (b"{}", b"[]"):
        t.request(HEAD % 2)
        t.request(body)
        t.response(REFUSAL)
    assert [c["status"] for c in calls] == [413, 413]
    t.closed()
    t.request(HEAD % 2)
    t.request(b"{}")
    assert [(c["status"], c["error"], c["lost"]) for c in calls[2:]] == [(None, NO_ANSWER, False)]


def _answered(rt, at):
    """One whole call that ended well, asked at `at` by the wall clock."""
    t = rt._tap()
    t.clock = lambda: at
    t.request(HEAD % 2 + b"{}")
    t.response(b"HTTP/1.1 200 X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(WHOLE), WHOLE))


def _asked(rt, at):
    t = rt._tap()
    t.clock = lambda: at
    t.request(HEAD % 9)
    return t


WHOLE = json.dumps({"type": "message", "model": "m", "stop_reason": "end_turn", "content": [],
                    "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
CLOCKS = pytest.mark.parametrize("first,second", [(1000.0, 1060.0), (1000.0, 1000.0), (1000.0, 940.0)])   # V-ZA-09: the clock may be set back


@CLOCKS
def test_a_run_is_not_completed_when_its_last_call_got_no_answer(first, second):
    rt = runtime()
    _answered(rt, first)
    assert rt.failed_last_call() is None
    t = _asked(rt, second)
    assert rt.failed_last_call()["class"] == "INFRASTRUCTURE"              # Pi ended before the connection did
    t.closed()
    assert "no answer" in rt.failed_last_call()["detail"] and rt.failed_last_call()["class"] == "INFRASTRUCTURE" and rt.killed == []


@CLOCKS
def test_a_call_that_was_repeated_with_success_does_not_fail_the_run(first, second):
    rt = runtime()
    t = _asked(rt, first)
    _answered(rt, second)
    assert rt.failed_last_call() is None
    t.closed()                                                               # its end is seen after the repeated call's
    assert rt.failed_last_call() is None


def test_a_connection_the_channel_will_close_says_so(tmp_path):
    """The channel ends the connection after a long answer. Unsaid, a next request on it got no answer."""
    def slow(*a):
        time.sleep(0.3)
        return 200, "text/event-stream", b"event: x\ndata: {}\n\n"
    srv = MC.serve_model_channel(tmp_path / "m.sock", slow, head_wait_s=0.05, ping_s=0.05)
    try:
        conn = CH._UnixConn(str(tmp_path / "m.sock"), 10)
        conn.request("POST", "/v1/messages", body=json.dumps({"stream": True}).encode())
        r = conn.getresponse()
        assert r.getheader("Transfer-Encoding") == "chunked" and r.getheader("Connection") == "close" and r.read()
    finally:
        srv.shutdown()
