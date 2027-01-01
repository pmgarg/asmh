"""SEC-12: what a server does with a client's length header, which address a checked connection uses, and which file names
declare dependencies."""
from __future__ import annotations

import json
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from asmh.adapters.pi import channel, model_channel
from asmh.api.http import serve_in_thread
from asmh.sched.integration.controller import is_dependency_manifest
from asmh.security import connect as C, gateway
from asmh.security.dep_controller import merge_dependency_problems
from asmh.security.dep_sources import GuardedFetcher, RegistrySource
from asmh.security.connect import connect_checked
from asmh.security.egress import EgressPolicy
from asmh.security.gateway import GatewayConfig, ModelGateway, PinnedHTTPS


def _ask(sock, head: str) -> bytes:
    """The whole answer, the client keeping its side open (a server that waits for more never answers)."""
    with sock as s:
        s.settimeout(5)
        s.sendall(f"POST /v1/x HTTP/1.1\r\nHost: x\r\n{head}\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


BAD = ["Content-Length: -1\r\n", "Content-Length: ten\r\n", "Content-Length: 1_0\r\n",
       "Content-Length: 2\r\nContent-Length: 3\r\n"]


@pytest.mark.parametrize("head", [*BAD, "Transfer-Encoding: chunked\r\n"])
def test_the_api_answers_a_bad_length_and_closes(head):
    app = SimpleNamespace(handle=lambda *a, **k: pytest.fail("the request reached the API"))
    srv, _ = serve_in_thread(app)
    try:
        out = _ask(socket.create_connection(srv.server_address), head)
    finally:
        srv.shutdown()
    assert out.startswith(b"HTTP/1.1 400") and b"Length" in out


@pytest.mark.parametrize("head", BAD)
def test_the_agent_facing_servers_answer_a_bad_length(tmp_path, head):
    def refuse(*a):
        raise AssertionError("the request reached the handler")
    srv, _ = channel.serve_json(tmp_path / "a.sock", refuse)
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(tmp_path / "a.sock"))
    try:
        assert b" 400 " in _ask(s, head).split(b"\r\n")[0]
    finally:
        srv.shutdown()
    srv = model_channel.serve_model_channel(tmp_path / "m.sock", refuse)
    srv = srv[0] if isinstance(srv, tuple) else srv
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(tmp_path / "m.sock"))
    try:
        assert b" 400 " in _ask(s, head).split(b"\r\n")[0]
    finally:
        srv.shutdown()


@pytest.mark.parametrize("size", [b"-5", b"ffffffffffff"])
def test_a_chunk_size_is_checked_before_it_is_read(size):
    import io
    with pytest.raises(ValueError):
        model_channel._read_chunked(io.BytesIO(size + b"\r\nabc"))


FLOOD = [("a.sock", b"POST /v1/runs/x/result HTTP/1.1\r\nHost: x\r\nContent-Length: 8000001\r\n\r\n", b"413"),
         ("a.sock", b"POST /v1/runs/x/result HTTP/1.1\r\nHost: x\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n", b"413"),
         ("m.sock", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 8000001\r\n\r\n", b"413"),
         ("m.sock", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n7a1201\r\n", b"413"),
         ("m.sock", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1" * 1024, b"400"),
         ("m.sock", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx" + b"y" * 1024, b"400"),
         ("m.sock", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + b"a: b\r\n" * 100, b"400")]


@pytest.mark.parametrize("name, sent, status", FLOOD)
def test_a_program_in_the_sandbox_cannot_fill_the_control_planes_memory(tmp_path, name, sent, status):
    """FR-13-1: the answer comes at the limit, while the client could go on to send, and the connection is closed."""
    def refuse(*a):
        raise AssertionError("the request reached the handler")
    srv = channel.serve_json(tmp_path / name, refuse) if name == "a.sock" else model_channel.serve_model_channel(tmp_path / name, refuse)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(str(tmp_path / name))
    try:
        s.sendall(sent)
        got = b""
        while more := s.recv(65536):
            got += more
    finally:
        s.close()
        (srv[0] if isinstance(srv, tuple) else srv).shutdown()
    assert got.split(b" ")[1] == status, got[:200]


@pytest.mark.parametrize("head, name", [("Content-Length: 8000000\r\n\r\n", "a.sock"), ("Content-Length: 8000000\r\n\r\n", "m.sock"),
                                        ("Transfer-Encoding: chunked\r\n\r\n7a1200\r\n", "m.sock")])
def test_many_requests_that_never_end_are_a_few_at_a_time_and_only_for_a_while(tmp_path, monkeypatch, head, name):
    """V-F3-2: 200 connections, each one byte below the limit, held 1.5 GB of the control plane's memory for as long as they liked."""
    monkeypatch.setattr(channel, "BODY_S", 2.0)
    asked = []

    def answer(path, headers, body):
        asked.append(path)
        return (200, {}) if name == "a.sock" else (200, "application/json", b"{}")
    srv = channel.serve_json(tmp_path / name, answer) if name == "a.sock" else model_channel.serve_model_channel(tmp_path / name, answer)
    srv = srv[0] if isinstance(srv, tuple) else srv
    serving = [0]
    before = srv.finish_request

    def counted(*a):
        serving[0] += 1
        most.append(serving[0])
        try:
            before(*a)
        finally:
            serving[0] -= 1
    most: list[int] = []
    srv.finish_request = counted
    got: list[bytes] = []

    def client(text: str) -> None:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(30)
        s.connect(str(tmp_path / name))
        s.sendall(f"POST /v1/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{text}".encode())
        got.append(s.recv(65536).split(b"\r\n")[0])
        s.close()
    threads = [threading.Thread(target=client, args=(head + "{",)) for _ in range(40)]
    threads.append(threading.Thread(target=client, args=("Content-Length: 2\r\n\r\n{}",)))       # an honest one behind them
    try:
        for t in threads:
            t.start()
            time.sleep(0.01)
        for t in threads:
            t.join(30)
    finally:
        srv.shutdown()
        srv.server_close()
    assert max(most) == channel.MAX_CONNECTIONS == 32
    assert [x for x in got if b" 400 " not in x and b" 200 " not in x] == []
    assert sum(b" 400 " in x for x in got) == 40 and sum(b" 200 " in x for x in got) == 1 and asked == ["/v1/x"]


def test_a_server_whose_connections_are_all_taken_can_still_be_stopped(tmp_path, monkeypatch):
    monkeypatch.setattr(channel, "MAX_CONNECTIONS", 1)
    srv, t = channel.serve_json(tmp_path / "a.sock", lambda *a: (200, {}))
    held = [socket.socket(socket.AF_UNIX) for _ in range(3)]
    for s in held:
        s.connect(str(tmp_path / "a.sock"))
    time.sleep(0.3)
    threading.Thread(target=srv.shutdown, daemon=True).start()
    t.join(5)
    assert not t.is_alive()
    for s in held:
        s.close()


@pytest.mark.parametrize("name", ["a.sock", "m.sock"])
def test_a_body_that_was_cut_off_reaches_no_handler(tmp_path, name):
    def refuse(*a):
        raise AssertionError("the request reached the handler")
    srv = channel.serve_json(tmp_path / name, refuse) if name == "a.sock" else model_channel.serve_model_channel(tmp_path / name, refuse)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(str(tmp_path / name))
    s.sendall(b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n{}")
    s.shutdown(socket.SHUT_WR)
    got = b""
    while chunk := s.recv(65536):                                             # the head and the body come in one piece or in two
        got += chunk
    s.close()
    (srv[0] if isinstance(srv, tuple) else srv).shutdown()
    assert b" 400 " in got.split(b"\r\n")[0] and b"2 of 9 bytes" in got


def test_a_chunked_body_is_read_to_its_end():
    import io
    rest = io.BytesIO(b"5;x=1\r\nhello\r\n1\r\n!\r\n0\r\nTrailer: a\r\n\r\nNEXT")
    assert model_channel._read_chunked(rest) == b"hello!" and rest.read() == b"NEXT"


def test_every_checked_address_is_tried():
    tried = []

    def connect(a, p):
        tried.append(a)
        if a != "9.9.9.9":
            raise OSError("no route")
        return "connection"
    assert connect_checked(["9.9.9.9", "8.8.8.8"], 443, 5, connect) == ("connection", "9.9.9.9") and len(tried) == 2
    with pytest.raises(OSError, match="no route"):
        connect_checked(["2606:4700::1"], 443, 5, connect)
    tried.clear()
    assert connect_checked(["2606:4700::1", "9.9.9.9"], 443, 5, connect) == ("connection", "9.9.9.9")
    assert tried == ["9.9.9.9"]                                     # P2C-04: no IPv6 timeout is paid when IPv4 answers

    def only_v6(a, p):
        tried.append(a)
        if ":" not in a:
            raise OSError("no IPv4 route")
        return "connection"
    assert connect_checked(["8.8.8.8", "2606:4700::1", "2606:4700::2"], 443, 5, only_v6)[1] == "2606:4700::1"
    with pytest.raises(OSError):
        connect_checked([], 443, 5, connect)


def test_the_dependency_fetcher_reaches_a_host_whose_first_address_is_unreachable():
    a, b = socket.socketpair()

    def server():
        b.recv(65536)
        b.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    threading.Thread(target=server, daemon=True).start()

    def connect(addr, port):
        if addr == "8.8.4.4":
            raise OSError("unreachable")
        return a
    f = GuardedFetcher(RegistrySource("pypi", "pypi.org", "https://pypi.org", ("files.pythonhosted.org:443",), "pep740"),
                       resolve=lambda h, p: ["8.8.4.4", "8.8.8.8"], connect=connect, tls=lambda s, h: s)
    assert f.get("https://pypi.org/simple/x/", api=True)[:2] == (200, b"ok") and f.trail[-1]["address"] == "8.8.8.8"
    b.close()


@pytest.mark.parametrize("head", BAD)
def test_the_model_gateway_answers_a_bad_length(monkeypatch, head):
    gw = ModelGateway(GatewayConfig("api.anthropic.com", {}, 1.0, lambda: "k"), transport=lambda *a: pytest.fail("called"))
    monkeypatch.setattr(gw, "handle", lambda *a, **k: pytest.fail("the request reached the gateway"))
    srv = gw.serve("127.0.0.1", 0)
    try:
        assert b" 400 " in _ask(socket.create_connection(srv.server_address), head).split(b"\r\n")[0]
    finally:
        srv.shutdown()


def test_the_provider_transport_reaches_a_provider_whose_first_address_is_unreachable(monkeypatch):
    a, b = socket.socketpair()

    def server():
        b.recv(65536)
        b.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: x\r\nContent-Length: 2\r\n\r\nok")
    threading.Thread(target=server, daemon=True).start()
    tried = []

    def connect(address, timeout=None):
        tried.append(address[0])
        if address[0] == "8.8.4.4":
            raise OSError("unreachable")
        return a
    monkeypatch.setattr(C, "socket", SimpleNamespace(create_connection=connect))       # where every way out connects (P2C-04)
    monkeypatch.setattr(gateway, "_CALL_TICKET", SimpleNamespace(get=lambda: "ticket"))
    t = PinnedHTTPS("api.anthropic.com", 443, EgressPolicy(["api.anthropic.com:443"]),
                    resolve=lambda h, p: ["8.8.4.4", "8.8.8.8"],
                    context=SimpleNamespace(wrap_socket=lambda s, server_hostname: s))
    assert t("/v1/messages", {}, b"{}") == (200, "x", b"ok") and tried == ["8.8.4.4", "8.8.8.8"]
    b.close()


@pytest.mark.parametrize("path", ["Requirements.txt", "dev-requirements.txt", "requirements-dev.txt", "requirements/dev.txt",
                                  "a/REQUIREMENTS/base.in", "Package.json", "svc/cargo.toml", "PyProject.toml",
                                  "Asmh.deps.json", "App.CSPROJ", "PIPFILE"])
def test_a_dependency_manifest_is_known_in_any_case_and_form(tmp_path, path):
    assert is_dependency_manifest(path)
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("left-pad==1\n")
    assert any(path in p for p in merge_dependency_problems(tmp_path, None, subject={}))


@pytest.mark.parametrize("path", ["docs/requirements.md", "src/requirements_parser.py", "txt/requirementstxt", "goal.model",
                                  "docs/myrequirements.txt"])
def test_ordinary_files_are_no_manifest(tmp_path, path):
    assert not is_dependency_manifest(path)
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text(json.dumps({}))
    assert merge_dependency_problems(tmp_path, None, subject={}) == []


@pytest.mark.parametrize("path", ["docs/non-functional-requirements.txt", "layout-constraints.txt", "docs/requirements/overview.txt"])
def test_prose_with_a_name_like_pips_is_no_manifest_and_what_pip_reads_is(tmp_path, path):
    """V-SB-10: an ordinary document refused the merge."""
    f = tmp_path / path
    f.parent.mkdir(parents=True, exist_ok=True)
    for prose in ("The page loads in 200 ms.\nRequests >= 100 per second are served.\n", "Layout: two columns, at most 80 characters\n",
                  "requests==2.0\nand a sentence, at which pip stops\n", "", "# only a comment\n"):
        f.write_text(prose)
        assert merge_dependency_problems(tmp_path, None, subject={}) == [], prose
    for pip in ("requests\n", "requests >= 2, <3 ; python_version > '3'\n# why\n", "-r base.txt\n", "left-pad==1 \\\n  --hash=sha256:aa\n",
                "x @ https://e.org/x.whl\n", "./vendor/thing\n", "\ufeffflask[async]>=3\n", "requests (>=2)\n"):
        f.write_text(pip)
        assert merge_dependency_problems(tmp_path, None, subject={}), pip
    for raw in ("numpy >= 1.0\n".encode("utf-16"), b"./my pkgs/foo\n", b"/srv/my pkgs/foo\n"):                   # V-RB-05
        f.write_bytes(raw)
        assert merge_dependency_problems(tmp_path, None, subject={}), raw
    assert is_dependency_manifest(path) and is_dependency_manifest(path, lambda p: None)            # not readable: refused
    assert is_dependency_manifest("requirements.txt", lambda p: b"any words at all")
