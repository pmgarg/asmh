"""SEC-12: what a server does with a client's length header, which address a checked connection uses, and which file names
declare dependencies."""
from __future__ import annotations

import json
import socket
import threading
from types import SimpleNamespace

import pytest

from asmh.adapters.pi import channel, model_channel
from asmh.api.http import serve_in_thread
from asmh.sched.integration.controller import is_dependency_manifest
from asmh.security.dep_controller import merge_dependency_problems
from asmh.security.dep_sources import GuardedFetcher, RegistrySource
from asmh.security.egress import connect_any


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
        assert b" 413 " in _ask(s, head).split(b"\r\n")[0]
    finally:
        srv.shutdown()


@pytest.mark.parametrize("size", [b"-5", b"ffffffffffff"])
def test_a_chunk_size_is_checked_before_it_is_read(size):
    import io
    with pytest.raises(ValueError):
        model_channel._read_chunked(io.BytesIO(size + b"\r\nabc"))


def test_every_checked_address_is_tried():
    tried = []

    def connect(a, p):
        tried.append(a)
        if ":" in a:
            raise OSError("no IPv6 route")
        return "connection"
    assert connect_any(["2606:4700::1", "8.8.8.8"], 443, connect) == ("8.8.8.8", "connection")
    assert tried == ["8.8.8.8"]                                     # P2C-04: no IPv6 timeout is paid when IPv4 answers

    def only_v6(a, p):
        tried.append(a)
        if ":" not in a:
            raise OSError("no IPv4 route")
        return "connection"
    assert connect_any(["8.8.8.8", "2606:4700::1", "2606:4700::2"], 443, only_v6)[0] == "2606:4700::1"
    with pytest.raises(OSError, match="no IPv6"):
        connect_any(["2606:4700::1"], 443, connect)
    with pytest.raises(OSError):
        connect_any([], 443, connect)


def test_the_dependency_fetcher_reaches_a_host_whose_first_address_is_unreachable():
    a, b = socket.socketpair()

    def server():
        b.recv(65536)
        b.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    threading.Thread(target=server, daemon=True).start()

    def connect(addr, port):
        if ":" in addr:
            raise OSError("no IPv6 route")
        return a
    f = GuardedFetcher(RegistrySource("pypi", "pypi.org", "https://pypi.org", ("files.pythonhosted.org:443",), "pep740"),
                       resolve=lambda h, p: ["2606:4700::1", "8.8.8.8"], connect=connect, tls=lambda s, h: s)
    assert f.get("https://pypi.org/simple/x/", api=True)[:2] == (200, b"ok") and f.trail[-1]["address"] == "8.8.8.8"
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
