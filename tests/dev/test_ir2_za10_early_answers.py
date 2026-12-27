"""V-ZA-10: a provider (or one of the services) that answers before it has read the whole request and closes at once has answered. A rate
limit costs nothing then; it is not a lost answer that is booked at its maximum. Real TCP and TLS on this computer; nothing is spent."""
import http.client
import json
import socket
import ssl
import subprocess
import threading
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import http_post
from asmh.security import gateway as G

ERROR = json.dumps({"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}).encode()
HEAD = b"HTTP/1.1 429 X\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(ERROR)


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d / "k.pem", "-out", d / "c.pem", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(d / "c.pem", d / "k.pem")
    return server, ssl.create_default_context(cafile=d / "c.pem")


def closing_server(answer, wrap=lambda c: c):
    """Reads the first bytes of a request, sends `answer` and closes with the rest unread. Its port."""
    s = socket.create_server(("127.0.0.1", 0))

    def run():
        c = s.accept()[0]
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)      # as every web server; else the close can drop the answer unsent
        c = wrap(c)
        c.recv(1000)
        c.sendall(answer)
        c.close()
        s.close()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


@pytest.mark.parametrize("size", [300_000, 1_900_000])
@pytest.mark.parametrize("answer,status,charged", [
    (HEAD + ERROR, 429, False),
    (HEAD + ERROR[:-4], 502, True),               # half an answer is a lost one: nobody knows what it cost
    (b"", 502, True)])
def test_a_refusal_before_the_request_was_read_costs_nothing(tls, answer, status, charged, size):
    port = closing_server(answer, lambda c: tls[0].wrap_socket(c, server_side=True))
    booked = []
    transport = G.PinnedHTTPS("localhost", port, NS(decide_resolved=lambda *a: NS(allowed=True, reason="")), context=tls[1], timeout=20,
                              resolve=lambda h, p: ["127.0.0.1"])
    g = G.ModelGateway(G.GatewayConfig(upstream_host="localhost", secret=lambda: "x", prices={"claude-x": G.Price(1.0, 5.0)}, budget_usd=100.0),
                       transport=transport)
    account = NS(reserve=lambda usd: "ticket", settle=lambda t, usd, *, basis=None: booked.append(usd))
    body = json.dumps({"model": "claude-x", "max_tokens": 100, "messages": [{"role": "user", "content": "y" * size}]}).encode()
    assert g.handle("/v1/messages", {"content-type": "application/json"}, body, authority=account)[0] == status
    assert len(booked) == 1 and (booked[0] > 0) == charged


@pytest.mark.parametrize("answer", [HEAD + ERROR, HEAD, b""])
def test_the_error_of_the_write_stands_when_no_whole_answer_is_behind_it(answer):
    conn = http.client.HTTPConnection("127.0.0.1", closing_server(answer), timeout=20)
    try:
        if answer == HEAD + ERROR:
            r, body = http_post(conn, "/x", b"y" * 5_000_000)
            assert (r.status, body) == (429, ERROR)
        else:
            with pytest.raises(OSError):
                http_post(conn, "/x", b"y" * 5_000_000)
    finally:
        conn.close()


def test_a_server_that_is_not_there_is_not_asked_for_an_answer():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    with pytest.raises(ConnectionRefusedError):
        http_post(http.client.HTTPConnection("127.0.0.1", port, timeout=5), "/x", b"{}")
