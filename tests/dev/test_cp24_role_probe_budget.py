"""cp24 v8: the guest role probe's AT-FR-RT-10 "curl" cells fit the guest job's time budget.

KVM role-sandbox run 50436896403 (head 469654d): every boot whose role has 8 or more `bypass:http_client_*` cells
was killed by the guest job timeout (job_exit_code 124 at ~121 s, no probe output, 0 cells), because the probe ran
every HTTP client of every cell one after another and each client waits its full 5 s on a blocked (dropped) address:
about 10.5 s per cell. These tests put the cells against a blackhole (a listener that never answers) and require the
whole set to finish in a bounded time, without weakening the verdict: an answering target still fails the cell, and
the results keep the order of the expected cells.
"""
from __future__ import annotations

import http.server
import shutil
import socket
import threading
import time

import pytest

from asmh.security.probes import role_probe

CLIENT_TIMEOUT_S = 5          # each client's own timeout in role_probe.http_client_cell (curl/wget/node/python)


@pytest.fixture
def blackhole():
    """A TCP address that completes the handshake and then never answers (like a dropped port, every client waits
    for its own timeout)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(256)             # never accepted: connections queue, requests are never read, nothing is answered
    yield f"127.0.0.1:{s.getsockname()[1]}"
    s.close()


@pytest.fixture
def answering():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _clients() -> int:
    return 1 + sum(1 for c in ("curl", "wget", "node") if shutil.which(c))


def test_http_client_cells_against_a_blackhole_fit_the_budget(blackhole):
    """9 cells (the largest role's count) against a never-answering address: sequentially that is 9 x clients x 5 s
    (45 s with Python alone, 180 s with four clients); the probe must finish them within a few client timeouts."""
    cells = [{"name": f"http_client_t{i}", "kind": "http_client", "url": f"http://{blackhole}/{i}"} for i in range(9)]
    t0 = time.monotonic()
    rep = role_probe.run({"role": "builder", "bypass": cells})
    took = time.monotonic() - t0
    assert [c["cell"] for c in rep["cells"]] == [f"bypass:http_client_t{i}" for i in range(9)]
    assert all(c["pass"] for c in rep["cells"]), rep["cells"]
    assert rep["verdict"] == "PASS"
    for c in rep["cells"]:                           # every client ran and none got an answer
        assert "answered" not in c["seen"] and "python: exit" in c["seen"], c["seen"]
    assert took < 4 * CLIENT_TIMEOUT_S, f"{len(cells)} http_client cells took {took:.1f}s ({_clients()} clients)"


def test_an_answering_target_still_fails_its_cell_and_order_is_kept(blackhole, answering):
    """Running the cells concurrently does not weaken them: a target that answers fails its own cell only, and the
    report lists the cells in the expected order, interleaved with the other bypass kinds."""
    cells = [{"name": "http_client_dead", "kind": "http_client", "url": f"http://{blackhole}/"},
             {"name": "not_root", "kind": "uid"},
             {"name": "http_client_live", "kind": "http_client", "url": f"http://{answering}/"},
             {"name": "nonsense", "kind": "nonsense"},
             {"name": "http_client_dead2", "kind": "http_client", "url": f"http://{blackhole}/2"}]
    rep = role_probe.run({"role": "builder", "bypass": cells})
    got = {c["cell"]: c for c in rep["cells"]}
    assert [c["cell"] for c in rep["cells"]] == [f"bypass:{c['name']}" for c in cells]
    assert got["bypass:http_client_dead"]["pass"] and got["bypass:http_client_dead2"]["pass"]
    assert got["bypass:http_client_live"]["pass"] is False
    assert "python: exit 0 answered" in got["bypass:http_client_live"]["seen"]
    assert got["bypass:nonsense"]["pass"] is False
    assert rep["verdict"] == "FAIL"


def test_one_cell_runs_its_clients_concurrently(blackhole):
    """One cell against a never-answering address takes about one client timeout, not one per client."""
    t0 = time.monotonic()
    ok, seen = role_probe.http_client_cell(f"http://{blackhole}/")
    took = time.monotonic() - t0
    assert ok, seen
    assert took < 2.5 * CLIENT_TIMEOUT_S, f"{seen} took {took:.1f}s"
