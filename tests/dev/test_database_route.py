"""CR-0130 (PROPOSED: these tests count for no acceptance before the owner approves it). "Vulnerability database retrieval shall use the approved registry-proxy
route. Any additional network route requires an explicit, narrowly scoped trust-zone amendment." (FR-RL-02, NFR-SE-01; trust-zones.yaml build_service)

Real: the proxy, the pinned scanner, systemd's own reading of the units is not. The registries are stand-ins that note who reaches them; the real download by this way
was made by hand on 28 December 2026 (review sheet of CR-0130)."""
from __future__ import annotations

import base64
import json
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable
from asmh.release import database_route as R
from asmh.release import scanners
from asmh.security.roles import role_matrix

WORD = "w" * 40


@pytest.fixture
def route():
    """The proxy on a free port, every name leading to a listener that notes what arrives."""
    log, came, far = [], [], socket.create_server(("127.0.0.1", 0))

    def listen():
        while True:
            try:
                s, _ = far.accept()
            except OSError:
                return
            came.append(s.recv(4096))
            s.close()
    threading.Thread(target=listen, daemon=True).start()
    srv = R.DatabaseRoute(WORD, log=log.append, resolve=lambda _h, _p: ["93.184.216.34"], connect=lambda _a, _p: socket.create_connection(far.getsockname())).serve("127.0.0.1", 0)
    yield srv.server_address, log, came
    srv.shutdown(), srv.server_close(), far.close()


def ask(at, host, word=WORD, scheme="Basic", name=None):
    """(status of the answer, whether a TLS greeting for `name` went through)."""
    said = base64.b64encode(f"asmh:{word}".encode()).decode() if scheme == "Basic" else word
    with socket.create_connection(at, timeout=10) as s:
        s.sendall(f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: {scheme} {said}\r\n\r\n".encode())
        got = s.recv(4096)
        if b" 200 " in got.split(b"\r\n")[0]:
            try:
                ssl.create_default_context().wrap_socket(s, server_hostname=name or host.rpartition(":")[0])
            except OSError:
                pass                                             # the stand-in speaks no TLS
    return int(got.split()[1])


def test_the_way_leads_to_the_registries_of_the_database_and_nowhere_else(route):
    at, log, came = route
    assert role_matrix()[R.ROLE]["network"] == "registry_proxy_only"           # the class that the frozen zone table gives the build service
    assert {f"{d.partition('/')[0]}:443" for d in scanners.DATABASE} < set(R.HOSTS) and len(R.HOSTS) == 3
    for host in R.HOSTS:
        assert ask(at, host) == 200
    assert len(came) == 3 and {e["decision"] for e in log} == {"ALLOW"}
    for host in ("pypi.org:443", "github.com:443", "api.anthropic.com:443", "mirror.gcr.io:80", "mirror.gcr.io.example.org:443", "169.254.169.254:80", "127.0.0.1:22"):
        assert ask(at, host) == 403, host
    assert ask(at, "ghcr.io:443", name="pypi.org") == 200 and log[-1]["decision"] == "DENY"          # another name inside the tunnel
    assert len(came) == 3


@pytest.mark.parametrize("how", [{"word": "x" * 40}, {"word": ""}, {"scheme": "Bearer"}, {"word": WORD[:-1]}])
def test_nobody_else_is_let_in(route, how):
    at, log, came = route
    assert ask(at, R.HOSTS[0], **how) == 407 and not came and WORD not in str(log)


def test_without_the_word_there_is_no_way(tmp_path):
    for env in ({}, {"CREDENTIALS_DIRECTORY": str(tmp_path)}):
        with pytest.raises(Unavailable):
            R.given_word(env)
    with pytest.raises(Unavailable):
        R.DatabaseRoute("short", log=print)


def downloaded(argv, date, content=b"new"):
    db = Path(argv[argv.index("--cache-dir") + 1]) / "db"
    if not (db / "trivy.db").exists():                               # as Trivy: a database that is there and not a day old stays
        db.mkdir(parents=True)
        (db / "trivy.db").write_bytes(content)
        (db / "metadata.json").write_text(json.dumps({"UpdatedAt": date}))


@pytest.mark.parametrize("held, offered, kept", [("2026-12-30T19:15:57.2Z", "2026-12-31T07:08:14.1Z", "2026-12-31T07:08:14Z"),
                                                 ("2026-12-31T07:08:14.1Z", "2026-12-30T19:15:57.2Z", "2026-12-31T07:08:14Z"),
                                                 (None, "2026-12-31T07:08:14.1Z", "2026-12-31T07:08:14Z")])
def test_the_newest_database_takes_the_place_of_one_that_is_not_yet_a_day_old(tmp_path, monkeypatch, held, offered, kept):
    """CR-0130, SUP-2: every six hours the newest database, not the same one until a report on it is refused as older than 24 hours."""
    if held:
        downloaded(["--cache-dir", str(tmp_path)], held, b"held")
    monkeypatch.setattr(scanners, "scanner", lambda name: (name, "1"))
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: downloaded(argv, offered))
    scanners.fetch(tmp_path, ("database",))
    assert scanners.database(tmp_path).updated_at == kept
    assert (tmp_path / "db" / "trivy.db").read_bytes() == (b"held" if held and held > offered else b"new") and [p.name for p in tmp_path.iterdir()] == ["db"]


def test_a_download_that_brought_nothing_leaves_the_database_as_it_was(tmp_path, monkeypatch):
    downloaded(["--cache-dir", str(tmp_path)], "2026-12-30T19:15:57.2Z", b"held")
    monkeypatch.setattr(scanners, "scanner", lambda name: (name, "1"))
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: None)
    with pytest.raises(Unavailable):
        scanners.fetch(tmp_path, ("database",))
    assert (tmp_path / "db" / "trivy.db").read_bytes() == b"held"


def test_the_scanner_that_fetches_is_given_this_way_and_no_other(tmp_path, monkeypatch):
    (tmp_path / R.CREDENTIAL).write_text(WORD)
    asked = []
    monkeypatch.setattr(scanners, "scanner", lambda name: (name, "1"))
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: [asked.append((argv, kw["env"])), downloaded(argv, "2026-12-31T07:08:14.1Z")])
    for k, v in {"CREDENTIALS_DIRECTORY": str(tmp_path), R.VARIABLE: f"{R.ADDRESS}:{R.PORT}", "HTTPS_PROXY": "http://elsewhere:1", "https_proxy": "http://elsewhere:1", "NO_PROXY": "*",
                 "TRIVY_DB_REPOSITORY": "elsewhere/db"}.items():
        monkeypatch.setenv(k, v)
    scanners.fetch(tmp_path, ("database",))
    ((argv, env),) = asked
    assert env["HTTPS_PROXY"] == f"http://asmh:{WORD}@{R.ADDRESS}:{R.PORT}" and set(env) <= {"HTTPS_PROXY", "HOME", "TMPDIR", "PATH"} and WORD not in " ".join(argv)
    monkeypatch.setenv(R.VARIABLE, "127.0.0.1:8080")
    with pytest.raises(PolicyDenied, match="alone"):
        scanners.fetch(tmp_path, ("database",))
    assert len(asked) == 1
