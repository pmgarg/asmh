"""tools/mac_copies.py (CR-0087 clauses 5 and 6): the owner's other computer takes the two sealed files, gives the same bytes back, and nothing else."""
from __future__ import annotations

import hashlib
import http.client
import os
import subprocess
import sys

import pytest

from tests.dev.test_at_production_root import ROOT

COPY, BACKUP = "asmh-recovery.json", "asmh-away-backup-20261228T060000Z.bin"


@pytest.fixture
def mac(tmp_path):
    p = subprocess.Popen([sys.executable, "-u", str(ROOT / "tools" / "mac_copies.py")], env={**os.environ, "HOME": str(tmp_path)}, stdout=subprocess.PIPE, text=True)
    try:
        where = next(line for line in p.stdout if "MAC=http://" in line).strip()[len("MAC=http://"):]
        host, word = where.split("/")

        def ask(method, name, body=None, word=word):
            c = http.client.HTTPConnection(host, timeout=10)
            c.request(method, f"/{word}/{name}", body)
            r = c.getresponse()
            return r.status, r.read()
        yield tmp_path / "asmh-recovery", ask, host, word
    finally:
        p.kill()
        p.wait()


def test_both_files_arrive_whole_and_come_back(mac):
    folder, ask, _, _ = mac
    for name, body in ((COPY, b"{}"), (BACKUP, os.urandom(3 << 20))):
        assert ask("PUT", name, body) == (200, f"{hashlib.sha256(body).hexdigest()}  {name}\n".encode())
        assert ask("GET", name) == (200, body) and (folder / name).stat().st_mode & 0o777 == 0o600
        assert ask("PUT", name, b"another")[0] == 409 and (folder / name).read_bytes() == body
    assert folder.stat().st_mode & 0o777 == 0o700


def test_nothing_else_is_taken_or_given(mac, tmp_path):
    folder, ask, _, word = mac
    (tmp_path / "owner.cred").write_text("secret")
    (folder / "owner.cred").write_text("secret")
    for name in ("owner.cred", "../owner.cred", "%2e%2e/owner.cred", "", COPY + "/x"):
        assert ask("GET", name)[0] == 404 and ask("PUT", name, b"x")[0] == 404
    assert ask("PUT", COPY, b"{}", word="0" * len(word))[0] == 404 and not (folder / COPY).exists()


def test_a_transfer_that_breaks_off_leaves_no_file(mac):
    folder, ask, host, word = mac
    c = http.client.HTTPConnection(host, timeout=10)
    c.putrequest("PUT", f"/{word}/{BACKUP}")
    c.putheader("Content-Length", "100")
    c.endheaders()
    c.send(b"half")
    c.close()
    assert ask("GET", BACKUP)[0] == 404 and list(folder.iterdir()) == []
