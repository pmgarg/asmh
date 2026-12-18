"""Checkpoint 21 equivalent-defect search (same class as cold review CP21 P2-9 in the qualification test review): the
files of the person's source review on the runner (asmh.evals.source_review.RunnerSourceReviewer) are written
atomically and durably, a refused decision is moved aside under a durable unique name (never a per-process counter)
with its reason beside it, a malformed decision is refused only once it has settled, and a decision is applied once
whichever process asks (asmh.evals.review_files, shared with asmh.evals.test_review_packet). Composed on A's platform,
B's ApprovalService and D's HumanJudgedReview; synthetic keys only (made in the test's temporary directory)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

import asmh.evals.review_files as RF
import asmh.evals.source_review as SR
from asmh.core.api import InMemoryStateStore, ReadView, record_digest
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.evals.source_review import DECISION_FILE, PACKET_FILE, REFUSAL_FILE, SOURCE_FILE, RunnerSourceReviewer
from asmh.policy.api import Directory
from asmh.verify.api import HumanJudgedReview, judged_review_binds
from tests.dev import test_integration_flow as IF
from tests.dev.test_source_review import _signed, _ssh_signer

REVIEW = {"id": "review", "criteria": ["req_01J00000000000000000000001.AC1"], "channel": "API", "actions": [],
          "corroborate": [{"op": "source"}],
          "oracle": {"type": "JUDGED", "family": "code-review",
                     "checklist": [{"item": "no in-memory storage", "critical": True,
                                    "prohibition": "req_01J00000000000000000000001.PR1"},
                                   {"item": "readable names", "critical": False}]}}


@dataclass(frozen=True)
class Snap:
    commit: str
    tree: str

    @property
    def digest(self) -> str:
        return record_digest({"commit": self.commit, "tree": self.tree})


def _git(repo: Path, *a: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t",
           "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True, env=env).stdout.strip()


class World:
    """One open judged review of a real commit, a registered owner key (SSH-ED25519, synthetic) and the review
    directory on the 'runner'. `reviewer()` is one process instance of the port (a restart is a new one)."""

    def __init__(self, tmp: Path):
        self.cred, entry = _ssh_signer(tmp, "owner-test-verifier")
        self.stranger, _ = _ssh_signer(tmp, "not-registered")
        self.trust = ReviewerTrust(ReviewerRegister([entry]))
        self.repo = tmp / "product"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        (self.repo / "server.py").write_text("print('hello')\n")
        _git(self.repo, "add", "server.py")
        _git(self.repo, "commit", "-q", "-m", "product")
        snap = Snap(_git(self.repo, "rev-parse", "HEAD"), _git(self.repo, "rev-parse", "HEAD^{tree}"))
        directory = Directory({**{k: dict(v) for k, v in IF.DIRECTORY.principals.items()},
                               self.cred.identity: {"kind": "human", "roles": ["reviewer"]}})
        self.p = IF.Platform(InMemoryStateStore(), directory=directory)
        IF.to_requirements(self.p)
        self.p.cp.subject_binds["judged_review"] = judged_review_binds
        out = HumanJudgedReview(self.p.eng, self.p.approvals).bind(self.p.prj, snap)(REVIEW, [])
        self.rid, self.apr = out["review"], out["approval"]
        self.root = tmp / "reviews" / "run-1"
        self.d = self.root / self.rid
        self.ask = {"kind": "REVIEW", "subject": {"type": "judged_review", "id": self.rid},
                    "project_id": self.p.prj, "id": self.apr}
        self.lines: list[str] = []

    def reviewer(self) -> RunnerSourceReviewer:
        return RunnerSourceReviewer(self.p, None, self.root, self.trust, repo=self.repo, log=self.lines.append)

    def packet(self) -> dict:
        return json.loads((self.d / PACKET_FILE).read_text())

    def place(self, signed) -> bytes:
        raw = (signed if isinstance(signed, bytes) else json.dumps(signed).encode())
        (self.d / DECISION_FILE).write_bytes(raw)
        return raw

    def record(self) -> dict:
        with self.p.store.read() as u:
            return dict(u.projections.get("record:judged_review", self.rid).data)

    def approvals(self) -> list:
        with self.p.store.read() as u:
            return [a for a in ReadView(u).projections("approval")
                    if (a.data.get("subject") or {}) == {"type": "judged_review", "id": self.rid}]

    def refused_files(self) -> list[Path]:
        return sorted(x for x in self.d.iterdir()
                      if x.name.startswith(f"{DECISION_FILE}.refused-") and not x.name.endswith(".reason.txt"))

    def temporaries(self) -> list[str]:
        return sorted(x.name for x in self.d.iterdir() if x.name.endswith(".tmp"))


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def _items(packet):
    return {i["item"]: "PASS" for i in packet["checklist"]}


def test_a_crash_mid_write_keeps_the_old_file(w, tmp_path, monkeypatch):
    """Packet, source archive and refusal: a writer that dies before its rename leaves the old complete file (and no
    temporary file behind); a restarted process rewrites them whole."""
    # the helpers themselves: a crash after a partial write, or at the rename, keeps the old file
    f = tmp_path / "x" / "refused.txt"
    RF.write_text_atomic(f, "the first reason\n")
    real_fsync, real_replace = os.fsync, os.replace

    def dies_at_fsync(fd):
        raise OSError("power lost before the data reached the disk")
    monkeypatch.setattr(os, "fsync", dies_at_fsync)
    with pytest.raises(OSError):
        RF.write_text_atomic(f, "a second, longer reason that is never complete\n")
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert f.read_text() == "the first reason\n" and sorted(x.name for x in f.parent.iterdir()) == ["refused.txt"]

    # the port: the packet and the source archive
    r1 = w.reviewer()
    assert r1.decide(w.ask) is None and (w.d / PACKET_FILE).is_file() and not (w.d / DECISION_FILE).exists()
    packet_bytes, tar_bytes = (w.d / PACKET_FILE).read_bytes(), (w.d / SOURCE_FILE).read_bytes()
    assert json.loads(packet_bytes)["source_archive_sha256"] == hashlib.sha256(tar_bytes).hexdigest()

    def replace_dies_for(name):
        def replace(src, dst, *a, **k):
            if Path(dst).name == name:
                raise OSError(f"process killed while installing {name}")
            return real_replace(src, dst, *a, **k)
        return replace
    monkeypatch.setattr(os, "replace", replace_dies_for(PACKET_FILE))
    with pytest.raises(OSError):
        w.reviewer().decide(w.ask)                          # a restarted process dies writing the packet
    monkeypatch.setattr(os, "replace", real_replace)
    assert (w.d / PACKET_FILE).read_bytes() == packet_bytes and not w.temporaries()

    real_write = SR._write_export

    def torn_export(out, data):                             # the export writes half the archive, then the run dies
        # (checkpoint 22 FEVALS-01: the archive is the exact tree built in memory, written by SR._write_export)
        assert data == tar_bytes
        Path(out).write_bytes(tar_bytes[: len(tar_bytes) // 2])
        raise KeyboardInterrupt("the runner stopped mid-export")
    monkeypatch.setattr(SR, "_write_export", torn_export)
    with pytest.raises(KeyboardInterrupt):
        w.reviewer().decide(w.ask)
    monkeypatch.setattr(SR, "_write_export", real_write)
    assert (w.d / SOURCE_FILE).read_bytes() == tar_bytes and (w.d / PACKET_FILE).read_bytes() == packet_bytes
    assert not w.temporaries()

    # the refusal the person reads: a crash while writing the second keeps the first, complete
    r2 = w.reviewer()
    w.place(_signed(w.stranger, packet=w.packet()))
    assert r2.decide(w.ask) is None and len(r2.refused) == 1
    first = (w.d / REFUSAL_FILE).read_text()
    assert "not registered" in first
    w.place(_signed(w.stranger, packet=w.packet(), notes="another forged one"))
    monkeypatch.setattr(os, "replace", replace_dies_for(REFUSAL_FILE))
    with pytest.raises(OSError):
        r2.decide(w.ask)
    monkeypatch.setattr(os, "replace", real_replace)
    assert (w.d / REFUSAL_FILE).read_text() == first and not w.temporaries()
    assert w.record()["status"] == "OPEN" and [a.state for a in w.approvals()] == ["REQUESTED"]


def test_refusals_from_two_process_instances_both_survive(w, monkeypatch):
    """A restarted process never overwrites a refused file an earlier one moved aside: each is kept under a durable
    unique name (UTC time, digest of its bytes, a suffix checked against the disk) with its reason beside it."""
    first, second = w.reviewer(), w.reviewer()
    first.decide(w.ask)
    raw_a = w.place(_signed(w.stranger, packet=w.packet(), notes="forged A"))
    first.decide(w.ask)
    raw_b = w.place(_signed(w.stranger, packet=w.packet(), notes="forged B"))
    second.decide(w.ask)                                    # another process: its own refusal count starts at 0 again
    assert len(first.refused) == len(second.refused) == 1
    # the same bytes refused again at the same instant by a third process: still a new name
    monkeypatch.setattr(RF, "_stamp", lambda: "20261217T000000000000Z")
    third, fourth = w.reviewer(), w.reviewer()
    raw_c = w.place(_signed(w.stranger, packet=w.packet(), notes="forged C"))
    third.decide(w.ask)
    w.place(raw_c)
    fourth.decide(w.ask)
    kept = w.refused_files()
    assert sorted(x.read_bytes() for x in kept) == sorted([raw_a, raw_b, raw_c, raw_c])
    for x in kept:
        assert hashlib.sha256(x.read_bytes()).hexdigest()[:16] in x.name
        assert "not registered" in x.with_name(x.name + ".reason.txt").read_text()
    base_c = f"{DECISION_FILE}.refused-20261217T000000000000Z-{hashlib.sha256(raw_c).hexdigest()[:16]}"
    assert sorted(x.name for x in kept if x.read_bytes() == raw_c) == [base_c, f"{base_c}-1"]
    assert "not registered" in (w.d / REFUSAL_FILE).read_text() and not (w.d / DECISION_FILE).exists()
    assert w.record()["status"] == "OPEN" and [a.state for a in w.approvals()] == ["REQUESTED"]
    assert not w.temporaries()


@pytest.mark.parametrize("raw", [b'{"body": {"format": "asmh-source-review/1", ', b"\xff\xfe not utf-8"])
def test_a_malformed_file_is_left_while_fresh_then_refused(w, raw):
    """A decision file that is not complete JSON may still be being written by another tool: it is left in place
    while it keeps changing, and refused (moved aside, reason written) once unchanged for DECISION_SETTLE_S. The review
    stays open and the person's valid decision is taken afterwards."""
    r = w.reviewer()
    r.decide(w.ask)
    w.place(raw)
    for _ in range(2):
        assert r.decide(w.ask) is None
    assert (w.d / DECISION_FILE).read_bytes() == raw and not r.refused and not (w.d / REFUSAL_FILE).exists()
    old = time.time() - RF.DECISION_SETTLE_S - 1
    os.utime(w.d / DECISION_FILE, (old, old))
    assert w.reviewer().decide(w.ask) is None               # a restarted process refuses it as well
    (kept,) = w.refused_files()
    assert kept.read_bytes() == raw and not (w.d / DECISION_FILE).exists()
    assert "malformed" in (w.d / REFUSAL_FILE).read_text() and "malformed" in \
        kept.with_name(kept.name + ".reason.txt").read_text()
    assert w.record()["status"] == "OPEN" and [a.state for a in w.approvals()] == ["REQUESTED"]
    w.place(_signed(w.cred, packet=w.packet()))
    assert r.decide(w.ask) is None and r.decided and w.record()["status"] == "DECIDED"


def test_nothing_can_be_granted_twice(w):
    """A decision is applied once: asked again by the same process, by a restarted one, or by one that read the review
    as open just before another decided it, nothing is decided again, nothing is refused and the person's file stays."""
    r1 = w.reviewer()
    r1.decide(w.ask)
    raw = w.place(_signed(w.cred, packet=w.packet()))
    r1.decide(w.ask)
    assert r1.decided == [{"record": w.rid, "reviewer": w.cred.identity, "items": _items(w.packet())}]
    (a,) = w.approvals()
    assert a.state == "GRANTED" and a.data["approver"]["id"] == w.cred.identity
    rec, a_version = w.record(), a.version
    assert rec["status"] == "DECIDED" and rec["decided_by"] == {"kind": "human", "id": w.cred.identity}

    r2 = w.reviewer()
    for r in (r1, r2):
        assert r.decide(w.ask) is None
    # a process that read the record as OPEN just before r1 decided it (a race): D refuses a second decision, and the
    # port sees the review decided, so it neither decides again nor refuses the person's decision
    r3 = w.reviewer()
    stale, real = dict(rec, status="OPEN"), r3._record
    calls = []

    def first_read_stale(rid):
        calls.append(rid)
        return stale if len(calls) == 1 else real(rid)
    r3._record = first_read_stale
    assert r3.decide(w.ask) is None and len(calls) == 2
    assert not r2.decided and not r3.decided and not (r1.refused or r2.refused or r3.refused)
    (a,) = w.approvals()
    assert a.state == "GRANTED" and a.version == a_version and w.record() == rec
    assert (w.d / DECISION_FILE).read_bytes() == raw and not w.refused_files()
    assert not (w.d / REFUSAL_FILE).exists()
