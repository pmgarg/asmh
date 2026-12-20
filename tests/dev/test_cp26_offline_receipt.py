"""Checkpoint 26 / CP25-02: offline owner-decision recovery trusts a verified receipt, never a receipt NAME.

Before (6747713): ``owner_decision.import_decision`` recovered a PUBLISHED journal whose staged output and destination
were both gone by ``_taken``: ANY directory entry beside the output whose name was
``<out>.<word>-<digits/T/Z>-<first 16 hex of sha256(output bytes)>`` (a directory, an unrelated file, a link, a copy, the
moved-aside file of ANOTHER request with the same bytes) marked the journal CONSUMED and refused the retry: a real
decision that was never delivered was lost. The output was published with an exists-check followed by ``rename`` (a
racing writer's file was overwritten), and the caller-chosen output directory was trusted whatever its owner or mode.
A pending journal past its request's expiry stayed pending forever (silent).

After: the delivery is RECORDED (journal created no-clobber, with a fresh transaction id) -> PUBLISHED (the staged
copy is complete; the journal binds its inode) -> the staged copy is LINKED to the output name (``link``: atomic,
never overwrites) -> a RECEIPT ``<ledger>/<request id>.receipt`` is written no-clobber in the protected ledger, bound to
the request id and digest, the envelope digest, the full decision digest, the signer, the output path and the sha256 of
its bytes, the channel file (kind, path, delivered inode) and the journal's transaction id -> DELIVERED (the journal
binds the receipt's sha256) -> CONSUMED. Recovery accepts as proof only that receipt (a regular file of this user, not
a link, one name, not group/other writable, every bound field equal to the journal and the import) or, before the
receipt exists, the delivered inode itself (the inode the protected journal recorded, holding exactly the bytes).
Anything else in the receipt's place, or a missing receipt once the journal says it was written, is an explicit
ESCALATION (journal ESCALATED: never CONSUMED without proof, never delivered again, never dropped). A pending journal
past expiry is finalised only with proof, otherwise ESCALATED. The output directory must be this user's and not
group/other writable before anything in it is trusted.

Trust anchor: the ledger directory (runner OS user's own directory, not group/other writable), exactly as for the
journal: the journal carries no seal or MAC (this module holds no key, by design: CP23-05), so the receipt is
authenticated the same way, by where it is and who can write there. Probes: ABSENT, EMPTY, OLDER COPY (another
request's receipt), ALTERED TOGETHER WITH ITS OWN METADATA, ALTERNATE PATH/ROOT (below).

Synthetic keys only (ssh-keygen, empty passphrase, in tmp): never a real key, never ~/.config/asmh.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, record_digest
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential

import test_cp25_offline_import_durable as T  # the CP25 world (synthetic owner key, export, offline sign, transfer)

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
RUNNER = T.RUNNER


def _od():
    from asmh.evals import owner_decision
    return owner_decision


@pytest.fixture()
def world(tmp_path):
    return T._world(tmp_path)


def _trust(w):
    return ReviewerTrust(ReviewerRegister.load(w["register"]))


def _receipt_path(w, rid: str | None = None) -> Path:
    return w["ledger"] / f"{rid or w['rid']}.receipt"


def _journal(w, rid: str | None = None) -> dict | None:
    f = w["ledger"] / f"{rid or w['rid']}.used"
    return json.loads(f.read_text()) if f.exists() else None


def _state(w, rid: str | None = None):
    return (_journal(w, rid) or {}).get("state")


def _channel_name(w) -> Path:
    """The name the old recovery trusted: <out>.ingested-<UTC>-<sha256(bytes)[:16]>."""
    return w["dest"].with_name(f"{w['dest'].name}.ingested-20261220T120000Z-"
                               + hashlib.sha256(w["expected"]).hexdigest()[:16])


def _copies(w, data: bytes | None = None) -> int:
    """How many regular files (not links) beside the output hold exactly the decision bytes (not the staged copy):
    exactly one means delivered exactly once (at the output name or moved aside by the channel)."""
    data = w["expected"] if data is None else data
    n = 0
    for e in os.scandir(w["dest"].parent):
        if e.name.endswith(".partial") or not e.is_file(follow_symlinks=False):
            continue
        if Path(e.path).read_bytes() == data:
            n += 1
    return n


def _valid_receipt(w, rid: str | None = None, data: bytes | None = None) -> dict:
    """The receipt the fixed import must leave: a regular file of this user in the ledger (no link, one name, not
    group/other writable) bound to the journal's transaction, the request, the envelope, the full decision digest and
    the output, and itself bound by the journal (its sha256)."""
    rid = rid or w["rid"]
    data = w["expected"] if data is None else data
    p = _receipt_path(w, rid)
    st = os.lstat(p)
    assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid(), st
    assert not stat.S_IMODE(st.st_mode) & 0o022
    raw = p.read_bytes()
    r = json.loads(raw)
    j = _journal(w, rid)
    assert j["receipt_digest"] == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert r["request_id"] == rid and r["txn"] == j["txn"]
    for k in ("request_digest", "envelope_digest", "decision_digest", "signer", "out", "out_digest"):
        assert r[k] == j[k], k
    assert r["out"] == os.path.join(os.path.realpath(w["dest"].parent), w["dest"].name)
    assert r["out_digest"] == "sha256:" + hashlib.sha256(data).hexdigest()
    assert len(r["decision_digest"]) == len("sha256:") + 64
    assert r["channel"]["file"] == r["out"] and r["channel"]["kind"] == "stakeholder-map"
    return r


def _final(w, note: str = ""):
    assert _state(w) == "CONSUMED", note
    _valid_receipt(w)
    assert _copies(w) == 1, f"{note}: delivered {_copies(w)} times"
    assert not Path(str(w["dest"]) + ".partial").exists(), note
    assert T._import(w) == 2, f"{note}: a further import must be refused"
    assert _copies(w) == 1, note


# ------------------------------------------------------------------------------------------- failure injection
class _Inject:
    """Patch os so one chosen durable step of the import raises an injected OSError right AFTER it ran (or before it,
    for ``before=True``). Steps are matched on paths, so the same probe runs against the old and the new code."""

    def __init__(self, match, before: bool = False):
        self.match, self.before, self.fired = match, before, False
        self.real = {n: getattr(os, n) for n in ("link", "rename", "replace", "fsync", "open", "close")}
        self.fds: dict = {}

    def _step(self, name, args, call):
        hit = not self.fired and self.match(name, args, self)
        if hit and self.before:
            self.fired = True
            raise OSError(5, f"injected EIO before {name}")
        res = call()
        if hit:
            self.fired = True
            raise OSError(5, f"injected EIO after {name}")
        return res

    def __enter__(self):
        r = self.real

        def p_open(path, flags, *a, **kw):
            fd = r["open"](path, flags, *a, **kw)
            self.fds[fd] = os.fsdecode(path) if isinstance(path, (str, bytes, os.PathLike)) else str(path)
            return fd

        def p_close(fd):
            self.fds.pop(fd, None)
            return r["close"](fd)
        os.open, os.close = p_open, p_close
        os.link = lambda a, b, **kw: self._step("link", (str(a), str(b)), lambda: r["link"](a, b, **kw))
        os.rename = lambda a, b, **kw: self._step("rename", (str(a), str(b)), lambda: r["rename"](a, b, **kw))
        os.replace = lambda a, b, **kw: self._step("replace", (str(a), str(b)), lambda: r["replace"](a, b, **kw))
        os.fsync = lambda fd: self._step("fsync", (self.fds.get(fd, ""),), lambda: r["fsync"](fd))
        return self

    def __exit__(self, *exc):
        for n, f in self.real.items():
            setattr(os, n, f)
        return False


def _new_state(args) -> str | None:
    try:
        return json.loads(Path(args[0]).read_bytes()).get("state")
    except (OSError, ValueError):
        return None


def _is_publish(name, args, _):
    return name in ("link", "rename") and args[0].endswith(".partial") and not args[1].endswith(".partial")


STEPS = {
    # the RECORDED journal is created (link of its temporary file to <rid>.used)
    "journal": lambda n, a, s: n == "link" and a[1].endswith(".used"),
    # the staged copy <out>.partial is complete (its fsync)
    "stage": lambda n, a, s: n == "fsync" and a[0].endswith(".partial"),
    # the staged copy is published at the output name (link, before: rename)
    "link": _is_publish,
    # the protected receipt is written (link of its temporary file to <rid>.receipt)
    "receipt": lambda n, a, s: n == "link" and a[1].endswith(".receipt"),
}


def _fail(w, match, before: bool = False) -> int:
    with _Inject(match, before=before) as inj:
        rc = T._import(w)
    assert inj.fired, "the injected step was never reached"
    return rc


def _pending_without_output(w) -> None:
    """PUBLISHED, then the publication into place fails and the staged copy is gone: neither the staged copy nor the
    output exists (the state the reviewer's probe targets)."""
    assert _fail(w, _is_publish, before=True) != 0
    assert _state(w) == "PUBLISHED" and not w["dest"].exists()
    Path(str(w["dest"]) + ".partial").unlink()


def _stop_before_consumed(w) -> None:
    """The delivery is committed (published, receipt written) and the process dies before the CONSUMED mark."""
    assert _fail(w, lambda n, a, s: n == "replace" and a[1].endswith(".used") and _new_state(a) == "CONSUMED",
                 before=True) != 0
    assert w["dest"].exists() and _state(w) != "CONSUMED"


# ------------------------------------------------------------------------------- the reviewer's probe, as imports
def test_forged_directory_with_the_channel_receipt_name_does_not_consume(world, capsys):
    w = world
    _pending_without_output(w)
    _channel_name(w).mkdir()                                  # an empty directory named like the channel's receipt
    assert T._import(w) == 0, capsys.readouterr().err       # before: 2, journal CONSUMED, decision lost
    assert w["dest"].read_bytes() == w["expected"]
    assert _channel_name(w).is_dir()
    _final(w, "forged directory")


def test_forged_unrelated_regular_file_with_the_channel_receipt_name_does_not_consume(world, capsys):
    w = world
    _pending_without_output(w)
    _channel_name(w).write_bytes(b"unrelated content")
    assert T._import(w) == 0, capsys.readouterr().err
    assert w["dest"].read_bytes() == w["expected"]
    _final(w, "forged regular file")


def test_symlink_with_the_channel_receipt_name_is_not_a_receipt(world, capsys):
    w = world
    _pending_without_output(w)
    elsewhere = w["base"] / "elsewhere.json"
    elsewhere.write_bytes(w["expected"])                     # even a link to the exact bytes proves nothing
    _channel_name(w).symlink_to(elsewhere)
    assert T._import(w) == 0, capsys.readouterr().err
    assert w["dest"].read_bytes() == w["expected"] and os.path.islink(_channel_name(w))
    _final(w, "symlink")


def test_copy_of_the_exact_bytes_or_a_receipt_in_an_alternate_root_is_not_proof(world, capsys):
    """ALTERNATE PATH/ROOT: a regular file holding exactly the decision bytes under the channel's name (a copy, not
    the delivered file), and receipt-looking files outside the ledger: none is proof; the decision is delivered."""
    w = world
    _pending_without_output(w)
    _channel_name(w).write_bytes(w["expected"])
    fake = {"request_id": w["rid"], "out": str(w["dest"]), "state": "CONSUMED"}
    (w["dest"].parent / f"{w['rid']}.receipt").write_text(json.dumps(fake))
    (w["ledger"].parent / f"{w['rid']}.receipt").write_text(json.dumps(fake))
    assert T._import(w) == 0, capsys.readouterr().err       # before: 2, CONSUMED on the copy's name
    assert w["dest"].read_bytes() == w["expected"]
    assert _state(w) == "CONSUMED"
    _valid_receipt(w)


def _second_request(w, inner: dict) -> tuple[dict, dict]:
    """Another request for the same packet answered with the SAME signed inner decision (deterministic Ed25519: the
    same output bytes), sealed by the owner for that request: a different decision delivery with the same digest."""
    od = _od()
    packet = json.loads(w["req"].read_text())["packet"]
    req = od.build_request("stakeholder-map", packet, runner=RUNNER)
    env = od.seal(req, inner, load_credential(w["cred"]))
    return req, env


def test_older_receipt_of_another_request_does_not_consume_this_one(world, capsys):
    """OLDER COPY (rollback): request A was delivered and taken by the channel (a genuine moved-aside file with the
    same bytes); request B is pending with neither staged copy nor output. A's file is not B's delivery."""
    w = world
    od = _od()
    assert T._import(w) == 0, capsys.readouterr().err
    from asmh.evals.review_files import move_aside
    a_taken = move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    assert a_taken is not None
    inner = json.loads(w["env"].read_text())["decision"]
    req_b, env_b = _second_request(w, inner)
    with _Inject(_is_publish, before=True) as inj:
        with pytest.raises(OSError):
            od.import_decision(req_b, env_b, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"])
    assert inj.fired
    rid_b = req_b["request_id"]
    assert _state(w, rid_b) == "PUBLISHED"
    Path(str(w["dest"]) + ".partial").unlink()
    od.import_decision(req_b, env_b, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"])  # before: refused
    assert w["dest"].read_bytes() == w["expected"]
    assert _state(w, rid_b) == "CONSUMED"
    _valid_receipt(w, rid_b)
    assert a_taken.exists()


def test_receipt_in_the_ledger_that_is_not_this_deliverys_escalates(world, capsys):
    """EMPTY / OLDER COPY / ALTERED / wrong type in the receipt's own place in the protected ledger, while the journal
    is pending: never proof, never silently ignored either - the journal is ESCALATED (not CONSUMED, nothing
    delivered, the journal kept)."""
    w = world
    assert T._import(w) == 0, capsys.readouterr().err
    genuine_a = _receipt_path(w).read_bytes()                 # request A's genuine receipt
    inner = json.loads(w["env"].read_text())["decision"]
    od = _od()
    from asmh.evals.review_files import move_aside
    move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    elsewhere = w["base"] / "r.json"
    elsewhere.write_bytes(genuine_a)
    forgeries = {
        "empty": lambda p: p.write_bytes(b""),
        "directory": lambda p: p.mkdir(),
        "symlink": lambda p: p.symlink_to(elsewhere),
        "older copy of request A": lambda p: p.write_bytes(genuine_a),
        "hard link": lambda p: os.link(elsewhere, p),
        "foreign json": lambda p: p.write_text(json.dumps({"request_id": p.name.split(".")[0], "state": "x"})),
    }
    for what, forge in forgeries.items():
        req_b, env_b = _second_request(w, inner)
        rid_b = req_b["request_id"]
        with _Inject(_is_publish, before=True):
            with pytest.raises(OSError):
                od.import_decision(req_b, env_b, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"])
        Path(str(w["dest"]) + ".partial").unlink()
        forge(_receipt_path(w, rid_b))
        with pytest.raises(PolicyDenied, match="ESCALAT"):
            od.import_decision(req_b, env_b, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"])
        assert _state(w, rid_b) == "ESCALATED", what
        assert not w["dest"].exists(), what
        with pytest.raises(PolicyDenied, match="ESCALAT"):              # stays explicit on every later attempt
            od.import_decision(req_b, env_b, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"])
        assert not w["dest"].exists() and _state(w, rid_b) == "ESCALATED", what


def test_receipt_altered_together_with_its_own_metadata_escalates(world, capsys):
    """ALTERED TOGETHER WITH ITS OWN METADATA: the committed delivery's receipt rewritten consistently (another
    output, another inode, a new time; valid JSON, nothing left that names the old values) - it no longer matches the
    journal that binds it: ESCALATED, never CONSUMED, never delivered again."""
    w = world
    _stop_before_consumed(w)
    p = _receipt_path(w)
    r = json.loads(p.read_text())
    alt = str(w["state"] / "elsewhere.json")
    r.update(out=alt, delivered_at="2026-12-20T00:00:00Z")
    r["channel"] = {**r["channel"], "file": alt, "inode": [1, 2]}
    p.write_text(json.dumps(r, sort_keys=True))
    os.chmod(p, 0o600)
    from asmh.evals.review_files import move_aside
    move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    assert T._import(w) == 2
    assert "ESCALAT" in capsys.readouterr().err
    assert _state(w) == "ESCALATED" and _copies(w) == 1 and not w["dest"].exists()


def test_deleted_genuine_receipt_is_escalated_never_consumed_without_proof(world, capsys):
    """ABSENT: the delivery was committed, the channel took the file, the genuine receipt was then deleted. Recovery
    must not mark the journal CONSUMED without its receipt (before: CONSUMED on the moved file's name) and must not
    deliver again: the defined result is ESCALATED with an explicit message, stable on retry."""
    w = world
    _stop_before_consumed(w)
    from asmh.evals.review_files import move_aside
    move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    _receipt_path(w).unlink(missing_ok=True)
    assert T._import(w) == 2
    err = capsys.readouterr().err
    assert _state(w) != "CONSUMED", "CONSUMED without a receipt"
    assert _state(w) == "ESCALATED" and "ESCALAT" in err, err
    assert _copies(w) == 1 and not w["dest"].exists()        # not delivered a second time
    assert T._import(w) == 2 and "ESCALAT" in capsys.readouterr().err
    assert _copies(w) == 1 and _state(w) == "ESCALATED"


# ------------------------------------------------------------------------------------------------ crash at each step
@pytest.mark.parametrize("taken", [False, True], ids=["output-left", "channel-took-output"])
@pytest.mark.parametrize("step", list(STEPS))
def test_crash_after_each_step_then_replay_delivers_exactly_once_with_a_receipt(tmp_path, step, taken, capsys):
    """An injected failure right after the journal write / the staged copy / the publication / the receipt; the
    channel may take the output before the replay. The replay ends CONSUMED with a valid receipt, exactly one
    delivered copy, nothing staged left, and anything further is refused."""
    w = T._world(tmp_path / f"{step}-{taken}")
    assert _fail(w, STEPS[step]) != 0
    assert _state(w) != "CONSUMED"
    if taken and w["dest"].exists():
        from asmh.evals.review_files import move_aside
        assert move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    rc = T._import(w)
    err = capsys.readouterr().err
    assert rc == 0 or (taken and "already used" in err), (rc, err)
    _final(w, f"after {step}, taken={taken}")


# ------------------------------------------------------------------------------------------------ concurrency
def test_a_writer_racing_the_publication_is_never_overwritten(world, capsys):
    """Exactly one wins the output name: a foreign writer creates the output between the import's check and its
    publication. Before: rename() replaced the foreign file (both 'won'). After: the import's no-clobber link fails,
    the foreign file is intact, nothing is consumed; once it is moved away the same import delivers."""
    w = world
    real_link, real_rename = os.link, os.rename

    def foreign_first(a, b):
        if str(a).endswith(".partial") and Path(b) == Path(os.path.realpath(w["dest"].parent)) / w["dest"].name:
            fd = os.open(b, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, b"foreign\n")
            os.close(fd)
    os.link = lambda a, b, **kw: (foreign_first(a, b), real_link(a, b, **kw))[1]
    os.rename = lambda a, b, **kw: (foreign_first(a, b), real_rename(a, b, **kw))[1]
    try:
        rc = T._import(w)
    finally:
        os.link, os.rename = real_link, real_rename
    assert w["dest"].read_bytes() == b"foreign\n", "the racing writer's file was overwritten"
    assert rc == 2 and _state(w) != "CONSUMED"
    w["dest"].unlink()
    assert T._import(w) == 0, capsys.readouterr().err
    _final(w, "after the race")


def test_concurrent_importers_and_a_consuming_channel_deliver_exactly_once(tmp_path):
    """Two importer processes and the channel (a thread moving the output aside as soon as it appears) at once:
    exactly one importer wins, the decision exists exactly once, the journal is CONSUMED with a valid receipt."""
    from asmh.evals.review_files import move_aside
    for i in range(3):
        w = T._world(tmp_path / f"r{i}")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(w["base"]), "LANG": "C.UTF-8",
               "PYTHONPATH": os.pathsep.join([str(ROOT), str(HERE)])}
        code = "import sys, test_cp25_offline_import_durable as T; sys.exit(T._child(sys.argv[1:]))"
        stop = threading.Event()
        took = []

        def channel():
            while not stop.is_set():
                if w["dest"].exists():
                    try:
                        raw = w["dest"].read_bytes()
                    except FileNotFoundError:
                        continue
                    if raw == w["expected"] and move_aside(w["dest"], raw, "ingested"):
                        took.append(1)
                time.sleep(0.001)
        th = threading.Thread(target=channel)
        th.start()
        procs = [subprocess.Popen([sys.executable, "-c", code, str(w["runner"]), "none", "0", *T._argv(w)],
                                  env=env, cwd=str(w["base"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True) for _ in range(2)]
        rcs = sorted(p.wait(timeout=120) for p in procs)
        deadline = time.time() + 10
        while not took and time.time() < deadline:
            time.sleep(0.01)
        stop.set()
        th.join()
        assert rcs == [0, 2], rcs
        assert took == [1] and not w["dest"].exists()
        assert _state(w) == "CONSUMED"
        _valid_receipt(w)
        assert _copies(w) == 1


# ------------------------------------------------------------------------------------------------ expiry
def test_a_pending_journal_past_expiry_is_escalated_explicitly(world):
    """Past the request's expiry a pending journal is never finished by delivery and never left silently pending:
    the import says so and the journal is ESCALATED (kept, not CONSUMED, nothing delivered)."""
    w = world
    assert _fail(w, _is_publish, before=True) != 0
    assert _state(w) == "PUBLISHED"
    od = _od()
    req = json.loads(w["req"].read_text())
    late = datetime.strptime(req["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    env = json.loads(w["env"].read_text())
    with pytest.raises(PolicyDenied, match="expired") as e:
        od.import_decision(req, env, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"],
                           now=late + timedelta(seconds=1))
    assert "ESCALAT" in str(e.value)
    assert _state(w) == "ESCALATED", "a pending journal past expiry was left silently pending"
    assert not w["dest"].exists()
    with pytest.raises(PolicyDenied, match="ESCALAT"):
        od.import_decision(req, env, _trust(w), runner=RUNNER, ledger=w["ledger"], out=w["dest"],
                           now=late + timedelta(seconds=2))
    assert _state(w) == "ESCALATED" and not w["dest"].exists()


def test_a_committed_delivery_past_expiry_is_finalised_only_with_its_receipt(world):
    w = world
    _stop_before_consumed(w)
    od = _od()
    req = json.loads(w["req"].read_text())
    late = datetime.strptime(req["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    with pytest.raises(PolicyDenied, match="expired") as e:
        od.import_decision(req, json.loads(w["env"].read_text()), _trust(w), runner=RUNNER, ledger=w["ledger"],
                           out=w["dest"], now=late + timedelta(seconds=1))
    assert "receipt" in str(e.value)
    assert _state(w) == "CONSUMED" and _copies(w) == 1
    _valid_receipt(w)


# ------------------------------------------------------------------------------------------------ output directory
def test_output_directory_must_be_this_users_and_not_writable_by_others(world, capsys):
    w = world
    parent = w["dest"].parent
    for mode in (0o777, 0o770, 0o722):
        os.chmod(parent, mode)
        assert T._import(w) == 2, oct(mode)                  # before: delivered into a shared directory
        assert list(w["ledger"].iterdir()) == [] and not w["dest"].exists(), oct(mode)
    os.chmod(parent, 0o700)
    if os.geteuid() == 0:                                     # another owner (only root can arrange it here)
        os.chown(parent, 4242, -1)
        assert T._import(w) == 2 and list(w["ledger"].iterdir()) == []
        os.chown(parent, 0, -1)
    assert T._import(w) == 0, capsys.readouterr().err
    _final(w, "private output directory")


# ------------------------------------------------------------------------------------------------ positive control
def test_positive_control_genuine_flow_ends_consumed_with_a_receipt_restart_recognises_it(world, capsys):
    w = world
    assert T._import(w) == 0, capsys.readouterr().err
    assert w["dest"].read_bytes() == w["expected"]
    r = _valid_receipt(w)
    env = json.loads(w["env"].read_text())
    assert r["envelope_digest"] == record_digest(env)
    assert r["decision_digest"] == env["body"]["decision_digest"]
    assert r["channel"]["inode"] == [os.stat(w["dest"]).st_dev, os.stat(w["dest"]).st_ino]
    od = _od()
    s = od.delivery_status(w["ledger"], w["rid"])
    assert s["state"] == "CONSUMED" and s["receipt"] == "VALID", s
    from asmh.evals.review_files import move_aside
    move_aside(w["dest"], w["dest"].read_bytes(), "ingested")  # the channel took it; a restart still knows
    assert T._import(w) == 2
    err = capsys.readouterr().err
    assert "already used" in err and "receipt verified" in err, err
    assert od.delivery_status(w["ledger"], w["rid"])["receipt"] == "VALID"
    assert sorted(p.name for p in w["ledger"].iterdir()) == [f"{w['rid']}.receipt", f"{w['rid']}.used"]
    shutil.rmtree(w["base"] / "owner-machine")


# ------------------------------------------------------------------------------- equivalent defect: signed outputs
def test_signed_decision_output_never_overwrites_a_file_created_while_it_was_written(world, capsys):
    """Equivalent-defect audit: tools/reviewer_cli.py placed signed decision files for a running trial (source/test/
    requirement review, stakeholder map, reconciliation) with an exists-check followed by rename(): a file created in
    between was replaced. After: a no-clobber link; the racing file is kept and nothing is written."""
    w = world
    out = w["base"] / "signed-map.json"
    real_link, real_rename = os.link, os.rename

    def foreign_first(a, b):
        if str(a).endswith(".partial") and Path(b) == out:
            out.write_text("foreign\n")
    os.link = lambda a, b, **kw: (foreign_first(a, b), real_link(a, b, **kw))[1]
    os.rename = lambda a, b, **kw: (foreign_first(a, b), real_rename(a, b, **kw))[1]
    try:
        rc = T._cli().main(["stakeholder-map", "--packet", str(w["state"] / "stakeholder-map-packet.json"),
                            "--credential-file", str(w["cred"]), "--out", str(out)], confirm=T._confirm)
    finally:
        os.link, os.rename = real_link, real_rename
    assert out.read_text() == "foreign\n", "the file created meanwhile was overwritten"
    assert rc == 2 and "exists" in capsys.readouterr().err
    assert not Path(str(out) + ".partial").exists()
