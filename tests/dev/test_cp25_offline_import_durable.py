"""Checkpoint 25 / CP24-03: the offline owner-decision import never burns a decision it did not durably deliver.

Before (dca1f90): ``owner_decision.import_decision`` verified the envelope and then created and fsynced the single-use
``<request id>.used`` ledger entry; only afterwards did ``tools/reviewer_cli.py import-decision`` check whether the
output file already existed and write/rename ``<out>.partial``. A valid decision with a pre-existing output, a stale
``.partial``, an I/O error while writing, or a crash/kill before the rename was consumed without delivery, and the
retry of the SAME envelope was refused "already used": the owner's decision was lost.

After: the import is one durable, digest-bound journal per request id in the ledger (``<request id>.used``):
RECORDED (the request digest, the exact envelope digest, the output path and the output bytes' digest, written
whole with no-clobber link + fsync, before any output byte) -> PUBLISHED (the complete output staged as
``<out>.partial`` and fsynced) -> CONSUMED (renamed into place, the output directory fsynced). The output target is
checked BEFORE anything is recorded; an exact replay of the same envelope to the same output resumes a RECORDED or
PUBLISHED journal idempotently; another envelope, another output path or a foreign journal is refused; once CONSUMED
anything for that request is refused. Signature, register, scope, expiry and single-use checks are unchanged (they run
first on every attempt, a replay included).

Trust anchors (who can write what the import trusts): the reviewer register (protected governance ref copy), the
runner's own request copy and the ledger directory (runner OS user; must be the caller's own directory, not
group/other writable) - unchanged from CP24. The journal is written only by this import. Probes: ABSENT (no ledger ->
refused, nothing written), EMPTY (an empty journal -> refused, nothing delivered), OLDER COPY (a journal rolled back
from CONSUMED -> bounded residual: it is the ledger writer's power; stated in the report), ALTERED TOGETHER WITH ITS
OWN METADATA (a journal rewritten for another output/envelope -> the import refuses the mismatch and delivers nothing
there), ALTERNATE PATH/ROOT (the same envelope to another output path -> refused).

Synthetic keys only (ssh-keygen, empty passphrase, in tmp): never a real key, never ~/.config/asmh.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.reviewers import OWNER_APPROVER, REGISTER_FORMAT, _provision_ssh, load_credential
from asmh.req.api import stakeholder_map_packet

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
OWNER = "owner-test-approver"
RUNNER = "asmh-paid-test"


def _cli():
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


def _od():
    from asmh.evals import owner_decision
    return owner_decision


def _confirm(summary: str) -> str:
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


def _map_packet(project: str = "prj-1") -> dict:
    return stakeholder_map_packet(project, [{"class": "end_user", "status": "SIMULATED", "reason": "public task"},
                                            {"class": "operator", "status": "NOT_APPLICABLE", "reason": "none"}])


def _world(base: Path) -> dict:
    """A runner state dir (packet, ledger), a governance register copy outside it, the owner's machine with only the
    synthetic key; a request exported on the runner and signed offline (one envelope)."""
    runner = base / "runner"
    state = runner / "state" / "requirement-review" / "prj-1"
    state.mkdir(parents=True, mode=0o700)
    ledger = runner / "state" / "owner-decisions-used"
    ledger.mkdir(mode=0o700)
    owner = base / "owner-machine"
    (owner / "keys").mkdir(mode=0o700, parents=True)
    cred = owner / "keys" / f"{OWNER}.json"
    entry = _provision_ssh(cred, OWNER, OWNER_APPROVER, now=None, passphrase="")
    register = base / "governance-ref" / "register.json"
    register.parent.mkdir(parents=True)
    register.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    pf = state / "stakeholder-map-packet.json"
    pf.write_text(json.dumps(_map_packet()))
    # checkpoint 27 / CP26-01: the channel's consumer creates its acknowledgement store with the packet it writes
    # (asmh.evals.requirement_review); without it an ambiguous delivery is escalated, never repeated
    from asmh.evals.decision_acks import ensure_store
    ensure_store(state)
    req = state / "stakeholder-map-packet.owner-request.json"
    cli = _cli()
    assert cli.main(["export-request", "--kind", "stakeholder-map", "--packet", str(pf), "--runner", RUNNER,
                     "--out", str(req)]) == 0
    digest = record_digest(json.loads(req.read_text()))
    (owner / "in").mkdir()
    oreq = owner / "in" / req.name
    shutil.copyfile(req, oreq)
    env = owner / "decision.json"
    assert cli.main(["sign-offline", "--request", str(oreq), "--expect-digest", digest, "--credential-file",
                     str(cred), "--out", str(env)], confirm=_confirm) == 0
    back = runner / "incoming" / "stakeholder-map.owner-decision.json"
    back.parent.mkdir()
    shutil.copyfile(env, back)
    inner = json.loads(back.read_text())["decision"]
    return {"base": base, "runner": runner, "state": state, "ledger": ledger, "register": register, "req": req,
            "env": back, "dest": state / "stakeholder-map.json", "cred": cred, "digest": digest,
            "rid": json.loads(req.read_text())["request_id"],
            "expected": (json.dumps(inner, indent=1, sort_keys=True) + "\n").encode("utf-8")}


@pytest.fixture()
def world(tmp_path):
    return _world(tmp_path)


def _argv(w, *, env: Path | None = None, out: Path | None = None, ledger: Path | None = None) -> list[str]:
    return ["import-decision", "--request", str(w["req"]), "--decision", str(env or w["env"]), "--runner", RUNNER,
            "--register", str(w["register"]), "--ledger", str(ledger or w["ledger"]), "--out",
            str(out or w["dest"])]


def _import(w, **kw) -> int:
    try:
        return _cli().main(_argv(w, **kw))
    except OSError:                       # an unhandled I/O failure in the import is a failed attempt
        return -1


def _journal(w) -> dict | None:
    f = w["ledger"] / f"{w['rid']}.used"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except ValueError:
        return {"torn": True}


def _assert_delivered_once_and_final(w, note: str = ""):
    """The contract after any failure and an exact replay: the output holds exactly the signed decision, the journal
    is CONSUMED with nothing else left in the ledger or beside the output, and anything further is refused."""
    assert w["dest"].is_file(), f"{note}: the decision was not delivered"
    assert w["dest"].read_bytes() == w["expected"], note
    assert not Path(str(w["dest"]) + ".partial").exists(), note
    assert _import(w) == 2, f"{note}: a second import after delivery must be refused"
    assert w["dest"].read_bytes() == w["expected"], note
    # checkpoint 26 / CP25-02: the ledger keeps the delivery's protected receipt beside its journal (and nothing else)
    assert sorted(p.name for p in w["ledger"].iterdir()) == [f"{w['rid']}.receipt", f"{w['rid']}.used"], note
    assert (_journal(w) or {}).get("state") == "CONSUMED", note
    assert _od().delivery_status(w["ledger"], w["rid"])["receipt"] == "VALID", note


# --------------------------------------------------------------------------------------------- reviewer's repro
def test_existing_output_is_refused_before_consuming_and_the_same_envelope_then_delivers(world, capsys):
    """CP24-03 reproduction: a valid envelope with a pre-existing output path. The import fails; once the conflict is
    removed the retry of the SAME envelope must deliver (before: 'already used' and the output stayed missing)."""
    w = world
    w["dest"].write_text("someone else's file\n")
    assert _import(w) == 2
    assert "exists" in capsys.readouterr().err
    assert w["dest"].read_text() == "someone else's file\n"               # never overwritten
    assert list(w["ledger"].iterdir()) == []                              # nothing consumed
    w["dest"].unlink()
    assert _import(w) == 0, capsys.readouterr().err
    _assert_delivered_once_and_final(w, "retry after the conflict was removed")


def test_stale_partial_or_symlink_output_or_missing_directory_is_refused_before_consuming(world, capsys):
    w = world
    partial = Path(str(w["dest"]) + ".partial")
    partial.write_text("{")                                               # left by an earlier writer
    assert _import(w) == 2 and list(w["ledger"].iterdir()) == []
    partial.unlink()
    w["dest"].symlink_to(w["base"] / "elsewhere.json")                    # dangling link at the output name
    assert _import(w) == 2 and list(w["ledger"].iterdir()) == []
    assert not (w["base"] / "elsewhere.json").exists()
    w["dest"].unlink()
    assert _import(w, out=w["state"] / "no-such-dir" / "stakeholder-map.json") == 2
    assert list(w["ledger"].iterdir()) == []
    assert _import(w) == 0, capsys.readouterr().err
    _assert_delivered_once_and_final(w)


# --------------------------------------------------------------------------------------------- failure injection
_TRACED = ("open", "write", "fsync", "close", "link", "unlink", "rename", "replace")


def _install(root: str, mode: str, k: int, count: list) -> dict:
    """Patch os so that the k-th file-system step the import takes under `root` (an open of a path there, a write or
    fsync of a descriptor opened there, a link/unlink/rename/replace there) is killed (SIGKILL) before or after it
    runs, or fails with an injected OSError before it runs. Test instrumentation only: patches this process."""
    real = {n: getattr(os, n) for n in _TRACED}
    fds: set = set()

    def under(*ps) -> bool:
        for p in ps:
            try:
                if os.path.abspath(os.fsdecode(p)).startswith(root):
                    return True
            except TypeError:
                pass
        return False

    def step(name, traced, call):
        if not traced:
            return call()
        count[0] += 1
        if count[0] == k and mode == "before":
            os.kill(os.getpid(), signal.SIGKILL)
        if count[0] == k and mode == "raise":
            raise OSError(5, f"injected I/O error before {name} (step {k})")
        try:
            return call()
        finally:                         # killed after the step whether it succeeded or raised
            if count[0] == k and mode == "after":
                os.kill(os.getpid(), signal.SIGKILL)

    def p_open(path, flags, mode_=0o777, *a, **kw):
        fd = step("open", under(path) and kw.get("dir_fd") is None, lambda: real["open"](path, flags, mode_, *a, **kw))
        if under(path):
            fds.add(fd)
        return fd

    def p_close(fd):
        fds.discard(fd)
        return real["close"](fd)

    os.open = p_open
    os.close = p_close
    os.write = lambda fd, b: step("write", fd in fds, lambda: real["write"](fd, b))
    os.fsync = lambda fd: step("fsync", (fd if isinstance(fd, int) else fd.fileno()) in fds, lambda: real["fsync"](fd))
    os.link = lambda a, b, **kw: step("link", under(a, b), lambda: real["link"](a, b, **kw))
    os.unlink = lambda p, **kw: step("unlink", under(p), lambda: real["unlink"](p, **kw))
    os.rename = lambda a, b, **kw: step("rename", under(a, b), lambda: real["rename"](a, b, **kw))
    os.replace = lambda a, b, **kw: step("replace", under(a, b), lambda: real["replace"](a, b, **kw))
    return real


def _uninstall(real: dict) -> None:
    for n, f in real.items():
        setattr(os, n, f)


def _child(argv: list[str]) -> int:
    """Entry point of the killed subprocess: python -c 'import test_cp25_offline_import_durable as T; T._child(...)'."""
    root, mode, k = argv[0], argv[1], int(argv[2])
    count = [0]
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    _install(root, mode, k, count)
    rc = reviewer_cli.main(argv[3:])
    sys.stderr.write(f"\nSTEPS {count[0]}\n")
    sys.stderr.flush()
    return rc


def _run_child(w, mode: str, k: int) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(w["base"]), "LANG": "C.UTF-8",
           "PYTHONPATH": os.pathsep.join([str(ROOT), str(HERE)])}
    code = "import sys, test_cp25_offline_import_durable as T; sys.exit(T._child(sys.argv[1:]))"
    return subprocess.run([sys.executable, "-c", code, str(w["runner"]), mode, str(k), *_argv(w)], env=env,
                          cwd=str(w["base"]), capture_output=True, text=True, timeout=120)


def _steps(w) -> int:
    p = _run_child(w, "none", 0)
    assert p.returncode == 0, p.stderr
    return int(re.search(r"STEPS (\d+)", p.stderr).group(1))


def test_the_import_takes_durable_steps_under_the_runner_state(tmp_path):
    """The dry run the kill tests enumerate: every journal and output step is a traced file-system step."""
    w = _world(tmp_path / "dry")
    n = _steps(w)
    assert n >= 8, n
    _assert_delivered_once_and_final(w, "uninjected run")


@pytest.mark.parametrize("when", ["before", "after"])
def test_process_killed_at_every_step_then_exact_replay_delivers_exactly_once(tmp_path, when):
    """SIGKILL the importing process before / after EACH durable step (journal creation, its fsyncs, the staged
    output, the rename, the directory fsync, the CONSUMED mark), then replay the same envelope: the output is the
    signed decision, the journal CONSUMED, and nothing further is accepted. Only a committed delivery is final."""
    n = _steps(_world(tmp_path / "count"))
    failures = []
    for k in range(1, n + 1):
        w = _world(tmp_path / f"{when}-{k}")
        p = _run_child(w, when, k)
        assert p.returncode == -signal.SIGKILL, (k, p.returncode, p.stderr[-2000:])
        before = (_journal(w) or {}).get("state")
        rc = _import(w)
        try:
            assert rc == 0 or before == "CONSUMED", f"replay refused (rc {rc}) though journal was {before}"
            _assert_delivered_once_and_final(w, f"killed {when} step {k}/{n}")
        except AssertionError as e:
            failures.append(f"step {k}: " + " | ".join(str(e).splitlines()[:2]))
    assert not failures, "\n".join(failures)


def test_injected_io_error_at_every_step_then_exact_replay_delivers_exactly_once(tmp_path):
    """An I/O error (EIO) before each durable step, in process; the retry of the same envelope delivers it once."""
    n = _steps(_world(tmp_path / "count"))
    failures = []
    for k in range(1, n + 1):
        w = _world(tmp_path / f"raise-{k}")
        count = [0]
        real = _install(str(w["runner"]), "raise", k, count)
        try:
            rc1 = _import(w)
        finally:
            _uninstall(real)
        before = (_journal(w) or {}).get("state")
        try:
            if rc1 == 0:                 # the import tolerated the error (e.g. a staged copy it could not re-read)
                _assert_delivered_once_and_final(w, f"EIO before step {k}/{n} tolerated")
                continue
            rc = _import(w)
            assert rc == 0 or before == "CONSUMED", f"replay refused (rc {rc}) though journal was {before}"
            _assert_delivered_once_and_final(w, f"EIO before step {k}/{n}")
        except AssertionError as e:
            failures.append(f"step {k}: " + " | ".join(str(e).splitlines()[:2]))
    assert not failures, "\n".join(failures)


# --------------------------------------------------------------------------------------------- binding of a resume
def _fail_staging(w) -> None:
    """One attempt that gets past every check and then fails creating the staged output ``<out>.partial`` (an
    injected EIO on its open, whichever API opens it)."""
    import builtins
    real_open, real_bopen = os.open, builtins.open

    def refuse(path):
        if str(path).endswith(".partial"):
            raise OSError(5, "injected EIO creating the staged output")

    def p_open(path, flags, *a, **kw):
        refuse(path)
        return real_open(path, flags, *a, **kw)

    def p_bopen(file, *a, **kw):
        if isinstance(file, (str, bytes, os.PathLike)):
            refuse(os.fsdecode(file))
        return real_bopen(file, *a, **kw)
    os.open, builtins.open = p_open, p_bopen
    try:
        assert _import(w) != 0
    finally:
        os.open, builtins.open = real_open, real_bopen


def _second_envelope(w) -> Path:
    """Another validly signed envelope for the SAME request (the owner signed twice), via the module API."""
    od, cli = _od(), _cli()
    req = json.loads(w["req"].read_text())
    cred = load_credential(w["cred"])
    inner = cli.stakeholder_map(cred, req["packet"], confirm=_confirm)
    from datetime import datetime, timezone
    env = od.seal(req, inner, cred, now=datetime.now(timezone.utc) + timedelta(seconds=7))
    out = w["runner"] / "incoming" / "second.owner-decision.json"
    out.write_text(json.dumps(env))
    assert record_digest(env) != record_digest(json.loads(w["env"].read_text()))
    return out


def test_a_failed_delivery_resumes_only_for_the_same_envelope_and_output(world, capsys):
    w = world
    _fail_staging(w)
    if _journal(w) is not None:
        assert _journal(w).get("state") != "CONSUMED"
    assert not w["dest"].exists()
    # a different valid envelope for the same request: refused while the first is pending
    other = _second_envelope(w)
    assert _import(w, env=other) == 2 and not w["dest"].exists()
    # FOREIGN DIGEST: the same signed content with other envelope bytes (an added field) - another envelope
    tweaked = w["runner"] / "incoming" / "tweaked.json"
    tweaked.write_text(json.dumps({**json.loads(w["env"].read_text()), "note": "x"}))
    assert _import(w, env=tweaked) == 2 and not w["dest"].exists()
    # ALTERNATE PATH/ROOT: the same envelope to another output path
    alt = w["state"] / "elsewhere.json"
    assert _import(w, out=alt) == 2 and not alt.exists() and not w["dest"].exists()
    # the exact replay delivers
    assert _import(w) == 0, capsys.readouterr().err
    _assert_delivered_once_and_final(w)
    # once CONSUMED: the other envelope, the same envelope after the channel took the file, another path: refused
    w["dest"].rename(w["dest"].with_name("stakeholder-map.json.ingested-x"))
    assert _import(w, env=other) == 2 and _import(w) == 2 and _import(w, out=alt) == 2
    assert not w["dest"].exists() and not alt.exists()
    assert "already used" in capsys.readouterr().err


def test_output_taken_by_the_channel_before_the_final_mark_is_not_delivered_again(tmp_path):
    """Killed right after the output was renamed into place (before the journal says CONSUMED) and the channel then
    moved the file aside as ingested: the replay must not deliver it a second time; it finalises and refuses."""
    w = _world(tmp_path / "count")
    n = _steps(w)
    hit = False
    for k in range(1, n + 1):
        w = _world(tmp_path / f"after-{k}")
        p = _run_child(w, "after", k)
        assert p.returncode == -signal.SIGKILL
        if w["dest"].exists() and (_journal(w) or {}).get("state") != "CONSUMED":
            hit = True
            assert w["dest"].read_bytes() == w["expected"]
            from asmh.evals.review_files import move_aside
            assert move_aside(w["dest"], w["dest"].read_bytes(), "ingested")    # what the channel does once judged
            assert _import(w) == 2
            assert not w["dest"].exists()                                 # not delivered twice
            assert (_journal(w) or {}).get("state") == "CONSUMED"
            assert _import(w) == 2 and not w["dest"].exists()
    assert hit, "no kill point between the publication and the final mark"


# --------------------------------------------------------------------------------------------- journal trust probes
def test_journal_probes_absent_ledger_empty_and_altered_journal(world, capsys):
    w = world
    # ABSENT: no ledger directory -> refused, nothing delivered
    shutil.rmtree(w["ledger"])
    assert _import(w) == 2 and not w["dest"].exists()
    w["ledger"].mkdir(mode=0o700)
    # EMPTY: an empty journal for this request -> refused (never treated as fresh), nothing delivered
    j = w["ledger"] / f"{w['rid']}.used"
    j.write_text("")
    assert _import(w) == 2 and not w["dest"].exists()
    j.unlink()
    # ALTERED TOGETHER WITH ITS OWN METADATA: a pending journal rewritten (consistently) to name another output and
    # another envelope digest -> the same envelope to the real output is refused; nothing is written anywhere
    _fail_staging(w)
    doc = _journal(w)
    assert doc is not None and doc.get("state") in ("RECORDED", "PUBLISHED")
    alt = w["state"] / "elsewhere.json"
    doc.update(out=str(alt), envelope_digest="sha256:" + "0" * 64)
    j.write_text(json.dumps(doc, sort_keys=True))
    assert _import(w) == 2
    assert not w["dest"].exists() and not alt.exists()
    # a legacy (checkpoint 24) used-entry without a journal state is a final use: refused
    j.write_text(json.dumps({"request_digest": w["digest"], "used_at": "2026-12-19T00:00:00Z"}))
    assert _import(w) == 2 and not w["dest"].exists()
    assert "already used" in capsys.readouterr().err


def test_expiry_still_applies_to_a_replay(world):
    """The replay is checked like a first import: after the request's expiry a pending journal is never finished."""
    w = world
    _fail_staging(w)
    od = _od()
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    req = json.loads(w["req"].read_text())
    from datetime import datetime, timezone
    late = datetime.strptime(req["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    with pytest.raises(Exception, match="expired"):
        od.import_decision(req, json.loads(w["env"].read_text()),
                           ReviewerTrust(ReviewerRegister.load(w["register"])), runner=RUNNER, ledger=w["ledger"],
                           out=w["dest"], now=late + timedelta(seconds=1))
    assert not w["dest"].exists()


def test_a_staged_copy_lost_before_its_rename_is_staged_again_and_delivered(world, capsys):
    """PUBLISHED (staged, fsynced) and the rename failed; the staged file then disappears with no sign the channel took
    anything: the exact replay stages the same bytes again and delivers them (a decision is never lost)."""
    w = world
    real_rename, real_link = os.rename, os.link

    def p_rename(a, b, **kw):
        if str(a).endswith(".partial"):
            raise OSError(5, "injected EIO on the rename into place")
        return real_rename(a, b, **kw)

    def p_link(a, b, **kw):          # checkpoint 26 / CP25-02: the publication is a no-clobber link, not a rename
        if str(a).endswith(".partial"):
            raise OSError(5, "injected EIO on the link into place")
        return real_link(a, b, **kw)
    os.rename, os.link = p_rename, p_link
    try:
        assert _import(w) == 2
    finally:
        os.rename, os.link = real_rename, real_link
    assert (_journal(w) or {}).get("state") == "PUBLISHED" and not w["dest"].exists()
    Path(str(w["dest"]) + ".partial").unlink()
    assert _import(w) == 0, capsys.readouterr().err
    _assert_delivered_once_and_final(w)


def test_concurrent_imports_of_the_same_envelope_deliver_once(tmp_path):
    w = _world(tmp_path / "w")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(w["base"]), "LANG": "C.UTF-8",
           "PYTHONPATH": os.pathsep.join([str(ROOT), str(HERE)])}
    code = "import sys, test_cp25_offline_import_durable as T; sys.exit(T._child(sys.argv[1:]))"
    procs = [subprocess.Popen([sys.executable, "-c", code, str(w["runner"]), "none", "0", *_argv(w)], env=env,
                              cwd=str(w["base"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(4)]
    rcs = sorted(p.wait(timeout=120) for p in procs)
    assert rcs == [0, 2, 2, 2], rcs
    _assert_delivered_once_and_final(w, "concurrent")
