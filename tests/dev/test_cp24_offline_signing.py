"""Checkpoint 24 / CP23-05: the owner signs off the runner. The owner's OWNER_APPROVER key never sits on the builder
machine or any runner; the runner exports an exact, digest-bound decision REQUEST, the owner verifies it with a
standalone verifier and signs it offline on their own machine, only the signed decision travels back, and the runner
imports it after checking the registered ACTIVE public key, the exact scope, the expiry and single use.

Before (067e738): the trial plan section 5.1 and the driver's OWNER-STEPS.txt / ``owner_steps`` commands told the
owner to run ``tools/reviewer_cli.py stakeholder-map|requirement-review --credential-file "$ASMH_REVIEWER_CREDENTIAL_FILE"``
ON THE RUNNER, as the runner user, against the runner's packet paths: the highest-trust key inside the account that
controls the archive and gate state it signs. reviewer_cli had no export / standalone verify / offline sign / import
steps, and nothing bound a signed decision to one exported request, a runner, an expiry or a single use.

Trust anchors (what the import trusts, who can write it):
* the reviewer register given as --register: the copy of the PROTECTED governance ref's register the workflow fetches
  ($ASMH_REVIEWER_REGISTER; owner-written). Only SSH-ED25519 entries verify without a secret, so the runner never
  needs (or gets) the owner's key; an HMAC owner credential is refused at signing time.
* the runner's OWN copy of the request it exported (in the paid run's state directory, writable only by the paid
  runner's OS user once the owner separated it): the transferred copy is never trusted; every field of the signed
  decision must equal the runner's copy (request digest, packet digest, kind, scope, runner, expiry).
* the single-use ledger directory (same state directory, same writer). A rollback of the ledger is bounded by the
  request's expiry (24 h at most) and by the channel's own one-ask-once rules; recorded as a residual.
Probes: ABSENT (no decision / no ledger / no register -> refused), EMPTY (empty decision, empty register -> refused),
OLDER COPY (a decision for an earlier request, a replayed decision -> refused), ALTERED TOGETHER WITH ITS METADATA (a
packet changed with its packet digest and scope recomputed -> the expected request digest and the runner's own copy
refuse it), ALTERNATE PATH/ROOT (another runner's request, another review's request -> scope mismatch refused).

Synthetic keys only (ssh-keygen, empty passphrase, in tmp): never a real key, never ~/.config/asmh.
"""
from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, REGISTER_FORMAT, ReviewerRegister,
                                  ReviewerTrust, _provision_ssh, load_credential, provision)
from asmh.req.api import review_packet, stakeholder_map_packet, verify_review_decision, verify_stakeholder_map
from asmh.req.records import spec_binding
from asmh.req.review import set_digest, set_entries

ROOT = Path(__file__).resolve().parents[2]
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


def _key(d: Path, identity: str = OWNER, role: str = OWNER_APPROVER):
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    entry = _provision_ssh(d / f"{identity}.json", identity, role, now=None, passphrase="")
    return entry, d / f"{identity}.json"


def _register(path: Path, entries: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": entries}))
    return path


def _map_packet(project: str = "prj-1") -> dict:
    return stakeholder_map_packet(project, [{"class": "end_user", "status": "SIMULATED", "reason": "public task"},
                                            {"class": "operator", "status": "NOT_APPLICABLE", "reason": "none"}])


def _review_packet(project: str = "prj-1", review: str = "rv-1", ask: str = "apr-1") -> dict:
    # real digests: a packet that does not show what it binds is not signed (CP33-IR03)
    req = {"id": "R1", "version": 1, "title": "add", "statement": "GET /add returns the sum", "kind": "FUNCTIONAL",
           "priority": "MUST", "acceptance_criteria": ["200 {sum}"]}
    entries = set_entries([("R1", req)], spec_binding, lambda _r: [])
    rv = {"project_id": project, "set_digest": set_digest(entries, None), "items": ["R1:correct", "SET:complete"],
          "set": entries}
    return review_packet(review, rv, {"R1": req}, "sha256:" + "b" * 64, ask)


@pytest.fixture()
def world(tmp_path):
    """A runner state dir (packet, ledger), a governance register copy outside it, and the owner's machine dir holding
    only the synthetic key."""
    runner = tmp_path / "runner"
    state = runner / "state" / "requirement-review" / "prj-1"
    state.mkdir(parents=True, mode=0o700)
    ledger = runner / "state" / "owner-decisions-used"
    ledger.mkdir(mode=0o700)
    owner = tmp_path / "owner-machine"
    entry, cred = _key(owner / "keys")
    register = _register(tmp_path / "governance-ref" / "register.json", [entry])
    return {"tmp": tmp_path, "runner": runner, "state": state, "ledger": ledger, "owner": owner, "cred": cred,
            "register": register, "entry": entry}


def _export(w, packet: dict, name: str = "stakeholder-map-packet.json", kind: str = "stakeholder-map",
            runner: str = RUNNER) -> tuple[Path, str]:
    pf = w["state"] / name
    pf.write_text(json.dumps(packet))
    req = pf.with_name(pf.stem + ".owner-request.json")
    cli = _cli()
    assert cli.main(["export-request", "--kind", kind, "--packet", str(pf), "--runner", runner, "--out",
                     str(req)]) == 0
    return req, record_digest(json.loads(req.read_text()))


def _transfer(src: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    shutil.copyfile(src, dst)
    return dst


def _sign(w, req: Path, digest: str, out: Path, extra=()) -> int:
    return _cli().main(["sign-offline", "--request", str(req), "--expect-digest", digest, "--credential-file",
                        str(w["cred"]), "--out", str(out), *extra], confirm=_confirm)


def _import(w, req: Path, decision: Path, out: Path, runner: str = RUNNER, register: Path | None = None) -> int:
    return _cli().main(["import-decision", "--request", str(req), "--decision", str(decision), "--runner", runner,
                        "--register", str(register or w["register"]), "--ledger", str(w["ledger"]), "--out",
                        str(out)])


def _trust(w):
    return ReviewerTrust(ReviewerRegister.load(w["register"]))


# --------------------------------------------------------------------------------------------- round trip
def test_round_trip_stakeholder_map_export_verify_sign_offline_import(world, capsys):
    w = world
    packet = _map_packet()
    req, digest = _export(w, packet)
    out = capsys.readouterr().out
    assert digest in out and "request_id" in out            # the job log shows the digest the owner compares
    owner_req = _transfer(req, w["owner"] / "inbox")
    assert _cli().main(["verify-request", "--request", str(owner_req), "--expect-digest", digest]) == 0
    shown = capsys.readouterr().out
    assert "stakeholder-map" in shown and RUNNER in shown and packet["digest"] in shown
    signed = w["owner"] / "outbox" / "decision.json"
    signed.parent.mkdir()
    assert _sign(w, owner_req, digest, signed) == 0
    env = json.loads(signed.read_text())
    assert env["body"]["request_digest"] == digest and env["body"]["packet_digest"] == record_digest(packet)
    assert "packet" not in env and "ssh_private_key" not in signed.read_text()      # only the signed decision travels
    back = _transfer(signed, w["runner"] / "incoming")
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, back, dest) == 0
    inner = json.loads(dest.read_text())
    body = verify_stakeholder_map(inner, _trust(w), project_id="prj-1")   # what the channel ingests verifies as is
    assert body["map"] == packet["map"] and body["confirmed_by"]["identity"] == OWNER
    # consumed once: one journal, CONSUMED, and (checkpoint 26 / CP25-02) its protected delivery receipt
    rid = json.loads(Path(req).read_text())["request_id"]
    assert sorted(p.name for p in w["ledger"].iterdir()) == [f"{rid}.receipt", f"{rid}.used"]
    assert json.loads((w["ledger"] / f"{rid}.used").read_text())["state"] == "CONSUMED"


def test_round_trip_requirement_review(world):
    w = world
    packet = _review_packet()
    req, digest = _export(w, packet, name="packet.json", kind="requirement-review")
    owner_req = _transfer(req, w["owner"] / "inbox")
    signed = w["owner"] / "decision.json"
    assert _sign(w, owner_req, digest, signed,
                 extra=[a for i in packet["items"] for a in ("--verdict", f"{i}=PASS:read {i}")]) == 0
    dest = w["state"] / "decision.json"
    assert _import(w, req, _transfer(signed, w["runner"] / "in"), dest) == 0
    body = verify_review_decision(json.loads(dest.read_text()), _trust(w), project_id="prj-1", review_id="rv-1",
                                  set_digest=packet["set_digest"], binding=packet["binding"],
                                  items=list(packet["items"]), ask="apr-1")
    assert {v["verdict"] for v in body["verdicts"].values()} == {"PASS"}


# --------------------------------------------------------------------------------------------- tampering
def test_tampered_packet_is_refused_by_the_standalone_verifier_the_signer_and_the_import(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    owner_req = _transfer(req, w["owner"] / "inbox")
    r = json.loads(owner_req.read_text())
    r["packet"]["map"][0]["status"] = "CONSULTED"                       # changed in transit, digests left alone
    owner_req.write_text(json.dumps(r))
    assert _cli().main(["verify-request", "--request", str(owner_req), "--expect-digest", digest]) == 2
    assert "packet digest" in capsys.readouterr().err
    out = w["owner"] / "d.json"
    assert _sign(w, owner_req, digest, out) == 2 and not out.exists()
    # ALTERED TOGETHER WITH ITS OWN METADATA: packet, its map digest, the packet digest and the scope recomputed
    r["packet"]["digest"] = record_digest({"map": r["packet"]["map"]})
    r["packet_digest"] = record_digest(r["packet"])
    r["scope"] = _od().scope_of("stakeholder-map", r["packet"])
    owner_req.write_text(json.dumps(r))
    forged = record_digest(r)
    assert _cli().main(["verify-request", "--request", str(owner_req), "--expect-digest", digest]) == 2
    assert "digest" in capsys.readouterr().err                           # not the digest the runner printed
    # an owner who signs the altered request anyway (its own digest) still cannot get it applied on the runner
    assert _sign(w, owner_req, forged, out) == 0
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest) == 2 and not dest.exists()
    assert "request" in capsys.readouterr().err
    assert list(w["ledger"].iterdir()) == []


def test_signed_decision_altered_on_the_way_back_is_refused(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    out = w["owner"] / "d.json"
    assert _sign(w, _transfer(req, w["owner"] / "in"), digest, out) == 0
    env = json.loads(out.read_text())
    env["decision"]["body"]["map"][0]["status"] = "CONSULTED"
    out.write_text(json.dumps(env))
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest) == 2 and not dest.exists()


# --------------------------------------------------------------------------------------------- keys
def test_wrong_key_signature_over_the_registered_signers_body_is_refused(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    out = w["owner"] / "d.json"
    assert _sign(w, _transfer(req, w["owner"] / "in"), digest, out) == 0
    _, other = _key(w["tmp"] / "attacker", identity=OWNER)              # same identity, another key
    oc = load_credential(other)
    env = json.loads(out.read_text())
    env["signature"] = oc.sign(env["body"])                              # body still names the registered key id
    out.write_text(json.dumps(env))
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest) == 2 and not dest.exists()
    assert "signature invalid" in capsys.readouterr().err


def test_unregistered_key_is_refused(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    _, other = _key(w["tmp"] / "other-owner", identity="owner-not-registered")
    out = w["owner"] / "d.json"
    assert _cli().main(["sign-offline", "--request", str(_transfer(req, w["owner"] / "in")), "--expect-digest",
                        digest, "--credential-file", str(other), "--out", str(out)], confirm=_confirm) == 0
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest) == 2 and not dest.exists()
    assert "not registered" in capsys.readouterr().err


def test_revoked_key_and_absent_or_empty_register_are_refused(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    out = w["owner"] / "d.json"
    assert _sign(w, _transfer(req, w["owner"] / "in"), digest, out) == 0
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest, register=w["tmp"] / "absent.json") == 2
    assert _import(w, req, out, dest, register=_register(w["tmp"] / "empty" / "r.json", [])) == 2
    revoked = ReviewerRegister.load(w["register"]).revoke(w["entry"]["key_id"], "test")
    rp = w["tmp"] / "revoked" / "r.json"
    rp.parent.mkdir()
    rp.write_text(json.dumps(revoked.dump()))
    assert _import(w, req, out, dest, register=rp) == 2
    assert not dest.exists() and list(w["ledger"].iterdir()) == []


def test_hmac_owner_credential_is_refused_for_offline_signing(world, capsys):
    """The runner verifies with the register alone: an HMAC owner key would have to be on the runner to verify."""
    w = world
    req, digest = _export(w, _map_packet())
    hk = w["tmp"] / "hmac-keys"
    hk.mkdir(mode=0o700)
    provision(hk / "h.json", "owner-hmac", OWNER_APPROVER)
    out = w["owner"] / "d.json"
    assert _cli().main(["sign-offline", "--request", str(_transfer(req, w["owner"] / "in")), "--expect-digest",
                        digest, "--credential-file", str(hk / "h.json"), "--out", str(out)], confirm=_confirm) == 2
    assert "SSH-ED25519" in capsys.readouterr().err and not out.exists()


# --------------------------------------------------------------------------------------------- expiry, replay, scope
def test_expired_request_is_refused_by_signer_and_import(world):
    w = world
    od = _od()
    packet = _map_packet()
    t0 = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    req = od.build_request("stakeholder-map", packet, runner=RUNNER, ttl_s=3600, now=t0)
    cred = load_credential(w["cred"])
    with pytest.raises(ValidationError, match="expired"):
        od.check_request(req, expect_digest=record_digest(req), now=t0 + timedelta(hours=2))
    env = od.seal(req, _cli().stakeholder_map(cred, packet, confirm=_confirm), cred, now=t0 + timedelta(minutes=5))
    ledger = w["ledger"]
    with pytest.raises(PolicyDenied, match="expired"):
        od.import_decision(req, env, _trust(w), runner=RUNNER, ledger=ledger, now=t0 + timedelta(hours=1, seconds=1))
    assert list(ledger.iterdir()) == []
    # the TTL is capped: a runner cannot ask for a week-long authorization
    with pytest.raises(ValidationError, match="ttl"):
        od.build_request("stakeholder-map", packet, runner=RUNNER, ttl_s=8 * 86400, now=t0)
    # the decision's own expiry must be the request's (an owner cannot be made to sign a longer one)
    env2 = json.loads(json.dumps(env))
    env2["body"]["expires_at"] = "2027-12-31T00:00:00Z"
    with pytest.raises(PolicyDenied):
        od.import_decision(req, env2, _trust(w), runner=RUNNER, ledger=ledger, now=t0 + timedelta(minutes=10))
    # inside the window it applies
    assert od.import_decision(req, env, _trust(w), runner=RUNNER, ledger=ledger,
                             out=w["state"] / "stakeholder-map.json", now=t0 + timedelta(minutes=10))


def test_replayed_decision_is_refused_single_use(world, capsys):
    w = world
    req, digest = _export(w, _map_packet())
    out = w["owner"] / "d.json"
    assert _sign(w, _transfer(req, w["owner"] / "in"), digest, out) == 0
    dest = w["state"] / "stakeholder-map.json"
    assert _import(w, req, out, dest) == 0
    dest.rename(dest.with_name("stakeholder-map.json.ingested-x"))      # the channel consumed it
    assert _import(w, req, out, dest) == 2 and not dest.exists()
    assert "already used" in capsys.readouterr().err
    # a second, different decision for the same request is a replay of the request too
    out2 = w["owner"] / "d2.json"
    assert _sign(w, _transfer(req, w["owner"] / "in2"), digest, out2) == 0
    assert _import(w, req, out2, dest) == 2 and not dest.exists()


def test_scope_mismatch_another_review_another_runner_another_kind_is_refused(world, capsys):
    w = world
    req1, d1 = _export(w, _review_packet(ask="apr-1"), name="packet.json", kind="requirement-review")
    out = w["owner"] / "d.json"
    items = [a for i in _review_packet()["items"] for a in ("--verdict", f"{i}=PASS:ok")]
    assert _sign(w, _transfer(req1, w["owner"] / "in"), d1, out, extra=items) == 0
    # OLDER COPY / another ask of the same review: the runner's current request is a new one
    req2, _ = _export(w, _review_packet(ask="apr-2"), name="packet2.json", kind="requirement-review")
    dest = w["state"] / "decision.json"
    assert _import(w, req2, out, dest) == 2 and not dest.exists()
    # ALTERNATE ROOT: the right request, imported on another runner
    assert _import(w, req1, out, dest, runner="asmh-free-test") == 2 and not dest.exists()
    # a request exported for another runner never applies here even with its own decision
    req3, d3 = _export(w, _map_packet(), runner="asmh-other")
    out3 = w["owner"] / "d3.json"
    assert _sign(w, _transfer(req3, w["owner"] / "in3"), d3, out3) == 0
    assert _import(w, req3, out3, w["state"] / "stakeholder-map.json") == 2
    assert list(w["ledger"].iterdir()) == []
    # valid control: the right request, on the right runner, applies
    assert _import(w, req1, out, dest) == 0


def test_empty_or_absent_decision_and_ledger_fail_closed(world):
    w = world
    req, digest = _export(w, _map_packet())
    dest = w["state"] / "stakeholder-map.json"
    empty = w["runner"] / "empty.json"
    empty.write_text("")
    assert _import(w, req, empty, dest) == 2
    assert _import(w, req, w["runner"] / "absent.json", dest) == 2
    out = w["owner"] / "d.json"
    assert _sign(w, _transfer(req, w["owner"] / "in"), digest, out) == 0
    shutil.rmtree(w["ledger"])
    assert _import(w, req, out, dest) == 2 and not dest.exists()          # no ledger: no single use proof


def test_independent_verifier_key_cannot_sign_the_owners_stakeholder_map(world):
    w = world
    entry, iv = _key(w["tmp"] / "iv", identity="iv-test", role=INDEPENDENT_VERIFIER)
    _register(w["register"], [w["entry"], entry])
    req, digest = _export(w, _map_packet())
    out = w["owner"] / "d.json"
    assert _cli().main(["sign-offline", "--request", str(_transfer(req, w["owner"] / "in")), "--expect-digest",
                        digest, "--credential-file", str(iv), "--out", str(out)], confirm=_confirm) == 2
    assert not out.exists()


# --------------------------------------------------------------------------------------------- no runner state
def _pty_run(argv: list[str], env: dict, cwd: Path, timeout: float = 60.0) -> tuple[int, str]:
    """Run the CLI on a pseudo-terminal (the real _tty_confirm path) and type the confirmation phrase it asks for."""
    master, slave = pty.openpty()
    p = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=cwd, close_fds=True)
    os.close(slave)
    buf, typed, end = b"", False, time.monotonic() + timeout
    try:
        while time.monotonic() < end:
            r, _, _ = select.select([master], [], [], 0.5)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                m = re.search(rb"Type exactly: ([^\r\n]+)\r?\n", buf)
                if m and not typed:
                    os.write(master, m.group(1).strip() + b"\n")
                    typed = True
            elif p.poll() is not None:
                break
        return p.wait(timeout=10), buf.decode("utf-8", "replace")
    finally:
        os.close(master)
        if p.poll() is None:
            p.kill()


def test_signing_runs_with_no_runner_state_a_temp_home_and_no_asmh_environment(world, tmp_path):
    w = world
    req, digest = _export(w, _map_packet())
    owner_req = _transfer(req, w["owner"] / "inbox")
    # the runner's state is gone while the owner signs: unreadable and moved away
    hidden = w["tmp"] / "runner-hidden"
    os.chmod(w["runner"], 0o000)
    w["runner"].rename(hidden)
    home = tmp_path / "owner-home"
    home.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8"}     # no ASMH_*, no PYTHONPATH
    assert not any(k.startswith("ASMH") for k in env)
    out = w["owner"] / "outbox" / "decision.json"
    out.parent.mkdir()
    try:
        rc, log = _pty_run([sys.executable, "-I", str(ROOT / "tools" / "reviewer_cli.py"), "sign-offline",
                            "--request", str(owner_req), "--expect-digest", digest, "--credential-file",
                            str(w["cred"]), "--out", str(out)], env, cwd=w["owner"])
    finally:
        hidden.rename(w["runner"])
        os.chmod(w["runner"], 0o700)
    assert rc == 0, log
    assert out.is_file() and list(home.iterdir()) == [], (log, list(home.iterdir()))   # nothing written to HOME
    assert _import(w, req, out, w["state"] / "stakeholder-map.json") == 0


# --------------------------------------------------------------------------------------------- owner steps
def test_owner_steps_never_put_the_owner_key_on_the_runner(tmp_path):
    """The steps the trial prints for the owner: export on the runner, sign offline on the owner's machine, import on
    the runner. No runner command takes a credential; the signing command names only the transferred request."""
    from asmh.evals.requirement_review import owner_steps
    d = tmp_path / "rr" / "prj-1"
    d.mkdir(parents=True)
    (d / "stakeholder-map-packet.json").write_text(json.dumps(_map_packet()))
    (step,) = owner_steps(tmp_path / "rr", "prj-1")
    assert set(("export", "sign_offline", "import")) <= set(step), step
    assert "--credential-file" not in step["export"] and "--credential-file" not in step["import"]
    assert "export-request" in step["export"] and "import-decision" in step["import"]
    assert "sign-offline" in step["sign_offline"] and str(tmp_path) not in step["sign_offline"]
    assert "command" not in step                       # the old on-runner signing command is gone
