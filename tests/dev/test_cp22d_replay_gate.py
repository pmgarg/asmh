"""Checkpoint 22 FEVALS-05, owner decision 2026-12-18 10:24 UTC ("Approve Option A with additional safeguards"): the
$0 replay gate blocks paid execution when a NEW check refuses previously verified, cryptographically bound PASS
evidence (NEW_CHECK_REFUSES_BOUND_POSITIVE, blocking); STRENGTHENED stays for unconfirmed legacy evidence (listed,
non-blocking); the block is released only by an owner invalidation signed with an OWNER_APPROVER key of the
governance ref's reviewer register, bound to the exact case, evidence, reason and check; every paid entry point
refuses without a fresh passing replay record of the same commit (asmh.evals.replay_gate).

Zero cost: synthetic archives (tests/dev/test_cp20_replay_authority.py), synthetic SSH-ED25519 and HMAC keys in a
test register under tmp_path, no model call, no runner key."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.core.api import PolicyDenied
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, REGISTER_FORMAT, ReviewerRegister,
                                  ReviewerTrust, _provision_ssh, load_credential, provision)
from asmh.evals.run_archive import INVALIDATIONS_FORMAT, replay
from tests.dev.test_cp20_replay_authority import (OB, _archive, _case, _evidence, _rows, run)  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

ROOT = Path(__file__).resolve().parents[2]
NEW = "NEW_CHECK_REFUSES_BOUND_POSITIVE"


@pytest.fixture(autouse=True)
def seal_key(tmp_path, monkeypatch):
    """This test's runner seal key (never the real runner config directory) and no Actions run id."""
    path = tmp_path / "runner-config" / "asmh" / "run-archive-seal.key"
    old = os.environ.get(RA.SEAL_KEY_ENV)
    os.environ[RA.SEAL_KEY_ENV] = str(path)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.delenv(TR.REVIEWER_REGISTER_ENV, raising=False)
    yield path
    if old is None:
        os.environ.pop(RA.SEAL_KEY_ENV, None)
    else:
        os.environ[RA.SEAL_KEY_ENV] = old


def _new_check(monkeypatch, *, old_ok=True):
    """The current analysis: the archived check `operation` still accepts, a check the archive did not have refuses
    (run 44's class)."""
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": old_ok, "detail": ""},
                                "a_new_check": {"ok": False, "detail": "x"}}})


def _ssh(tmp_path: Path, identity: str, role: str = OWNER_APPROVER):
    path = tmp_path / "keys" / f"{identity}.cred"
    path.parent.mkdir(parents=True, exist_ok=True)
    return _provision_ssh(path, identity, role, now=None, passphrase=""), load_credential(path)


def _register(path: Path, *entries) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": list(entries)}))
    return path


def _sign(case, cred, *, checks=("a_new_check",), defective=True, **over):
    body = RG.invalidation_body(case, checks=checks, reason="the test asserts an unobservable effect", ref="RM-x",
                                defective_test=defective, identity=cred.identity, role=OWNER_APPROVER,
                                key_id=cred.key_id)
    body.update(over)
    return RG.sign_invalidation(body, cred, lambda s: RG.invalidation_phrase(body))


def _raw(body, cred):
    """A record signed with `cred` whatever role it names (sign_invalidation refuses non-owner credentials)."""
    return {"body": body, "confirmation": {"phrase": RG.invalidation_phrase(body), "method": "interactive"},
            "signature": cred.sign(body)}


def _gov_trust(tmp_path, *entries):
    reg = _register(tmp_path / "runner-temp" / "reviewer-register.json", *entries)
    return ReviewerTrust(TR.governance_register(reg, checkout=ROOT)), reg


# ---------------------------------------------------------------------------------------- 1. the classification
def test_a_new_check_refusing_a_bound_positive_blocks_the_paid_run(run, monkeypatch):
    """Run 44's class: verified PASS evidence bound to the exact test, refused only by a check the archive did not
    have. Before FEVALS-05 this was STRENGTHENED and the gate passed."""
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "new")
    _new_check(monkeypatch)
    c = _case(d)
    assert c["evidence_authority"] == "PASS" and c["bound_positive"] and c["refused_by"] == ["a_new_check"]
    assert c["classification"] == NEW
    assert NEW in RA.BLOCKING and "REGRESSION" in RA.BLOCKING
    r = replay(run.tmp / "archive")
    assert not r["ok"] and [x["classification"] for x in r["false_refusals"]] == [NEW]


def test_unconfirmed_legacy_evidence_refused_by_a_new_check_stays_strengthened_and_listed(run, monkeypatch):
    """The distinction between verified historical evidence and unconfirmed legacy evidence is kept: no signed
    evidence archived (the id is not in the store) is UNCONFIRMED, its refusal by a new check STRENGTHENED: listed,
    not blocking."""
    d = _archive(run, "legacy")                                   # the evidence id was never appended to the store
    _new_check(monkeypatch)
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and not c["bound_positive"]
    assert c["classification"] == "STRENGTHENED"
    r = replay(run.tmp / "archive")
    assert r["ok"] and [x["classification"] for x in r["refusals"]] == ["STRENGTHENED"] and not r["false_refusals"]


def test_a_plain_json_invalidation_releases_nothing(run, monkeypatch, tmp_path):
    """Before FEVALS-05 a `defective_test: true` line in the dispatched checkout's evals/replay/invalidated.json made the
    refusal a CORRECT_REJECTION, and a plain evidence invalidation turned a REGRESSION into UNCONFIRMED: whoever
    pushed the branch could invalidate a test to bypass the gate. Unsigned entries still keep evidence out of the
    bound-positive count (never a vacuous positive) but never release a block."""
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "plain")
    _new_check(monkeypatch)
    plain = {"run": "plain", "obligation": OB, "reason": "defective test", "ref": "RM-x", "defective_test": True}
    c = _case(d, [plain])
    assert c["classification"] == NEW and c["evidence_authority"] == "EXCLUDED" and c["gate_bound_positive"]
    assert "unsigned" in " ".join(x["why"] for x in c["invalidations"]["refused"])
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [plain]}))
    r = replay(run.tmp / "archive", invalidations=f)
    assert not r["ok"] and r["bound_positives"] == 0 and [x["classification"] for x in r["false_refusals"]] == [NEW]
    # the same for a REGRESSION of an existing check, with an evidence invalidation (no defective_test)
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": False, "detail": "now refused"}}})
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [
        {"run": "plain", "evidence_ids": c["evidence_ids"], "reason": "vacuous", "ref": "RM-43"}]}))
    r = replay(run.tmp / "archive", invalidations=f)
    assert not r["ok"] and [x["classification"] for x in r["false_refusals"]] == ["REGRESSION"]


# ------------------------------------------------------------------------- 2. the authenticated owner invalidation
def test_an_owner_signed_invalidation_from_the_governance_register_releases_exactly_its_case(run, monkeypatch,
                                                                                            tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "own")
    _new_check(monkeypatch)
    case = _case(d)
    owner_entry, owner = _ssh(tmp_path, "the-owner")
    trust, _ = _gov_trust(tmp_path, owner_entry)
    signed = _sign(case, owner)
    c = RA.replay_archive(RA.load(d), [signed], trust)["tests"][0]
    assert c["classification"] == "CORRECT_REJECTION" and c["evidence_authority"] == "EXCLUDED"
    assert not c["gate_bound_positive"] and c["invalidations"]["released"][0]["ref"] == "RM-x"
    # an evidence invalidation (not a defective test): never a positive again, the refusal listed, not blocking
    c = RA.replay_archive(RA.load(d), [_sign(case, owner, defective=False)], trust)["tests"][0]
    assert c["classification"] == "STRENGTHENED" and not c["gate_bound_positive"]
    # through the whole replay, with the list file
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [signed]}))
    r = replay(run.tmp / "archive", invalidations=f, trust=trust)
    assert r["ok"] and not r["false_refusals"] and [x["classification"] for x in r["refusals"]] == ["CORRECT_REJECTION"]


def test_forged_misbound_or_unverifiable_invalidations_are_refused_and_the_block_holds(run, monkeypatch, tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "neg")
    _new_check(monkeypatch)
    case = _case(d)
    owner_entry, owner = _ssh(tmp_path, "the-owner")
    dev_entry, dev = _ssh(tmp_path, "dev-signer", INDEPENDENT_VERIFIER)      # a registered key of another role
    stranger_entry, stranger = _ssh(tmp_path, "dispatcher")                  # an OWNER_APPROVER key not on the ref
    trust, _ = _gov_trust(tmp_path, owner_entry, dev_entry)

    def held(entry, why, tr=trust):
        c = RA.replay_archive(RA.load(d), [entry], tr)["tests"][0]
        assert c["classification"] == NEW and c["gate_bound_positive"], c
        refused = " ".join(x["why"] for x in c["invalidations"]["refused"])
        assert (why in refused) if why else not refused, refused       # None: the record does not even name the case
        assert not c["invalidations"]["released"]
        return c

    good = _sign(case, owner)
    body = dict(good["body"])
    held({k: v for k, v in body.items()}, "unsigned")                        # the body alone, no signature
    held(_raw({**body, "reviewer": {"identity": dev.identity, "role": dev.role, "key_id": dev.key_id}}, dev),
         "not the owner's")                                                  # a builder / development role
    held(_raw({**body, "reviewer": {"identity": dev.identity, "role": OWNER_APPROVER, "key_id": dev.key_id}}, dev),
         "not registered as OWNER_APPROVER")                                 # wrong key for the role
    held(_sign(case, stranger), "not registered")                            # only the checkout's register names it
    held({**good, "body": {**body, "checks": ["a_new_check", "operation"]}}, "signature")   # edited after signing
    held(_sign(case, owner, test_digest="sha256:" + "0" * 64), "another test_digest")       # another body of the test
    held(_sign(case, owner, run="other-run"), None)                          # replayed from another run's archive
    held(_sign(case, owner, handle="t_other"), None)                         # or another test of this run
    held(_sign(case, owner, evidence_ids=["ev_other"]), "other evidence")
    held(_sign(case, owner, checks=("operation",)), "refusing check")        # answers another check
    held(good, "no reviewer register", tr=None)                              # no governance register given
    no_owner, _ = _gov_trust(tmp_path / "empty", dev_entry)                  # the ref holds no OWNER_APPROVER key
    held(good, "not registered", tr=no_owner)
    revoked = ReviewerTrust(trust.register.revoke(owner.key_id, "test: withdrawn"))
    held(good, "revoked", tr=revoked)
    with pytest.raises(PolicyDenied, match="builder"):                       # a builder identity is never registered
        ReviewerRegister([{**owner_entry, "identity": "claude"}])
    hmac_file = tmp_path / "keys" / "owner-hmac.cred"                        # an HMAC owner key: the runner holds no
    hmac_entry = provision(hmac_file, "the-owner-hmac", OWNER_APPROVER)      # secret, so it verifies nothing there
    hm = load_credential(hmac_file)
    held(_sign(case, hm), "verifier holds no key", tr=ReviewerTrust(ReviewerRegister([owner_entry, hmac_entry])))
    # a valid owner record for this case does not reach another test of the same run
    assert RA.replay_archive(RA.load(d), [good], trust)["tests"][0]["classification"] == "CORRECT_REJECTION"


def test_the_governance_register_never_comes_from_the_dispatched_checkout(tmp_path):
    with pytest.raises(TR.TrialStateError, match="inside the dispatched checkout"):
        TR.governance_register(ROOT / "governance/reviewers/register.json", checkout=ROOT)


# --------------------------------------------------------------------------- 3. the command and the paid entries
def _replay_checks():
    sys.path.insert(0, str(ROOT / "tools"))
    import replay_checks
    return replay_checks


def test_replay_checks_fails_on_the_new_class_and_records_a_gate_pass_only_when_it_passes(run, monkeypatch, tmp_path,
                                                                                         capsys):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "cli")
    _new_check(monkeypatch)
    rc = _replay_checks()
    assert rc.main([str(run.tmp / "archive")]) == 1
    out = capsys.readouterr().out
    assert NEW in out and "REPLAY: FAIL" in out and "new check(s) refusing bound positive(s)" in out
    assert not RG.gate_pass_path().exists()
    with pytest.raises(RG.ReplayGateError, match="no passing replay gate record"):
        RG.require_gate_pass(repo=ROOT)
    # the owner's signed decision, verified against the governance register named by $ASMH_REVIEWER_REGISTER
    owner_entry, owner = _ssh(tmp_path, "the-owner")
    trust, reg = _gov_trust(tmp_path, owner_entry)
    from tests.dev.test_cp23_archive_roots import owner_adopts   # CP22-04: the gate pass needs the owner's root of
    owner_adopts(run.tmp / "archive", owner, trust)              # trust (setup only)
    from tests.dev.test_cp23_archive_roots import owner_checkpoint   # cp23 fix wave 2: and the owner's signed
    owner_checkpoint(run.tmp / "archive", owner, tmp_path, monkeypatch)   # chain-head checkpoint (setup only)
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [_sign(_case(d), owner)]}))
    assert rc.main([str(run.tmp / "archive"), "--invalidations", str(f)]) == 1      # no register: the block holds
    assert "fail closed" in capsys.readouterr().out
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(reg))
    assert rc.main([str(run.tmp / "archive"), "--invalidations", str(f)]) == 0
    assert "REPLAY: PASS" in capsys.readouterr().out
    rec = RG.require_gate_pass(repo=ROOT)
    assert rec["commit"] == RG.checkout_commit(ROOT) and rec["blocking"] == 0
    # a later failing replay removes the pass
    monkeypatch.delenv(TR.REVIEWER_REGISTER_ENV)
    assert rc.main([str(run.tmp / "archive"), "--invalidations", str(f)]) == 1
    assert not RG.gate_pass_path().exists()


def test_a_gate_pass_is_bound_to_the_commit_the_run_and_the_time(run, monkeypatch, tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "fresh")
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": True, "checks": {"operation": {"ok": True, "detail": ""}}})
    from tests.dev.test_cp23_archive_roots import owner_adopts   # CP22-04: the gate pass needs the owner's root of
    owner_entry, owner = _ssh(tmp_path, "the-owner")             # trust (setup only)
    trust, reg = _gov_trust(tmp_path, owner_entry)
    # checkpoint 23 CP23-06 (setup only): the paid step names the governance register as the workflow does; the
    # gate pass is bound to it and require_gate_pass re-derives the owner checkpoint against it
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(reg))
    owner_adopts(run.tmp / "archive", owner, trust)
    from tests.dev.test_cp23_archive_roots import owner_checkpoint   # cp23 fix wave 2 (setup only)
    owner_checkpoint(run.tmp / "archive", owner, tmp_path, monkeypatch)
    r = replay(run.tmp / "archive", trust=trust)
    assert r["ok"]
    commit = RG.checkout_commit(ROOT)
    rec = RG.record_gate_pass(r, commit=commit, now=1000.0)
    assert RG.require_gate_pass(repo=ROOT, now=1000.0 + 60) == rec
    with pytest.raises(RG.ReplayGateError, match="not fresh"):
        RG.require_gate_pass(repo=ROOT, now=1000.0 + RG.GATE_PASS_MAX_AGE_S + 1)
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    with pytest.raises(RG.ReplayGateError, match="another run"):
        RG.require_gate_pass(repo=ROOT, now=1000.0 + 60)
    monkeypatch.delenv("GITHUB_RUN_ID")
    RG.record_gate_pass(r, commit="f" * 40, now=1000.0)
    with pytest.raises(RG.ReplayGateError, match="of commit ffffffffffff"):
        RG.require_gate_pass(repo=ROOT, now=1000.0 + 60)
    p = RG.gate_pass_path()
    RG.record_gate_pass(r, commit=commit, now=1000.0)
    edited = {**json.loads(p.read_text()), "at": 5000.0}
    p.write_text(json.dumps(edited))
    with pytest.raises(RG.ReplayGateError, match="does not verify"):
        RG.require_gate_pass(repo=ROOT, now=5000.0)
    with pytest.raises(RG.ReplayGateError, match="did not pass"):
        RG.record_gate_pass({**r, "ok": False}, commit=commit)
    assert not p.exists()


def _tool(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def trusted(monkeypatch):
    """The execution identity check passes (it is tested elsewhere): the paid entry point reaches its replay gate."""
    from asmh.evals import execution_identity as EI
    monkeypatch.setattr(EI, "require_trusted", lambda repo: ({"commit": "c"}, {}))
    monkeypatch.setattr(EI, "isolate_bytecode", lambda: None)
    monkeypatch.setattr(EI, "verified_identity", lambda: {"commit": "c"})


def test_every_paid_entry_point_refuses_without_a_fresh_passing_replay(tmp_path, monkeypatch, trusted, capsys):
    """No passing replay record on the runner: each paid entry stops before anything paid is composed or read."""
    # cp23 fix wave 2 (test isolation): the real-model driver locks <state root>/<id>; never the shared default
    # /var/tmp/asmh-rs (a concurrent regression run holds it)
    monkeypatch.setenv(TR.STATE_ROOT_ENV, str(tmp_path / "run-state"))
    assert not RG.gate_pass_path().exists()
    gov = tmp_path / "runner-temp" / "model-spend.json"
    gov.parent.mkdir(parents=True)
    gov.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": [
        {"run": "r:bench", "purpose": "CR-0006 pipeline baseline (workflow kvm-bench-env.yml)", "workstream": "A",
         "reserved_usd": 4.0, "usd": None},
        {"run": "r:smoke", "purpose": "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, claude-haiku-5-5, workflow "
                                      "pi-smoke.yml)", "workstream": "C", "reserved_usd": 1.0, "usd": None}]}))
    # pi_smoke (workflow pi-smoke.yml)
    smoke = _tool("pi_smoke", "pi_smoke_cp22d")
    key = tmp_path / "missing-key"
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key), "--ledger-file", str(gov)]) == 2
    assert "replay gate" in capsys.readouterr().err
    # bench_env trial and pipeline_baseline calibrate (workflow kvm-bench-env.yml)
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(gov))
    monkeypatch.setenv("ASMH_LEDGER_RUN", "r:bench")
    be = _tool("bench_env", "bench_env_cp22d")
    with pytest.raises(SystemExit, match="replay gate"):
        be.trial(tmp_path / "a", tmp_path / "r", tmp_path / "o", 1, 1.0, str(key))
    assert not (tmp_path / "o").exists()
    pb = _tool("pipeline_baseline", "pipeline_baseline_cp22d")
    with pytest.raises(SystemExit, match="replay gate"):
        pb.main(["calibrate", "--tasks", "rate-limiter", "--model", "m", "--budget-usd", "1", "--price", "0.5", "2.5",
                 "--artefacts", "/x", "--rootfs", "/x", "--out", str(tmp_path / "o2")])
    # qualify_slice (workflow qualify-slice.yml)
    owner_entry, _ = _ssh(tmp_path, "the-owner")
    _, reg = _gov_trust(tmp_path, owner_entry)
    qs = _tool("qualify_slice", "qualify_slice_cp22d")
    with pytest.raises(SystemExit, match="replay gate"):
        qs.main(["--slice", "SLICE-1", "--item", "x", "--artefacts", "/x", "--rootfs", "/x", "--preregistration",
                 str(tmp_path / "p.json"), "--register", str(reg), "--out", str(tmp_path / "q")])
    # the real-model trial driver: a first generation and every continuation enter through _drive
    import tests.dev.kvm_real_model_trial as K
    with pytest.raises(RG.ReplayGateError, match="replay gate"):
        K._drive(None, None, None, None, tmp_path, monkeypatch, None)


def test_the_owner_signs_one_blocking_case_from_the_private_report_with_the_cli(run, monkeypatch, tmp_path, capsys):
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "sign")
    _new_check(monkeypatch)
    root = run.tmp / "archive"
    assert _replay_checks().main([str(root)]) == 1
    report = root / "replay-report.json"
    case = json.loads(report.read_text())["runs"][0]["tests"][0]
    assert case["classification"] == NEW
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    owner_entry, _ = _ssh(tmp_path, "the-owner")
    dev_entry, _ = _ssh(tmp_path, "dev-signer", INDEPENDENT_VERIFIER)
    phrase = lambda s: s.rsplit("Type exactly: ", 1)[1].strip()          # noqa: E731
    args = ["replay-invalidation", "--report", str(report), "--run", "sign", "--handle", case["handle"], "--reason",
            "asserts an effect the driver cannot observe", "--ref", "RM-x", "--defective-test"]
    out = tmp_path / "inv.json"
    assert reviewer_cli.main([*args, "--credential-file", str(tmp_path / "keys/dev-signer.cred"), "--out", str(out)],
                             confirm=phrase) == 2
    assert "OWNER_APPROVER" in capsys.readouterr().err and not out.exists()
    assert reviewer_cli.main([*args, "--credential-file", str(tmp_path / "keys/the-owner.cred"), "--out", str(out)],
                             confirm=phrase) == 0
    signed = json.loads(out.read_text())
    assert signed["body"]["checks"] == ["a_new_check"] and signed["body"]["test_digest"] == case["test_digest"]
    _, reg = _gov_trust(tmp_path, owner_entry, dev_entry)
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(reg))
    # CP22-04 (setup): the gate pass needs the owner's signed root of trust: the owner adopts this inventory with the
    # same CLI (dry run REQUEST -> reviewer_cli archive-op -> --yes --authorization)
    assert _replay_checks().main(["--adopt-inventory", str(root)]) == 0
    req = tmp_path / "adopt-request.json"
    req.write_text(capsys.readouterr().out.split("(the owner signs it: tools/reviewer_cli.py archive-op --request "
                                                 "FILE): ")[1].splitlines()[0])
    adopt = tmp_path / "adopt.json"
    assert reviewer_cli.main(["archive-op", "--request", str(req), "--reason", "adopt the CP22 inventory", "--ref",
                              "CP22-04", "--credential-file", str(tmp_path / "keys/dev-signer.cred"), "--out",
                              str(adopt)], confirm=phrase) == 2 and not adopt.exists()
    assert reviewer_cli.main(["archive-op", "--request", str(req), "--reason", "adopt the CP22 inventory", "--ref",
                              "CP22-04", "--credential-file", str(tmp_path / "keys/the-owner.cred"), "--out",
                              str(adopt)], confirm=phrase) == 0
    assert _replay_checks().main(["--adopt-inventory", "--yes", "--authorization", str(adopt), str(root)]) == 0
    capsys.readouterr()
    # cp23 fix wave 2 (setup): and the owner's signed chain-head checkpoint, with the same CLI (--checkpoint-request
    # -> reviewer_cli archive-checkpoint -> the governance ref's list, fetched to $ASMH_ARCHIVE_CHECKPOINTS)
    assert _replay_checks().main(["--checkpoint-request", str(root)]) == 0
    o = capsys.readouterr().out
    creq = tmp_path / "checkpoint-request.json"
    creq.write_text(o[o.index("{"):])
    cp = tmp_path / "checkpoint.json"
    cps = tmp_path / "runner-temp" / "archive-chain-checkpoints.json"
    cps.parent.mkdir(parents=True, exist_ok=True)
    # cp23 pass 3 P3-ER-01: the CLI checks the extension itself against the owner's governance list and register
    cps.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))
    assert reviewer_cli.main(["archive-checkpoint", "--request", str(creq), "--generation", "1", "--reason",
                              "after the adoption", "--ref", "cp23-fix2", "--credential-file",
                              str(tmp_path / "keys/the-owner.cred"), "--checkpoints", str(cps), "--register",
                              str(tmp_path / "runner-temp" / "reviewer-register.json"), "--out", str(cp)],
                             confirm=phrase) == 0
    cps.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": [json.loads(cp.read_text())]}))
    monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(cps))
    capsys.readouterr()
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [signed]}))
    assert _replay_checks().main([str(root), "--invalidations", str(f)]) == 0
    assert "1 owner-signed release(s) applied" in capsys.readouterr().out
