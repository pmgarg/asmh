"""Owner 2026-12-17 07:31 UTC ("we are not validating code properly"): a run's agent output is archived privately and
the CURRENT checks are replayed over it at no model cost (asmh.evals.run_archive). Run 44 lost USD 3.29 to analysis
refusals of valid real-agent tests; the replay gate names such refusals before credit is spent.

Checkpoint 19 review CP19-04: each replay case is bound to the exact test digest, requirement version, verified
candidate and PASS evidence of its run; revoked or invalidated evidence never makes a positive case; a refusal is a
REGRESSION (blocks), CORRECT_REJECTION, STRENGTHENED, STILL_REFUSED or UNCONFIRMED; incomplete archives block and are
reported apart; the printed report never carries a body or an analysis detail. Checkpoint 20 review CP20-04: a
real-flow case is a PASS authority through D's archived per-test binding of its signed evidence. Checkpoint 21 cold
review P2-5: archives are sealed with a runner key (a per-test key file here); an archive edited to reach a
classification is re-sealed with that key, as the runner could."""
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

import asmh.verify.api as VAPI

from asmh.core.api import ValidationError
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import INVALIDATIONS_FORMAT, load, replay, write_archive
from asmh.req.api import read_event_log, replay_event_log
from asmh.thread.evidence import sign_revocation
from asmh.verify.api import CONTROLLER
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import VERIFIER, evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_cp20_replay_authority import recommit


@pytest.fixture(autouse=True)
def seal_key(tmp_path):
    """The runner's archive seal key for this test (never the real runner config directory; set outside monkeypatch,
    which these tests undo)."""
    old = os.environ.get(RA.SEAL_KEY_ENV)
    os.environ[RA.SEAL_KEY_ENV] = str(tmp_path / "runner-config" / "asmh" / "run-archive-seal.key")
    yield
    if old is None:
        os.environ.pop(RA.SEAL_KEY_ENV, None)
    else:
        os.environ[RA.SEAL_KEY_ENV] = old


def _reseal(d):
    key, why = RA._seal_key(create=False)
    assert key is not None, why
    (d / RA.SEAL).unlink()
    RA._seal(d, json.loads((d / "archive.json").read_text())["run"], key)
    recommit(d)                                     # CP21-03: committed again in the runner's inventory, as it could


def _done(store, evidence, base_registry, tmp_path):
    p, rec, op, _ = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                          policy_registry=base_registry)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
    return p


def _archive(p, evidence, root, run):  # noqa: F811
    return write_archive(root, run, p.store, p.prj, p.cp.protected_store_of(p.prj), CONTROLLER,
                         evidence_store=evidence.store(p.prj))


def _copy(src, root, run):
    d = root / f"run-{run}"
    shutil.copytree(src, d)
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({**meta, "run": run}))
    _reseal(d)
    return d


def _stricter(monkeypatch, check, refuse=lambda rec: True):
    """The current analysis as if `check` now refused (an existing check made stricter, or a new one)."""
    real = VAPI.analyse_test

    def analyse(rec, body, ob, comp, **kw):
        r = real(rec, body, ob, comp, **kw)
        if refuse(rec):
            r = {**r, "ok": False, "checks": {**r["checks"], check: {"ok": False, "detail": "SECRET-DETAIL-x9"}}}
        return r
    monkeypatch.setattr(VAPI, "analyse_test", analyse)


def _invalidations(tmp_path, *entries):
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": list(entries)}))
    return f


def test_a_done_trial_is_archived_privately_and_replays_with_bound_positive_cases(store, evidence, base_registry,
                                                                                tmp_path):
    p = _done(store, evidence, base_registry, tmp_path)
    d = _archive(p, evidence, tmp_path / "archive", "t1")
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert all(stat.S_IMODE(os.stat(f).st_mode) == 0o600 for f in d.iterdir())
    a = load(d)
    assert a["project_id"] == p.prj and a["tests"] and a["rows"] and a["revoked_evidence"] == []
    r = replay(tmp_path / "archive")
    assert r["archives"] == 1 and r["tests"] == len(a["tests"]) and r["ok"] and not r["incomplete"]
    cases = r["runs"][0]["tests"]
    assert all(t["now"] is True and t["classification"] == "ACCEPTED" and t["bound_positive"] for t in cases), cases
    for t in cases:                                   # bound to the exact test, requirement, candidate and evidence
        assert t["test_digest"].startswith("sha256:") and t["requirement"]["version"] >= 1
        assert len(t["candidate"]) == 40 and t["evidence_ids"]
        # CP20-04: by the signed records of the real flow and D's direct binding (the attempt that published each
        # record ran this handle with the archived body's digest and passed), not projections or free text
        assert t["evidence_authority"] == "PASS" and t["attempt"].startswith("art_"), t["unbound"]
        for eid in t["evidence_ids"]:
            b = a["evidence"]["tests"][eid]
            assert b["problems"] == [] and b["attempt_id"] == t["attempt"] and b["obligation_id"] == t["obligation"]
            assert {"handle": t["handle"], "test_digest": t["test_digest"], "outcome": "PASS"} in [
                {k: v for k, v in x.items() if k != "behaviour"} for x in b["tests"]]      # phase 2: what the verifier observed
    # S2.7.2: the run's own event log is archived whole; the monitor reads it, and only it says what the run exercised
    text = (d / "events.jsonl").read_text()
    with p.store.read() as u:
        head = u.events.since(0, project_id=p.prj)[-1].envelope["hash"]
    log = read_event_log(text, expected_head=head)
    assert {e["project_id"] for e in log} == {p.prj} and replay_event_log(log)["verdict"] != "FAIL"
    with pytest.raises(ValidationError):
        read_event_log("".join(text.splitlines(True)[:-1]), expected_head=head)
    cut = tmp_path / "cut" / "run-t1"
    shutil.copytree(d, cut)
    (cut / "events.jsonl").unlink()
    assert any("events.jsonl" in x or "seal" in x for x in RA.archive_problems(cut))
    assert set(a["evidence"]["records"]) == set(a["expected"]["evidence_ids"]) and not a["evidence"]["not_in_store"]
    assert set(a["evidence"]["tests"]) == set(a["evidence"]["records"])
    # CP21 P2-5: sealed with the runner key and verified at replay; every case of the real flow is a bound positive
    assert a["seal"] == {"status": "SEALED", "problems": []} and (d / "seal.json").is_file()
    assert r["bound_positives"] == len(cases) and not r["vacuous"] and r["seals"] == {"SEALED": 1}


def test_replay_classifies_each_refusal_against_its_bound_case(store, evidence, base_registry, tmp_path,
                                                               monkeypatch):
    """Before CP19-04 every refusal of a test whose obligation SUCCEEDED blocked, whatever its evidence; now only a
    regression of a bound positive case does."""
    p = _done(store, evidence, base_registry, tmp_path)
    src = _archive(p, evidence, tmp_path / "src", "t2")
    # inventory order is by random handle. Only a test the CR-0024 analysis judged in the run can regress; a phase 2 tier 1
    # test (TO-U-*) has no archived analysis, so any check is new to it
    archived = json.loads((src / "protected-tests.json").read_text())
    judged = {bool((t["facts"].get("analysis") or {}).get("checks")): t for t in archived}
    h, ob = judged[True]["handle"], judged[True]["record"]["obligation_id"]

    # 0. a check refusing a bound positive that no analysis judged then blocks as well, as a new check
    if False in judged:
        _stricter(monkeypatch, "operation", lambda rec: rec["obligation_id"] == judged[False]["record"]["obligation_id"])
        root = tmp_path / "r0"
        _copy(src, root, "t2")
        r = replay(root)
        assert not r["ok"] and {(x["handle"], x["classification"]) for x in r["false_refusals"]} == {
            (judged[False]["handle"], "NEW_CHECK_REFUSES_BOUND_POSITIVE")}
        monkeypatch.undo()

    # 1. an existing check made stricter refuses a bound positive case: REGRESSION, the gate blocks
    _stricter(monkeypatch, "operation", lambda rec: rec["obligation_id"] == ob)
    root = tmp_path / "r1"
    _copy(src, root, "t2")
    r = replay(root)
    assert not r["ok"] and {x["handle"] for x in r["false_refusals"]} >= {h}
    assert all(x["classification"] == "REGRESSION" and x["refused_by"] == ["operation"] for x in r["false_refusals"]), r["false_refusals"]

    # 2. the same refusal when an UNSIGNED entry invalidates the evidence or names the test as defective: checkpoint
    #    22 FEVALS-05 (owner 2026-12-18), a plain entry releases nothing (the case still blocks); only an owner-signed
    #    record does (UNCONFIRMED / CORRECT_REJECTION then: tests/dev/test_cp22d_replay_gate.py)
    inv = _invalidations(tmp_path, {"run": "t2", "obligation": ob, "reason": "vacuous", "ref": "RM-43"})
    r = replay(root, invalidations=inv)
    assert not r["ok"] and {x["classification"] for x in r["false_refusals"]} == {"REGRESSION"}
    inv = _invalidations(tmp_path, {"run": "t2", "obligation": ob, "reason": "defective test", "ref": "RM-43",
                                    "defective_test": True})
    r = replay(root, invalidations=inv)
    assert not r["ok"] and {x["classification"] for x in r["false_refusals"]} == {"REGRESSION"}

    # 3. a check the archived analysis did not have refusing bound positives: FEVALS-05, it blocks (run 44's class;
    #    was STRENGTHENED, non-blocking)
    monkeypatch.undo()
    _stricter(monkeypatch, "a_new_check")
    root = tmp_path / "r3"
    _copy(src, root, "t2")
    r = replay(root)
    assert not r["ok"] and r["refusals"]
    assert {x["classification"] for x in r["refusals"]} == {"NEW_CHECK_REFUSES_BOUND_POSITIVE"}

    # 4. evidence revoked in the run's store: no positive case, so the stricter check does not block
    monkeypatch.undo()
    _stricter(monkeypatch, "operation", lambda rec: rec["obligation_id"] == ob)
    a = load(src)
    case = next(t for t in replay(tmp_path / "r1")["runs"][0]["tests"] if t["handle"] == h)
    evidence.store(p.prj).append_revocation(sign_revocation(evidence.producer.signer, VERIFIER["id"],
                                                            case["evidence_ids"][0], "SUITE_DEFECT", dict(VERIFIER)))
    root = tmp_path / "r4"
    _archive(p, evidence, root, "t2")
    r = replay(root)
    hit = next(t for t in r["runs"][0]["tests"] if t["handle"] == h)
    assert not hit["bound_positive"] and "revoked" in " ".join(hit["unbound"]) and hit["classification"] != "REGRESSION"
    assert a["revoked_evidence"] == []

    # 5. an archived body that is not the body the controller recorded (or a stale requirement) is not a positive case
    root = tmp_path / "r5"
    d = _copy(src, root, "t2")
    tests = json.loads((d / "protected-tests.json").read_text())
    tests[0]["body"] += "\n# edited after the run\n"
    (d / "protected-tests.json").write_text(json.dumps(tests))
    _reseal(d)
    hit = next(t for t in replay(root)["runs"][0]["tests"] if t["handle"] == tests[0]["handle"])
    assert not hit["bound_positive"] and "not the body the controller recorded" in " ".join(hit["unbound"])


def test_an_incomplete_archive_blocks_and_is_reported_apart_and_nothing_confidential_is_printed(
        store, evidence, base_registry, tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    p = _done(store, evidence, base_registry, tmp_path)
    root = tmp_path / "archive"
    src = _archive(p, evidence, root, "t3")
    bodies = [t["body"] for t in json.loads((src / "protected-tests.json").read_text())]
    _stricter(monkeypatch, "operation")
    assert replay_checks.main([str(root)]) == 1
    out = capsys.readouterr().out
    assert "regression" in out and "SECRET-DETAIL-x9" not in out
    assert not any(line.strip() and line.strip() in out for b in bodies for line in b.splitlines()
                   if len(line.strip()) > 20)
    report = root / "replay-report.json"
    assert stat.S_IMODE(os.stat(report).st_mode) == 0o600 and "SECRET-DETAIL-x9" in report.read_text()
    monkeypatch.undo()
    shutil.copytree(src, root / "run-t4")
    (root / "run-t4" / "protected-tests.json").unlink()
    assert replay_checks.main([str(root)]) == 1
    out = capsys.readouterr().out
    assert "incomplete archive" in out and "missing protected-tests.json" in out


def test_the_replay_command_passes_with_no_archive_and_never_prints_a_body(tmp_path, capsys, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    from asmh.evals import run_archive as RA
    from tests.dev.test_cp23_archive_roots import owner_authority_for
    # checkpoint 22 cold review C1-05: on a runner with no archive authority at all the first bootstrap is never
    # inferred (BOOTSTRAP_UNCONFIRMED, blocking) until the owner's explicit --first-bootstrap
    assert replay_checks.main([str(tmp_path / "none")]) == 1
    out = capsys.readouterr().out
    assert "BOOTSTRAP_UNCONFIRMED" in out and not (tmp_path / "none").exists()
    ow = owner_authority_for(tmp_path, monkeypatch)        # CP22-04: the first bootstrap is an owner-SIGNED act
    auth = ow.file(ow.sign(RA.owner_op_request("first_bootstrap", tmp_path / "archive")))
    # cp23 fix wave 2 (F-EVALS-01 R1/R2/R3): written, but no gate pass before the owner signs the new chain's head
    assert replay_checks.main(["--first-bootstrap", "--authorization", str(auth), str(tmp_path / "archive")]) == 1
    out = capsys.readouterr().out
    assert "NO_HISTORY" in out and "NO_CHECKPOINT" in out and "REPLAY: PASS" not in out
    ow.checkpoint(tmp_path / "archive")
    assert replay_checks.main([str(tmp_path / "archive")]) == 0   # the bootstrapped root: NO_HISTORY, never coverage
    out = capsys.readouterr().out
    assert "NO_HISTORY" in out and "REPLAY: PASS (VACUOUS)" in out
    # CP22-04 (was: rc 0, NO_ARCHIVE): an archive root this runner's inventory never named is refused, never a pass
    assert replay_checks.main([str(tmp_path / "none")]) == 1
    out = capsys.readouterr().out
    assert "ROOT_UNKNOWN" in out and "REPLAY: FAIL" in out and not (tmp_path / "none").exists()
