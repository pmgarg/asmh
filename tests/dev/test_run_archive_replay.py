"""Owner 2026-12-17 07:31 UTC ("we are not validating code properly"): a run's agent output is archived privately and
the CURRENT checks are replayed over it at no model cost (asmh.evals.run_archive). Run 44 lost USD 3.29 to analysis
refusals of valid real-agent tests; the replay gate names such refusals before credit is spent."""
import json
import os
import stat

from asmh.evals.run_archive import load, replay, write_archive
from asmh.verify.api import CONTROLLER
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures; base_registry in conftest)


def _done(store, evidence, base_registry, tmp_path):
    p, rec, op, _ = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                          policy_registry=base_registry)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
    return p


def test_a_done_trial_is_archived_privately_and_replays_with_no_false_refusal(store, evidence, base_registry,
                                                                             tmp_path):
    p = _done(store, evidence, base_registry, tmp_path)
    d = write_archive(tmp_path / "archive", "t1", p.store, p.prj, p.cp.protected_store_of(p.prj), CONTROLLER)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert all(stat.S_IMODE(os.stat(f).st_mode) == 0o600 for f in d.iterdir())
    a = load(d)
    assert a["project_id"] == p.prj and a["tests"] and a["rows"]
    r = replay(tmp_path / "archive")
    assert r["archives"] == 1 and r["tests"] == len(a["tests"]) and r["ok"], r["false_refusals"]
    assert all(t["now"] is True and t["verified_obligation"] for t in r["runs"][0]["tests"]), r["runs"][0]["tests"]


def test_a_current_check_that_refuses_a_verified_test_fails_the_replay_gate(store, evidence, base_registry,
                                                                            tmp_path):
    """A check made stricter than a test that passed independent verification (run 44's class) is caught at $0."""
    p = _done(store, evidence, base_registry, tmp_path)
    d = write_archive(tmp_path / "archive", "t2", p.store, p.prj, p.cp.protected_store_of(p.prj), CONTROLLER)
    tests = json.loads((d / "protected-tests.json").read_text())
    # the same test as if a check no longer found its operation (what run 44's '/*' refusal looked like)
    tests[0]["body"] = tests[0]["body"].replace("/", "_")
    (d / "protected-tests.json").write_text(json.dumps(tests))
    r = replay(tmp_path / "archive")
    assert not r["ok"] and [x["handle"] for x in r["false_refusals"]] == [tests[0]["handle"]]
    assert "operation" in r["false_refusals"][0]["why"]


def test_the_replay_command_passes_with_no_archive_and_never_prints_a_body(tmp_path, capsys):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    assert replay_checks.main([str(tmp_path / "none")]) == 0
    assert "nothing to replay" in capsys.readouterr().out
