"""tools/phase0_evidence.py: what `observe` calls green (SW4-04) and what `decide` answers by exit code (P0EV-07)."""
import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("phase0_evidence", ROOT / "tools/phase0_evidence.py")
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
SHA = "a" * 40


def ci(name, conclusion="success", sha=SHA):
    return {"kind": "ci_check_run", "name": name, "head_sha": sha, "conclusion": conclusion}


FULL = [ci(n) for n in P.REQUIRED_CHECKS]
RUNNER = {"kind": "runner_run", "name": "kvm", "id": "1", "head_sha": "e" * 40, "conclusion": "success"}


def test_green_needs_every_required_check_to_have_succeeded_here():
    assert P.all_ci_green(SHA, FULL)
    assert P.all_ci_green(SHA, FULL + [ci("python [push]", "skipped"), RUNNER])


@pytest.mark.parametrize("obs", [
    [], [RUNNER], [ci(n, "skipped") for n in P.REQUIRED_CHECKS], FULL[1:], FULL[1:] + [ci(FULL[0]["name"], "skipped")],
    [ci(n, sha="b" * 40) for n in P.REQUIRED_CHECKS], FULL + [ci("extra", "failure")], FULL + [ci("extra", None)],
    FULL + [{**RUNNER, "conclusion": "failure"}], FULL + [{**RUNNER, "conclusion": "skipped"}]])
def test_skipped_absent_failed_or_other_commits_checks_are_not_green(obs):
    assert not P.all_ci_green(SHA, obs)


@pytest.mark.parametrize("status,code", [("CRITERIA_MET", 0), ("CRITERIA_NOT_MET", 1), ("UNVERIFIABLE", 1)])
def test_decide_exits_0_only_when_the_criteria_are_met(monkeypatch, tmp_path, status, code):
    for n in ("report", "obs"):
        (tmp_path / n).write_text(json.dumps({"candidate": "git:x"}))
    monkeypatch.setattr(P, "load_credential", lambda p: None)
    monkeypatch.setattr(P, "ReviewerTrust", lambda *a: None)
    monkeypatch.setattr(P.ReviewerRegister, "load", lambda p: None)
    monkeypatch.setattr(P, "phase_exit_decision", lambda *a: {"status": status})
    assert P.main(["decide", "--exit-report", str(tmp_path / "report"), "--observations", str(tmp_path / "obs"),
                   "--register", "r", "--credential-file", "c", "--evidence-dir", str(tmp_path)]) == code


def test_the_required_checks_are_one_list():
    """V-IA-02: what a PASS needs (asmh.evals.reviewers) is what the branch protection requires."""
    from asmh.evals.reviewers import REQUIRED_CHECKS
    assert REQUIRED_CHECKS == P.REQUIRED_CHECKS
