"""Independent review CP33-IR04, the runner's side: only the suite the owner recorded for a reservation is used, only from the owner's own
file, and a trial on a suite the builder must not see leaves nothing of it in the public log."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify.api import QaSignerRegister
from tests.dev import acceptance_run as A
from tests.dev import protected_run_product as P

SECRET = "a request sentence only the reviewer wrote"
RUN = "reservation:synthetic-1"


@pytest.fixture
def owner(tmp_path, monkeypatch):
    d = tmp_path / "private"
    d.mkdir()
    monkeypatch.setenv("ASMH_ACCEPTANCE_DIR", str(d))
    with zipfile.ZipFile(d / "S.zip", "w") as z:
        for name in ("task.txt", "checks.json"):
            z.write(P.REHEARSAL / name, name)
    import hashlib
    row = {"name": "synthetic", "file": "S.zip", "sha256": hashlib.sha256((d / "S.zip").read_bytes()).hexdigest(), "reservations": [RUN]}
    return d, row


def listed(*rows, fmt=A.SUITES_FORMAT):
    return json.dumps({"format": fmt, "suites": list(rows)}).encode()


def registered(use="QUALIFIED", status="ACTIVE"):
    from tests.dev.test_cp33_independent_qa import register
    return lambda: register(status, use, second={"status": status})          # both people of the register


def test_the_recorded_suite_is_loaded_for_its_reservation_only(owner):
    _d, row = owner
    signers = registered()
    got = A.acceptance_for(RUN, suites=listed(row), signers=signers)
    assert got["loaded"]["task"] == P.TASK and got["require_use"] == "QUALIFIED"
    assert A.identity_of(got) == {"suite": "synthetic", "digest": got["loaded"]["digest"], "file_sha256": row["sha256"], "checks": 13,
                                  "qa": "QUALIFIED"}
    for suites in (b"", listed(), listed({**row, "reservations": ["reservation:other"]})):
        with pytest.raises(A.AcceptanceRefused, match="no independent acceptance suite is recorded|not a valid list"):
            A.acceptance_for(RUN, suites=suites, signers=signers)


def test_another_file_a_missing_file_and_a_file_in_the_checkout_are_refused(owner, monkeypatch):
    d, row = owner
    with pytest.raises(A.AcceptanceRefused, match="hash is recorded"):
        A.acceptance_for(RUN, suites=listed({**row, "sha256": "0" * 64}), signers=dict)
    (d / "S.zip").unlink()
    with pytest.raises(A.AcceptanceRefused, match="is not on this runner"):
        A.acceptance_for(RUN, suites=listed(row), signers=dict)
    monkeypatch.setenv("ASMH_ACCEPTANCE_DIR", str(P.REHEARSAL))
    with pytest.raises(A.AcceptanceRefused, match="inside the checkout"):
        A.acceptance_for(RUN, suites=listed({**row, "file": "checks.json"}), signers=dict)


@pytest.mark.parametrize("change", [{"sha256": "x"}, {"file": "../S.zip"}, {"reservations": RUN}, {"more": 1}])
def test_a_malformed_list_is_refused(owner, change):
    with pytest.raises(A.AcceptanceRefused, match="not a valid list"):
        A.recorded_suite(RUN, listed({**owner[1], **change}))
    with pytest.raises(A.AcceptanceRefused, match="two acceptance suites"):
        A.recorded_suite(RUN, listed(owner[1], {**owner[1], "name": "second"}))
    assert A.recorded_suite(RUN, None) is None


def report():
    return {"format": "asmh-real-model-trial/1", "outcome": "CRASHED", "exception": f"ValueError: {SECRET}", "request": SECRET, "model_calls": 2,
            "charged_usd": 0.5, "errors": [SECRET], "blockers": [SECRET], "actions": [SECRET], "diagnostics": {"x": SECRET},
            "tasks": [{"kind": "DESIGN", "state": "FAILED"}], "isolation_detail": {"run:run_1": "MICROVM", SECRET: SECRET},
            "accounting": {"ok": False, "problems": [SECRET], "provider": {"calls": 2, "note": SECRET}},
            "calls": [{"s": 1, "in": 5, "out": 6, "usd": 0.1, "status": "SETTLED", "problem": SECRET}],
            "acceptance": {"suite": "e07", "digest": "sha256:ab", "error": SECRET, "manifest": {"signer": "prateek-qa", "text": SECRET}},
            "requirement_review": {"owner_steps": [{"step": SECRET}]}, "a_field_added_later": SECRET, "final_state": "DESIGN"}


def test_the_public_summary_holds_ids_states_and_numbers_and_no_sentence():
    s = A.public_summary(report())
    text = json.dumps(s)
    assert SECRET not in text and not any(w in text for w in ("sentence", "a_field_added_later"))
    assert s["outcome"] == "CRASHED" and s["exception_type"] == "ValueError" and s["charged_usd"] == 0.5
    assert s["isolation_detail"]["run:run_1"] == "MICROVM" and s["tasks"] == [{"kind": "DESIGN", "state": "FAILED"}]
    assert s["counts"]["errors"] == 1 and s["counts"]["accounting_problems"] == 1 and s["counts"]["requirement_steps_open"] == 1
    assert s["acceptance"]["manifest"]["signer"] == "prateek-qa" and s["calls"][0]["problem"] is True
    # owner decision 12 of 2026-12-27: who signed and where the calls went is public; decision 22: so is what is not met
    zones = {"evidence_signing": {"mode": "DEPLOYED_SIGNER", "signed": {"asmh-verification-controller@sha256:ab": 4}, "service_uid": 996,
                                  "signatures": {"made": 4, "not_by_this_trial": 0}},
             "sandbox_proof": {"commit": "c1", "conclusion": "success"}, "broker": {"agrees": True, "calls": 2},
             "separation": {"problems": [SECRET], "trial_uid": 1000}, "protocol_review": {"key": "GOVERNANCE", "scope": [SECRET]}}
    s = A.public_summary({**report(), **zones})
    assert SECRET not in json.dumps(s) and s["evidence_signing"] == zones["evidence_signing"] and s["broker"] == zones["broker"]
    assert s["sandbox_proof"] == zones["sandbox_proof"] and s["protocol_review"] == {"key": "GOVERNANCE"} and s["separation"] == {"trial_uid": 1000}


def test_every_trial_report_says_what_is_not_met():
    """Owner decision 22 (E2E-09, FR-CX-02): each place that starts a trial report, and the public summary."""
    import re
    from tests.dev.trial_accounting import CONTEXT_MANAGEMENT
    assert CONTEXT_MANAGEMENT["FR-CX-02"] == "NOT MET" and A.public_summary({})["context_management"] == CONTEXT_MANAGEMENT
    starts = {}
    for f in (A.ROOT / "tests" / "dev").glob("kvm_*.py"):
        text = f.read_text()
        made = len(re.findall(r'"format": "asmh-(?:real-model|kvm-eval)-trial/1"', text))
        if made:
            starts[f.name] = made
            assert len(re.findall(r'"context_management"\]? ?[:=] dict\(CONTEXT_MANAGEMENT\)', text)) == made, f.name
    assert set(starts) == {"kvm_real_model_trial.py", "kvm_eval_trial.py"}, starts


BODY = '''
import json, logging, os, sys, warnings
from tests.dev.acceptance_run import require_private
require_private()
def test_body():
    print({secret!r}); sys.stderr.write({secret!r}); logging.getLogger("x").error({secret!r}); warnings.warn({secret!r})
    os.system("echo " + {secret!r})
    json.dump({report!r}, open(os.environ["ASMH_KVM_REPORT"], "w"))
    assert {ok}, {secret!r}
'''
OUTER = '''
from pathlib import Path
from tests.dev.acceptance_run import run_private
def test_outer():
    done = run_private(Path(__file__).resolve(), "body_test.py", publish_report={publish})
    assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
'''


def launch(tmp_path, owner, *, ok=True, publish=False, target="outer_test.py"):
    (tmp_path / "body_test.py").write_text(BODY.format(secret=SECRET, report=report(), ok=ok))
    (tmp_path / "outer_test.py").write_text(OUTER.format(publish=publish))
    env = {**os.environ, "ASMH_KVM_REPORT": str(tmp_path / "public.json"), "PYTHONPATH": str(A.ROOT), "GITHUB_RUN_ID": "77",
           "GITHUB_RUN_ATTEMPT": "1"}
    env.pop(A.PRIVATE_ENV, None)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
                        str(tmp_path / target)], cwd=A.ROOT, env=env, capture_output=True, text=True, timeout=120)
    public = tmp_path / "public.json"
    return r, json.loads(public.read_text()) if public.exists() else None


@pytest.mark.parametrize("ok", [True, False])
def test_a_private_run_shows_the_public_log_only_the_summary(tmp_path, owner, ok):
    r, summary = launch(tmp_path, owner, ok=ok)
    assert (r.returncode == 0) is ok, r.stdout[-1500:] + r.stderr[-1500:]
    assert SECRET not in r.stdout + r.stderr + json.dumps(summary)
    assert summary["outcome"] == "CRASHED" and (summary["exit"] == 0) is ok
    folder = owner[0] / "runs" / "run-77-1"
    assert SECRET in (folder / "log.txt").read_text() and SECRET in (folder / "report.json").read_text()
    assert folder.stat().st_mode & 0o077 == 0 and all(f.stat().st_mode & 0o077 == 0 for f in folder.glob("*.*"))


def test_the_private_process_gets_no_bytecode_cache_of_its_launcher(tmp_path, owner, monkeypatch):
    """The paid step's launcher moves its bytecode into a private cache and says so in its environment (isolate_bytecode). Handed on, the
    trial's own identity check refused it: the first private run on the paid computer ended there (run 52462369724)."""
    from asmh.evals import execution_identity as EI
    monkeypatch.setenv("PYTHONPYCACHEPREFIX", str(tmp_path / "cache-of-the-launcher"))
    seen = tmp_path / "seen.json"
    body = f"\n    open({str(seen)!r}, 'w').write(json.dumps({{k: os.environ[k] for k in {list(EI.LOADER_ENV)!r} if k in os.environ}}))\n"
    monkeypatch.setattr(sys.modules[__name__], "BODY", BODY.replace("def test_body():\n", "def test_body():" + body.replace("{", "{{").replace("}", "}}")))
    r, _summary = launch(tmp_path, owner)
    assert r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:]
    assert set(json.loads(seen.read_text())) <= {"PYTHONPATH"}, "PYTHONPATH is this test's own"


def test_no_process_that_a_protected_run_starts_inherits_its_bytecode_cache(tmp_path, monkeypatch):
    """The same fault in the look at the boundaries, which would have stopped the protected free run next."""
    from tests.dev import protected_composition as PC
    monkeypatch.setenv("PYTHONPYCACHEPREFIX", str(tmp_path / "cache-of-the-launcher"))
    seen = {}
    monkeypatch.setattr(PC, "same_launcher", lambda *_a: [])
    monkeypatch.setattr(PC.subprocess, "run", lambda *_a, env, **_kw: seen.update(env) or subprocess.CompletedProcess([], 1, b"", b""))
    with pytest.raises(PolicyDenied):
        PC.demonstrate_boundaries()
    assert seen["PATH"] and "PYTHONPYCACHEPREFIX" not in seen


def test_the_start_checks_ask_all_and_say_which_wait_for_the_owner():
    from tests.dev import kvm_real_start_checks as S
    from tests.dev.owner_protocol import OwnerProtocolRefused

    def no(kind):
        def f():
            raise kind("because")
        return f
    lines = []
    said = S.ask([("a", no(PolicyDenied)), ("b", no(OwnerProtocolRefused)), ("c", lambda: {"x": 1}), ("d", no(SystemExit)), ("e", lambda: None)], lines.append)
    assert [s.split(":")[0] for s in said.values()] == ["REFUSED", "WAITS FOR THE OWNER", "ok", "REFUSED", "ok"] and len(lines) == 5


def test_phase_2s_start_checks_ask_for_its_own_paid_run(monkeypatch):
    """Its program, its reservation with the whole budget, and no question that only a run with an independent suite has to answer."""
    from tests.dev import kvm_real_attended_trial, kvm_real_phase2_start_checks as P2, kvm_real_start_checks as S, owner_protocol, owner_policy
    seen = []
    monkeypatch.setattr(owner_policy, "protected_register", lambda *_a: b"{}")
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", seen.append)
    todo = dict(P2.checks(None))
    todo["the owner's signed protocol"]()
    [run] = seen
    assert (run.reservation, run.budget_usd, run.program, run.model, run.settings) == \
        ("reservation:phase2-repeat-5", 5.0, "tests/dev/kvm_real_attended_trial.py", kvm_real_attended_trial.K.MODEL_ID, {"request": "full"})
    assert f'program="{P2.PROGRAM}"' in Path(kvm_real_attended_trial.__file__).read_text(), "the program that says so itself"
    e05 = dict(S.checks("reservation:any", 1.0, None))
    assert set(e05) - set(todo) == {"the acceptance suite and its record", "the verifier's qualification", "the role sandboxes for this commit"}
    assert set(todo) - set(e05) == {"no independent suite recorded for this run"}
    asked = []
    monkeypatch.setattr(A, "protected_file", lambda path: asked.append(path) or json.dumps({"format": "x", "suites": []}).encode())
    monkeypatch.setattr(A, "recorded_suite", lambda run, raw: {"reservation": run})
    with pytest.raises(A.AcceptanceRefused):
        dict(P2.checks(None))["no independent suite recorded for this run"]()


def test_a_rehearsal_publishes_its_whole_report(tmp_path, owner):
    _r, summary = launch(tmp_path, owner, publish=True)
    assert summary["full_report"]["request"] == SECRET


def test_a_body_dispatched_by_itself_refuses_before_it_prints(tmp_path, owner):
    r, summary = launch(tmp_path, owner, target="body_test.py")
    assert r.returncode != 0 and summary is None and "runs only inside its private launcher" in r.stdout


def test_the_e07_files_are_what_the_workflow_accepts_and_the_body_cannot_run_alone():
    workflow = (A.ROOT / ".github/workflows/real-model-trial.yml").read_text()
    assert "tests/dev/kvm_real_*.py" in workflow
    for name in ("kvm_real_e07_trial.py", "kvm_real_e07_rehearsal.py", "kvm_real_e07_body.py"):
        assert (A.ROOT / "tests/dev" / name).is_file()
    body = (A.ROOT / "tests/dev/kvm_real_e07_body.py").read_text()
    assert body.index("require_private()\n") < body.index("import kvm_real_model_trial")
    trial = (A.ROOT / "tests/dev/kvm_real_e07_trial.py").read_text()
    assert "publish_report" not in trial


def test_the_ordinary_paid_trial_refuses_a_reservation_with_a_recorded_suite(monkeypatch, owner):
    from tests.dev import kvm_real_model_trial as K
    monkeypatch.setenv("ASMH_LEDGER_RUN", RUN + "-resume-1")
    monkeypatch.setattr(A, "protected_file", lambda path: listed(owner[1]))
    monkeypatch.setattr("asmh.evals.replay_gate.require_gate_pass", lambda **k: None)
    monkeypatch.setattr(K, "drive_trial", lambda *a, **k: pytest.fail("the trial opened"))
    with pytest.raises(A.AcceptanceRefused, match="kvm_real_e07_trial"):
        K.test_one_real_model_composed_trial_in_microvms(*[None] * 7)
