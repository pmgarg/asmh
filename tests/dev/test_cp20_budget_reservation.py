"""Checkpoint 20 re-review CP20-06: the real-model trial budget gate is bound to its exact authorized reservation.

Every case writes its own temporary ledger and runs tools/model_budget.py the way the workflow does
(python3 -I ... check --reservation RUN --usd X --ledger PATH), plus direct calls for the arithmetic.
"""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/model_budget.py"
spec = importlib.util.spec_from_file_location("model_budget_cp20", TOOL)
mb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mb)

TRIAL = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"


def e(run, reserved, usd=None, ws="A", purpose=TRIAL):
    return {"run": run, "purpose": purpose, "workstream": ws, "reserved_usd": reserved, "usd": usd}


def ledger(*entries, cap=20.0):
    return {"cap_usd": cap, "cap_decision": "owner card (test)", "entries": list(entries)}


def run_tool(tmp_path, d, *args):
    p = tmp_path / "model-spend.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(TOOL), *args, "--ledger", str(p)], capture_output=True, text=True,
                       timeout=60)
    return r.returncode, r.stdout


def gate(tmp_path, d, run, usd):
    return run_tool(tmp_path, d, "check", "--reservation", run, "--usd", str(usd))


def test_open_trial_reservation_is_admitted(tmp_path):
    d = ledger(e("reservation:t-1", 5.0, usd=1.0), e("reservation:t-2", 5.0))
    rc, out = gate(tmp_path, d, "reservation:t-2", 5.0)
    assert rc == 0 and out.startswith("AGGREGATE BUDGET OK"), out


def test_no_double_count_of_the_runs_own_reservation(tmp_path):
    # cap 10, another trial spent 4.67, this run reserved 5.33: committed is exactly the cap. The unbound check counts
    # the 5.33 reservation AND the requested 5.33 (refused; the run-44 symptom); the bound check counts it once.
    d = ledger(e("reservation:t-1", 5.0, usd=4.67), e("reservation:t-2", 5.33), cap=10.0)
    assert mb.committed(d) == 10.0
    assert not mb.check(d, 5.33)[0]
    ok, msg = mb.check_reservation(d, "reservation:t-2", 5.33)
    assert ok, msg
    assert "committed without it 4.67" in msg and "remaining after 0.0" in msg
    rc, _ = gate(tmp_path, d, "reservation:t-2", 5.33)
    assert rc == 0


def test_other_open_reservations_still_count_in_full(tmp_path):
    # another open reservation (3.0) is still held against the cap in full; this run's own (5.0) is counted once
    d = ledger(e("reservation:t-1", 3.0), e("reservation:t-2", 5.0), cap=8.0)
    assert mb.lint(d) == []
    ok, msg = mb.check_reservation(d, "reservation:t-2", 5.0)
    assert ok and "committed without it 3.0" in msg, msg
    # open reservations that together exceed the cap: the ledger does not lint and every run is refused
    d["cap_usd"] = 7.5
    ok, msg = mb.check_reservation(d, "reservation:t-2", 1.0)
    assert not ok and "does not lint" in msg, msg


def test_unknown_reservation_refused(tmp_path):
    d = ledger(e("reservation:t-1", 5.0))
    for run in ("reservation:t-9", "t-1", "reservation:T-1", "reservation:t-1 ", ""):
        rc, out = gate(tmp_path, d, run, 1.0)
        assert rc == 1 and "REFUSED" in out, (run, out)


def test_closed_reservation_refused_single_use(tmp_path):
    for spent in (0.0, 1.5, 5.0):
        d = ledger(e("reservation:t-1", 5.0, usd=spent))
        rc, out = gate(tmp_path, d, "reservation:t-1", 1.0)
        assert rc == 1 and "closed" in out and "single use" in out, out


def test_duplicated_reservation_refused(tmp_path):
    d = ledger(e("reservation:t-1", 5.0), e("reservation:t-1", 5.0))
    assert any("listed twice" in x for x in mb.lint(d))
    rc, out = gate(tmp_path, d, "reservation:t-1", 1.0)
    assert rc == 1 and "listed twice" in out, out
    # a duplicate elsewhere in the ledger poisons every check, bound or not
    d = ledger(e("reservation:t-1", 5.0), e("reservation:t-2", 1.0, usd=0.5), e("reservation:t-2", 1.0, usd=0.5))
    assert gate(tmp_path, d, "reservation:t-1", 1.0)[0] == 1
    assert not mb.check(d, 1.0)[0]


def test_amount_above_reservation_or_run_maximum_refused(tmp_path):
    d = ledger(e("reservation:t-1", 5.0))
    rc, out = gate(tmp_path, d, "reservation:t-1", 5.01)
    assert rc == 1 and "exceeds reservation" in out, out
    d = ledger(e("reservation:t-1", 12.0), cap=40.0)
    rc, out = gate(tmp_path, d, "reservation:t-1", 10.5)
    assert rc == 1 and "per-run maximum" in out, out
    assert gate(tmp_path, d, "reservation:t-1", 10.0)[0] == 0
    for bad in (0, -1, float("nan"), float("inf")):
        assert not mb.check_reservation(d, "reservation:t-1", bad)[0], bad
    rc, out = run_tool(tmp_path, d, "check", "--reservation", "reservation:t-1")     # no --usd
    assert rc == 1 and "positive budget" in out


def test_wrong_purpose_or_workstream_refused(tmp_path):
    smoke = "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, workflow pi-smoke.yml)"
    for entry in (e("reservation:t-1", 5.0, purpose=smoke), e("reservation:t-1", 5.0, ws="C"),
                  e("reservation:t-1", 5.0, ws="B"), e("reservation:t-1", 5.0, purpose="benchmark baseline")):
        rc, out = gate(tmp_path, ledger(entry), "reservation:t-1", 1.0)
        assert rc == 1 and "[PURPOSE]" in out and "not a real-model trial reservation" in out, (entry, out)
    assert gate(tmp_path, ledger(e("reservation:t-1", 5.0, ws="EXIT")), "reservation:t-1", 1.0)[0] == 0


def test_resume_continues_a_closed_trial_without_resetting_its_spend(tmp_path):
    base = e("reservation:t-7", 5.0, usd=3.2)
    d = ledger(base, e("reservation:t-7-resume", 1.8))
    ok, msg = mb.check_reservation(d, "reservation:t-7-resume", 1.8)
    assert ok and "continues reservation:t-7 (spent 3.2 of 5.0)" in msg, msg
    assert gate(tmp_path, d, "reservation:t-7-resume", 1.8)[0] == 0
    # base actual + resume budget may not exceed what was authorised for the trial
    ok, msg = mb.check_reservation(d, "reservation:t-7-resume", 1.81)
    assert not ok, msg
    # nor may the resume reservation itself hold more than the trial has left
    ok, msg = mb.check_reservation(ledger(base, e("reservation:t-7-resume", 5.0)), "reservation:t-7-resume", 1.0)
    assert not ok and "has only 1.8" in msg, msg
    # the per-run maximum bounds the whole trial, not each leg
    big = ledger(e("reservation:t-8", 12.0, usd=9.0), e("reservation:t-8-resume", 1.0), cap=40.0)
    assert mb.check_reservation(big, "reservation:t-8-resume", 1.0)[0]
    big["entries"][1]["reserved_usd"] = 2.0
    assert not mb.check_reservation(big, "reservation:t-8-resume", 1.5)[0]


def test_resume_refusals(tmp_path):
    # base missing
    rc, out = gate(tmp_path, ledger(e("reservation:t-7-resume", 1.0)), "reservation:t-7-resume", 1.0)
    assert rc == 1 and "base" in out and "not in the ledger" in out, out
    # base still open: its spend is not yet on the ledger
    rc, out = gate(tmp_path, ledger(e("reservation:t-7", 5.0), e("reservation:t-7-resume", 1.0)),
                   "reservation:t-7-resume", 1.0)
    assert rc == 1 and "still open" in out, out
    # base is not a trial reservation
    rc, out = gate(tmp_path, ledger(e("reservation:t-7", 5.0, usd=1.0, ws="C"), e("reservation:t-7-resume", 1.0)),
                   "reservation:t-7-resume", 1.0)
    assert rc == 1 and "base reservation" in out and "not a real-model trial" in out, out
    # the resume reservation is single use
    rc, out = gate(tmp_path, ledger(e("reservation:t-7", 5.0, usd=1.0), e("reservation:t-7-resume", 1.0, usd=0.4)),
                   "reservation:t-7-resume", 0.5)
    assert rc == 1 and "closed" in out, out
    # a resume of a resume is refused (cp21: continuations are numbered on the original trial, <base>-resume-<N>,
    # tests/dev/test_cp21_reservation_authority.py)
    d = ledger(e("reservation:t-7", 5.0, usd=1.0), e("reservation:t-7-resume", 1.0, usd=0.4),
               e("reservation:t-7-resume-resume", 1.0))
    rc, out = gate(tmp_path, d, "reservation:t-7-resume-resume", 1.0)
    assert rc == 1 and "resumes a resume" in out, out
    # a duplicate resume reservation is refused
    d = ledger(e("reservation:t-7", 5.0, usd=1.0), e("reservation:t-7-resume", 1.0), e("reservation:t-7-resume", 1.0))
    assert gate(tmp_path, d, "reservation:t-7-resume", 1.0)[0] == 1


def test_resume_cap_counts_base_actual_and_resume_once(tmp_path):
    # cap 6: base actual 3.0 + open resume 2.0 + another closed 1.0 = committed 6.0; resume may spend its 2.0
    d = ledger(e("reservation:t-7", 5.0, usd=3.0), e("reservation:x", 1.0, usd=1.0), e("reservation:t-7-resume", 2.0),
               cap=6.0)
    ok, msg = mb.check_reservation(d, "reservation:t-7-resume", 2.0)
    assert ok and "committed without it 4.0" in msg, msg


def test_unbound_check_and_default_ledger_unchanged(tmp_path):
    d = ledger(e("reservation:t-1", 5.0, usd=1.0))
    rc, out = run_tool(tmp_path, d, "check", "--usd", "2")
    assert rc == 0 and "AGGREGATE BUDGET OK" in out
    assert mb.LEDGER == ROOT / "governance/budget/model-spend.json"
    r = subprocess.run([sys.executable, "-I", str(TOOL), "lint"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "PASS" in r.stdout
