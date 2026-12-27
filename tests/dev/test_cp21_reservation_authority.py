"""Cold review cp21 P1-1, P1-2 and the ledger half of P1-3 (CP20-06): one implementation of the reservation rules,
per-purpose rules composed by the caller, numbered single-use continuations and ledger authority.

* Purposes: trial, smoke and benchmark reservations are admitted under their own purpose and refused under another.
* Tool == gateway: every case runs through tools/model_budget.py exactly as the workflow does (python3 -I, check
  --reservation --purpose --ledger) AND through B's RoutedGateway on a paid route (the forwarding transport swapped
  for a recorder), and both must reach the same verdict code; nothing is forwarded on a refusal.
* Continuations `<base>-resume-<N>`: in order, each single use, cumulative within the trial's authorisation.
* Ledger authority: a paid gateway has no default ledger (no file next to its source); the tool's reservation check
  needs an explicit --ledger; the gateway decides from the composed file only, never from the dispatched checkout's
  ledger or the mapping the caller passed; the trial composition reads ASMH_MODEL_LEDGER.
* The real-model trial workflow on the candidate reads the ledger from the protected governance ref and calls
  `model_budget.py check --reservation` with it (this one fails until the governance patch lands).
"""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.security import model_routes
from asmh.security.api import (RESERVATION_BENCHMARK, RESERVATION_SMOKE, RESERVATION_TRIAL, ModelRoute,
                               RoutedGateway, RunRequirements, evaluate_reservation, reservation_continuation_of)
from asmh.security.gateway import GatewayConfig, Price
from asmh.security import reservation_rules as R

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/model_budget.py"
WORKFLOW = ROOT / ".github/workflows/real-model-trial.yml"
GOV_REF = "refs/remotes/origin/governance/phase1-controls"
_spec = importlib.util.spec_from_file_location("model_budget_cp21", TOOL)
mb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mb)

TRIAL_P = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"
SMOKE_P = "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, claude-haiku-5-5, workflow pi-smoke.yml)"
BENCH_P = "phase 1 benchmark arms A-F, batch 1 (asmh/evals/arm_runner.py)"
PURPOSE_OF = {"trial": RESERVATION_TRIAL, "smoke": RESERVATION_SMOKE, "benchmark": RESERVATION_BENCHMARK}


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def t(run, reserved, usd=None, ws="A", purpose=TRIAL_P):
    return {"run": run, "purpose": purpose, "workstream": ws, "reserved_usd": reserved, "usd": usd}


def s(run, reserved, usd=None, ws="C", purpose=SMOKE_P):
    return t(run, reserved, usd, ws, purpose)


def b(run, reserved, usd=None, ws="A", purpose=BENCH_P):
    return t(run, reserved, usd, ws, purpose)


def ledger(*entries, cap=60.0):
    return {"cap_usd": cap, "cap_decision": "owner card (test)", "entries": list(entries)}


# ------------------------------------------------------------------------------------------------ the two deciders
def tool_code(tmp_path, d, run, usd, purpose) -> str:
    path = tmp_path / "gov-ledger.json"
    path.write_text(json.dumps(d), encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(TOOL), "check", "--reservation", run, "--usd", repr(usd),
                        "--purpose", purpose, "--ledger", str(path)], capture_output=True, text=True, timeout=60)
    out = r.stdout.strip()
    if out.startswith("AGGREGATE BUDGET OK"):
        assert r.returncode == 0, out
        return "OK"
    assert r.returncode == 1 and out.startswith("AGGREGATE BUDGET REFUSED: ["), (r.returncode, out, r.stderr)
    return out.split("[", 1)[1].split("]", 1)[0]


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 10, "output_tokens": 5}}).encode()


def paid_gateway(ledger_path, run, usd, purpose, **kw):
    """B's gateway on the real upstream route (no injected transport: paid) whose route budget is `usd`; the mapping
    passed at construction covers the run whatever the ledger file says, so only the composed file decides. The
    forwarding transport is replaced by a recorder after construction: nothing leaves the test."""
    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, usd,
                                                  lambda: "k"),
                       frozenset({"SOURCE_CODE"}), "US", True, 30)
    cover = {"entries": [{"run": run, "reserved_usd": 1e6, "usd": None}]}
    g = RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), cover,
                      ledger_path=ledger_path, reservation_purpose=purpose, **kw)
    rec = Recorder()
    g.gateway.transport = rec
    assert g.paid()
    return g, rec


REQ = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 10,
                  "messages": [{"role": "user", "content": "hi"}]}).encode()


def gateway_code(tmp_path, d, run, usd, purpose) -> str:
    path = tmp_path / "gov-ledger-gw.json"
    path.write_text(json.dumps(d), encoding="utf-8")
    try:
        g, rec = paid_gateway(path, run, usd, PURPOSE_OF[purpose])
    except ValidationError as e:              # B's ModelGateway refuses a non-positive budget when it is built
        assert "budget must be a positive number" in str(e), e
        return "BUDGET"
    try:
        status = g.handle("/v1/messages", {}, REQ)[0]
    except PolicyDenied as e:
        assert not rec.calls
        msg = str(e)
        assert msg.startswith("["), msg
        return msg[1:].split("]", 1)[0]
    assert status == 200 and len(rec.calls) == 1
    return "OK"


# (ledger, run, usd, purpose, expected code): every refusal rule, every purpose, every continuation rule
CASES = {
    # purposes
    "trial ok": (ledger(t("r:t-1", 5.0)), "r:t-1", 5.0, "trial", "OK"),
    "trial EXIT ok": (ledger(t("r:t-1", 5.0, ws="EXIT")), "r:t-1", 1.0, "trial", "OK"),
    "smoke ok": (ledger(s("r:s-1", 0.05)), "r:s-1", 0.05, "smoke", "OK"),
    "benchmark ok": (ledger(b("r:b-1", 8.0)), "r:b-1", 8.0, "benchmark", "OK"),
    "bench-env benchmark ok": (ledger(b("r:b-2", 2.0, purpose="baseline (workflow kvm-bench-env.yml)")), "r:b-2", 2.0,
                               "benchmark", "OK"),
    "smoke reservation under trial": (ledger(s("r:s-1", 0.05)), "r:s-1", 0.05, "trial", "PURPOSE"),
    "trial reservation under smoke": (ledger(t("r:t-1", 5.0)), "r:t-1", 0.5, "smoke", "PURPOSE"),
    "trial reservation under benchmark": (ledger(t("r:t-1", 5.0)), "r:t-1", 1.0, "benchmark", "PURPOSE"),
    "benchmark reservation under trial": (ledger(b("r:b-1", 5.0)), "r:b-1", 1.0, "trial", "PURPOSE"),
    "smoke by workstream A": (ledger(s("r:s-1", 0.05, ws="A")), "r:s-1", 0.05, "smoke", "PURPOSE"),
    "trial by workstream C": (ledger(t("r:t-1", 5.0, ws="C")), "r:t-1", 1.0, "trial", "PURPOSE"),
    "benchmark by workstream B": (ledger(b("r:b-1", 5.0, ws="B")), "r:b-1", 1.0, "benchmark", "PURPOSE"),
    "two purposes in one entry": (ledger(t("r:t-1", 5.0, purpose=TRIAL_P + " and pi-smoke.yml")), "r:t-1", 1.0,
                                  "trial", "PURPOSE"),
    "smoke above its USD 1 maximum": (ledger(s("r:s-1", 2.0)), "r:s-1", 1.5, "smoke", "OVER_RUN_MAX"),
    "trial above USD 10": (ledger(t("r:t-1", 12.0)), "r:t-1", 10.5, "trial", "OVER_RUN_MAX"),
    "benchmark above USD 10": (ledger(b("r:b-1", 12.0)), "r:b-1", 10.5, "benchmark", "OVER_RUN_MAX"),
    # identity, single use, amount, ledger
    "unknown": (ledger(t("r:t-1", 5.0)), "r:t-9", 1.0, "trial", "UNKNOWN"),
    "prefix is not the id": (ledger(t("r:t-1", 5.0)), "t-1", 1.0, "trial", "UNKNOWN"),
    "case is not folded": (ledger(t("r:t-1", 5.0)), "r:T-1", 1.0, "trial", "UNKNOWN"),
    "empty id": (ledger(t("r:t-1", 5.0)), " ", 1.0, "trial", "RUN_ID"),
    "closed (single use)": (ledger(t("r:t-1", 5.0, usd=0.0)), "r:t-1", 1.0, "trial", "CLOSED"),
    "closed smoke": (ledger(s("r:s-1", 0.05, usd=0.01)), "r:s-1", 0.01, "smoke", "CLOSED"),
    "duplicated": (ledger(t("r:t-1", 5.0), t("r:t-1", 5.0)), "r:t-1", 1.0, "trial", "LEDGER_LINT"),
    "duplicate elsewhere": (ledger(t("r:t-1", 5.0), s("r:s", 1, 0.1), s("r:s", 1, 0.1)), "r:t-1", 1.0, "trial",
                            "LEDGER_LINT"),
    "no cap decision": ({"cap_usd": 60.0, "entries": [t("r:t-1", 5.0)]}, "r:t-1", 1.0, "trial", "LEDGER_LINT"),
    "string reservation": (ledger(t("r:t-1", "5")), "r:t-1", 1.0, "trial", "LEDGER_LINT"),
    "zero reservation": (ledger(t("r:t-1", 0.0)), "r:t-1", 1.0, "trial", "RESERVED"),
    "above the reservation": (ledger(t("r:t-1", 5.0)), "r:t-1", 5.01, "trial", "OVER_RESERVATION"),
    "zero budget": (ledger(t("r:t-1", 5.0)), "r:t-1", 0.0, "trial", "BUDGET"),
    "negative budget": (ledger(t("r:t-1", 5.0)), "r:t-1", -1.0, "trial", "BUDGET"),
    "nan budget": (ledger(t("r:t-1", 5.0)), "r:t-1", float("nan"), "trial", "BUDGET"),
    # aggregate cap: the run's own reservation counted once
    "cap counted once": (ledger(t("r:t-1", 5.0, usd=4.67), t("r:t-2", 5.33), cap=10.0), "r:t-2", 5.33, "trial", "OK"),
    "open reservations over the cap": (ledger(t("r:t-1", 3.0), t("r:t-2", 5.0), cap=7.5), "r:t-2", 1.0, "trial",
                                       "LEDGER_LINT"),
    # continuations
    "resume 1": (ledger(t("r:t", 5.0, usd=3.2), t("r:t-resume-1", 1.8)), "r:t-resume-1", 1.8, "trial", "OK"),
    "legacy resume as 1": (ledger(t("r:t", 5.0, usd=3.2), t("r:t-resume", 1.8)), "r:t-resume", 1.8, "trial", "OK"),
    "resume 2 after 1 closed": (ledger(t("r:t", 5.0, usd=2.0), t("r:t-resume-1", 2.0, usd=1.5),
                                       t("r:t-resume-2", 1.5)), "r:t-resume-2", 1.5, "trial", "OK"),
    "resume 2 after legacy 1 closed": (ledger(t("r:t", 5.0, usd=2.0), t("r:t-resume", 2.0, usd=1.5),
                                              t("r:t-resume-2", 1.5)), "r:t-resume-2", 1.5, "trial", "OK"),
    "resume 3 cumulative": (ledger(t("r:t", 10.0, usd=4.0), t("r:t-resume-1", 4.0, usd=3.0),
                                   t("r:t-resume-2", 3.0, usd=2.5), t("r:t-resume-3", 0.5)), "r:t-resume-3", 0.5,
                            "trial", "OK"),
    "resume 3 over the trial": (ledger(t("r:t", 10.0, usd=4.0), t("r:t-resume-1", 4.0, usd=3.0),
                                       t("r:t-resume-2", 3.0, usd=2.5), t("r:t-resume-3", 0.5)), "r:t-resume-3",
                                0.51, "trial", "OVER_RESERVATION"),
    "resume reserves above what is left": (ledger(t("r:t", 10.0, usd=4.0), t("r:t-resume-1", 4.0, usd=3.0),
                                                  t("r:t-resume-2", 3.5)), "r:t-resume-2", 1.0, "trial",
                                           "RESUME_OVER_TRIAL"),
    "resume budget above what is left": (ledger(t("r:t", 5.0, usd=3.2), t("r:t-resume-1", 1.8)), "r:t-resume-1",
                                         1.81, "trial", "OVER_RESERVATION"),
    "trial USD 10 bounds every leg together": (ledger(t("r:t", 12.0, usd=9.0), t("r:t-resume-1", 2.0), cap=40.0),
                                               "r:t-resume-1", 1.5, "trial", "RESUME_OVER_TRIAL"),
    "resume 1 single use": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-1", 1.0, usd=0.4)), "r:t-resume-1", 0.5,
                            "trial", "CLOSED"),
    "resume 2 while 1 open": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-1", 1.0), t("r:t-resume-2", 1.0)),
                              "r:t-resume-2", 1.0, "trial", "RESUME_ORDER"),
    "resume 2 without 1": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-2", 1.0)), "r:t-resume-2", 1.0, "trial",
                           "RESUME_ORDER"),
    "resume 1 under both spellings": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume", 1.0), t("r:t-resume-1", 1.0)),
                                      "r:t-resume-1", 1.0, "trial", "RESUME_ORDER"),
    "resume 1 after a later one ran": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-1", 1.0),
                                              t("r:t-resume-2", 1.0, usd=0.1)), "r:t-resume-1", 1.0, "trial",
                                       "RESUME_ORDER"),
    "resume with base open": (ledger(t("r:t", 5.0), t("r:t-resume-1", 1.0)), "r:t-resume-1", 1.0, "trial",
                              "RESUME_BASE_OPEN"),
    "resume without base": (ledger(t("r:t-resume-1", 1.0)), "r:t-resume-1", 1.0, "trial", "RESUME_BASE"),
    "resume of a smoke base": (ledger(s("r:t", 1.0, usd=0.1, purpose=SMOKE_P), t("r:t-resume-1", 0.5)),
                               "r:t-resume-1", 0.5, "trial", "RESUME_BASE"),
    "resume of a resume": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume", 1.0, usd=0.4), t("r:t-resume-resume", 1.0)),
                           "r:t-resume-resume", 1.0, "trial", "RESUME_NESTED"),
    "numbered resume of a resume": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-2", 1.0, usd=0.4),
                                           t("r:t-resume-2-resume-1", 1.0)), "r:t-resume-2-resume-1", 1.0, "trial",
                                    "RESUME_NESTED"),
    "resume 0": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-0", 1.0)), "r:t-resume-0", 1.0, "trial", "RUN_ID"),
    "resume 01": (ledger(t("r:t", 5.0, usd=1.0), t("r:t-resume-01", 1.0)), "r:t-resume-01", 1.0, "trial", "RUN_ID"),
    "smoke has no continuation": (ledger(s("r:s", 0.05, usd=0.01), s("r:s-resume-1", 0.05)), "r:s-resume-1", 0.05,
                                  "smoke", "NO_CONTINUATION"),
    "benchmark has no continuation": (ledger(b("r:b", 5.0, usd=1.0), b("r:b-resume-1", 1.0)), "r:b-resume-1", 1.0,
                                      "benchmark", "NO_CONTINUATION"),
    "resume cap counted once": (ledger(t("r:t", 5.0, usd=3.0), t("r:x", 1.0, usd=1.0), t("r:t-resume-1", 2.0),
                                       cap=6.0), "r:t-resume-1", 2.0, "trial", "OK"),
    "exactly at the aggregate cap": (ledger(t("r:t-1", 5.0, usd=5.0), t("r:t-2", 5.0), cap=10.0), "r:t-2", 5.0,
                                     "trial", "OK"),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_tool_and_gateway_reach_the_same_verdict(tmp_path, name):
    d, run, usd, purpose, expected = CASES[name]
    direct = evaluate_reservation(d, run, usd, PURPOSE_OF[purpose])
    assert direct.code == expected, (name, direct)
    assert tool_code(tmp_path, d, run, usd, purpose) == expected, name
    assert gateway_code(tmp_path, d, run, usd, purpose) == expected, name


def test_every_refusal_rule_is_exercised_through_both():
    codes = {c[-1] for c in CASES.values()}
    rules = {"OK", "RUN_ID", "BUDGET", "LEDGER_LINT", "UNKNOWN", "CLOSED", "PURPOSE", "RESERVED", "OVER_RESERVATION",
             "OVER_RUN_MAX", "NO_CONTINUATION", "RESUME_NESTED", "RESUME_BASE", "RESUME_BASE_OPEN", "RESUME_ORDER",
             "RESUME_OVER_TRIAL"}
    assert rules <= codes, rules - codes
    # OVER_CAP is defence in depth: a ledger that lints holds committed <= cap with the run's own reservation counted
    # in full, so X <= that reservation already keeps the cap; the shared arithmetic is checked directly
    d = ledger(t("r:t-1", 5.0, usd=5.0), t("r:t-2", 5.0), cap=10.0)
    assert R.evaluate(d, "r:t-2", 5.0, R.TRIAL).ok and "remaining after 0.0" in R.evaluate(d, "r:t-2", 5.0, R.TRIAL).reason


def test_the_tool_and_the_gateway_import_the_same_rules():
    assert mb.R.evaluate is R.evaluate and model_routes.evaluate is R.evaluate
    assert mb.MAX_RUN_USD == R.MAX_RUN_USD == 10.0
    # no second copy of the rules in either module
    src_tool, src_gw = TOOL.read_text(), (ROOT / "asmh/security/model_routes.py").read_text()
    for marker in ("real-model-trial.yml\"", "RESUME_SUFFIX", "-resume\"", "TRIAL_WORKSTREAMS", "REAL_MODEL_WORKSTREAMS"):
        assert marker not in src_tool and marker not in src_gw, marker


def test_the_tool_runs_isolated_with_only_the_standard_library(tmp_path):
    src = (ROOT / "asmh/security/reservation_rules.py").read_text()
    imports = [ln.split()[1] for ln in src.splitlines() if ln.startswith(("import ", "from "))]
    assert set(imports) <= {"__future__", "math", "re", "dataclasses", "typing"}, imports
    assert tool_code(tmp_path, ledger(t("r:t-1", 5.0)), "r:t-1", 1.0, "trial") == "OK"


def test_continuation_ids_parse():
    assert reservation_continuation_of("r:t-resume-1") == ("r:t", 1)
    assert reservation_continuation_of("r:t-resume-12") == ("r:t", 12)
    assert reservation_continuation_of("r:t-resume") == ("r:t", 1)
    for run in ("r:t", "r:t-resume-0", "r:t-resume-01", "r:t-resume-x", "-resume"):
        assert reservation_continuation_of(run) is None, run


def test_two_consecutive_human_waits_continue_on_numbered_reservations(tmp_path):
    """A trial that pauses twice continues on resume-1 then resume-2; each is single use and the trial's cumulative
    spend never exceeds its authorisation (USD 0: the gateway's transport is a recorder)."""
    entries = [t("r:t", 6.0, usd=2.0), t("r:t-resume-1", 4.0)]
    d = ledger(*entries)
    assert gateway_code(tmp_path, d, "r:t-resume-1", 4.0, "trial") == "OK"
    entries[1]["usd"] = 1.5                                  # resume 1 ran and its spend is on the ledger
    assert tool_code(tmp_path, ledger(*entries), "r:t-resume-1", 1.0, "trial") == "CLOSED"
    entries.append(t("r:t-resume-2", 2.5))
    d = ledger(*entries)
    assert tool_code(tmp_path, d, "r:t-resume-2", 2.5, "trial") == gateway_code(tmp_path, d, "r:t-resume-2", 2.5,
                                                                                 "trial") == "OK"
    assert tool_code(tmp_path, d, "r:t-resume-2", 2.6, "trial") == "OVER_RESERVATION"
    entries[2]["reserved_usd"] = 2.6
    assert tool_code(tmp_path, ledger(*entries), "r:t-resume-2", 2.6, "trial") == "RESUME_OVER_TRIAL"


# ------------------------------------------------------------------------------------------------ ledger authority
def test_a_paid_gateway_has_no_default_ledger_and_needs_the_composed_path_and_purpose(tmp_path):
    assert not hasattr(model_routes, "LEDGER_FILE")
    path = tmp_path / "gov.json"
    path.write_text(json.dumps(ledger(t("r:t-1", 5.0))))
    for kw, code in (({"ledger_path": None, "purpose": RESERVATION_TRIAL}, "[LEDGER]"),
                     ({"ledger_path": "", "purpose": RESERVATION_TRIAL}, "[LEDGER]"),
                     ({"ledger_path": path, "purpose": None}, "[PURPOSE]"),
                     ({"ledger_path": path, "purpose": "trial"}, "[PURPOSE]")):
        g, rec = paid_gateway(kw["ledger_path"], "r:t-1", 1.0, kw["purpose"])
        with pytest.raises(PolicyDenied) as e:
            g.handle("/v1/messages", {}, REQ)
        assert str(e.value).startswith(code) and not rec.calls, (kw, e.value)
    g, rec = paid_gateway(path, "r:t-1", 1.0, RESERVATION_TRIAL)
    assert g.handle("/v1/messages", {}, REQ)[0] == 200 and len(rec.calls) == 1


def test_the_tool_reservation_check_needs_an_explicit_ledger(tmp_path):
    r = subprocess.run([sys.executable, "-I", str(TOOL), "check", "--reservation", "reservation:x", "--usd", "1"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "needs --ledger" in r.stdout, r.stdout
    r = subprocess.run([sys.executable, "-I", str(TOOL), "check", "--reservation", "reservation:x", "--usd", "1",
                        "--ledger", str(tmp_path / "absent.json")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "[LEDGER]" in r.stdout and "Traceback" not in r.stderr, (r.stdout, r.stderr)


def test_the_dispatched_checkouts_ledger_is_never_the_authority(tmp_path):
    """The checkout's ledger (and the mapping a caller loaded from it) may carry an OPEN reservation pushed with the
    dispatched branch; only the governance ref's copy, composed by path, decides."""
    checkout = json.loads((ROOT / "governance/budget/model-spend.json").read_text())
    planted = "reservation:planted-on-the-dispatched-branch"
    checkout["entries"].append(t(planted, 5.0))
    gov = tmp_path / "governance-ref-model-spend.json"
    gov.write_text(json.dumps({**checkout, "entries": checkout["entries"][:-1]}))
    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0,
                                                  lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
    g = RoutedGateway(planted, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), checkout, ledger_path=gov,
                      reservation_purpose=RESERVATION_TRIAL)
    rec = Recorder()
    g.gateway.transport = rec
    with pytest.raises(PolicyDenied, match=r"^\[UNKNOWN\]"):
        g.handle("/v1/messages", {}, REQ)
    assert not rec.calls
    assert tool_code(tmp_path, json.loads(gov.read_text()), planted, 1.0, "trial") == "UNKNOWN"
    # and the gateway's source names no ledger file of its own
    assert "governance/budget/model-spend.json" not in (ROOT / "asmh/security/model_routes.py").read_text()


def test_the_composition_passes_the_ledger_path_and_purpose_to_every_gateway(tmp_path):
    from asmh.core.api import InMemoryStateStore
    from tests.dev.test_integration_flow import Platform
    p = Platform(InMemoryStateStore())
    path = tmp_path / "gov.json"
    path.write_text(json.dumps(ledger(s("r:s-1", 0.05))))
    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                                                  lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
    build = p.cp.model_gateway_for(ledger_run="r:s-1", ledger=json.loads(path.read_text()), routes=(route,),
                                   transports={}, requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                                   ledger_path=path, reservation_purpose=RESERVATION_SMOKE)
    g = build({"run_id": "run_1"})
    assert g.paid() and g.ledger_path == path and g.reservation_purpose is RESERVATION_SMOKE
    # checkpoint 27 CP26-02: "run_1" names no committed run, so the plane's data-admission port refuses every call
    # before the ledger is read; this test isolates the ledger wiring below it (the port: test_cp27_phase1_data_admission)
    g.admission = None
    path.write_text(json.dumps(ledger(s("r:s-1", 0.05, usd=0.01))))    # the smoke's reservation closed meanwhile
    with pytest.raises(PolicyDenied, match=r"^\[CLOSED\]"):
        g.handle("/v1/messages", {}, REQ)
    # composed without them, a paid call is refused (no default ledger, no default purpose)
    bare = p.cp.model_gateway_for(ledger_run="r:s-1", ledger=ledger(s("r:s-1", 0.05)), routes=(route,),
                                  transports={}, requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})))
    g2 = bare({"run_id": "run_2"})
    g2.admission = None
    with pytest.raises(PolicyDenied, match=r"^\[LEDGER\]"):
        g2.handle("/v1/messages", {}, REQ)


def test_the_arm_sessions_compose_the_benchmark_purpose_and_the_ledger_path():
    import dataclasses

    from asmh.evals.arm_runner import SharedControls
    names = {f.name for f in dataclasses.fields(SharedControls)}
    assert {"ledger_path", "reservation_purpose"} <= names
    src = (ROOT / "asmh/evals/arm_runner.py").read_text()
    assert "reservation_purpose=self.reservation_purpose or RESERVATION_BENCHMARK" in src
    assert "ledger_path=self.ledger_path" in src


def test_the_trial_composition_reads_the_ledger_from_asmh_model_ledger(tmp_path, monkeypatch):
    import tests.dev.kvm_real_model_trial as K
    gov = tmp_path / "gov.json"
    gov.write_text(json.dumps(ledger(t("r:t-1", 5.0))))
    key = tmp_path / "key"
    key.write_text("not-a-key")
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(gov))
    rm = K._real_model(1.0, "r:t-1", key, [])
    assert rm["ledger_path"] == gov and rm["reservation_purpose"] is RESERVATION_TRIAL
    assert rm["ledger"] == json.loads(gov.read_text())
    monkeypatch.delenv("ASMH_MODEL_LEDGER")
    with pytest.raises(RuntimeError, match="ASMH_MODEL_LEDGER"):
        K._real_model(1.0, "r:t-1", key, [])
    # the composed harness hands both to the control plane's gateway composition
    flow = (ROOT / "tests/dev/test_integration_flow.py").read_text()
    assert 'ledger_path=rm.get("ledger_path")' in flow and 'reservation_purpose=rm.get("reservation_purpose")' in flow


def test_pi_smoke_composes_the_smoke_purpose_with_its_ledger_file():
    src = (ROOT / "tools/pi_smoke.py").read_text()
    assert "reservation_purpose=RESERVATION_SMOKE" in src and "ledger_path=Path(a.ledger_file)" in src
    assert 'os.environ.get("ASMH_MODEL_LEDGER")' in src
    # cold review 3 (P1-1 residual): no fallback to the dispatched checkout's ledger
    assert 'ROOT / "governance/budget/model-spend.json"' not in src
    # pi-smoke.yml hands the governance ref's copy to the smoke explicitly
    smoke = [r for _, r, env in paid_steps((ROOT / ".github/workflows/pi-smoke.yml").read_text())
             if "tools/pi_smoke.py" in r]
    assert smoke and all('--ledger-file "$ASMH_MODEL_LEDGER"' in r for r in smoke), smoke


def _pi_smoke():
    spec = importlib.util.spec_from_file_location("pi_smoke_cp21", ROOT / "tools/pi_smoke.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pi_smoke_without_a_ledger_path_is_refused_before_anything_runs(tmp_path, monkeypatch, capsys):
    """Cold review 3, P1-1 residual: without --ledger-file or ASMH_MODEL_LEDGER the smoke refuses (exit 2) and never
    falls back to the checkout's governance/budget/model-spend.json; a path inside the checkout is refused too."""
    smoke = _pi_smoke()
    monkeypatch.delenv("ASMH_MODEL_LEDGER", raising=False)
    key = tmp_path / "key"
    key.write_text("not-a-key")
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key)]) == 2
    assert "no ledger file" in capsys.readouterr().err
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key), "--ledger-file", ""]) == 2
    assert "no ledger file" in capsys.readouterr().err
    checkout = ROOT / "governance/budget/model-spend.json"
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key), "--ledger-file", str(checkout)]) == 2
    assert "inside the dispatched checkout" in capsys.readouterr().err
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(checkout))
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key)]) == 2
    assert "inside the dispatched checkout" in capsys.readouterr().err
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(tmp_path / "missing.json"))
    assert smoke.main(["--budget-usd", "0.05", "--key-file", str(key)]) == 2
    assert "does not exist" in capsys.readouterr().err
    gov = tmp_path / "model-spend.json"
    gov.write_text(json.dumps(ledger(s("r:smoke", 0.10))))
    assert smoke.ledger_file_problem(str(gov)) is None


# ------------------------------------------------------------------------------------------------ the workflow (CI)
# Cold review 2 N2-05: every workflow with a PAID step is checked, each under its own purpose. A paid step runs a
# paid entry point: the real-model development run file, tools/pi_smoke.py, tools/bench_env.py trial, or
# tools/pipeline_baseline.py calibrate/run (not regrade, which spends nothing).
PAID_WORKFLOWS = {"real-model-trial.yml": "trial", "pi-smoke.yml": "smoke", "kvm-bench-env.yml": "benchmark"}
PAID_STEP = re.compile(r"pytest[^\n]*(\$RUN_TEST|kvm_real_|kvm_rm_)|python[^\n]*tools/pi_smoke\.py"
                       r"|python[^\n]*tools/bench_env\.py\s+trial\b"
                       r"|python[^\n]*tools/pipeline_baseline\.py\s+(?!regrade\b)")


def _steps(text: str):
    wf = yaml.safe_load(text)
    steps = [st for job in (wf.get("jobs") or {}).values() for st in job.get("steps") or []]
    return [(i, str(st.get("run") or ""), {k: str(v) for k, v in (st.get("env") or {}).items()})
            for i, st in enumerate(steps)]


def paid_steps(text: str) -> list[tuple[int, str, dict]]:
    return [(i, r, env) for i, r, env in _steps(text) if PAID_STEP.search(r) or "ASMH_LEDGER_RUN" in env]


def workflow_problems(text: str, purpose: str = "trial") -> list[str]:
    """Why a paid workflow does not bind its paid steps to the governance ref's ledger: the ledger must be written
    from `git show refs/remotes/origin/governance/phase1-controls:governance/budget/model-spend.json` (after a fetch of that ref)
    to a runner path, and that path must reach `model_budget.py check --reservation ... --purpose <purpose> --ledger`
    and every paid step (ASMH_MODEL_LEDGER, with the reservation id), which runs after the gate; no step may hand the
    checkout's ledger to either, and no unbound check remains."""
    runs = _steps(text)
    out = []
    fetch = [i for i, r, _ in runs if "git fetch" in r and "governance/phase1-controls" in r]
    show = [(i, r, env) for i, r, env in runs
            if f"git show {GOV_REF}:governance/budget/model-spend.json >" in r]
    if not fetch:
        out.append("no step fetches the protected governance ref")
    if not show:
        out.append("no step writes the ledger from the governance ref")
    gate = [(i, r, env) for i, r, env in runs if "tools/model_budget.py check" in r]
    bound = [(i, r, env) for i, r, env in gate if "--reservation" in r]
    if not bound:
        out.append("the paid run is not gated by model_budget.py check --reservation")
    commands = [c for _, r, _ in gate for c in re.split(r"\n|;|&&|\|\|", r) if "model_budget.py check" in c]
    if any("--reservation" not in c for c in commands):
        out.append("an unbound model_budget.py check remains in the workflow")
    target = None
    if show:
        i, r, env = show[0]
        line = next(ln for ln in r.splitlines() if f"git show {GOV_REF}:" in ln)
        target = line.split(">", 1)[1].strip().strip('"')
        if target.startswith("$") and target[1:].strip("{}") in env:
            target = env[target[1:].strip("{}")]
        if "runner.temp" not in target and "RUNNER_TEMP" not in target:
            out.append(f"the governance ledger is written to {target}, not the runner's temp directory")
        if fetch and fetch[0] > i:
            out.append("the ledger is shown before the governance ref is fetched")
    for i, r, env in bound:
        if f"--purpose {purpose}" not in r:
            out.append(f"the reservation check does not name the {purpose} purpose")
        if '--ledger "$ASMH_MODEL_LEDGER"' not in r or env.get("ASMH_MODEL_LEDGER") != target:
            out.append("the reservation check does not read the governance ledger (--ledger \"$ASMH_MODEL_LEDGER\")")
        if show and i < show[0][0]:
            out.append("the reservation check runs before the governance ledger is fetched")
    paid = paid_steps(text)
    if not paid:
        out.append("no paid step found")
    for i, r, env in paid:
        if env.get("ASMH_MODEL_LEDGER") != target:
            out.append(f"paid step {i} does not receive the governance ledger (ASMH_MODEL_LEDGER)")
        if "ASMH_LEDGER_RUN" not in env and "--ledger-run" not in r:
            out.append(f"paid step {i} is not given the dispatch's reservation (ASMH_LEDGER_RUN or --ledger-run)")
        if not bound or i < bound[0][0]:
            out.append(f"paid step {i} runs before the reservation gate")
    if any("governance/budget/model-spend.json" in r and f"{GOV_REF}:" not in r for _, r, _ in runs):
        out.append("a step reads the dispatched checkout's ledger")
    return out


def test_every_workflow_with_a_paid_step_is_checked():
    """A new workflow that runs a paid entry point must be added to PAID_WORKFLOWS (and so be checked)."""
    found = {p.name for p in (ROOT / ".github/workflows").glob("*.yml") if paid_steps(p.read_text())}
    assert found == set(PAID_WORKFLOWS), found


@pytest.mark.parametrize("name", sorted(PAID_WORKFLOWS))
def test_every_paid_workflow_on_the_candidate_binds_the_governance_ledger(name):
    """Fails for kvm-bench-env.yml until the governance patch (fetch the governance ledger, check --reservation
    --purpose benchmark --ledger, ASMH_MODEL_LEDGER and ASMH_LEDGER_RUN to the paid steps) lands on the candidate:
    workflows are a protected path (cold review 2 N2-05)."""
    assert workflow_problems((ROOT / ".github/workflows" / name).read_text(), PAID_WORKFLOWS[name]) == []


def test_the_trial_workflow_on_the_candidate_binds_the_governance_ledger():
    """Fails until the governance patch (real-model-trial.yml: fetch the governance ref, --purpose trial --ledger,
    ASMH_MODEL_LEDGER to the trial) lands on the candidate: the workflow is a protected path."""
    assert workflow_problems(WORKFLOW.read_text()) == []


GOOD = """
name: real-model-trial
on: {workflow_dispatch: {inputs: {ledger_run: {required: true}, budget_usd: {required: true}}}}
jobs:
  real-model-trial:
    runs-on: [self-hosted, linux, kvm]
    steps:
      - uses: actions/checkout@v4
      - name: ledger
        env:
          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: |
          git fetch --no-tags --depth=1 origin +refs/heads/governance/phase1-controls:refs/remotes/origin/governance/phase1-controls
          git show refs/remotes/origin/governance/phase1-controls:governance/budget/model-spend.json > "$ASMH_MODEL_LEDGER"
      - name: gate
        env:
          LEDGER_RUN: ${{ inputs.ledger_run }}
          BUDGET: ${{ inputs.budget_usd }}
          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: python3 -I tools/model_budget.py check --reservation "$LEDGER_RUN" --usd "$BUDGET" --purpose trial --ledger "$ASMH_MODEL_LEDGER"
      - name: trial
        env:
          ASMH_LEDGER_RUN: ${{ inputs.ledger_run }}
          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: uv run --frozen python -m pytest -q tests/dev/kvm_real_model_trial.py
"""


def test_the_workflow_check_accepts_the_bound_form_and_refuses_the_unbound_and_checkout_forms():
    assert workflow_problems(GOOD) == []
    for old, new in ((' --reservation "$LEDGER_RUN"', ""),                                        # unbound gate
                     (f"git show {GOV_REF}:governance/budget/model-spend.json",
                      "cat governance/budget/model-spend.json"),                                 # checkout's copy
                     ('--ledger "$ASMH_MODEL_LEDGER"', "--ledger governance/budget/model-spend.json"),
                     ("--purpose trial", "--purpose smoke"),
                     ("git fetch --no-tags", "echo"),                                              # ref never fetched
                     ("${{ runner.temp }}/model-spend.json\n        run: uv", "/tmp/other.json\n        run: uv"),
                     ("        run: python3 -I tools/model_budget.py check --reservation",
                      "        run: python3 -I tools/model_budget.py check --usd 1; python3 -I tools/model_budget.py"
                      " check --reservation")):
        bad = GOOD.replace(old, new)
        assert bad != GOOD, old
        assert workflow_problems(bad), old
    # the pre-patch candidate form (check --reservation on the checkout's ledger) is refused
    pre = GOOD.replace(' --purpose trial --ledger "$ASMH_MODEL_LEDGER"', "")
    assert workflow_problems(pre)


def test_the_workflow_check_refuses_an_unbound_paid_step_of_every_kind():
    """Cold review 2 N2-05: a paid benchmark step (bench_env.py trial, pipeline_baseline.py calibrate/run) without the
    governance ledger or the reservation, or before the gate, is refused; a no-spend regrade is not a paid step."""
    bench = GOOD.replace("--purpose trial", "--purpose benchmark").replace(
        "run: uv run --frozen python -m pytest -q tests/dev/kvm_real_model_trial.py",
        'run: uv run --frozen python tools/pipeline_baseline.py "$MODE" --budget-usd "$BUDGET"')
    assert bench != GOOD and paid_steps(bench) and workflow_problems(bench, "benchmark") == []
    assert workflow_problems(bench, "trial")                                       # another purpose
    for old, new in (("          ASMH_LEDGER_RUN: ${{ inputs.ledger_run }}\n", ""),
                     ("          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json\n        run: uv",
                      "        run: uv")):
        bad = bench.replace(old, new)
        assert bad != bench, old
        assert workflow_problems(bad, "benchmark"), old
    extra = bench + """      - name: second paid step, unbound
        run: uv run --frozen python tools/bench_env.py trial --budget-usd 5
"""
    assert any("paid step" in p for p in workflow_problems(extra, "benchmark"))
    early = bench.replace("      - name: gate", """      - name: early
        env:
          ASMH_LEDGER_RUN: ${{ inputs.ledger_run }}
          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: uv run --frozen python tools/bench_env.py trial --budget-usd 5
      - name: gate""")
    assert any("before the reservation gate" in p for p in workflow_problems(early, "benchmark"))
    regrade = bench + """      - name: regrade (no spend)
        run: uv run --frozen python tools/pipeline_baseline.py regrade --run-dir x --report y --out z
"""
    assert workflow_problems(regrade, "benchmark") == []


# ------------------------------------------------------------------------- the reviewer register (cold review 3 N3-04)
# The trial verifies the owner's signatures (a signed reconciliation, the person's source review) against the reviewer
# register; it must come from the protected governance ref like the ledger: written by `git show
# origin/governance/phase1-controls:governance/reviewers/register.json` to the runner's temp directory after the ref
# is fetched, and handed to every paid trial step as ASMH_REVIEWER_REGISTER; no step reads the checkout's register.
REGISTER = "governance/reviewers/register.json"


def register_problems(text: str) -> list[str]:
    runs = _steps(text)
    out = []
    fetch = [i for i, r, _ in runs if "git fetch" in r and "governance/phase1-controls" in r]
    show = [(i, r, env) for i, r, env in runs if f"git show {GOV_REF}:{REGISTER} >" in r]
    if not show:
        return ["no step writes the reviewer register from the governance ref"]
    i, r, env = show[0]
    if not fetch or fetch[0] > i:
        out.append("the reviewer register is shown before the governance ref is fetched")
    line = next(ln for ln in r.splitlines() if f"git show {GOV_REF}:{REGISTER}" in ln)
    target = line.split(">", 1)[1].strip().strip('"')
    if target.startswith("$") and target[1:].strip("{}") in env:
        target = env[target[1:].strip("{}")]
    if "runner.temp" not in target and "RUNNER_TEMP" not in target:
        out.append(f"the governance reviewer register is written to {target}, not the runner's temp directory")
    paid = paid_steps(text)
    if not paid:
        out.append("no paid step found")
    for j, _, penv in paid:
        if penv.get("ASMH_REVIEWER_REGISTER") != target:
            out.append(f"paid step {j} does not receive the governance reviewer register (ASMH_REVIEWER_REGISTER)")
        if j < i:
            out.append(f"paid step {j} runs before the governance reviewer register is written")
    if any(REGISTER in r and f"{GOV_REF}:{REGISTER}" not in r for _, r, _ in runs) or \
            any(REGISTER in v and "runner.temp" not in v for _, _, e in runs for v in e.values()):
        out.append("a step reads the dispatched checkout's reviewer register")
    return out


def test_the_trial_workflow_on_the_candidate_reads_the_reviewer_register_from_the_governance_ref():
    """Fails until the governance patch (real-model-trial.yml: write the reviewer register from the governance ref to
    $RUNNER_TEMP and pass ASMH_REVIEWER_REGISTER to the trial) lands on the candidate: the workflow is a protected
    path (cold review 3 N3-04; owner prerequisite with N2-06)."""
    assert register_problems(WORKFLOW.read_text()) == []


GOOD_REGISTER = GOOD.replace('''          git show refs/remotes/origin/governance/phase1-controls:governance/budget/model-spend.json > "$ASMH_MODEL_LEDGER"
''', '''          git show refs/remotes/origin/governance/phase1-controls:governance/budget/model-spend.json > "$ASMH_MODEL_LEDGER"
      - name: register
        env:
          ASMH_REVIEWER_REGISTER: ${{ runner.temp }}/reviewer-register.json
        run: |
          git show refs/remotes/origin/governance/phase1-controls:governance/reviewers/register.json > "$ASMH_REVIEWER_REGISTER"
''').replace('''          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: uv run --frozen python -m pytest''', '''          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
          ASMH_REVIEWER_REGISTER: ${{ runner.temp }}/reviewer-register.json
        run: uv run --frozen python -m pytest''')


def test_the_register_check_accepts_the_governance_form_and_refuses_the_checkout_forms():
    assert GOOD_REGISTER != GOOD and workflow_problems(GOOD_REGISTER) == [] and register_problems(GOOD_REGISTER) == []
    assert register_problems(GOOD)                                                   # no register step at all
    for old, new in ((f"git show {GOV_REF}:{REGISTER}", f"cat {REGISTER}"),            # the checkout's copy
                     ("          ASMH_REVIEWER_REGISTER: ${{ runner.temp }}/reviewer-register.json\n        run: uv",
                      "        run: uv"),                                              # not handed to the trial
                     ("          ASMH_REVIEWER_REGISTER: ${{ runner.temp }}/reviewer-register.json\n        run: uv",
                      f"          ASMH_REVIEWER_REGISTER: {REGISTER}\n        run: uv"),   # the checkout's path
                     ("          ASMH_REVIEWER_REGISTER: ${{ runner.temp }}/reviewer-register.json\n        run: |",
                      "          ASMH_REVIEWER_REGISTER: /home/runner/reviewer-register.json\n        run: |"),
                     ("git fetch --no-tags", "echo")):                                 # ref never fetched
        bad = GOOD_REGISTER.replace(old, new)
        assert bad != GOOD_REGISTER, old
        assert register_problems(bad), old
