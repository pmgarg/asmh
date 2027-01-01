"""Checkpoint 21 cold review 2, the trial side: N2-02 (one process-wide spend cap for a trial generation), N2-14 (the
generation's allowance, computed at USD 0 from the kept identity record, is what the reservation gate and the strict
scale preflight check) and N2-17 (the trial parses continuation ids by the reservation rules' own rule; the ledger lint
refuses run ids with whitespace or control characters). N2-01 (the trial file needs ASMH_MODEL_LEDGER) is fixed and
tested in tests/dev/test_cp20_trial_identity.py. No model spend: every paid route's forwarding transport is replaced
by a recorder after construction, so nothing leaves the test."""
from __future__ import annotations

import itertools
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from asmh.core.interfaces import ValidationError
from asmh.evals import trial_resume as TR
from asmh.security.api import (RESERVATION_TRIAL, Budget, ModelRoute, RunRequirements, evaluate_reservation,
                               reservation_continuation_of)
from asmh.security.gateway import GatewayConfig, Price, worst_case_usd
from asmh.security import reservation_rules as R
from tests.dev.provider_shapes import message_json
from tests.dev.test_cp20_trial_identity import (PRJ, RES, carry_bytes, env, runner_key_file,  # noqa: F401
                                                suspended)
from tests.dev.test_cp20_trial_identity import resume as tr_resume

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/trial_allowance.py"
TRIAL_P = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"
MODEL = "claude-haiku-5-5"


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def t(run, reserved, usd=None):
    return {"run": run, "purpose": TRIAL_P, "workstream": "A", "reserved_usd": reserved, "usd": usd}


def ledger(*entries, cap=60.0):
    return {"cap_usd": cap, "cap_decision": "owner card (test)", "entries": list(entries)}


# ================================================================================================ N2-17
def rules_verdict(rid: str):
    """The reservation rules' verdict on `rid` on a well-formed ledger in which it is the next open continuation of a
    closed trial (or, for a base id, an open trial): only the id itself can make it refuse."""
    cont = R.continuation_of(rid)
    if cont is None:
        d = ledger(t(rid, 1.0))
    else:
        base, n = cont
        d = ledger(t(base, 10.0, usd=0.0), *[t(f"{base}-resume-{i}", 0.01, usd=0.0) for i in range(1, n)],
                   t(rid, 1.0), cap=1e6)
    return evaluate_reservation(d, rid, 0.5, RESERVATION_TRIAL)


FRAGMENTS = ["a", "-", "resume", "-resume", "-resume-", "1", "2", "0", "01", " ", "\n", "\x00", "\u200b"]


def fuzz_ids():
    for k in range(1, 5):
        for parts in itertools.product(FRAGMENTS, repeat=k):
            yield "".join(parts)
    yield from ("", "rm-resumed", "-resume--1", "a-resume\n", "a\n-resume-2", "a-resume-1-resume-2", "\t-resume-1",
                "r:t-resume-7", "a\x7f-resume-1", "a-resume-1 ", " a-resume-1", "a\u2028-resume")


def test_the_trial_and_the_reservation_rules_parse_every_id_alike():
    """N2-17: the trial's continuation_of is the reservation rules' one rule (asmh.security.api): on every fuzzed id
    (fragments incl. whitespace and control characters, up to four parts) the trial accepts exactly the ids the rules
    admit on a well-formed ledger, with the rules' (base, N) (a base id: N 0), and refuses the rest. The rules refuse
    only by the id: malformed (RUN_ID), whitespace or control characters (LEDGER_LINT) or nested (RESUME_NESTED)."""
    seen = disagree = 0
    for rid in dict.fromkeys(fuzz_ids()):
        seen += 1
        v = rules_verdict(rid)
        assert v.code in ("OK", "RUN_ID", "LEDGER_LINT", "RESUME_NESTED"), (rid, v)
        try:
            got = TR.continuation_of(rid)
        except TR.TrialStateError:
            got = None
        want = (reservation_continuation_of(rid) or (rid, 0)) if v.ok else None
        if got != want:
            disagree += 1
            print("disagree:", repr(rid), got, want, v.code)
    assert seen > 10000 and disagree == 0


def test_the_trial_module_has_no_parser_of_its_own():
    src = (ROOT / "asmh/evals/trial_resume.py").read_text()
    assert "re.compile" not in src and "import re\n" not in src
    assert "reservation_continuation_of" in src and "evaluate_reservation" in src


@pytest.mark.parametrize("run", ["r:t 1", "r:t\n", "r:t\t-resume-1", "r:t\x00", "r:t\x7f", "r:t\u200b", " r:t"])
def test_the_ledger_lint_refuses_run_ids_with_whitespace_or_control_characters(run, tmp_path):
    d = ledger(t(run, 1.0))
    assert any("whitespace or control characters" in e for e in R.lint(d)), R.lint(d)
    assert evaluate_reservation(d, run, 0.5, RESERVATION_TRIAL).code == "LEDGER_LINT"
    path = tmp_path / "gov.json"                       # the gate tool refuses the same way, before any spend
    path.write_text(json.dumps(d))
    # (an argv cannot carry NUL: that id reaches the tool as the ledger's other runs do, through the ledger only)
    arg = run if "\x00" not in run else "r:t"
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/model_budget.py"), "check", "--reservation", arg,
                        "--usd", "0.5", "--purpose", "trial", "--ledger", str(path)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "[LEDGER_LINT]" in r.stdout, (r.stdout, r.stderr)
    with pytest.raises(TR.TrialStateError, match="whitespace or control"):
        TR.continuation_of(run)


def test_the_governance_ledger_still_lints():
    d = json.loads((ROOT / "governance/budget/model-spend.json").read_text())
    assert R.lint(d) == []


# ================================================================================================ N2-02
class Upstream:
    """The provider stand-in behind a paid route: answers every call with the usage of `out` output tokens."""

    def __init__(self, out: int):
        self.out, self.calls = out, 0

    def __call__(self, path, headers, body):
        self.calls += 1
        # checkpoint 23 CP22-01 / 25 CP24-02: a protocol-complete Messages answer in the strict shape, naming the
        # request's model (it settles measured)
        return 200, "application/json", message_json(body, {
            "input_tokens": 50, "output_tokens": self.out, "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0})


def paid_route(budget_usd: float) -> ModelRoute:
    """The trial's route shape (kvm_real_model_trial._real_model): the route budget is the generation's allowance."""
    return ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {MODEL: Price(1.0, 5.0)}, budget_usd,
                                                 lambda: "not-a-key"), frozenset({"SOURCE_CODE"}), "US", True, 30)


def req(max_tokens: int) -> bytes:
    return json.dumps({"model": MODEL, "max_tokens": max_tokens, "messages": [{"role": "user", "content": "hi"}]}
                      ).encode()


def plane():
    from asmh.core.api import InMemoryStateStore
    from tests.dev.test_integration_flow import Platform
    return Platform(InMemoryStateStore())


def agent_run(build, run_id: str, upstream: Upstream):
    """One agent run's gateway as the control plane composes it, with the forwarding transport and the per-run budget
    account replaced by stand-ins (no engine run here: tests/dev/test_gateway_run_budget.py covers that account)."""
    from tests.dev.test_pi_adapter import LedgerPort
    g = build({"run_id": run_id})
    assert g.paid()
    g.gateway.transport = upstream
    g.run_budget = LedgerPort()
    # checkpoint 27 CP26-02: no engine run here, so the plane's data-admission port refuses every call; it is replaced
    # like the run budget (the port itself: tests/dev/test_cp27_phase1_data_admission.py)
    g.admission = None
    return g


def generation(tmp_path, d: dict, ledger_run: str, allowance: float, *, process_budget=True):
    path = tmp_path / "gov-ledger.json"
    path.write_text(json.dumps(d))
    p = plane()
    pb = Budget(allowance) if process_budget else None
    build = p.cp.model_gateway_for(ledger_run=ledger_run, ledger=d, routes=(paid_route(allowance),), transports={},
                                   requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                                   ledger_path=path, reservation_purpose=RESERVATION_TRIAL, process_budget=pb)
    return p, build, pb


def test_a_resumed_generation_has_one_cap_for_all_its_agent_runs(tmp_path):
    """N2-02, the review's scenario scaled down: the original trial reserved USD 5 and spent 4.5; `<base>-resume-1`
    reserves the 0.5 left and is dispatched with 0.5, so the allowance is 0.5. The first agent run spends 0.30; the
    second run's first call (worst case 0.30) no longer fits the generation's cap: refused 429, nothing forwarded,
    though a fresh per-run budget of 0.5 would have admitted it."""
    d = ledger(t("r:t", 5.0, usd=4.5), t("r:t-resume-1", 0.5))
    _, build, pb = generation(tmp_path, d, "r:t-resume-1", 0.5)
    up1, up2 = Upstream(60_000), Upstream(60_000)
    g1 = agent_run(build, "run_1", up1)
    assert g1.handle("/v1/messages", {}, req(60_000))[0] == 200 and up1.calls == 1
    assert pb.spent == pytest.approx(0.30005)
    g2 = agent_run(build, "run_2", up2)
    assert g1.gateway.budget is pb and g2.gateway.budget is pb
    status, _, body = g2.handle("/v1/messages", {}, req(60_000))
    assert status == 429 and json.loads(body)["error"]["type"] == "budget_exhausted" and up2.calls == 0
    assert g2.run_budget.released, "the refused call's run-budget reservation is released"
    worst = worst_case_usd(req(60_000), 60_000, Price(1.0, 5.0))
    assert worst <= 0.5 < pb.spent + worst              # a fresh per-run budget would have admitted it
    # a smaller call still fits what the generation has left, on either run; the total never passes the allowance
    up2.out = 30_000
    assert g2.handle("/v1/messages", {}, req(30_000))[0] == 200 and up2.calls == 1
    assert pb.spent <= 0.5 + 1e-9 and pb.reserved == 0


def test_a_first_generation_has_one_cap_of_its_dispatch_budget(tmp_path):
    """N2-02 on a first generation: the cap is the dispatch budget (USD 0.5), shared by every agent run."""
    d = ledger(t("r:f", 0.5))
    _, build, pb = generation(tmp_path, d, "r:f", 0.5)
    runs = [agent_run(build, f"run_{i}", Upstream(50_000)) for i in range(3)]
    assert [g.handle("/v1/messages", {}, req(50_000))[0] for g in runs] == [200, 429, 429]
    assert pb.total == 0.5 and pb.spent == pytest.approx(0.25005)
    assert runs[1].gateway.records[-1].refused.startswith("budget")


def test_every_builder_of_a_generation_shares_its_process_budget(tmp_path):
    """Two compositions in one process (e.g. a second plane bind) given the generation's Budget: still one cap."""
    d = ledger(t("r:f", 0.5))
    p, build, pb = generation(tmp_path, d, "r:f", 0.5)
    other = p.cp.model_gateway_for(ledger_run="r:f", ledger=d, routes=(paid_route(0.5),), transports={},
                                   requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                                   ledger_path=tmp_path / "gov-ledger.json", reservation_purpose=RESERVATION_TRIAL,
                                   process_budget=pb)
    a, b = agent_run(build, "run_a", Upstream(60_000)), agent_run(other, "run_b", Upstream(60_000))
    assert a.handle("/v1/messages", {}, req(60_000))[0] == 200
    assert b.handle("/v1/messages", {}, req(60_000))[0] == 429 and b.gateway.budget is pb


def test_without_a_process_budget_a_paid_routes_runs_still_share_one_cap(tmp_path):
    """The default for a paid route: one Budget per route per composition (never a fresh one per agent run)."""
    d = ledger(t("r:f", 0.5))
    _, build, _ = generation(tmp_path, d, "r:f", 0.5, process_budget=False)
    a, b = agent_run(build, "run_a", Upstream(60_000)), agent_run(build, "run_b", Upstream(60_000))
    assert a.gateway.budget is b.gateway.budget and a.gateway.budget.total == 0.5
    assert a.handle("/v1/messages", {}, req(60_000))[0] == 200
    assert b.handle("/v1/messages", {}, req(60_000))[0] == 429


def test_a_process_budget_above_the_route_budget_is_refused(tmp_path):
    """The gateway checks the ROUTE budget against the reservation: a larger process cap would not be covered."""
    p = plane()
    with pytest.raises(ValidationError, match="exceeds the route budget"):
        p.cp.model_gateway_for(ledger_run="r:f", ledger=ledger(t("r:f", 0.5)), routes=(paid_route(0.5),),
                               transports={}, requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                               process_budget=Budget(0.6))
    with pytest.raises(ValidationError, match="process_budget"):
        p.cp.model_gateway_for(ledger_run="r:f", ledger=ledger(t("r:f", 0.5)), routes=(paid_route(0.5),),
                               transports={}, requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                               process_budget=0.5)


def test_the_real_model_trial_composes_one_budget_of_its_allowance(tmp_path, monkeypatch):
    """kvm_real_model_trial._real_model gives the generation ONE Budget of its allowance (the dispatch budget on a
    first generation), and the composed harness hands it to the control plane's gateway composition."""
    from tests.dev.kvm_real_model_trial import _real_model
    from tests.dev.test_cp20_trial_identity import governance_ledger
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(governance_ledger(tmp_path / "model-spend.json")))
    rm = _real_model(1.25, "rm-x-resume", tmp_path / "no-key", [], limits_budget=5.0)
    assert isinstance(rm["process_budget"], Budget) and rm["process_budget"].total == 1.25 == rm["route"].gateway.budget_usd
    assert rm["budget_usd"] == 5.0                     # committed limits: the original trial budget
    assert _real_model(2.0, "rm-x", tmp_path / "no-key", [])["process_budget"].total == 2.0
    flow = (ROOT / "tests/dev/test_integration_flow.py").read_text()
    assert 'process_budget=rm.get("process_budget")' in flow


def test_the_spend_report_counts_a_shared_budgets_open_reservations_once():
    from types import SimpleNamespace

    from tests.dev.kvm_real_model_trial import _spend_report
    pb = Budget(1.0)
    pb.reserve(0.2)
    gws = [SimpleNamespace(gateway=SimpleNamespace(records=[], budget=pb)) for _ in range(3)]
    report: dict = {}
    _spend_report(report, gws)
    assert report["inflight_reserved_usd"] == 0.2 and report["charged_upper_usd"] == 0.2


# ================================================================================================ N2-14
def cli(*args, **kw):
    return subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True, timeout=120, **kw)


def test_a_first_generations_allowance_is_its_dispatch_budget(tmp_path):
    d = tmp_path / "s"
    assert TR.generation_allowance(d, reservation_id=RES, dispatch_budget_usd=2.5) == 2.5
    TR.begin(d, reservation=RES, env=env(), budget_usd=2.5, process={})
    with pytest.raises(TR.TrialStateError, match="already has a trial"):
        TR.generation_allowance(d, reservation_id=RES, dispatch_budget_usd=2.5)


def test_a_resumes_allowance_is_what_the_trial_has_left_and_what_resume_gives(tmp_path):
    """Original USD 5, 3.75 spent, dispatch 3: the allowance is 1.25, not 3; resume dispatched WITH that allowance
    (the workflow hands it to the trial as its budget) gives exactly it. Reads only: the record is unchanged."""
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=3.75)
    before = (d / TR.IDENTITY_FILE).read_bytes()
    a = TR.generation_allowance(d, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=3.0)
    assert a == 1.25 and (d / TR.IDENTITY_FILE).read_bytes() == before
    assert TR.generation_allowance(d, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=1.0) == 1.0
    assert tr_resume(d, dispatch_budget_usd=a).allowance_usd == a


@pytest.mark.parametrize("spent", [0.0, 1.5, 2.5, 4.0, 4.9])
def test_the_whole_budget_of_a_resumed_trial_is_its_first_generations(tmp_path, runner_key_file, spent):  # noqa: F811
    """V-P1B-01, V-P1B-05: what is left changes with every generation, the trial's budget never."""
    d, resume_1 = tmp_path / "s", f"{RES}-resume-1"
    assert TR.whole_budget(d, reservation_id=RES, dispatch_budget_usd=5.0) == 5.0
    suspended(d, budget=5.0, charged=spent)
    rest = TR.generation_allowance(d, reservation_id=resume_1, dispatch_budget_usd=5.0)
    assert rest == round(5.0 - spent, 6) and TR.whole_budget(d, reservation_id=resume_1, dispatch_budget_usd=rest) == 5.0
    envv = {"ASMH_TRIAL_STATE_KEY_FILE": str(runner_key_file), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    ask = ("--reservation", resume_1, "--budget", "3", "--state-dir", str(d))
    assert [float(cli(*ask, *more, env=envv).stdout) for more in ((), ("--whole",))] == [min(3.0, rest), 5.0]
    with pytest.raises(TR.TrialStateError, match="belongs to reservation"):
        TR.whole_budget(d, reservation_id="rm-other-resume-1", dispatch_budget_usd=1.0)
    with pytest.raises(TR.TrialStateError, match="no identity record"):
        TR.whole_budget(tmp_path / "none", reservation_id=resume_1, dispatch_budget_usd=1.0)
    r = cli("--reservation", f"{RES}-resume-2", "--budget", "3", "--state-dir", str(d), "--whole", env=envv)
    assert r.returncode == 1 and r.stdout == ""                    # the checks of the allowance hold for this answer too


def test_after_an_abrupt_loss_the_lost_process_allowance_counts(tmp_path):
    """The previous process was lost (record RUNNING): its whole allowance counts as spent, as resume counts it."""
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=1.0)
    tr_resume(d, dispatch_budget_usd=1.5)                # generation 1 RUNNING with allowance 1.5, then lost
    a = TR.generation_allowance(d, reservation_id=f"{RES}-resume-2", dispatch_budget_usd=10.0)
    assert a == 2.5                                      # 5 - (1.0 + 1.5)
    assert tr_resume(d, dispatch_budget_usd=a).allowance_usd == a


@pytest.mark.parametrize("case, rid, match", [
    ("consumed", f"{RES}-resume-1", "already consumed"),
    ("out of order", f"{RES}-resume-3", "the next is"),
    ("another trial", "rm-other-resume-2", "belongs to reservation"),
    ("malformed", f"{RES}-resume-0", "continuation is"),
])
def test_the_allowance_runs_the_resume_checks(tmp_path, case, rid, match):
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=1.0)
    tr_resume(d, dispatch_budget_usd=1.0)
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.5, project_id=PRJ,
                carry_bytes=carry_bytes())
    with pytest.raises(TR.TrialStateError, match=match):
        TR.generation_allowance(d, reservation_id=rid, dispatch_budget_usd=1.0)


def test_a_spent_or_finished_trial_has_no_allowance(tmp_path):
    d = tmp_path / "s"
    suspended(d, budget=2.0, charged=2.0)
    with pytest.raises(TR.TrialStateError, match="is spent"):
        TR.generation_allowance(d, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=1.0)
    d2 = tmp_path / "f"
    TR.begin(d2, reservation=RES, env=env(), budget_usd=2.0, process={})
    TR.finalize(d2, reservation=RES, outcome="DONE", charged_usd=0.5, project_id=PRJ, carry_bytes=carry_bytes())
    assert TR.read_record(d2)["status"] == TR.FINISHED
    with pytest.raises(TR.TrialStateError, match="final outcome"):
        TR.generation_allowance(d2, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=1.0)


def test_the_cli_prints_the_allowance_and_refuses_on_stderr(tmp_path, runner_key_file):  # noqa: F811
    """tools/trial_allowance.py, as the workflow runs it (python -I): the trial's state directory derived from the
    reservation under the state root (the trial's own run_state rule), one number on stdout; a refusal exits 1 with
    nothing on stdout."""
    root = tmp_path / "rs"
    envv = {"ASMH_TRIAL_STATE_KEY_FILE": str(runner_key_file), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    d = TR.state_dir_of(RES, root)
    suspended(d, budget=5.0, charged=3.75)
    r = cli("--reservation", f"{RES}-resume-1", "--budget", "3", "--state-root", str(root), env=envv)
    assert r.returncode == 0 and r.stdout.strip() == "1.25", (r.stdout, r.stderr)
    r = cli("--reservation", f"{RES}-resume-1", "--budget", "3", "--state-dir", str(d), env=envv)
    assert r.returncode == 0 and float(r.stdout) == 1.25
    r = cli("--reservation", RES, "--budget", "4", "--state-root", str(tmp_path / "empty"), env=envv)
    assert r.returncode == 0 and float(r.stdout) == 4.0
    for args, why in (((f"{RES}-resume-2", "3"), "the next is"), ((RES, "3"), "already has a trial"),
                      ((f"{RES}-resume-1", "11"), "per-run maximum"), ((f"{RES}-resume-1", "nan"), "> 0"),
                      ((f"{RES}-resume-1", "x"), "not a number")):
        r = cli("--reservation", args[0], "--budget", args[1], "--state-root", str(root), env=envv)
        assert r.returncode == 1 and r.stdout == "" and why in r.stderr and "Traceback" not in r.stderr, \
            (args, r.stdout, r.stderr)


def test_the_cli_finds_the_trials_own_state_directory(tmp_path, monkeypatch):
    from tests.dev.kvm_real_model_trial import run_state
    monkeypatch.setenv("ASMH_RUN_STATE_ROOT", str(tmp_path / "rs"))
    for rid in (RES, f"{RES}-resume-1", f"{RES}-resume-4"):
        assert TR.state_dir_of(rid) == run_state(rid) == TR.state_dir_of(RES, tmp_path / "rs")
    monkeypatch.delenv("ASMH_RUN_STATE_ROOT")
    assert TR.state_dir_of(RES).parent == Path("/var/tmp/asmh-rs")


# ------------------------------------------------------------------------------------- the workflow (N2-14)
def allowance_problems(text: str) -> list[str]:
    """Why the trial workflow's gate, strict preflight or trial step does not use the allowance computed at USD 0
    by tools/trial_allowance.py from the kept record (N2-14): one step runs the tool on the dispatched reservation and
    budget before the gate and exposes the amount as a step output; the gate's --usd, the preflight's and the trial's
    ASMH_MODEL_BUDGET_USD are that output, never inputs.budget_usd."""
    wf = yaml.safe_load(text)
    steps = [st for job in (wf.get("jobs") or {}).values() for st in job.get("steps") or []]
    runs = [(i, st, str(st.get("run") or ""), {k: str(v) for k, v in (st.get("env") or {}).items()})
            for i, st in enumerate(steps)]
    out = []
    calc = [(i, st, r, e) for i, st, r, e in runs if "tools/trial_allowance.py" in r]
    if not calc:
        return ["no step computes the generation's allowance (tools/trial_allowance.py)"]
    i_calc, st, r, e = calc[0]
    sid = st.get("id")
    if not sid or "GITHUB_OUTPUT" not in r or "allowance_usd=" not in r:
        out.append("the allowance step exposes no allowance_usd output")
    if e.get("LEDGER_RUN") != "${{ inputs.ledger_run }}" or e.get("BUDGET") != "${{ inputs.budget_usd }}" or \
            '--reservation "$LEDGER_RUN"' not in r or '--budget "$BUDGET"' not in r:
        out.append("the allowance step does not read the dispatched reservation and budget")
    want = "${{ steps.%s.outputs.allowance_usd }}" % sid
    gate = [(i, r, e) for i, _, r, e in runs if "tools/model_budget.py check" in r and "--reservation" in r]
    if not gate or any(i < i_calc or '--usd "$BUDGET"' not in r or e.get("BUDGET") != want for i, r, e in gate):
        out.append("the reservation gate does not check the allowance")
    pre = [(i, e) for i, _, r, e in runs if "scale_preflight.py" in r and "--strict" in r]
    if not pre or any(i < i_calc or e.get("ASMH_MODEL_BUDGET_USD") != want for i, e in pre):
        out.append("the strict scale preflight does not measure the allowance")
    whole = "${{ steps.%s.outputs.trial_budget_usd }}" % sid
    if "--whole" not in r or "trial_budget_usd=$WHOLE" not in r or any(e.get("ASMH_TRIAL_BUDGET_USD") != whole for _, e in pre):
        out.append("the strict scale preflight does not know the whole trial's budget")          # V-P1B-05
    trial = [(i, e) for i, _, r, e in runs if "ASMH_LEDGER_RUN" in e]
    if not trial or any(i < i_calc or e.get("ASMH_MODEL_BUDGET_USD") != want for i, e in trial):
        out.append("the trial is not dispatched with the allowance")
    if any("inputs.budget_usd" in v for i, _, _, e in runs if i != i_calc for v in e.values()):
        out.append("a step other than the allowance step reads inputs.budget_usd")
    return out


OLD_STEPS = """
      - name: gate
        env:
          BUDGET: ${{ inputs.budget_usd }}
          LEDGER_RUN: ${{ inputs.ledger_run }}
          ASMH_MODEL_LEDGER: ${{ runner.temp }}/model-spend.json
        run: python3 -I tools/model_budget.py check --reservation "$LEDGER_RUN" --usd "$BUDGET" --purpose trial --ledger "$ASMH_MODEL_LEDGER"
      - name: preflight
        env:
          ASMH_MODEL_BUDGET_USD: ${{ inputs.budget_usd }}
        run: uv run --frozen python tools/scale_preflight.py --strict --report "$RUNNER_TEMP/scale-preflight.json"
      - name: trial
        env:
          ASMH_MODEL_BUDGET_USD: ${{ inputs.budget_usd }}
          ASMH_LEDGER_RUN: ${{ inputs.ledger_run }}
        run: uv run --frozen python -m pytest -q -p no:cacheprovider "$RUN_TEST"
"""
CALC = """
      - name: allowance
        id: allowance
        env:
          BUDGET: ${{ inputs.budget_usd }}
          LEDGER_RUN: ${{ inputs.ledger_run }}
        run: |
          ALLOWANCE="$(uv run --frozen python -I tools/trial_allowance.py --reservation "$LEDGER_RUN" --budget "$BUDGET")"
          echo "allowance_usd=$ALLOWANCE" >> "$GITHUB_OUTPUT"
          WHOLE="$(uv run --frozen python -I tools/trial_allowance.py --whole --reservation "$LEDGER_RUN" --budget "$BUDGET")"
          echo "trial_budget_usd=$WHOLE" >> "$GITHUB_OUTPUT"
"""


def workflow(steps: str) -> str:
    return "name: real-model-trial\njobs:\n  real-model-trial:\n    steps:" + steps


def test_the_allowance_check_finds_a_gate_preflight_or_trial_on_the_dispatch_budget():
    assert allowance_problems(workflow(OLD_STEPS)) == [
        "no step computes the generation's allowance (tools/trial_allowance.py)"]
    good = workflow(CALC + OLD_STEPS.replace("${{ inputs.budget_usd }}", "${{ steps.allowance.outputs.allowance_usd }}"))
    assert allowance_problems(good) == ["the strict scale preflight does not know the whole trial's budget"]
    whole = "          ASMH_TRIAL_BUDGET_USD: ${{ steps.allowance.outputs.trial_budget_usd }}\n        run: uv run --frozen python tools/scale_preflight.py"
    assert allowance_problems(good.replace("        run: uv run --frozen python tools/scale_preflight.py", whole)) == []
    half = workflow(CALC + OLD_STEPS.replace("BUDGET: ${{ inputs.budget_usd }}",
                                             "BUDGET: ${{ steps.allowance.outputs.allowance_usd }}"))
    assert set(allowance_problems(half)) == {"the strict scale preflight does not measure the allowance",
                                             "the strict scale preflight does not know the whole trial's budget",
                                             "the trial is not dispatched with the allowance",
                                             "a step other than the allowance step reads inputs.budget_usd"}
    late = workflow(OLD_STEPS.replace("${{ inputs.budget_usd }}", "${{ steps.allowance.outputs.allowance_usd }}")
                    + CALC)
    assert "the reservation gate does not check the allowance" in allowance_problems(late)


def test_the_trial_workflow_once_it_computes_the_allowance_uses_it_everywhere():
    """The workflow is a protected path (the governance patch adds the allowance step); once it runs the tool, every
    paid-run check must use its amount."""
    text = (ROOT / ".github/workflows/real-model-trial.yml").read_text()
    if "tools/trial_allowance.py" in text:
        assert allowance_problems(text) == []
