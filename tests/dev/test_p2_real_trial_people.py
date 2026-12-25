"""The real-model trial at phase 2, driven at $0 through its own driver (tests/dev/kvm_real_model_trial.py drive_trial, one
process per generation): every decision the evaluation operator leaves to a person stops the run AWAITING_HUMAN, is
answered by the file the person signs with tools/reviewer_cli.py, and the next continuation goes on from there to DONE.

Trusted: the reviewer register (governance's; here a synthetic one) and the trial's own store. Not trusted: the review
directory, which any process of the runner account can write (probed below)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from asmh.core.api import thaw
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import REGISTER_FORMAT
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

ROOT = Path(__file__).resolve().parents[2]
BASE = "p2-people-drill"


def drill(state: Path, ledger_run: str, register: Path, *, pi: bool = False, research: bool = False, advance_s: float = 31) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    home = state.parent / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    ledger = state.parent / "ledger.json"
    if pi:
        ledger.write_text(json.dumps(ledger_of(ledger_run)))
    env.update({"HOME": str(home), TR.KEY_ENV: str(home / ".config/asmh/trial-state-key"), "PYTHONPATH": str(ROOT),
                "ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"),
                "ASMH_DRILL_LEDGER_RUN": ledger_run, "ASMH_DRILL_BUDGET_USD": "5.0", "ASMH_DRILL_REQUIREMENT_REVIEW": "1",
                "ASMH_DRILL_APPROVALS": "1", "ASMH_DRILL_PI": "1" if pi else "0", "ASMH_DRILL_SLICE": "1" if research else "0", "ASMH_DRILL_ADVANCE_S": str(advance_s),
                TR.REVIEWER_REGISTER_ENV: str(register), "ASMH_MODEL_LEDGER": str(ledger),
                "ASMH_RUN_ARCHIVE": str(state.parent / "archive"), "GITHUB_RUN_ID": ledger_run})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/dev/cp21_trial_drive_drill.py::test_generation"], cwd=ROOT, env=env, capture_output=True,
                       text=True, timeout=1700)
    assert r.returncode == 0, r.stdout[-6000:] + r.stderr[-2000:]
    return json.loads((state.parent / f"result-{ledger_run}.json").read_text())


def ledger_of(run: str) -> dict:
    """A ledger with this drill's one OPEN trial reservation (nothing is billed: the upstream is scripted)."""
    return {"format": "asmh-model-spend/1", "cap_usd": 20.0, "cap_decision": "synthetic test ledger", "committed_usd": 5.0, "entries": [
        {"run": run, "workstream": "A", "status": "OPEN", "reserved_usd": 5.0,
         "purpose": "real-model-trial.yml $0 drill of the phase 2 trial"}]}


def sign(kind: str, packet: Path, cred: Path, machine: Path, *extra: str) -> Path:
    """The person's side: a copy of the packet on their own machine, the CLI command, only the decision copied back."""
    machine.mkdir(parents=True)
    for f in packet.parent.iterdir():
        if f.name in ("packet.json", "source.tar"):
            shutil.copyfile(f, machine / f.name)
    out = machine / "decision.json"
    assert RR._cli().main([kind, "--packet", str(machine / "packet.json"), "--credential-file", str(cred), "--out", str(out),
                           *extra], confirm=RR._confirm) == 0
    shutil.copyfile(out, packet.parent / "decision.json")
    return packet.parent / "decision.json"


def people(tmp_path):
    root = tmp_path / "r"
    root.mkdir(mode=0o700)
    entry, cred = RR._owner(tmp_path / "keys")
    register = tmp_path / "gov" / "register.json"
    register.parent.mkdir()
    register.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    (root / "reviewers.json").write_text(register.read_text())
    return root, cred, register


def answer(g: dict, root: Path, cred: Path, register: Path, machine: Path, asked: list) -> int:
    """Everything the trial's report says a person must do, done once. Returns how many decisions were made."""
    n = 0
    for step in (g["requirement_review"] or {}).get("owner_steps") or ():
        extra = []
        if step["step"] == "requirement-review":
            items = json.loads(Path(step["packet"]).read_text())["items"]
            extra = [a for i in items for a in ("--verdict", f"{i}=PASS:read {i}")]
        RR._run_command(step, cred, register=register, owner_dir=machine / f"s{n}", extra=extra)
        asked.append(step["step"])
        n += 1
    for w in (g["approval_review"] or {}).get("waiting") or ():
        p = json.loads(Path(w["packet"]).read_text())
        assert p["content"], w
        sign("approval-review", Path(w["packet"]), cred, machine / w["approval"], "--verdict", "APPROVE")
        asked.append(f"{w['kind']} {_what(w, p)}")
        n += 1
    for w in g.get("research_waiting") or ():
        if w["kind"] == "RESEARCH_SOURCES":
            packet = json.loads(Path(w["packet"]).read_text())["catalog"]
            assert packet["proposed"]["catalog"] and not packet["in_force"]["catalog"], packet
            chosen = machine / "catalog.yaml"
            machine.mkdir(parents=True, exist_ok=True)
            chosen.write_text(json.dumps(packet["proposed"]))
            sign("research-catalog", Path(w["packet"]), cred, machine / "sources", "--catalog", str(chosen))
            asked.append("research-sources")
            n += 1
            continue
        shown = json.loads(Path(w["packet"]).read_text())["claim_checks"]
        assert [c for c in shown if c["job_id"] == w["job_id"]][0]["claims"], shown
        machine_dir = machine / w["job_id"]
        machine_dir.mkdir(parents=True)
        shutil.copyfile(w["packet"], machine_dir / "packet.json")
        assert RR._cli().main(["claim-check", "--packet", str(machine_dir / "packet.json"), "--job", w["job_id"], "--verdict", "PASS",
                               "--rationale", "the page says so", "--credential-file", str(cred), "--out",
                               str(machine_dir / "claim-check.json")], confirm=RR._confirm) == 0
        shutil.copyfile(machine_dir / "claim-check.json", Path(w["packet"]).parent / "claim-check.json")
        asked.append("claim-check")
        n += 1
    for rid in (g["source_review"] or {}).get("waiting") or ():
        packet = Path(g["source_review"]["dir"]) / rid / "packet.json"
        items = json.loads(packet.read_text())["checklist"]
        sign("source-review", packet, cred, machine / rid, *[a for i in items for a in ("--verdict", f"{i['item']}=PASS")])
        asked.append("source-review")
        n += 1
    return n


def _what(w: dict, packet: dict) -> str:
    names = {k.split("/")[0] for k in packet["content"]}
    if w["subject"]["type"] == "protected_test":
        return "tier 1 test" if packet["content"][f"protected_test/{w['subject']['id']}"]["obligation_id"].startswith("TO-U-") \
            else "test"
    return "architecture selection" if "record:architecture_comparison" in names else w["subject"]["type"]


def drive(tmp_path, **kw) -> tuple[list, dict, Path]:
    root, cred, register = people(tmp_path)
    state, asked = root / "s", []
    for n in range(9):
        run = BASE if n == 0 else f"{BASE}-resume-{n}"
        g = drill(state, run, register, **kw)
        print(run, g["report"]["outcome"], g["final_state"], asked, flush=True)
        if g["report"]["outcome"] != "AWAITING_HUMAN":
            return asked, g, state
        assert g["record"]["status"] == TR.SUSPENDED and TR.resumable(g["record"]), g["record"]
        assert answer(g, root, cred, register, tmp_path / "owner" / str(n), asked), g
    raise AssertionError(f"still waiting after 9 generations: {asked}")


EXPECTED = ["stakeholder-map", "requirement-review", "TEST_REVIEW tier 1 test", "TEST_REVIEW tier 1 test",
            "REVIEW design_mapping", "source-review"]


def _finished(asked: list, g: dict) -> None:
    assert g["report"]["outcome"] == "DONE", (asked, g)
    assert sorted(set(asked)) == sorted(set(EXPECTED)), asked
    assert asked[:4] == EXPECTED[:4], asked                      # each before the paid work that depends on it
    assert not g["approval_review"]["waiting"] and not g["source_review"]["waiting"]


def _on_pi(g: dict, state: Path) -> None:
    """Every agent run was a Pi run answered by the scripted provider through the gateway of its generation."""
    runs = g["plane"]["model_provenance"]
    assert len(runs) > 10 and set(runs.values()) == {"TEST_DOUBLE"}, runs
    calls = [json.loads(f.read_text())["report"]["model_calls"] for f in sorted(state.parent.glob("result-*.json"))]
    assert sum(calls) >= len(runs), calls


def test_the_phase_2_trial_pauses_for_every_persons_decision_and_resumes_to_done(tmp_path):
    asked, g, _state = drive(tmp_path)
    _finished(asked, g)


def test_the_real_model_composition_runs_the_phase_2_trial_on_real_pi_containers(tmp_path, pi_image):  # noqa: F811
    """The paid composition itself (the provider route, B's gateway on an OPEN reservation, the trial's budgets, the runtime's
    prompts, tools and task context at phase 2) with a scripted provider: SCRIPTED provenance, containers, no money."""
    asked, g, state = drive(tmp_path, pi=True)
    _finished(asked, g)
    _on_pi(g, state)


def test_the_research_slice_pauses_for_its_claim_check_and_then_runs_the_paired_baseline_once(tmp_path):
    """S2.7.6 through the paid slice's own harness, one process per generation, scripted model in both arms: no research starts
    before the owner signed its sources (finding 6 of review 3: the script's own list was used); the claim check that nobody signed yet pauses the run (it is no approval: the run ended STALLED for good), the signed file applies it in
    the next generation, and the baseline (its sessions in containers) runs once, after the full run has ended."""
    asked, g, _state = drive(tmp_path, research=True)
    _slice_finished(asked, g, tmp_path)


def test_the_research_slice_runs_on_real_pi_containers_with_every_persons_decision(tmp_path, pi_image):  # noqa: F811
    """Review 4 R4B-5: the paid slice's own composition, except its provider and its microVMs: the research run reads the page
    with its own `fetch_source` through the broker, the claim check run is a run of the runtime, and both arms end and are archived."""
    asked, g, state = drive(tmp_path, pi=True, research=True)
    # the gateway of both arms metered its scripted provider's tokens, so a cost is there; that it is no provider's is still said
    _slice_finished(asked, g, tmp_path, costs=())
    assert g["slice"]["cost_usd"]["full"] == g["report"]["charged_usd_cumulative"] > 0
    _on_pi(g, state)


def _slice_finished(asked: list, g: dict, tmp_path: Path, costs: tuple = ("no measured cost of both workflows",)) -> None:
    assert g["report"]["outcome"] == "DONE", (asked, g)
    assert asked.count("research-sources") == 1 and asked.index("research-sources") < asked.index("claim-check"), asked
    archives = list((tmp_path / "r" / "slices").iterdir())
    assert [str(a) for a in archives] == [g["slice_archive"]]
    assert g["baseline"]["status"] == "FINISHED" and g["baseline"]["budget_usd"] == g["report"]["trial_budget_usd"] == 5.0
    assert set(g["slice"]["grading"]["full"]["criteria"].values()) == {"PASS"}, g["slice"]["grading"]
    from asmh.evals.slice_archive import slice_problems
    assert slice_problems(archives[0]) == ["full: the model was SCRIPTED, not a provider's",
                                           "baseline: the model was SCRIPTED, not a provider's",
                                           *costs, "no human review is recorded"]


@pytest.mark.parametrize("entry,code", [
    (None, "UNKNOWN"), ({"usd": 1.0}, "CLOSED"), ({"reserved_usd": 4.9}, "OVER_RESERVATION"),
    ({"purpose": "real-model-trial.yml $0 test"}, "PURPOSE"), ({}, None)])
def test_the_paid_slice_checks_the_baselines_own_reservation_before_anything_runs(tmp_path, monkeypatch, policy_trust, signed_base,
                                                                                  entry, code):
    """The dispatch names one reservation; the baseline's is `<ledger_run>-baseline`. No VM boots and no call is made here."""
    from asmh.security.api import MicrovmRuntime
    from tests.dev import kvm_rm_research_slice as KS
    from tests.dev import research_slice as S
    ledger = ledger_of("res-x")
    if entry is not None:
        ledger["entries"].append({"run": "res-x-baseline", "workstream": "A", "status": "OPEN", "reserved_usd": 5.0,
                                  "purpose": "benchmark: paired baseline of the research slice", "usd": None, **entry})
    (tmp_path / "ledger.json").write_text(json.dumps(ledger))
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(tmp_path / "ledger.json"))
    key = tmp_path / "keys" / "k"
    key.parent.mkdir()
    key.write_text("synthetic-test-credential-0004")
    vms = Path(tempfile.mkdtemp(prefix="asmh-vms-"))
    base = S.Baseline(tmp_path / "b", (policy_trust, signed_base), KS.baseline_controls(
        budget=5.0, ledger_run="res-x-resume-2", key=key, image="asmh-pi-runtime:dev",
        runtime=lambda rec: MicrovmRuntime(tmp_path / "artefacts", vms, recorder=rec)), "python3")
    try:
        found = base.problems(5.0)
    finally:
        base.close()
        shutil.rmtree(vms)
    assert (found == []) if code is None else (len(found) == 1 and code in found[0]), found


# ------------------------------------------------------------------------------------------- who may decide, in process
@pytest.fixture
def ask(tmp_path):
    """A plane with an open ESCALATION and an operator that leaves everything open, the port, the owner's key, an outsider's."""
    from types import SimpleNamespace

    from asmh.core.api import InMemoryStateStore
    from asmh.evals.approval_review import RunnerApprovalReviewer
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
    from tests.dev import test_integration_flow as F
    entry, cred = RR._owner(tmp_path / "keys")
    _other, outsider = RR._owner(tmp_path / "other", "someone-else")
    p = F.Platform(InMemoryStateStore(), directory=F.Directory({
        **F.DIRECTORY.principals, RR.OWNER_ID: {"kind": "human", "roles": ["owner", "reviewer"]}}))
    _, impl = F.to_implementation(p)
    trust = ReviewerTrust(ReviewerRegister([entry]))
    asked = []
    op = SimpleNamespace(decide=lambda a: asked.append(a["id"]))
    port = RunnerApprovalReviewer(p, op, tmp_path / "rev", trust, log=lambda x: None)

    def escalate():
        with p.store.read() as u:
            binds = p.cp.subject_binds["task"](F.ReadViewOf(u), impl)
        return p.cp.approvals.request(project_id=p.prj, kind="ESCALATION", binds=binds, subject=("task", impl),
                                      scope={"action": "approve.ESCALATION", "target": f"task/{impl}"}, requested_by=F.SVC,
                                      idempotency_key=os.urandom(4).hex())
    rid = escalate()
    def record(i=rid):
        a = p.proj("approval", i)
        return {**thaw(a.data), "id": i, "state": a.state}                 # as the conductor hands it over
    return SimpleNamespace(p=p, port=port, rid=rid, record=record, cred=load_credential(cred), escalate=escalate,
                           outsider=load_credential(outsider), asked=asked, dir=tmp_path / "rev" / rid)


def _signed(packet: dict, cred, verdict="APPROVE", **edit) -> dict:
    from asmh.evals.approval_review import decision_body, sign_decision
    body = {**decision_body(packet, verdict, identity=cred.identity, role=cred.role, key_id=cred.key_id), **edit}
    return sign_decision(body, cred, RR._confirm)


def test_only_a_registered_owners_signature_over_exactly_this_ask_decides_it(ask):
    a = ask.record()
    assert ask.port.decide(a) is None and ask.record()["state"] == "REQUESTED"                    # absent: it waits
    packet = json.loads((ask.dir / "packet.json").read_text())
    assert packet["content"][f"task/{a['subject']['id']}"] and "reopens" in packet["effect"]
    good = _signed(packet, ask.cred)
    altered = json.loads(json.dumps(packet))
    altered["content"][f"task/{a['subject']['id']}"]["objective"] = "something harmless"
    other = ask.escalate()
    ask.port.decide(ask.record(other))
    foreign = json.loads((ask.dir.parent / other / "packet.json").read_text())
    bad = {"not JSON": b"", "unsigned": json.dumps({"body": good["body"]}).encode(),
           "an edited verdict": json.dumps({**good, "body": {**good["body"], "verdict": "DENY"}}).encode(),
           "an altered packet, signed for the altered content": json.dumps(_signed(altered, ask.cred)).encode(),
           "another approval's decision": json.dumps(_signed(foreign, ask.cred)).encode(),
           "a key outside the register": json.dumps(_signed(packet, ask.outsider)).encode()}
    for n, (what, raw) in enumerate(bad.items(), 1):
        f = ask.dir / "decision.json"
        f.write_bytes(raw)
        os.utime(f, (1, 1))
        assert ask.port.decide(a) is None and ask.record()["state"] == "REQUESTED", what
        assert len(ask.port.refused) == n and not f.exists() and (ask.dir / "refused.txt").read_text().strip(), what
    # the packet file on the runner is never read back: rewriting it changes nothing
    (ask.dir / "packet.json").write_text(json.dumps(altered))
    (ask.dir / "decision.json").write_text(json.dumps(good))
    assert ask.port.decide(a) is None
    rec = ask.record()
    assert rec["state"] == "GRANTED" and rec["approver"]["id"] == RR.OWNER_ID, rec
    assert rec["decision_binding"]["item"] == ask.rid and rec["decision_binding"]["signer"] == RR.OWNER_ID
    assert ask.asked == [ask.rid, other]                          # the operator is asked once per ask, not per round


def test_an_expired_ask_is_not_granted_by_a_late_signature(ask):
    a = ask.record()
    ask.port.decide(a)
    packet = json.loads((ask.dir / "packet.json").read_text())
    (ask.dir / "decision.json").write_text(json.dumps(_signed(packet, ask.cred)))
    ask.p.clock.advance(days=30)
    assert ask.port.decide(a) is None
    assert ask.record()["state"] != "GRANTED" and "expired" in ask.port.refused[0]["reason"]
