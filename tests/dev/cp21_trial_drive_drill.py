"""Checkpoint 21 cold review P1-3 / P2-2 / P2-3 drill: ONE generation of a persistent development trial driven through
the real-model trial's own driver (tests/dev/kvm_real_model_trial.py drive_trial) with the scripted model double and
the in-process verification executor instead of Pi, the provider and Firecracker. Run as separate processes by
tests/dev/test_cp20_trial_identity.py (never collected alone: the file name does not start with test_). No model spend.

Environment (set by the parent test):
- ASMH_DRILL_STATE: the trial's state directory (only the synthetic keys and the lock are made there before the
  trial begins); the reviewer register, the review folder and the run archive live next to it, outside it.
- ASMH_DRILL_LEDGER_RUN: the dispatched reservation (`<base>` or `<base>-resume-<N>`).
- ASMH_DRILL_BUDGET_USD: the dispatch budget.
- ASMH_DRILL_SPEND_USD: a stand-in settled provider spend this generation reports (a gateway record; the scripted
  double itself costs nothing), so the cumulative accounting is exercised.
- ASMH_DRILL_FAIL_BEFORE_MODEL=1: the source review folder is unavailable after the record is RUNNING and before any
  model call (P2-3: the generation must end as an orderly STOPPED with no spend).
- ASMH_DRILL_IDENTITY=measured: the harness and interpreter identity are measured from this checkout and interpreter
  (as the paid driver measures them) instead of fixed (CP21-04).
- ASMH_DRILL_KILL_AFTER_COMMITS=k: the process dies (os._exit, no finally, no atexit: as SIGKILL) after its k-th
  commit of events on the plane's clock; the plane clock moves 90 s before each, as a real run's waits move it (P2-2).
- ASMH_DRILL_REQUIREMENT_REVIEW=1 (checkpoint 23 TB-2): the trial composes the paid driver's own requirement review
  channel (kvm_real_model_trial._requirement_review: packets under <state>/requirement-review, signatures verified
  against $ASMH_REVIEWER_REGISTER, here the synthetic register next to the state) instead of the scripted DEVELOPMENT
  stand-ins, so the project waits at REQUIREMENTS for the owner's signed map and review.
- ASMH_DRILL_ADVANCE_S=s: the plane clock moves s seconds before every conductor round (time passes as in a real
  run, whose polls move the plane clock), so the maintenance jobs fall due.
- ASMH_DRILL_APPROVALS=1 (phase 2): the paid driver's own human port (asmh.evals.approval_review), so every approval the
  operator leaves open waits for a signed file; no synthetic reviewer decides anything.
- ASMH_DRILL_PI=1: the paid driver's own real-model composition (kvm_real_model_trial._real_model: the provider route,
  B's budgeted gateway on the reservation, the trial's budgets, PiRuntime's real-model branch) on real Pi containers; the
  provider's end of the connection is C's ScriptedAgent, so nothing leaves the machine and nothing is spent. The replay
  gate's verdict is the only control replaced (there is no recorded pass to check at $0). Containers, not microVMs.
- ASMH_DRILL_SLICE=1 (S2.7.6): the generation is one of the research-to-code slice (tests/dev/research_slice.py drive, the
  harness of the paid slice) with the scripted agents and recorded page of test_research_slice, and no QA stand-in: the
  claim check waits for the person's signed file. The baseline's sessions run in containers (asmh.evals.arm_isolation).
- ASMH_DRILL_REVISES=N: the scripted requirements agent rewrites N of the requirements the owner's review sent back, then the rest.
- ASMH_DRILL_NO_PERSISTENCE=1: the scripted planner declares, as a real one does for "no persistence", that /add writes no file, so
  those obligations' protected tests observe the candidate's disk (CR-0022).
- ASMH_DRILL_OWNER_CHECKPOINT=1: a resume needs the owner's signed archive checkpoint over the store's log anchor, as in
  the paid driver (kvm_real_model_trial.owner_checkpointed_anchor_problems, CR-0070/CR-0072).
- ASMH_DRILL_FAULT (internal review CORE-01/02; the trial then counts as witnessed by the owner's archive checkpoint, and
  carries what the paid Pi trial carries): `diag` = a diagnostics reader fails; `archive` = every archive write fails;
  `archive-once` = the first one fails; `sigint`/`sigterm` = the signal arrives in the third conductor round, and again while
  the generation ends; `kill` = the process dies in that round (os._exit, as SIGKILL); `cancel` = the parent
  signals this process as a cancelled job does, and the end stays an error (tests/dev/test_ir_cancellation.py); `none` = no fault.
- ASMH_DRILL_HOLD_S=s: the first verification container only waits s seconds, and a file `holding` next to the state says so
  (tests/dev/kvm_real_cancel_drill.py: a person cancels the job meanwhile); nothing is verified by it.
- ASMH_DRILL_OWNER_WITNESS=1: the paid driver's own witness check (the owner's signed archive checkpoint, CR-0070) decides a resume.
The result (`result-<ledger run>.json`, next to the state) holds the report's identity, spend and reconciliation."""
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from asmh.core.api import SqliteStateStore
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.evals.source_review import SourceReviewPort
from tests.dev import kvm_real_model_trial as K
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures; keys kept in the state)

STATE = Path(os.environ.get("ASMH_DRILL_STATE", "/nonexistent"))
LEDGER_RUN = os.environ.get("ASMH_DRILL_LEDGER_RUN", "")
BUDGET = float(os.environ.get("ASMH_DRILL_BUDGET_USD") or 5.0)
SPEND = float(os.environ.get("ASMH_DRILL_SPEND_USD") or 0.0)
FAIL_BEFORE_MODEL = os.environ.get("ASMH_DRILL_FAIL_BEFORE_MODEL") == "1"
KILL_AFTER = int(os.environ.get("ASMH_DRILL_KILL_AFTER_COMMITS") or 0)
REQUIREMENT_REVIEW = os.environ.get("ASMH_DRILL_REQUIREMENT_REVIEW") == "1"
ADVANCE_S = float(os.environ.get("ASMH_DRILL_ADVANCE_S") or 0.0)
APPROVALS = os.environ.get("ASMH_DRILL_APPROVALS") == "1"
PI = os.environ.get("ASMH_DRILL_PI") == "1"
SLICE = os.environ.get("ASMH_DRILL_SLICE") == "1"
OWNER_CHECKPOINT = os.environ.get("ASMH_DRILL_OWNER_CHECKPOINT") == "1"
FAULT = os.environ.get("ASMH_DRILL_FAULT", "")
OWNER_WITNESS = os.environ.get("ASMH_DRILL_OWNER_WITNESS") == "1"
KILLED = 86
ROUNDS = 200
# ASMH_DRILL_HUMAN_WAIT_S: the generation waits, alive, for the person's files (tests/dev/kvm_real_attended_trial.py)
HUMAN_WAIT_S = float(os.environ.get("ASMH_DRILL_HUMAN_WAIT_S") or 0.0)
WAIT = {"human_wait_s": HUMAN_WAIT_S, "durable_limits": True,
        **({"poll_s": 2.0, "wall_limit_s": 36000.0} if HUMAN_WAIT_S else {})}


MEASURED = os.environ.get("ASMH_DRILL_IDENTITY") == "measured"
# a fixed trustworthy identity (the environment checks are tested on their own, CP20-05/CP21-04); with
# ASMH_DRILL_IDENTITY=measured the drill runs on the identity the paid driver measures (tests/dev/test_cp22_*)
FIXED_HARNESS = {"commit": "d" * 40, "tree": "e" * 40, "dirty": False,
                 "execution": {"format": "asmh-execution-identity/1", "unexpected": []}}
FIXED_INTERPRETER = {"format": "asmh-interpreter-identity/1", "implementation": "cpython-312", "version": "3.12.8",
                     "magic": "cb0d0d0a", "executable": "/usr/bin/python3.12", "executable_sha256": "sha256:" + "6" * 64,
                     "prefix": "/runner/.venv", "environment_sha256": "sha256:" + "7" * 64, "base_prefix": "/usr",
                     "stdlib_sha256": "sha256:" + "8" * 64, "unexpected": [],
                     # CP23 F-EVALS-02: a trustworthy identity carries the reviewed interpreter pin's verdict
                     "pin": {"label": "system-3.12.8", "manifest_sha256": "9" * 64}}


def environment(variant: str) -> TR.Environment:
    """The drill's environment: scripted agents and in-process verification; the harness and interpreter fixed, or
    (ASMH_DRILL_IDENTITY=measured) measured from this checkout and interpreter as the paid driver measures them
    (kvm_real_model_trial.execution_environment)."""
    runtime = {"agents": "scripted", "verification": "in-process"}
    config = {"request_variant": variant, "rounds": ROUNDS, "conductor_opts": WAIT}
    if MEASURED:
        return K.execution_environment(model_id="scripted-double", runtime=runtime, config=config)
    return TR.Environment(harness=FIXED_HARNESS, model_id="scripted-double",
                          runtime={**runtime, "interpreter": FIXED_INTERPRETER}, config=config)


def source_review(report: dict):
    review_dir = Path(report["source_review_dir"]) if report.get("source_review_dir") else \
        STATE.parent / "reviews" / "run-1"
    report["source_review"] = {"dir": str(review_dir)}
    if FAIL_BEFORE_MODEL:
        raise OSError("drill: the source review folder is unavailable (a failure before any model call)")
    if APPROVALS:
        from asmh.evals.approval_review import ApprovalReviewPort
        return ApprovalReviewPort(review_dir, ReviewerTrust(ReviewerRegister.load(STATE.parent / "reviewers.json")),
                                  log=lambda line: None)
    return SourceReviewPort(review_dir, ReviewerTrust(ReviewerRegister.load(STATE.parent / "reviewers.json")),
                            log=lambda line: None)


def plane(allowance: float, trial_budget: float, gateways: list) -> dict:
    """The scripted double behind no gateway; with ASMH_DRILL_SPEND_USD a stand-in gateway reports one settled call.
    The plane is where a model route and its transport would be composed: each composition leaves a marker
    (`plane-composed-<ledger run>`, next to the state) so a test sees whether a refused generation ever reached it."""
    (STATE.parent / f"plane-composed-{LEDGER_RUN}").write_text("composed")
    if SPEND:
        from asmh.security.gateway import UsageRecord
        call = UsageRecord(at=time.time(), path="/v1/messages", model="stand-in", status=200, reserved_usd=SPEND,
                           charged_usd=SPEND)             # the gateway's own record, so a new field cannot be missed here
        gateways.append(SimpleNamespace(records=[call], budget=SimpleNamespace(reserved=0.0)))
    if PI:
        from asmh.adapters.pi.model_channel import unix_transport
        from asmh.security.api import ScriptedTransport
        key = STATE.parent / "synthetic-key"
        key.write_text("synthetic-test-credential-0003")            # the provider's end is scripted: no real key exists here
        rm = K._real_model(allowance, LEDGER_RUN, key, gateways, limits_budget=trial_budget)
        return {"pi": True, "real_model": {**rm, "scripted_upstream": lambda sock: {
            rm["route"].name: ScriptedTransport(unix_transport(sock))}}}
    return {}


def protocol():
    """ASMH_DRILL_PROTOCOL_REVIEW: the owner's signed review of the evaluation protocol for this ledger run, read as the paid driver reads
    it from the governance ref, for both reservations of a slice; unset: a development run on a synthetic review."""
    f = os.environ.get("ASMH_DRILL_PROTOCOL_REVIEW")
    if not f:
        return None
    from dataclasses import replace

    from tests.dev.research_slice import baseline_run
    from tests.dev.owner_protocol import PaidRun, owner_signed_protocol
    run = PaidRun(K.base_reservation(LEDGER_RUN), float(os.environ["ASMH_DRILL_BUDGET_USD"]), "tests/dev/cp21_trial_drive_drill.py",
                  settings={"request": K.request_variant()})
    return owner_signed_protocol(run, also=(replace(run, reservation=baseline_run(LEDGER_RUN)),) if SLICE else (), record=Path(f).read_bytes(),
                                 register=Path(os.environ[TR.REVIEWER_REGISTER_ENV]).read_bytes())


def requirement_review(report: dict, state: Path):
    """The paid driver's own channel (TB-2) when ASMH_DRILL_REQUIREMENT_REVIEW=1; otherwise none (the scripted
    DEVELOPMENT stand-ins decide the map and the review)."""
    return K._requirement_review(report, state) if REQUIREMENT_REVIEW else None


def _advance_every_round(monkeypatch, seconds: float) -> None:
    """The plane clock moves `seconds` before every conductor round (time passes between rounds as in a real run,
    whose polls move the plane clock), so the maintenance jobs fall due; the committed deadline still holds."""
    from asmh.evals.conductor import Conductor
    real = Conductor.round

    def round_(self, rec):
        clock = getattr(getattr(self.cp.store, "_clock", None), "__self__", None)
        if isinstance(clock, F.Clock):
            clock.advance(seconds=seconds)
        return real(self, rec)
    monkeypatch.setattr(Conductor, "round", round_)


def carry_of(p, agents):
    if PI:
        return K._pi_carry(p, agents)
    return _scripted_carry(p, agents)


def _scripted_carry(p, agents):
    """The scripted double's memory is what a scripted trial carries (the real-model trial carries none)."""
    if agents is None:
        return K._pi_carry(p, None) if FAULT else None
    return {k: v for k, v in F.carried(p, agents).items() if k != "protected"}


def _die_after_commits(monkeypatch, k: int) -> None:
    """The process dies after its k-th commit that appended events on the plane's clock; before each such
    transaction the plane clock moves 90 s (time passes while the lost process works)."""
    real = SqliteStateStore.transaction
    seen = {"seq": None, "commits": 0}

    def last_seq(store) -> int:
        with store.read() as u:
            return u.events.last_seq()

    @contextmanager
    def transaction(self):
        clock = getattr(self._clock, "__self__", None)
        if not isinstance(clock, F.Clock):       # not (yet) stamped on the plane's clock
            with real(self) as u:
                yield u
        else:
            if seen["seq"] is None:
                seen["seq"] = last_seq(self)
            clock.advance(seconds=90)
            with real(self) as u:
                yield u
            seq = last_seq(self)
            if seq > seen["seq"]:
                seen["seq"] = seq
                seen["commits"] += 1
                if seen["commits"] >= k:
                    os._exit(KILLED)               # no finally, no finalize: the record stays RUNNING
    monkeypatch.setattr(SqliteStateStore, "transaction", transaction)


def _generation(**kw) -> dict:
    if not SLICE:
        return K.drive_trial(**kw)
    from asmh.adapters.container import compat
    from asmh.evals.arm_isolation import MicrovmSessionIsolation
    from tests.dev import research_slice as S
    from tests.dev import test_research_slice as TS

    def controls(root, _plane, _budget):
        return {**TS.baseline_agent(root), "isolation": MicrovmSessionIsolation(compat, "asmh-eval-runner:dev", root / "iso")}
    del kw["report_path"]
    if kw["protocol"] is not None:              # as the paid driver: the owner's register, admission and data protection for the baseline too
        kw["baseline_owner"] = S.BaselineOwner(kw["protocol"], ReviewerTrust(K._governance_register()),
                                               protect=lambda p, _project, _ends: K._data_protection({}, p, kw["producer"]))
    archive, rep = S.drive(**kw, archive_root=STATE.parent / "slices", provenance="SCRIPTED", baseline_controls=controls,
                           baseline_python="python3", script=TS.SCRIPT,
                           research=S.settings(transport=TS.DictTransport({S.DOC: TS.PAGE}),
                                               # on the runtime the project's planning budget, as in the paid slice
                                               **({} if PI else {"claim_check_budget": dict(F.BUDGET)})))
    return {**rep, "slice_archive": str(archive) if archive else None}


def _no_persistence(design):
    """The scripted design with a declared side effect on every test obligation of GET /add."""
    def script(p, t):
        out = design(p, t)
        for _kind, _target, body in out:
            mine = [o for o in body["compilation"]["test_obligations"] if o["tier"] == 2 and "IF-ADD" in o["interfaces"]]
            assert mine, "the scripted design has no obligation of GET /add"
            for o in mine:
                expected = dict(o["contract"].get("expected") or {}, side_effects=["no file is written to the working directory"])
                o["contract"] = dict(o["contract"], expected=expected)
        return out
    return script


def _disk_observed(author):
    """The scripted test author gives a test of an obligation with a declared side effect its disk expectation (CR-0022)."""
    def script(p, t):
        out = author(p, t)
        o = p.cp._obligation(p.prj, F.thaw(t.data)["test_order"]["obligation_id"])
        if ((o.get("contract") or {}).get("expected") or {}).get("side_effects"):
            for submitted in out:
                submitted[2]["test"]["disk"] = {"scope": "working_directory", "start": "empty", "created": [], "changed": [],
                                                "removed": []}
        return out
    return script


def _inject(monkeypatch, fault: str) -> None:
    import signal
    from asmh.evals import run_archive as RA
    from asmh.evals.conductor import Conductor
    if fault == "diag":
        def broken(*_a):
            raise RuntimeError("injected: one diagnostics reader failed")
        monkeypatch.setattr(K, "_diagnostics", broken)
    elif fault.startswith("archive"):
        real, calls = RA.write_archive, []

        def full(*a, **kw):
            calls.append(1)
            if fault == "archive-once" and len(calls) > 1:
                return real(*a, **kw)
            raise OSError(28, "No space left on device")
        monkeypatch.setattr(RA, "write_archive", full)
        monkeypatch.setattr(K, "ANCHOR_ENTRY_WAITS_S", (0.0, 0.0, None))
    elif fault in ("sigint", "sigterm", "kill"):
        real_round, rounds, sent = Conductor.round, [], getattr(signal, fault.upper().replace("KILL", "SIGKILL"))

        def round_(self, rec):
            rounds.append(1)
            if len(rounds) == 3:
                if fault == "kill":
                    os._exit(KILLED)
                os.kill(os.getpid(), sent)
            return real_round(self, rec)
        monkeypatch.setattr(Conductor, "round", round_)
        real_end = K._end_generation

        def end(*a, **kw):
            os.kill(os.getpid(), sent)                  # the runner's second signal, while the state is being kept
            return real_end(*a, **kw)
        monkeypatch.setattr(K, "_end_generation", end)


def _hold(monkeypatch, seconds: int) -> None:
    from asmh.verify.service import DockerExecutor
    real = DockerExecutor._run

    def run(self, mounts, _argv, _timeout, out, profile, *flags):
        (STATE.parent / "holding").write_text("")
        real(self, mounts, ["python", "-c", f"import time; time.sleep({seconds})"], seconds + 60, out, profile, *flags)
        raise RuntimeError("the drill held its container and nobody cancelled the job")
    monkeypatch.setattr(DockerExecutor, "_run", run)


def test_generation(producer, verifier, policy_trust, signed_base, monkeypatch, tmp_path):  # noqa: F811
    if os.environ.get("ASMH_DRILL_ARCHIVE_WITNESS"):          # conftest gives every test one of its own; a runner has one
        monkeypatch.setenv("ASMH_RUN_ARCHIVE_WITNESS", os.environ["ASMH_DRILL_ARCHIVE_WITNESS"])
    if KILL_AFTER:
        _die_after_commits(monkeypatch, KILL_AFTER)
    elif ADVANCE_S:
        _advance_every_round(monkeypatch, ADVANCE_S)
    if os.environ.get("ASMH_DRILL_REVISES"):            # how many failed requirements the first rework rewrites
        from tests.dev.test_cp23_fix2_review import _revising_script
        monkeypatch.setitem(F.TRIAL_SCRIPT, "ELICITATION", _revising_script(int(os.environ["ASMH_DRILL_REVISES"]))["ELICITATION"])
    if os.environ.get("ASMH_DRILL_NO_PERSISTENCE") == "1":
        monkeypatch.setitem(F.TRIAL_SCRIPT, "DESIGN", _no_persistence(F.TRIAL_SCRIPT["DESIGN"]))
        monkeypatch.setitem(F.TRIAL_SCRIPT, "VERIFICATION_JOB", _disk_observed(F.TRIAL_SCRIPT["VERIFICATION_JOB"]))
    if OWNER_CHECKPOINT:       # one runner over all generations: its own witness, as conftest leaves the paid files theirs
        monkeypatch.delenv("ASMH_RUN_ARCHIVE_WITNESS")
    if PI:
        import asmh.evals.replay_gate as RG
        monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)      # $0: no paid dispatch, no recorded pass
    _inject(monkeypatch, FAULT)
    if float(os.environ.get("ASMH_DRILL_HOLD_S") or 0):
        _hold(monkeypatch, int(os.environ["ASMH_DRILL_HOLD_S"]))
    report_path = STATE.parent / f"report-{LEDGER_RUN}.json"
    err = None
    try:
        report = _generation(ledger_run=LEDGER_RUN, budget=BUDGET, state=STATE, report_path=report_path,
                               producer=producer, verifier=verifier, policy_bundle=(policy_trust, signed_base),
                               monkeypatch=monkeypatch, environment=environment, plane=plane, carry_of=carry_of,
                               source_review=source_review, rounds=ROUNDS,
                               conductor_opts={**WAIT, **({"wait": time.sleep} if HUMAN_WAIT_S else {})},
                               requirement_review=requirement_review, protocol=protocol(),
                               anchor_witness=K.owner_checkpointed_anchor_problems if OWNER_CHECKPOINT or OWNER_WITNESS
                               else (lambda state, reservation: []) if FAULT else None)
    except (Exception, KeyboardInterrupt) as exc:
        if FAULT == "cancel" or not (FAIL_BEFORE_MODEL or FAULT):
            raise
        err = f"{type(exc).__name__}: {exc}"
        report = json.loads(report_path.read_text()) if report_path.exists() else {}      # refused before the generation opened
    if FAIL_BEFORE_MODEL:
        assert err is not None, "the drill's failure before any model call did not happen"
    keep = ("outcome", "errors", "exception", "trial_status", "resumable", "charged_usd", "charged_upper_usd",
            "charged_usd_cumulative", "generation", "reservation_id", "continuation", "resumed_from",
            "carry_reconciled", "budget_usd", "trial_budget_usd", "budget_account_usd", "model_calls",
            "plane_report_error", "store_spend", "resume_blocked", "run_archive", "log_anchor", "tasks",
            "data_protection", "data_admission", "protocol_review")
    out = {"report": {k: report.get(k) for k in keep}, "error": err,
           "requirement_review": report.get("requirement_review"), "final_state": report.get("final_state"),
           "source_review": report.get("source_review"), "approval_review": report.get("approval_review"),
           "research_waiting": report.get("research_waiting"), "slice_archive": report.get("slice_archive"),
           "slice": report.get("slice"), "baseline": report.get("baseline"),
           "plane": {k: report.get(k) for k in ("model_provenance", "isolation", "evidence_class", "tasks", "blockers")},
           "record": TR.read_record(STATE)}
    (STATE.parent / f"result-{LEDGER_RUN}.json").write_text(json.dumps(out, default=str))
