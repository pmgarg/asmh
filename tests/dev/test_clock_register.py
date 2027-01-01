"""The register of clocks (avoid-list kind 5): every place that asks for the time of day names the one clock whose time it is and why.

``test_every_use_of_the_time_of_day_names_its_clock`` scans the product and its tools (tests/dev/clock_scan.py): a new use of a time
function, or one more in a function that has some, fails until it is entered here. A duration is measured with ``time.monotonic``, which
no correction of the clock moves, and needs no entry. ``test_no_object_of_a_composed_plane_keeps_another_time`` holds the entries under
PLANE_DEFAULT to their word: on a plane composed by the production root with a clock of its own, an object that still asks the machine
is one that the root forgot to hand the plane's clock, unless MACHINE_ON_A_PLANE names it."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests.dev.clock_scan import uses
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]

# --- the clocks. The text says whose time it is and what may be decided with it.
PLANE_DEFAULT = "the plane's clock, handed in by its composition; the machine's only for an object that nobody composed (a test, a tool)"
MACHINE = "the machine's clock, real time: the owner signs, keys expire and retention ends in it, whatever time a trial's plane keeps"
HOST = "the wall clock of this host, compared between processes that share the store; every process that compares runs on this host"
GIVEN = "the time the caller names; without one the machine's, for the owner's own commands and for a function called by a tool or a test"
STAMP = "a date written for people (a log line, a file's name, a report): nothing compares it"
REPORTED = "how long a check took, for its report only: no limit is held against it"
SPAN = "start and end of a telemetry span, dates by the K7 contract: no limit is held against them"

CLOCKS: dict[str, dict[str, int]] = {
    PLANE_DEFAULT: {
        "asmh/research/broker.py:ResearchBroker": 1, "asmh/research/controller.py:ResearchController.__init__": 1, "asmh/sched/api.py:wall_clock": 1,
        "asmh/adapters/runflow.py:RuntimeCatalogue.__init__": 1, "asmh/adapters/runflow.py:RequestBuilder.__init__": 1,
        "asmh/adapters/sdk.py:utcnow": 1, "asmh/adapters/trial.py:PiTrial.__init__": 1, "asmh/api/telemetry.py:Collector.__init__": 1,
        "asmh/api/usage.py:_stamp": 1, "asmh/core/checkpoints.py:Checkpoints.__init__": 1,
        "asmh/core/eventlog.py:utc_timestamp": 1, "asmh/core/intents.py:intent_guards": 1, "asmh/core/intents.py:SideEffectExecutor.__init__": 1,
        "asmh/core/intents.py:Reconciler.__init__": 1, "asmh/core/store.py:StateStore.__init__": 1, "asmh/evals/production.py:QualifiedTrialRunner.__init__": 1,
        "asmh/policy/approvals.py:_now": 1, "asmh/policy/engine.py:PolicyEngine.__init__": 1, "asmh/policy/waiver_authority.py:WaiverAuthority.__init__": 1,
        "asmh/sched/cancellation.py:CancellationController.__init__": 1, "asmh/sched/convergence.py:ProjectCapabilities.__init__": 1,
        "asmh/sched/design_stage.py:DesignStagePredicates.__init__": 1, "asmh/sched/leases.py:LeaseManager.__init__": 1,
        "asmh/sched/scheduler.py:Scheduler.__init__": 1, "asmh/security/identity.py:WorkloadIdentityIssuer.__init__": 1,
        "asmh/security/dep_install.py:_now": 1, "asmh/security/restore.py:backup_all": 1, "asmh/security/restore.py:restore_drill": 1,
        "asmh/security/restore.py:BackupSchedule.__init__": 1, "asmh/security/run_effects.py:RunCredentials.__init__": 1,
        "asmh/security/signer.py:SigningService.__init__": 1, "asmh/verify/env_currency.py:EnvironmentCurrency.__init__": 1,
        "asmh/verify/test_interface.py:TestInterfaceGateway": 1,
        "asmh/release/deploy_verifier.py:DeploymentVerifier.__init__": 1,
        "asmh/release/facts.py:ReleaseFacts.__init__": 1,
        "asmh/release/guards.py:release_guards": 1,
        "asmh/release/health.py:HealthWatch.__init__": 1,
        "asmh/release/pipeline.py:ReleasePipeline.__init__": 1,
    },
    MACHINE: {
        # phase 2: what a person signed with their key (time calibrations, research decisions); the age of a source archive's commit
        "asmh/verify/performance_calibration.py:machine_now": 1, "tools/calibrate_http_timing.py:measure": 1, "tools/calibrate_performance.py:measure": 1,
        "asmh/sched/research_decisions.py:_now": 1, "asmh/security/source_archives.py:GithubArchives.__init__": 1,
        # retention (owner choice G): the machine's owner_clock, handed to all three by ControlPlane.compose_data_protection
        "asmh/security/privacy.py:Kms.__init__": 1, "asmh/security/privacy.py:KmsCustody.__init__": 1, "asmh/security/privacy.py:ProtectedStore.__init__": 1,
        "asmh/evals/standing_maintenance.py:maintain_store": 1, "asmh/security/machine_clock.py:clock_offset": 2,
        "asmh/evals/key_recovery.py:make_away_backup": 1, "asmh/evals/key_recovery.py:services_part": 1, "asmh/evals/key_recovery.py:make_copy": 1, "asmh/evals/key_recovery.py:demonstrate": 1,
        "asmh/evals/current_deletions.py:now": 1,
        # what a person signed, and the keys they signed with
        "asmh/core/signer_keys.py:expired": 1, "asmh/evals/protocol.py:review_problems": 1, "asmh/policy/waiver_authority.py:log_anchor_recovery_authorizer": 1,
        "asmh/policy/waiver_authority.py:project_key_authorizer": 1, "asmh/policy/waiver_authority.py:owner_operation_authorizer": 1,
        "asmh/evals/owner_decision.py:_now": 1, "asmh/evals/reviewers.py:SignedEvidenceResolver.resolve": 1,
        "asmh/api/human_tokens.py:OidcHumanTokens.__init__": 1,
        # certificates and credentials between processes, both ends in real time
        "asmh/security/signer_server.py:SignerCa.__init__": 1, "asmh/security/signer_server.py:SignerCa.issue": 1,
        "asmh/evals/sealed.py:HmacAuthenticator.__init__": 1,
        # the verification controller is a service of its own user; its ledger and stores keep its own time
        "asmh/verify/controller_service.py:now_iso": 1, "asmh/verify/controller_service.py:ControllerService.__init__": 1,
        # an allowed skip ends on the day the owner's register names (decision 19)
        "asmh/verify/allowed_skips.py:refusal": 1,
        # the date of a package registry's answer, and whether a file is still being copied
        "asmh/security/dep_controller.py:PypiRegistry.__init__": 1, "asmh/evals/review_files.py:settling": 1,
        # S4.1.1: when the build, the SBOM and the scan of a release ran, on the machine that ran them
        "asmh/release/build_service.py:_now": 1, "asmh/release/source_proof.py:_now": 1, "asmh/release/deploy_service.py:DeployDesk.__init__": 1, "asmh/release/deploy_permit.py:Permits.__init__": 1,
        # the probes of a sandbox hold a real run's endpoints to real time
        "tools/role_sandbox.py:ProbeProxy.__init__": 1, "tools/role_sandbox.py:ProbeProxy._alt_tokens": 2, "tools/role_sandbox.py:RunApiProbe.__init__": 1,
        "tools/repository_host_check.py:Check.__init__": 1, "tools/repository_host_check.py:connect": 2,
        "tools/role_sandbox.py:_probe_run_endpoints": 1, "tools/role_sandbox.py:_throwaway_tls": 1,
    },
    HOST: {
        # when a product answered, to know its own dates of that moment from data in the owner's evidence (decision 1)
        "asmh/verify/explorer_job.py:Recorder.act": 1,
        # the answer window of one request (K1 s2): endpoints and engine write and compare the same wall clock (engine.py, module text)
        "asmh/adapters/endpoints.py:RunEndpoints.handle": 1, "asmh/adapters/endpoints.py:RunEndpoints._answer_by": 1,
        "asmh/adapters/endpoints.py:RunEndpoints._stored_window_refusal": 2, "asmh/policy/engine.py:release_state": 1, "asmh/policy/engine.py:_wall": 1,
        "asmh/policy/engine.py:PolicyEngine._catch_up": 1, "asmh/policy/engine.py:PolicyEngine.answer_refusal": 1,
    },
    GIVEN: {
        "asmh/evals/platform_grants.py:new_order": 1,
        "asmh/verify/allowed_skips.py:allowance": 1,
        "asmh/arch/compiler.py:compile_design": 1, "asmh/arch/coverage.py:coverage_report": 1, "asmh/arch/profiles.py:Profile.record": 1,
        "asmh/repo/impact.py:_ts": 1,
        "asmh/evals/exit_report.py:phase_exit_decision": 1, "asmh/evals/heldout_approval.py:sign_approval": 1, "asmh/evals/heldout_approval.py:sign_revocation": 1,
        "asmh/evals/heldout_approval.py:sign_result": 1, "asmh/evals/heldout_approval.py:approval_problems": 1,
        "asmh/evals/heldout_approval.py:qualification_status": 1, "asmh/evals/replay_gate.py:invalidation_body": 1, "asmh/evals/replay_gate.py:archive_op_body": 1,
        "asmh/evals/replay_gate.py:archive_op_problems": 1, "asmh/evals/replay_gate.py:checkpoint_body": 1,
        "asmh/evals/replay_gate.py:archive_checkpoint_status": 1, "asmh/evals/replay_gate.py:record_gate_pass": 1, "asmh/evals/replay_gate.py:require_gate_pass": 1,
        "asmh/evals/run_archive.py:owner_authority": 1, "asmh/evals/trial_resume.py:reconciliation_body": 1, "tools/reviewer_cli.py:owner_operation": 1,
    },
    STAMP: {
        "asmh/evals/approval_review.py:_now": 1,
        "asmh/core/data_admission.py:_ts": 1, "asmh/core/interfaces/ids.py:new_id": 1, "asmh/evals/arm_runner.py:_now": 1, "asmh/evals/decision_acks.py:_ts": 1,
        "asmh/evals/qa_review.py:_now": 1, "asmh/evals/review_files.py:_stamp": 1, "asmh/evals/reviewers.py:_now": 1, "asmh/evals/run_archive.py:_rekey_inventory": 1,
        "asmh/evals/run_archive.py:_now": 1, "asmh/evals/sealed.py:AccessLog.append": 1, "asmh/evals/sealed.py:SetRegistry._event": 1,
        "asmh/evals/source_review.py:_now": 1, "asmh/evals/test_review_packet.py:_now": 1, "asmh/evals/trial_resume.py:finalize": 1,
        "asmh/req/signed_review.py:_now": 1, "asmh/security/agent_vm.py:_now": 1, "asmh/security/broker_zone.py:BrokerService._log": 1,
        "asmh/security/gateway.py:ModelGateway.handle": 7, "asmh/security/project_signer.py:_now": 1, "asmh/security/reservation_registry.py:claim": 1,
        "asmh/security/reservation_registry.py:settle": 1, "asmh/security/signer_deploy.py:SignerSessions._key_call": 1,
        "asmh/thread/evidence.py:revocation_record": 1, "asmh/verify/qa_signers.py:register_entry": 1,
        "asmh/verify/qa_signers.py:_main": 1, "tools/classifier_accuracy.py:_now": 1, "tools/pf01_reference.py:run": 3, "tools/reviewer_cli.py:_now": 1,
        "tools/role_sandbox.py:boot_once": 1, "tools/setup_zones.py:revoke": 1, "tools/setup_zones.py:withdraw": 1,
    },
    REPORTED: {"tools/run_contract_validator.py:main": 2},          # a protected tool: changed by a governance request only
    SPAN: {
        "asmh/adapters/pi/runtime.py:Runtime.source_tool": 2,
        "asmh/adapters/pi/channel.py:ModelTap.__init__": 1, "asmh/adapters/pi/runtime.py:Runtime.step_span": 1, "asmh/adapters/pi/runtime.py:Runtime._tool": 4,
        "asmh/adapters/pi/runtime.py:Runtime.proposal_tool": 2, "asmh/adapters/pi/runtime.py:Runtime._crashed": 2, "asmh/adapters/pi/runtime.py:Runtime._run": 2,
        "asmh/adapters/pi/runtime.py:Runtime._submit": 3,
    },
}

# `<module>:<class>.<attribute>` of a composed plane that keeps the machine's time on purpose, and why: once the composition hands the
# data protection a clock of its own (`owner_clock`); without one all of them follow the plane.
MACHINE_ON_A_PLANE: dict[str, str] = {
    **{f"asmh.security.privacy:{c}.clock": "retention ends in real time, whatever time the plane keeps (owner choice G)"
       for c in ("Kms", "KmsCustody", "ProtectedStore")},
    "asmh.sched.maintenance:MaintenanceJobs.clock": "the operations project's jobs (retention, backup, drill) fall due in the same time"}


# phase 2, on every plane: what a person's key signed counts from the day they signed it
SIGNED_ON_A_PLANE = {f"asmh.verify.{m}.now" for m in ("performance_calibration:PerformanceCalibrations", "http_timing:HttpTimingCalibrations",
                                                      "product_timing:ProductCalls", "product_timing:ProductAnswers")}


def test_every_use_of_the_time_of_day_names_its_clock():
    found = uses(ROOT, "asmh", "tools")
    named = {k: n for places in CLOCKS.values() for k, n in places.items()}
    assert sum(map(len, CLOCKS.values())) == len(named), "one clock per place"
    assert not {k: n for k, n in found.items() if named.get(k) != n}, "whose time is it? Enter the place under its clock, or measure a duration with time.monotonic"
    assert not set(named) - set(found), "gone: take the entry away"


@pytest.mark.parametrize("line", [
    "time.time()", "datetime.now(timezone.utc)", "dt.datetime.now()", "_dt.datetime.utcnow()", "datetime.date.today()", "time.strftime('%Y')", "time.gmtime()",
    "clock or time.time", "wall()", "t.time_ns()", "time.asctime()", "DT.now()", "T.time()", "db.execute('SELECT unixepoch()')",
    "db.execute(\"SELECT strftime('%s', 'now')\")", "db.execute('INSERT INTO t VALUES (CURRENT_TIMESTAMP)')"])
def test_the_scan_catches_a_planted_use(tmp_path, line):
    head = "import time\nimport time as t\nimport datetime as dt\nimport datetime as _dt\nfrom time import time as wall\nDT = dt.datetime\nT = time\n"
    head += "import datetime\n" if "datetime.date" in line else "from datetime import datetime, timezone\n"
    (tmp_path / "asmh").mkdir()
    (tmp_path / "asmh" / "m.py").write_text(head + f"class A:\n    def b(self, clock=None):\n        return {line}\n")
    assert uses(tmp_path, "asmh") == {"asmh/m.py:A.b": 1}


@pytest.mark.parametrize("line", ["time.monotonic()", "time.perf_counter()", "time.sleep(1)", "time.gmtime(5)", "time.strftime('%Y', at)", "at.strftime('%Y')", "self.now()"])
def test_a_duration_and_a_given_time_need_no_entry(tmp_path, line):
    (tmp_path / "asmh").mkdir()
    (tmp_path / "asmh" / "m.py").write_text(f"import time\ndef b(self, at):\n    return {line}\n")
    assert uses(tmp_path, "asmh") == {}


# ------------------------------------------------------------------------------------------------ on a composed plane


def _seconds(value) -> float | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(value, datetime):
        return value.timestamp() if value.tzinfo else None
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def clocks_of(*roots) -> dict[tuple[str, int], float]:
    """(`<class>.<attribute>`, object) -> the seconds it gives, for every object of the product that the roots reach."""
    out, seen, todo = {}, set(), list(roots)
    while todo:
        o = todo.pop()
        if id(o) in seen or isinstance(o, (str, bytes, int, float, type(None), type)):
            continue
        seen.add(id(o))
        if isinstance(o, dict):
            todo += o.values()
            continue
        if isinstance(o, (list, tuple, set, frozenset)):
            todo += o
            continue
        todo += [c.cell_contents for c in getattr(o, "__closure__", None) or () if c.cell_contents is not o] if callable(o) and _filled(o) else []
        todo += [o.__self__] if getattr(o, "__self__", None) is not None else []
        if not type(o).__module__.startswith("asmh."):
            continue
        fields = {**getattr(o, "__dict__", {}), **{s: getattr(o, s) for s in getattr(type(o), "__slots__", ()) if isinstance(s, str) and hasattr(o, s)}}
        for name, value in fields.items():
            if name.strip("_").split("_")[-1] in ("clock", "now") and callable(value):
                got = _seconds(value())
                if got is not None:
                    out[f"{type(o).__module__}:{type(o).__name__}.{name}", id(o)] = got
            todo.append(value)
    return out


def _filled(o) -> bool:
    try:
        return all(c.cell_contents is not None or True for c in getattr(o, "__closure__", None) or ())
    except ValueError:                                                # a cell that is not bound yet
        return False


@pytest.mark.parametrize("real", [False, True])
def test_no_object_of_a_composed_plane_keeps_another_time(tmp_path, lifecycle_signer, real):  # noqa: F811
    import time

    from asmh.evals import deployment as D
    from tests.dev.test_at_production_root import Deployment, _project, compose
    dep = Deployment(tmp_path)
    cp = dep.plane()
    cp.store._clock = cp.clock.dt                                     # as a trial does: the log and its shipping keep the plane's time
    assert compose(cp, dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT, encryption_status=dep.status,
                   **({"owner_clock": lambda: datetime.now(timezone.utc)} if real else {})).composed
    _project(cp, dep.ops)
    jobs = D.trial_maintenance(cp, dep.ops)
    found = clocks_of(cp, jobs)
    plane, machine = cp.clock.ts(), time.time()
    assert abs(plane - machine) > 3600                                # the two can be told apart
    on_machine = {k for (k, _), at in found.items() if abs(at - machine) < 600}
    assert len({k for k, _ in found}) > 20                            # the walk reaches the plane's parts
    assert {k for (k, _), at in found.items() if abs(at - machine) >= 600 and abs(at - plane) > 600} == set(), "neither the plane's time nor the machine's"
    assert on_machine == (set(MACHINE_ON_A_PLANE) if real else set()), "an object of the plane keeps the machine's time: hand it the plane's clock, or say why"


def test_no_object_of_a_phase_2_plane_keeps_another_time(tmp_path, producer, verifier):  # noqa: F811
    """Found with this test's kind in mind: the signed time calibrations were judged by the plane's clock, so on a trial whose plane starts
    at another date a valid one was "not yet valid", and one that had ended still counted."""
    import time

    from asmh.core.store import SqliteStateStore
    from asmh.sched.api import verification_plane
    from asmh.verify.qa_signers import QaSignerRegister
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verification_plane import _ports
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    p = IF.Platform(SqliteStateStore(tmp_path / "p.db"), evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
    p.store._clock = p.cp.clock.dt                                    # as a trial does
    IF.to_implementation(p)
    plane = verification_plane(p.cp, p.prj, **{**_ports(p, ev, tmp_path), "qa_signers": lambda: QaSignerRegister([])})
    found = clocks_of(p.cp, plane, p.cp.phase2_research.broker(p.prj), p.cp.phase2_research.ctl)
    now, machine = p.cp.clock.ts(), time.time()
    assert abs(now - machine) > 3600 and {"asmh.research.broker:ResearchBroker.clock", "asmh.research.controller:ResearchController.clock"} <= {k for k, _ in found}
    assert {k for (k, _), at in found.items() if abs(at - machine) < 600} - {"asmh.security.signer:SigningService._clock"} == SIGNED_ON_A_PLANE      # the signer: this test's
    p.store.close()
    ev.close()
