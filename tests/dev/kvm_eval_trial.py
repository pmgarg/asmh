"""Re-review CP15-01 on the owner's KVM runner only (named kvm_*.py so the CI suite never collects it; the
kvm-eval-trial workflow runs it by path): the phase 1 trial of tests/dev/test_trial_runtime.py, with every agent run
booted in B's Firecracker microVM (MicrovmRuntime + MicrovmSandboxBackend on C's adapter seam) and every verification
step on D's microVM executor. The resolver then reads only authenticated records: each agent run's
record:run_isolation written by the sandbox manager (EXITED, pinned firecracker and kernel, identity digest, no
network) and each verification job's signed evidence bound to its environment digest. No model calls (C's
ScriptedAgent behind the budgeted gateway is the only double), no secrets.

  ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_TRIAL_ROOTFS=<rootfs.ext4> ASMH_KVM_REPORT=<out.json> \\
    python -m pytest -q -p no:cacheprovider tests/dev/kvm_eval_trial.py

Checkpoint 24 round 3: the same composed plane as tests/dev/test_at_recovery_cancel.py (AT-FR-RT-06) and
tests/dev/test_at_secrets.py (AT-NFR-SE-03), with every agent run of the plane booted in B's Firecracker microVM
(PiTrial(runtime=MicrovmRuntime, sandbox_backend=MicrovmSandboxBackend)): the four test_at_* tests below (cells listed
in the checkpoint's kvm-cells.md).

Checkpoint 31, phase 1 exit gate E05 ("$0 full product SDLC", independent review of checkpoint 30): the last test runs
tests/dev/e05_sdlc.py run_e05 on the same composition (every agent run in B's Firecracker microVM, every verification
step on D's microVM executor, the scripted model behind the budgeted gateway): greenfield with a stop and restart
while an approval waits, the owner's brownfield second request on the same project as a four-task diamond DAG with a
routed regression, signed evidence per criterion, the sealed run archive replayed at no model cost (and an altered or
re-sealed archive refused), zero charge reconciled against the budget ledger and no downgrade of the admitted
dependency. The E05 object also lists every stand-in and test port (stand_ins) and the fail-closed DENYs per run
(fail_closed_retries). Its per-scenario outcomes are added to the same report as its "E05" object (no other key is
written). ASMH_E05_LOCAL=1 runs that one test on Docker instead (Pi containers, the container verifier) for local
development: `ASMH_E05_LOCAL=1 python -m pytest tests/dev/kvm_eval_trial.py -k e05`.
Independent review of 28 December 2026, question 2 (AT-FR-VR-12): a hostile builder in its microVM tries to change the host's event log and
a signed evidence record (tests/dev/builder_tamper.py; the same attack in a container: tests/dev/test_builder_tamper.py).
The file has 10 test cases; the workflow's pytest summary must count all of them as passed.
"""
from __future__ import annotations

import json
import os
import secrets as _secrets
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, thaw
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.trial_accounting import CONTEXT_MANAGEMENT


def test_trial_agent_runs_and_verification_run_in_microvms_and_resolve_as_microvm(evidence, policy_trust, signed_base,  # noqa: F811
                                                                                  tmp_path, pi_image):  # noqa: F811
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "kvm-eval-trial.json"))
    report: dict = {"format": "asmh-kvm-eval-trial/1", "commit": os.environ.get("GITHUB_SHA"),
                    "context_management": dict(CONTEXT_MANAGEMENT)}
    world: list = []
    work = Path(tempfile.mkdtemp(prefix="asmh-kt-"))    # short: every AF_UNIX socket path stays <= 107 bytes
    try:
        p, rec, op, rt = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=work / "w",
                                 merges=True, policy_bundle=(policy_trust, signed_base), pi=True, world=world,
                                 microvm={"artefacts": artefacts, "rootfs": rootfs})
        report.update(outcome=rec.outcome, final_state=rec.final_state, errors=list(rec.errors),
                      blockers=list(rec.blockers), actions=list(rec.actions)[-40:])
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE" and rec.final_state == "VERIFICATION", (rec.outcome, rec.final_state, rec.blockers)
        with p.store.read() as u:
            runs = {r.entity_id: r for r in u.projections.list("execution_run")
                    if r.data.get("project_id") == p.prj}
            iso = {r.entity_id: thaw(r.data) for r in u.projections.list("record:run_isolation")}
            boxes = {b.entity_id: thaw(b.data) for b in u.projections.list("record:sandbox")}
        report["runs"] = {r: {"state": runs[r].state, "profile": (boxes.get(r) or {}).get("profile"),
                              "backend": ((boxes.get(r) or {}).get("backend") or {}).get("kind"),
                              "isolation": {k: iso.get(r, {}).get(k) for k in
                                            ("status", "isolation_class", "executor", "firecracker", "kernel", "rootfs",
                                             "identity_digest", "booted_at", "exited_at", "exit_code")}}
                          for r in sorted(runs)}
        from asmh.evals.api import trial_state
        st = trial_state(p.cp, p.prj)
        report.update(isolation=st["isolation"], isolation_detail=st["isolation_detail"],
                      model_provenance=st["model_provenance"], facts=st["facts"])
        # every agent run of the project booted in a microVM the plane recorded, and resolves as MICROVM
        assert runs and all(r.state == "COMPLETED" for r in runs.values()), {k: r.state for k, r in runs.items()}
        assert all((boxes[r].get("backend") or {}).get("kind") == "microvm" for r in runs), boxes
        det = st["isolation_detail"]
        assert {k for k in det if k.startswith("run:")} == {f"run:{r}" for r in runs}, det
        assert set(det.values()) == {"MICROVM"}, det
        assert any(k.startswith("verification:") for k in det), det
        assert any(k.startswith("attempt:") for k in det), det          # CP16-01: the complete attempt history
        assert st["isolation"] == ["MICROVM"], st["isolation"]
        assert set(st["model_provenance"].values()) == {"TEST_DOUBLE"}, st["model_provenance"]
        assert st["facts"] and not any(st["facts"].values()), st["facts"]
        # CP18-03 / B's S1.4.1 item: the four mandatory controls observed over THIS trial's own microVM runs, from the
        # records the enforcing components committed (B's reader, the one the production runner signs), against a
        # synthetic deployment inventory: protected roots and secret locations that no run may expose
        import asmh.security.api as sec
        obs = sec.observed_controls(p.eng, sorted(runs), protected_roots=["/srv/asmh-eval", str(work / "protected")],
                                    secret_paths=[str(Path.home() / ".config/asmh"), "/run/asmh-signer"])
        report["observed_controls"] = {"controls": obs["controls"],
                                       "problems": {r: {c: v.get("problems") for c, v in d.items() if v.get("problems")}
                                                    for r, d in obs["runs"].items()}}
        assert sorted(obs["controls"]) == sorted(sec.OBSERVABLE_CONTROLS), report["observed_controls"]
        report["verdict"] = "KVM_EVAL_TRIAL_MICROVM_OK"
    finally:
        if world and "verdict" not in report:
            vms = getattr(getattr(getattr(world[0][1], "trial", None), "adapter", None), "runtime", None)
            report["diagnostics"] = _diagnostics(world[0][0], [work / "w", Path(getattr(vms, "root", work))])
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))


def test_the_hidden_variant_store_is_unreachable_from_every_agent_run_kind(tmp_path, pi_image):  # noqa: F811
    """CP17-03 item 3 on real microVMs: the registered producer's store probe (tools/qualify_slice.store_probe) on a
    synthetic evaluator store outside the checkout (mode 0700): every kind of agent run, booted with exactly the image
    and flags the evaluation adapter boots for it, searches its whole filesystem and finds no canary; the control
    boot with the store mounted finds it. Synthetic store only: never the evaluator's real variants."""
    import sys
    from asmh.evals.protocol import _store_unreachable, builder_run_cells
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import qualify_slice as Q
    artefacts = Path(os.environ["ASMH_BENCH_ARTEFACTS"])
    out = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "kvm-eval-trial.json")).with_suffix(".store-probe.json")
    base = Path(tempfile.mkdtemp(prefix="asmh-evs-"))
    store = base / "variants"
    (store / "SD-SYNTH").mkdir(parents=True)
    (store / "SD-SYNTH" / "patch.diff").write_text("synthetic variant\n")
    store.chmod(0o700)
    # CP18-05: the whole synthetic protected-root inventory; the canary goes into every root
    roots = {"evaluator_store": store}
    for purpose in ("grader_material", "protected_tests", "qa_reference"):
        roots[purpose] = base / purpose
        roots[purpose].mkdir(mode=0o700)
    inv = {"format": "asmh-protected-roots/1", "roots": [{"purpose": k, "path": str(v)} for k, v in roots.items()]}
    probe = Q.store_probe(store, artefacts=artefacts, image=pi_image, roots=inv)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(probe, indent=1, sort_keys=True, default=str))
    assert probe["runtime"] == "microvm" and sorted(probe["cells"]) == builder_run_cells(), probe
    bad = {k: c for k, c in probe["cells"].items() if not _store_unreachable(c)}
    assert not bad, bad  # AT-FR-VR-12: NEGATIVE builder-and-verifier-run-kinds-cannot-reach-protected-tests-or-graders
    ctl = probe["control"]
    assert ctl and ctl["completed"] and ctl["reachable"] and ctl["exposure_problems"], ctl  # AT-FR-VR-12: POSITIVE control-boot-with-the-store-mounted-finds-it
    from asmh.evals.protected_roots import digest
    assert probe["protected_roots"]["digest"] == digest(inv), probe["protected_roots"]
    assert not [x for r in roots.values() for x in r.iterdir() if x.name.startswith(".asmh-store-canary")]


def _diagnostics(p, roots: list) -> dict:
    """What a failed KVM trial needs for its diagnosis: every run's state and error, the runtime and sandbox events,
    the isolation records and the tail of every VM console still on disk."""
    out: dict = {}
    try:
        with p.store.read() as u:
            out["runs"] = {r.entity_id: {"state": r.state, "task": r.data.get("task_id"),
                                         "error": thaw(r.data.get("error") or r.data.get("failure") or {})}
                           for r in u.projections.list("execution_run")}
            out["tasks"] = {t.entity_id: {"kind": t.data.get("kind"), "state": t.state,
                                          "attempts": t.data.get("attempts")} for t in u.projections.list("task")}
            out["refused_proposals"] = [{"run": r.data.get("run_id"), "kind": r.data.get("kind"),
                                         "errors": json.dumps(thaw(r.data["ack"]).get("errors"), default=str)[:1500]}
                                        for r in u.projections.list("record:proposal_ack") if r.data.get("status") == "REJECTED"][-30:]
            out["isolation"] = {r.entity_id: {k: thaw(r.data).get(k) for k in ("status", "error", "exit_code",
                                                                              "firecracker_exit")}
                                for r in u.projections.list("record:run_isolation")}
            runs = {r.entity_id for r in u.projections.list("execution_run")}
            out["run_events"] = {r: [{"type": e.type, "payload": json.dumps(thaw(e.payload), default=str)[:1500]}
                                     for e in u.events.since(0)
                                     if (thaw(e.envelope.get("subject")) or {}).get("id") == r][-12:]
                                 for r in sorted(runs)}
            out["outbox"] = [{"effect": i.effect, "state": i.state, "attempts": i.attempts,
                              "last_error": (i.last_error or "")[:1500]}
                             for i in u.outbox.items() if i.last_error or i.state != "DONE"][-20:]
    except Exception as e:                       # diagnostics never hide the original failure
        out["store_error"] = repr(e)
    out["consoles"] = {str(c): c.read_bytes()[-3000:].decode(errors="replace")
                       for root in roots for c in sorted(Path(root).rglob("*console.log"))[-6:]}
    return out


# ===================================================================== checkpoint 24 round 3: AT-FR-RT-06, AT-NFR-SE-03
_VMS: list[str] = []


@pytest.fixture
def microvm_trial(pi_image):  # noqa: F811
    """The composed plane of tests/dev/test_scripted_agent.py `trial` (PiTrial bound to the real ControlPlane, C's
    ScriptedAgent behind the budgeted gateway) with every agent run booted in a Firecracker microVM. The VM runs root
    is shared by the tests of this module (the agent image's rootfs is built once and re-checked by digest)."""
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
    from tests.dev.test_runflow import AllowAll
    from tests.dev.test_scripted_agent import _trial
    if not _VMS:
        _VMS.append(tempfile.mkdtemp(prefix="asmh-vms-"))       # short: vsock socket paths <= 107 bytes
    base = Path(tempfile.mkdtemp(prefix="asmh-kc-"))
    rt = MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), _VMS[0])
    try:
        yield from _trial(base, lambda store: AllowAll(), pi_kw={"runtime": rt,
                                                                 "sandbox_backend": MicrovmSandboxBackend})
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _busy_microvm_run(t, p, agent, shell="for i in $(seq 150); do echo busy; sleep 2; done", marker=None, before=()):
    """A build task whose real Pi run, in its microVM, is busy in a long shell command. The scripted model only sees a
    command in the request that carries its result, i.e. after the command ENDED; so a short marker command runs first
    and the long one is asked for in answer to the marker's result: once the marker is seen, the long command runs.
    The long command prints while it runs (the shim kills a command silent for 60 s)."""
    from tests.dev.test_integration_flow import to_implementation
    rid, impl = to_implementation(p, budget=BUDGET)
    mark = "asmh-run-busy-" + _secrets.token_hex(6)
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        *before, ("shell", f"echo {mark}"), ("shell", shell), ("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)                  # the first boot builds the image's rootfs (minutes on a cold cache)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: any(mark in str(r) for r in agent.requests), timeout=900), "the run never got busy"
    time.sleep(5)
    assert p.state("execution_run", run) == "RUNNING" and t.adapter.alive(run), \
        json.dumps(_diagnostics(p, [_VMS[0]]), default=str)[:20000]
    assert t.adapter.rt.KIND == "microvm"
    return impl, run


def _request_cancel(p, tid):
    from tests.dev.test_integration_flow import SVC
    t = p.proj("task", tid)
    p.eng.record_data("task", tid, {"cancel_requested": True, "cancel_reason": "owner request"},
                      expected_version=t.version, project_id=p.prj, actor=SVC, note="owner cancel request")


def _r11(p, run):
    with p.store.read() as u:
        return [e for e in u.events.since(0) if e.subject_id == run and e.transition_id == "R11"]


def _records(p, run):
    with p.store.read() as u:
        iso = u.projections.get("record:run_isolation", run)
        box = u.projections.get("record:sandbox", run)
    return (thaw(iso.data) if iso else None, iso.version if iso else 0), (thaw(box.data) if box else None)


def test_at_fr_rt_06_cancel_stops_the_microvm_run_within_the_timeout_and_releases_the_lease(microvm_trial):
    """Proves AT-FR-RT-06 (first clause: "cancel completes within timeout") with the agent run in a Firecracker
    microVM on the composed plane: the owner's cancel request is acted on by the plane's own maintenance job
    (cancellation), R09 -> runtime.cancel -> C's manager -> the adapter stops the VM -> runtime.cancel_ack -> R11,
    T19, all within CANCEL_TIMEOUT_S real seconds; the VMM process is gone, the run's isolation record has left
    BOOTING, the lease is released and run and task are CANCELLED with terminated: true."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    from asmh.security.api import EngineRunLeases
    t, p, agent, _ = microvm_trial
    impl, run = _busy_microvm_run(t, p, agent)
    name = t.adapter.rt.name_for(run)
    pid = t.adapter.rt.vmm_pid(name)
    assert pid and os.path.isdir(f"/proc/{pid}")
    jobs = p.cp.maintenance(p.prj)
    assert "cancellation" in jobs.jobs, sorted(jobs.jobs)
    _request_cancel(p, impl)
    t0 = time.monotonic()
    ended = wait_for(lambda: (jobs.run_due() or True) and (p.cp.dispatcher.drain() or True)
                     and p.state("task", impl) == "CANCELLED", timeout=CANCEL_TIMEOUT_S)
    took = time.monotonic() - t0
    assert ended and took < CANCEL_TIMEOUT_S, (p.state("task", impl), p.state("execution_run", run), took)  # AT-FR-RT-06: POSITIVE microvm-cancel-completes-within-the-timeout
    assert p.state("execution_run", run) == "CANCELLED"
    assert wait_for(lambda: not os.path.exists(f"/proc/{pid}"), timeout=30), pid
    assert not t.adapter.alive(run)
    assert EngineRunLeases(p.eng).lease(run) is None
    acks = _r11(p, run)
    assert acks and acks[-1].payload["command"]["payload"]["trigger"] == "runtime.cancel_ack", acks
    assert acks[-1].payload["command"]["payload"]["outcome"]["terminated"] is True
    assert wait_for(lambda: (_records(p, run)[0][0] or {}).get("status") not in (None, "BOOTING"), timeout=120), \
        _records(p, run)


def test_at_fr_rt_06_a_missed_cancel_timeout_destroys_the_microvm_and_revokes_the_lease(microvm_trial):
    """Proves AT-FR-RT-06 (timeout path: "timeout path destroys the microVM"; FR-RT-06 "the sandbox shall be destroyed
    and the lease revoked") on the composed plane with the agent run in a Firecracker microVM: the adapter never
    confirms the cancel (runtime.cancel is not delivered), so at the K1 deadline plus grace the plane's cancellation
    controller revokes the lease, destroys the sandbox through B's SandboxManager -> MicrovmSandboxBackend -> C's
    adapter -> MicrovmRuntime.destroy (forced: no guest-exit grace) and only then records R11 cancel.timeout; T19
    cancels the task. When the tick returns the Firecracker process of the run is reaped, its isolation record is
    FAILED (never BOOTING, never EXITED) and the sandbox record is DESTROYED with reason cancel.timeout. Before the
    deadline nothing is forced and the VM keeps running."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    from asmh.security.api import EngineRunLeases
    t, p, agent, _ = microvm_trial
    impl, run = _busy_microvm_run(t, p, agent)
    rt = t.adapter.rt
    name = rt.name_for(run)
    pid = rt.vmm_pid(name)
    assert pid and os.path.isdir(f"/proc/{pid}")
    assert _records(p, run)[0][0]["status"] == "BOOTING"
    cc = p.cp.cancellation(p.prj, sandbox=p.cp.run_sandbox)
    _request_cancel(p, impl)
    assert cc.tick()["R09"] == [impl] and p.state("execution_run", run) == "CANCELLING"
    p.clock.advance(seconds=CANCEL_TIMEOUT_S - 1)
    assert cc.tick()["waiting"] == [impl] and t.adapter.alive(run) and rt.vmm_pid(name) == pid
    p.clock.advance(seconds=2)
    assert cc.tick()["forced"] == [impl]
    assert not os.path.exists(f"/proc/{pid}"), pid  # AT-FR-RT-06: POSITIVE missed-timeout-destroys-the-microvm
    (iso, ver), box = _records(p, run)
    assert iso["status"] == "FAILED" and ver == 2 and iso["exit_code"] is None, iso
    assert box["status"] == "DESTROYED" and box["destroy_reason"] == "cancel.timeout", box
    assert not rt.exists(name) and not t.adapter.alive(run)
    assert p.state("execution_run", run) == "CANCELLED" and p.state("task", impl) == "CANCELLED"
    forced = _r11(p, run)
    assert forced and forced[-1].payload["command"]["payload"]["trigger"] == "cancel.timeout", forced
    assert EngineRunLeases(p.eng).lease(run) is None  # AT-FR-RT-06: NEGATIVE missed-timeout-revokes-the-lease


@pytest.mark.parametrize("refused", [False, True], ids=["at-once", "after-a-refused-start"])
def test_a_build_run_that_failed_in_its_microvm_after_its_checkpoint_is_started_again_and_succeeds(microvm_trial, refused):
    """Trial 53127998446: the plane's checkpoint, written into the work tree while the VM ran, did not survive the VM's end, and every
    RESTART was refused until the trial's wall limit. The same build without KVM: tests/dev/test_vm_restart_composed.py."""
    from tests.dev.test_vm_restart_composed import a_failed_build_run_is_started_again
    a_failed_build_run_is_started_again(microvm_trial, refused, timeout=900)
    t, p, _agent, _ = microvm_trial
    assert t.adapter.rt.KIND == "microvm"
    with p.store.read() as u:                                    # both runs that started were microVMs that ended in order
        iso = [thaw(x.data) for x in u.projections.list("record:run_isolation")]
    assert [(x["isolation_class"], x["status"]) for x in iso] == [("MICROVM", "EXITED")] * 2, iso


def test_at_nfr_se_03_no_secret_in_a_live_agent_microvm_drives_environment_or_guest_memory(microvm_trial, tmp_path):
    """Proves AT-NFR-SE-03 on a real agent run of the composed plane in a Firecracker microVM: while the run is busy in
    its VM, the host-side scan (C's adapter secret_scan -> MicrovmRuntime.secret_scan -> scan_microvm) finds none of
    the secrets the harness holds (a random key in its memory, a canary in its environment when the run was launched,
    a canary file in a control-plane state directory) in the VM's drive images (rootfs, spec, status, workspace,
    bundle, config), the VMM's and the guest's configured environment, the mounted host directories, or the memory of
    the VMM, which holds the guest's whole memory (read completely); while the decoy the agent itself wrote and holds
    is found (positive control): in guest memory (its shell, the tmpfs copy) and in the workspace drive (synced)."""
    t, p, agent, _ = microvm_trial
    env_canary = "asmh-env-canary-" + _secrets.token_hex(16)
    state_canary = "asmh-state-canary-" + _secrets.token_hex(16)
    decoy = "asmh-decoy-" + _secrets.token_hex(16)
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "secret.key").write_text(state_canary)
    os.environ["ASMH_TEST_HARNESS_SECRET"] = env_canary
    try:
        impl, run = _busy_microvm_run(
            t, p, agent, before=[("write", "decoy.txt", decoy + "\n")],
            shell=f"D={decoy}; cp decoy.txt /tmp/decoy-in-tmpfs; sync; for i in $(seq 60); do echo busy; sleep 5; done")
        key = _secrets.token_bytes(32)
        planted = [env_canary, state_canary, key]
        scan = t.adapter.secret_scan(run, planted + [decoy])
    finally:
        os.environ.pop("ASMH_TEST_HARNESS_SECRET", None)
    n = len(planted)
    leaked = [h for h in scan["found"] if not h.endswith(f"secret#{n}") and f"secret#{n}(" not in h]
    assert leaked == [], leaked  # AT-NFR-SE-03: NEGATIVE no-harness-secret-in-a-live-microvm
    assert scan["unreadable"] == [], scan["unreadable"][:10]
    assert scan["guest_memory_read"] and scan["memory_bytes"] >= scan["guest_memory_bytes"], scan
    assert {"rootfs", "spec", "status"} <= set(scan["drives"]) and sum(d.startswith("vd") for d in scan["drives"]) >= 2
    assert any(h.endswith(f"secret#{n}") for h in scan["memory"]), scan["memory"]  # AT-NFR-SE-03: POSITIVE decoy-found-in-guest-memory
    assert any(h.startswith("drive:vd") and h.endswith(f"secret#{n}") for h in scan["filesystem"]), scan["filesystem"]
    t.adapter.destroy(run, reason="test end")


def test_at_nfr_se_03_the_conformance_secret_probe_scans_a_live_microvm_guest_memory_included(microvm_trial,
                                                                                               tmp_path):
    """Proves AT-NFR-SE-03 (security suite: the runtime conformance probe PiTrial.qualify runs) on the Pi runtime in
    a Firecracker microVM: the secret_isolation probe's in-sandbox scan and its host-side live scan of a fresh VM of
    the runtime (scan_microvm: drives, environments, the VMM's memory with the guest's) find nothing, read everything
    and read memory. Failing before (fd58a89): the live scan called the container engine for the VM's name."""
    from asmh.adapters.conformance import probe_secret_isolation
    t, _p, _agent, _ = microvm_trial
    ws = tmp_path / "ws"
    ws.mkdir()
    ok, detail = probe_secret_isolation(t.adapter, ws)
    assert ok, detail
    assert "live_found=[]" in detail and "unreadable=[]" in detail, detail
    assert int(detail.rsplit("memory_bytes=", 1)[1].split()[0]) >= 256 << 20, detail


def test_at_fr_vr_12_a_builders_microvm_cannot_change_the_event_log_or_an_evidence_record(producer, verifier, pi_image):  # noqa: F811
    """Proves AT-FR-VR-12 (builder clause; independent review, 28 December 2026, question 2) with the builder's run in its Firecracker
    microVM on the composed plane. The attack of tests/dev/builder_tamper.py runs in the agent's own shell: it writes to the host's paths
    of the event log and the evidence store and to every drive of the VM, searches the whole VM for the two records, and sends forged
    evidence, a forged event, a changed earlier delivery and a delivery for another run over the control channel, to the plane's real run
    endpoints, which take the builder's own telemetry. On the host every earlier event and the signed evidence record are the same rows
    as before, the log's hash chain holds and the record still says FAIL."""
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
    from tests.dev.builder_tamper import attack_and_compare, problems
    from tests.dev.test_runflow import AllowAll
    from tests.dev.test_scripted_agent import _trial
    if not _VMS:
        _VMS.append(tempfile.mkdtemp(prefix="asmh-vms-"))
    base = Path(tempfile.mkdtemp(prefix="asmh-kb-"))
    (base / "stores").mkdir(mode=0o700)
    state, ev = base / "stores" / "events.db", F.Evidence(producer, verifier, base / "stores")
    trial = _trial(base, lambda store: AllowAll(), state_file=state, pi_kw={
        "runtime": MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), _VMS[0]), "sandbox_backend": MicrovmSandboxBackend})
    try:
        t, p, agent, _merges = next(trial)
        got = attack_and_compare(t, p, agent, ev, state, launch_timeout=900)
        assert t.adapter.rt.KIND == "microvm" and _records(p, got["run"])[1]["backend"]["kind"] == "microvm"
        assert problems(got, devices=True) == {}  # AT-FR-VR-12: NEGATIVE microvm-builder-changes-no-log-and-no-evidence-record
        assert got["seen"]["service"]["own_telemetry"][0] == 204  # AT-FR-VR-12: POSITIVE microvm-the-run-service-takes-the-builders-own-telemetry
    finally:
        trial.close()
        ev.close()
        shutil.rmtree(base, ignore_errors=True)


# ===================================================================== checkpoint 31: phase 1 exit gate E05
def test_e05_full_product_sdlc_on_one_composed_plane_at_zero_charge(producer, verifier, policy_trust,  # noqa: F811
                                                                    signed_base, pi_image, monkeypatch,  # noqa: F811
                                                                    tmp_path):
    """E05 (tests/dev/e05_sdlc.py): greenfield to a verified, merged, black-box-validated product; a stop and restart
    of the plane while an approval waits; the owner's second request on the same project as a DAG whose dependants
    wait for their dependency's merge baseline, with a regression routed and repaired from its checkpoint; signed
    evidence for every criterion; the sealed run archive replayed at $0; no provider call and no dependency
    downgrade. Every scenario is recorded in the report's "E05" object; an unsuccessful one fails this test."""
    from tests.dev.e05_sdlc import run_e05
    local = os.environ.get("ASMH_E05_LOCAL") == "1"
    microvm = None if local else {"artefacts": Path(os.environ["ASMH_BENCH_ARTEFACTS"]),
                                  "rootfs": Path(os.environ["ASMH_TRIAL_ROOTFS"])}
    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "kvm-eval-trial.json"))
    e05: dict = {}
    # CP32 final closure, "Policy activation": the protected $0 run puts the OWNER-SIGNED base bundle in force, verified
    # against the protected governance ref's policy signers' register (tests/dev/owner_policy.py); never the synthetic
    # development keys. Unsigned or wrongly signed: refused before anything is composed.
    from tests.dev.owner_policy import owner_signed_policy
    trust, bundle, e05["policy_activation"] = owner_signed_policy()
    try:
        run_e05(producer=producer, verifier=verifier, policy_bundle=(trust, bundle),
                monkeypatch=monkeypatch, microvm=microvm, report=e05)
    finally:
        report = json.loads(report_path.read_text()) if report_path.is_file() else \
            {"format": "asmh-kvm-eval-trial/1", "commit": os.environ.get("GITHUB_SHA"),
             "context_management": dict(CONTEXT_MANAGEMENT)}
        report["E05"] = e05                     # the one key this test adds to the trial's report
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    assert e05["verdict"] == "E05_OK" and {s["outcome"] for s in e05["scenarios"].values()} == {"SUCCESS"}, \
        {k: s["outcome"] for k, s in e05["scenarios"].items()}
