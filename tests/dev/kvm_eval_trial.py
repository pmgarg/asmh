"""Re-review CP15-01 on the owner's KVM runner only (named kvm_*.py so the CI suite never collects it; the
kvm-eval-trial workflow runs it by path): the phase 1 trial of tests/dev/test_trial_runtime.py, with every agent run
booted in B's Firecracker microVM (MicrovmRuntime + MicrovmSandboxBackend on C's adapter seam) and every verification
step on D's microVM executor. The resolver then reads only authenticated records: each agent run's
record:run_isolation written by the sandbox manager (EXITED, pinned firecracker and kernel, identity digest, no
network) and each verification job's signed evidence bound to its environment digest. No model calls (C's
ScriptedAgent behind the budgeted gateway is the only double), no secrets.

  ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_TRIAL_ROOTFS=<rootfs.ext4> ASMH_KVM_REPORT=<out.json> \\
    python -m pytest -q -p no:cacheprovider tests/dev/kvm_eval_trial.py
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from asmh.core.api import InMemoryStateStore, thaw
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)


def test_trial_agent_runs_and_verification_run_in_microvms_and_resolve_as_microvm(evidence, policy_trust, signed_base,  # noqa: F811
                                                                                  tmp_path, pi_image):  # noqa: F811
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "kvm-eval-trial.json"))
    report: dict = {"format": "asmh-kvm-eval-trial/1", "commit": os.environ.get("GITHUB_SHA")}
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
    assert not bad, bad
    ctl = probe["control"]
    assert ctl and ctl["completed"] and ctl["reachable"] and ctl["exposure_problems"], ctl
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
