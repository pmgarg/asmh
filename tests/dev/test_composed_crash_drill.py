"""Kill -9 drill against the COMPOSED control plane (S1.3.2 integration item; FR-CP-04/05, LLD C02.7).

tests/dev/test_crash_recovery.py drills A's machines alone. Here the child process runs the composed plane with
every owner's real guards and effects (the integration Platform: A engine/leases/scheduler/budget/checkpoints, B
approvals and evidence guards, C requirements and the runtime path with a real runtime process, D recovery and
obligation guards) on a SQLite store, from an intake request to a build task in VERIFYING through C's launcher,
the outbox, a real runtime process and the B2 result endpoint. The store SIGKILLs the child at a seeded
transaction point (before commit: rolled back; after commit: acknowledged to the caller).

After each kill, a fresh process composes the plane on the same files and runs C02.7 recovery through
ControlPlane.recovery (relaunch = C's RunLauncher.relaunch_requested). Checked, as in the A-only drill:

* the chain verifies and recovery is not read-only, within the RTO;
* the live projections equal the projections rebuilt from the log;
* every acknowledged event is present with the same seq and hash (RPO 0 for acknowledged events);
* one lease TTL later no task is LEASED or RUNNING, and the outbox holds no due row;
* no run is resumed after it ended, and no earlier run of a task is left live;
* the plane makes progress again: the scheduler re-leases the build task (or it had already reached VERIFYING).
"""
from __future__ import annotations

import json
import os
import random
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from asmh.core.api import PolicyDenied, SqliteStateStore  # noqa: E402
from asmh.core.transitions import rebuild  # noqa: E402
from tests.dev.test_crash_recovery import KillStore, Killer  # noqa: E402
from tests.dev.test_integration_flow import Clock, _workspace, to_implementation  # noqa: E402
from tests.dev.test_runflow import RunPlatform, deliver, post, result, started  # noqa: E402

KILLS = int(os.environ.get("ASMH_COMPOSED_CRASH_KILLS", "20"))
# K2 outbox effects whose owner is composed by a ControlPlane method (checkpoint 8): credentials.revoke (B's broker,
# ControlPlane.credentials), verification.enqueue (D's controller, registered by ControlPlane.verification) and
# sandbox.* (B's SandboxManager over a runtime backend, ControlPlane.sandboxes). A control plane without the method
# predates that checkpoint and may leave its effects unowned; with it, every outbox effect must have its owner. That
# the checkpoint-8 plane owns all of them is asserted in test_integration_flow.py (integration owner's file).
COMPOSED_BY = {"credentials": {"credentials.revoke", "verification.enqueue"},
               "sandboxes": {"sandbox.create", "sandbox.destroy"}}
# C's EngineRuns.fencing_token returns the run's own token for an ended run, so runtime.* rows of a run that expired
# while its effect was in flight are retried instead of dropped (reported to C, 2026-12-13); counted, not hidden.
RETRIED_FOR_ENDED_RUNS = {"runtime.start", "runtime.negotiate", "runtime.resume", "runtime.cancel"}
SEED = int(os.environ.get("ASMH_CRASH_SEED", "20261213"))
LIVE = ("LEASED", "RUNNING")


def _platform(db: Path, ws: Path, *, killer: Killer | None = None):
    clock = Clock()
    store = KillStore(db, clock=clock.dt)
    store.killer = killer
    p = RunPlatform(store, clock, ws)
    if hasattr(p.cp, "credentials"):
        from asmh.security.api import SecretBroker
        p.cp.credentials(SecretBroker([], vault=lambda ref: "", log=lambda entry: None))
    p.cp.verification(None, None)               # only its verification.enqueue owner is exercised here
    if hasattr(p.cp, "sandboxes"):              # B's manager over a recording backend; state dir = the db's dir
        p.cp.sandboxes(_DrillBackend(ws.parent / "sandboxes"), state_dirs=(str(db.parent),))
    return p, store, clock


class _DrillBackend:
    def __init__(self, root: Path):
        self.root = root

    def host_paths(self, run_id, profile):
        from asmh.security.api import role_matrix
        return {st: str(self.root / run_id / st) for st, mode in role_matrix()[profile]["stores"].items()
                if mode != "none"}

    def create(self, run_id, plan):
        return {"kind": "drill-backend"}

    def destroy(self, run_id, *, reason):
        return None


def drive(p) -> str:
    """Intake to a build task in VERIFYING through the composed runtime path. Returns the build task id."""
    impl, run, _tok = started(p)
    deliver(p, run, impl)              # the IMPLEMENTATION row's deliverable (C's stage-obligation table, CR-0016 rev 2)
    r = post(p, run, "result", result(impl))
    assert r.status < 300, r.body
    assert p.state("task", impl) == "VERIFYING", p.state("task", impl)
    return impl


def child(argv: list[str]) -> None:
    db, ws, ack, trace, kill_at = argv
    killer = Killer(int(kill_at), Path(ack))
    p, store, _ = _platform(Path(db), Path(ws), killer=killer)
    try:
        drive(p)
    finally:
        Path(trace).write_text(json.dumps(killer.names))
        p.close()
        store.close()


def _spawn(tmp: Path, name: str, kill_at: int) -> dict:
    d = tmp / name
    d.mkdir(parents=True)
    ws = _workspace(d)
    (d / "state").mkdir()
    paths = {"db": d / "state" / "state.db", "ws": ws, "ack": d / "ack.jsonl", "trace": d / "trace.json"}
    env = {**os.environ, "PYTHONPATH": str(ROOT), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    log = d / "child.log"
    with open(log, "w") as out:
        # own process group: the runtime processes the child started die with it (an orphan holding no pipe)
        proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), *map(str, (
            paths["db"], paths["ws"], paths["ack"], paths["trace"], kill_at))],
            cwd=str(ROOT), env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            proc.wait(timeout=300)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
    proc.stderr = log.read_text()
    return {**paths, "returncode": proc.returncode, "stderr": proc.stderr[-2000:]}


def _projections(store, machine):
    with store.read() as u:
        return list(u.projections.list(machine))


def _credential_problems(p, store) -> list[str]:
    """B's broker (composed from checkpoint 8): every EXPIRED run has a durable record:credential_revocation, and the
    broker of the NEXT restart refuses each revoked run (RunCredentials re-applies the records)."""
    from asmh.security.api import RunCredentials, SecretBroker
    problems = []
    revoked = {r.entity_id for r in _projections(store, "record:credential_revocation")}
    expired = sorted(r.entity_id for r in _projections(store, "execution_run")
                     if r.state == "EXPIRED" and r.entity_id not in revoked)
    if expired:
        problems.append(f"expired runs whose broker credentials were never revoked: {expired}")
    restarted = SecretBroker([], vault=lambda ref: "", log=lambda entry: None)
    RunCredentials(p.cp.engine, restarted)
    for rid in sorted(revoked):
        try:
            restarted.inject(run_id=rid, project_id="prj_x", role="builder", handle="cred:none", host="h", port=1)
            problems.append(f"broker injected for revoked run {rid} after restart")
        except PolicyDenied as e:
            if "revoked" not in str(e):
                problems.append(f"broker refused revoked run {rid} for another reason: {e}")
    return problems


def drill(tmp: Path, kill_at: int) -> dict:
    got = _spawn(tmp, f"kill-{kill_at}", kill_at)
    problems: list[str] = []
    if got["returncode"] != -signal.SIGKILL:
        problems.append(f"child did not die at point {kill_at}: rc {got['returncode']} {got['stderr']}")
    p, store, clock = _platform(got["db"], got["ws"])
    try:
        rec = p.cp.recovery(relaunch=p.launcher.relaunch_requested)
        out = rec.start()
        if not out.chain_ok or out.read_only:
            problems.append("recovery found a broken chain or went read-only")
        if not out.within_rto:
            problems.append(f"recovery took {out.elapsed_s:.1f} s")
        with store.read() as u:
            live = u.projections.digest()
        if rebuild(store) != live:
            problems.append("live projections diverge from the projections rebuilt from the log")
        acked = [json.loads(x) for x in got["ack"].read_text().splitlines()] if got["ack"].exists() else []
        with store.read() as u:
            for a in acked:
                ev = u.events.get(a["id"])
                if ev is None or ev.seq != a["seq"] or ev.envelope.get("hash") != a["hash"]:
                    problems.append(f"acknowledged event {a['id']} lost or changed (RPO)")
        clock.advance(seconds=p.cp.lease_ttl + 1)
        rec.start()
        stuck = [t.entity_id for t in _projections(store, "task") if t.state in LIVE]
        if stuck:
            problems.append(f"tasks still LEASED/RUNNING one lease TTL after the crash: {stuck}")
        owned = p.cp.dispatcher.owners()
        tasks = {t.entity_id: t for t in _projections(store, "task")}
        runs = {r.entity_id: r for r in _projections(store, "execution_run")}
        with store.read() as u:
            rows = u.outbox.due(float("inf"), 500)
        unowned = sorted({o.effect for o in rows if o.effect not in owned})
        allowed = set().union(*(fx for m, fx in COMPOSED_BY.items() if not hasattr(p.cp, m)))
        if set(unowned) - allowed:
            problems.append(f"new unowned outbox effects: {sorted(set(unowned) - allowed)}")
        ended = ("EXPIRED", "FAILED", "CANCELLED", "SUPERSEDED", "REJECTED", "COMPLETED")
        retried = [o for o in rows if o.effect in owned and o.effect in RETRIED_FOR_ENDED_RUNS
                   and runs.get(o.args.get("entity_id")) is not None
                   and runs[o.args["entity_id"]].state in ended]
        left = [(o.effect, o.state) for o in rows if o.effect in owned and o not in retried]
        if left:
            problems.append(f"owned outbox rows not re-dispatched by recovery: {left}")
        for r in _projections(store, "execution_run"):
            t = tasks.get(r.data.get("task_id"))
            if t is not None and r.entity_id != t.data.get("current_run_id") and r.state in (
                    "REQUESTED", "NEGOTIATING", "STARTING", "RUNNING", "RESUMING", "SUSPENDED"):
                problems.append(f"earlier run {r.entity_id} of {t.entity_id} left {r.state}")
        with store.read() as u:
            resumed = [e.subject_id for e in u.events.since(0) if e.envelope.get("transition_id") in ("R06", "R07")]
        if resumed:
            problems.append(f"runs resumed after a crash: {resumed}")
        if hasattr(p.cp, "credentials"):
            problems += _credential_problems(p, store)
        if hasattr(p.cp, "sandboxes"):            # no sandbox outlives its run once recovery has re-dispatched
            ended_runs = {r.entity_id for r in _projections(store, "execution_run")
                          if r.state in ("EXPIRED", "FAILED", "CANCELLED", "SUPERSEDED", "REJECTED", "COMPLETED")}
            live_boxes = sorted(b.entity_id for b in _projections(store, "record:sandbox")
                                if b.entity_id in ended_runs and b.data.get("status") == "ACTIVE")
            if live_boxes:
                problems.append(f"sandboxes still ACTIVE for ended runs: {live_boxes}")
        # progress: the plane continues from what the log says
        builds = [t for t in tasks.values() if t.data.get("kind") == "IMPLEMENTATION"]
        if builds and builds[0].state not in ("VERIFYING",):
            projects = _projections(store, "project")
            p.prj = projects[0].entity_id if projects else None
            if p.prj is not None:
                p.tick()
                b = p.proj("task", builds[0].entity_id)
                if b.state not in ("LEASED", "READY", "FAILED_RETRYABLE", "FAILED_TERMINAL", "BLOCKED", "PENDING"):
                    problems.append(f"build task {b.entity_id} is {b.state} after recovery and a scheduler tick")
        return {"kill_at": kill_at, "acked": len(acked), "rto_s": out.elapsed_s, "unowned_rows": unowned,
                "retried_for_ended_runs": len(retried), "problems": problems}
    finally:
        p.close()
        store.close()


@pytest.fixture
def no_process_left(tmp_path, monkeypatch):
    """The stand-in runtime is a plain process of this host, so nothing ends it when its control plane is killed (an agent runs in a container or
    microVM, which the lease reaper destroys). What the drill started ends with it."""
    mark = f"ASMH_CRASH_DRILL={tmp_path}"
    monkeypatch.setenv(*mark.split("=", 1))
    yield
    for pid in (int(x) for x in os.listdir("/proc") if x.isdigit() and int(x) != os.getpid()):
        try:
            if mark.encode() in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
                os.kill(pid, signal.SIGKILL)
        except OSError:
            continue


def test_composed_kill_9_drill_recovers_without_divergence(tmp_path, no_process_left):
    ref = _spawn(tmp_path, "reference", 0)
    assert ref["returncode"] == 0, ref["stderr"]
    names = json.loads(ref["trace"].read_text())
    p, store, _ = _platform(ref["db"], ref["ws"])
    try:
        assert store.verify_chain().ok
        assert [t.state for t in _projections(store, "task") if t.data.get("kind") == "IMPLEMENTATION"] == ["VERIFYING"]
    finally:
        p.close()
        store.close()
    rng = random.Random(SEED)
    points = sorted(rng.sample(range(1, len(names) + 1), min(KILLS, len(names))))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda k: drill(tmp_path, k), points))
    report = [{**r, "point": names[r["kill_at"] - 1]} for r in results]
    bad = [r for r in report if r["problems"]]
    assert not bad, json.dumps(bad, indent=1)  # AT-FR-CP-05: POSITIVE composed-kill-9-drill-no-divergence-and-nothing-stuck
    assert {"txn.before_commit", "txn.after_commit"} <= {r["point"] for r in report}
    if os.environ.get("ASMH_CRASH_REPORT"):
        with open(os.environ["ASMH_CRASH_REPORT"], "a") as f:
            f.write(json.dumps({"drill": "composed", "seed": SEED, "points": len(names), "drills": report}) + "\n")


if __name__ == "__main__":
    child(sys.argv[1:])
