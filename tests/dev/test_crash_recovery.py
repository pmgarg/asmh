"""S1.3.2 recovery manager and crash fault-injection suite (FR-CP-05, NFR-RE-01; LLD C02.7).

AT-FR-CP-05: kill -9 at 20 random points per run type; zero divergence between rebuilt and reference state, and no
task stuck in LEASED or RUNNING beyond one lease TTL. AT-NFR-RE-01: crash drill measurements (RPO 0 for committed
events, RTO under 5 minutes).

Each drill runs a real child process on a SQLite store and a real Git workspace, driving one task of a run type
(PLANNING, IMPLEMENTATION with an external MERGE side effect, VERIFICATION_JOB with a verification checkpoint) from
PENDING to SUCCEEDED, and SIGKILLs itself at one numbered kill point: before a transaction begins, inside a
transaction after its writes but before COMMIT, after COMMIT, and inside the external target right after the external
write. The child acknowledges every committed transaction (event ids and hashes, fsync'd) before going on, as a
caller would see it. The parent then reopens the store and checks:

* the recovery manager verifies the chain, is not read-only, and finishes within the RTO;
* the live projections equal the projections rebuilt from the log (zero divergence) and every acknowledged event is
  in the log with the same hash (RPO 0);
* one lease TTL after the crash, recovery leaves no task in LEASED or RUNNING;
* the flow then completes and its logical end state equals the uninterrupted reference run: task SUCCEEDED, the
  external MERGE performed exactly once and CONFIRMED, no outbox row open or parked, last-good tagged, every earlier
  run ended (never resumed after EXPIRED) and each restart run carries restart_of.

Scope: COMPONENT. A's modules are real (engine, store, leases, task/run effects, scheduler, budget ledger,
checkpoints, intents, executor, reconciler, outbox, recovery); other owners' guards are stand-ins that allow and
their outbox handlers are no-ops (they are not under test here). The integrated drill with every owner's guard runs
on the integration branch (tests/dev/test_integration_flow.py).
"""
from __future__ import annotations

import json
import os
import random
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_project, k5_task

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:                                   # the child runs this file as a script
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from asmh.core.api import (Checkpoints, intent_guards, Command, Conflict, PreconditionFailed,  # noqa: E402
                           OutboxDispatcher, Reconciler, SideEffectExecutor, SqliteStateStore, TransitionEngine,
                           k2, rebuild, submit_intent, thaw)
from asmh.sched.api import (LEASE_TTL, RTO_LIMIT_S, BudgetControl, LeaseManager, RecoveryManager,  # noqa: E402
                            Scheduler, TaskRunEffects)

K2 = k2()
T0 = 1_000_000.0
ACTOR = {"id": "crash-drill", "kind": "service"}
RUN_TYPES = {"PLANNING": "PLANNING", "IMPLEMENTATION": "IMPLEMENTATION", "VERIFICATION": "VERIFICATION_JOB"}
KILLS_PER_TYPE = int(os.environ.get("ASMH_CRASH_KILLS", "20"))
SEED = int(os.environ.get("ASMH_CRASH_SEED", "20261212"))
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
OUTBOX = {e: v["owner"] for e, v in K2.effect_registry.items() if v.get("timing") == "outbox"}
PROJECT_BUDGET = {"tokens": 100_000, "cost_usd": 10.0, "wall_seconds": 36_000}
TASK_BUDGET = {"tokens": 10_000, "cost_usd": 1.0, "wall_seconds": 3_600}


# ------------------------------------------------------------------------------------------- kill points

class Killer:
    """Numbered kill points. kill_at = 0 counts only (the reference run); otherwise SIGKILL at that point."""

    def __init__(self, kill_at: int = 0, ack: Path | None = None, trace: Path | None = None):
        self.n, self.kill_at, self.ack, self.trace, self.names = 0, kill_at, ack, trace, []

    def point(self, name: str) -> None:
        self.n += 1
        self.names.append(name)
        if self.kill_at and self.n == self.kill_at:
            os.kill(os.getpid(), signal.SIGKILL)

    def acknowledge(self, events) -> None:
        if self.ack is None or not events:
            return
        with open(self.ack, "a") as f:
            for ev in events:
                f.write(json.dumps({"id": ev.id, "seq": ev.seq, "hash": ev.envelope.get("hash")}) + "\n")
            f.flush()
            os.fsync(f.fileno())


class KillStore(SqliteStateStore):
    killer: Killer | None = None

    @contextmanager
    def transaction(self):
        k = self.killer
        if k is not None:
            k.point("txn.begin")
        with super().transaction() as u:
            before = u.events.last_seq()
            yield u
            written = u.events.since(before)
            if k is not None:
                k.point("txn.before_commit")                    # dies with the transaction open: rolled back
        if k is not None:
            k.acknowledge(written)                              # committed: the caller has seen it
            k.point("txn.after_commit")


class FileTarget:
    """External system for the MERGE intent: an append-only file outside the store."""

    def __init__(self, path: Path, killer: Killer | None):
        self.path, self.killer = path, killer

    def _keys(self) -> list[str]:
        return self.path.read_text().split() if self.path.exists() else []

    def perform(self, intent, *, idempotency_key):
        with open(self.path, "a") as f:
            f.write(idempotency_key + "\n")
            f.flush()
            os.fsync(f.fileno())
        if self.killer is not None:
            self.killer.point("external.after_perform")         # performed, response never recorded
        return {"merged": True}

    def observe(self, intent):
        return ("PRESENT", {}) if intent["idempotency_key"] in self._keys() else ("ABSENT", {})


# ------------------------------------------------------------------------------------------- the rig

class Rig:
    def __init__(self, db: Path, workspace: Path, external: Path, ids: dict, *, now: float,
                 killer: Killer | None = None):
        self.store = KillStore(db)
        self.store.killer = killer
        self.ws, self.ids, self.now = workspace, ids, now
        self.intent_now = now        # external time for settle windows (S1.16.2); the lease clock stays put
        clock = lambda: self.now                                       # noqa: E731
        self.leases = LeaseManager(None, clock=clock, ttl=LEASE_TTL)
        self.fx = TaskRunEffects()
        self.budget = BudgetControl(None)
        self.checkpoints = Checkpoints(None, workspace_of=lambda run: workspace, clock=clock)
        guards = {p: (lambda ctx: True) for p in PREDICATES}           # other owners' guards: stand-ins
        for real in (self.leases.guards(), self.fx.guards(), self.budget.guards(), self.checkpoints.guards(),
                     intent_guards(clock=lambda: self.intent_now)):
            guards.update(real)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(self.leases.effects())
        effects.update(self.fx.effects())
        self.eng = TransitionEngine(self.store, guards=guards, effects=effects)
        for part in (self.leases, self.budget, self.checkpoints):
            part.engine = self.eng
        self.budget.ledger.engine = self.eng
        target = FileTarget(external, killer)
        self.dispatcher = OutboxDispatcher(self.store, rng=random.Random(0))     # outbox times: the store clock
        ext_clock = lambda: self.intent_now                             # noqa: E731
        self.reconciler = Reconciler(self.eng, {"MERGE": target}, clock=ext_clock)
        real = {"intent.execute": SideEffectExecutor(self.eng, {"MERGE": target}, clock=ext_clock).handle,
                "reconciler.enqueue": self.reconciler.handle,
                "checkpoint.tag_last_good": self.checkpoints.handle_tag_last_good}
        for effect, owner in OUTBOX.items():
            self.dispatcher.register(effect, owner, real.get(effect, lambda item: None))
        self.scheduler = Scheduler(self.eng, ids["project"], clock=clock, rng=random.Random(0))
        self.recovery = RecoveryManager(self.eng, leases=self.leases, dispatcher=self.dispatcher,
                                        relaunch=self.launch_all)

    def close(self):
        self.store.close()

    def get(self, machine, eid):
        if not eid:
            return None
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def records(self, rtype):
        with self.store.read() as u:
            return [thaw(p.data) for p in u.projections.list(f"record:{rtype}")]

    def fire(self, machine, eid, tid, **kw):
        cur = self.get(machine, eid)
        return self.eng.transition(Command(machine, eid, tid, cur.version, ACTOR, f"{tid}:{eid}:{cur.version}",
                                           self.ids["project"], **kw))

    def launch_all(self) -> list[str]:
        """Stand-in for C's RunLauncher.launch_all: R01 on every REQUESTED run."""
        with self.store.read() as u:
            runs = [r.entity_id for r in u.projections.list("execution_run") if r.state == "REQUESTED"]
        for r in runs:
            self.fire("execution_run", r, "R01")
        return runs

    # ---------------------------------------------------------------------------------- the flow
    def create(self, kind: str) -> None:
        pid, tid = self.ids["project"], self.ids["task"]
        if self.get("project", pid) is None:
            self.eng.create("project", pid, project_id=pid, actor=ACTOR, idempotency_key="create",
                            data=k5_project(**{"project_id": pid, "budget": PROJECT_BUDGET}))
        if self.get("task", tid) is None:
            self.eng.create("task", tid, project_id=pid, actor=ACTOR, idempotency_key="create",
                            data=k5_task(**{"project_id": pid, "kind": kind, "depends_on": [], "budget": TASK_BUDGET}))

    def step(self, kind: str) -> bool:
        """One state-driven step; True when the flow is complete."""
        t = self.get("task", self.ids["task"])
        if t is None or self.get("project", self.ids["project"]) is None:
            self.create(kind)
            return False
        run_id = t.data.get("current_run_id")
        run = self.get("execution_run", run_id)
        token = t.data.get("lease_token")
        if t.state in ("PENDING", "BLOCKED", "READY"):
            self.scheduler.tick()
        elif run is not None and run.state == "REQUESTED":
            self.fire("execution_run", run_id, "R01")
        elif run is not None and run.state == "NEGOTIATING":
            self.fire("execution_run", run_id, "R03")
        elif run is not None and run.state == "STARTING":
            # owner decision 4 (CR-0039): a started run records its model and settings in the R04 after-state; this
            # rig composes no runtime path or R04 recorder, so the start acknowledgement carries the start facts
            self.fire("execution_run", run_id, "R04", fencing_token=token,
                      data_patch={k: v for k, v in K5_RUN_STARTED.items() if k not in run.data})
        elif t.state == "RUNNING" and run is not None and run.state == "RUNNING":
            self.work(kind, t, run_id, token)
        elif t.state == "VERIFYING":
            self.dispatcher.drain()
            if kind == "VERIFICATION_JOB" and not any(c.get("key") == t.entity_id for c in self.records("checkpoint")):
                self.checkpoints.write(task_id=t.entity_id, context_bundle_digest="sha256:" + "b" * 64,
                                       verification={"completed_levels": [1, 2], "evidence_ids": []})
            self.fire("task", t.entity_id, "T12")
        elif t.state == "SUCCEEDED":
            self.dispatcher.drain()
            with self.store.read() as u:
                return not u.outbox.due(float("inf"), 1)
        else:
            raise AssertionError(f"flow reached task {t.state} / run {run and run.state}")
        return False

    def work(self, kind, t, run_id, token) -> None:
        (self.ws / "work.txt").write_text(f"work of {kind}\n")
        if not any(c.get("key") == run_id for c in self.records("checkpoint")):
            self.checkpoints.write(run_id=run_id, context_bundle_digest="sha256:" + "a" * 64, workspace=self.ws)
            return
        res = [r for r in self.records("budget_reservation") if r.get("run_id") == run_id]
        if not res:
            rid = self.budget.reserve_or_suspend(run_id, {"tokens": 500, "cost_usd": 0.05, "wall_seconds": 60},
                                                 purpose="model", idempotency_key=f"call:{run_id}")
            self.budget.ledger.settle(rid, {"tokens": 400, "cost_usd": 0.04, "wall_seconds": 30})
            return
        if kind == "IMPLEMENTATION":
            with self.store.read() as u:          # an ABORTED intent (reconciled ABSENT) needs a successor (INV-13)
                aborted = sum(1 for i in u.projections.list("side_effect_intent") if i.state == "ABORTED")
            iid = submit_intent(self.eng, "MERGE", f"repo:{self.ids['task']}", {"branch": "main"},
                                project_id=self.ids["project"], actor=ACTOR, origin=f"task:{self.ids['task']}",
                                idempotency_key=f"merge:{aborted + 1}")
            if self.get("side_effect_intent", iid).state != "CONFIRMED":
                self.dispatcher.drain()
                if self.get("side_effect_intent", iid).state == "UNKNOWN":
                    self.intent_now += 121                      # MERGE settle window (KEY_LOOKUP, 120 s)
                    self.reconciler.reconcile_pending()
                return
        self.fire("execution_run", run_id, "R12", fencing_token=token)

    def drive(self, kind: str, max_steps: int = 200) -> None:
        last = None
        for _ in range(max_steps):
            try:
                if self.step(kind):
                    return
            except (Conflict, PreconditionFailed) as exc:
                last = exc
        t = self.get("task", self.ids["task"])
        run = self.get("execution_run", t.data.get("current_run_id")) if t else None
        with self.store.read() as u:
            intents = [(i.state, len(thaw(i.data).get("receipts", []))) for i in u.projections.list("side_effect_intent")]
            rows = [(o.effect, o.state, o.attempts) for o in u.outbox.due(float("inf"), 20)]
        raise AssertionError(f"flow did not complete: task {t and t.state}, run {run and run.state}, intents "
                             f"{intents}, outbox {rows}, last refusal {last!r} {getattr(last, 'extensions', '')}")


# ------------------------------------------------------------------------------------------- child process

def child(argv: list[str]) -> None:
    db, ws, ext, ack, trace, kind, kill_at, ids = argv
    killer = Killer(int(kill_at), Path(ack))
    rig = Rig(Path(db), Path(ws), Path(ext), json.loads(ids), now=T0, killer=killer)
    rig.drive(kind)
    rig.close()
    Path(trace).write_text(json.dumps(killer.names))


def _git_workspace(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", str(path)], check=True, env=env)
    return path


def _spawn(tmp: Path, name: str, kind: str, kill_at: int, ids: dict) -> dict:
    d = tmp / name
    d.mkdir(parents=True)
    paths = {"db": d / "state.db", "ws": _git_workspace(d / "ws"), "ext": d / "external.log", "ack": d / "ack.jsonl",
             "trace": d / "trace.json"}
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")]), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), *map(str, (
        paths["db"], paths["ws"], paths["ext"], paths["ack"], paths["trace"], kind, kill_at, json.dumps(ids)))],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=300)
    return {**paths, "returncode": proc.returncode, "stderr": proc.stderr[-2000:]}


def _ids(kind: str) -> dict:
    from asmh.core.api import new_id
    return {"project": new_id("prj"), "task": new_id("tsk"), "kind": kind}


def summary(rig: Rig, external: Path) -> dict:
    """The logical end state compared with the reference run."""
    with rig.store.read() as u:
        t = u.projections.get("task", rig.ids["task"])
        runs = [r for r in u.projections.list("execution_run") if r.data.get("task_id") == t.entity_id]
        intents = [(i.state, i.data["idempotency_key"]) for i in u.projections.list("side_effect_intent")]
        open_rows = len(u.outbox.due(float("inf"), 1000))
    keys = external.read_text().split() if external.exists() else []
    cur = next(r for r in runs if r.entity_id == t.data.get("current_run_id"))
    confirmed = sorted(k for st, k in intents if st == "CONFIRMED")
    return {"task": t.state, "current_run": cur.state, "intents_confirmed": len(confirmed),
            "earlier_intents_all_aborted": all(st in ("CONFIRMED", "ABORTED") for st, _ in intents),
            "external_performed_once": sorted(keys) == confirmed,       # once per confirmed intent, never for others
            "open_outbox_rows": open_rows,
            "last_good": any(r.get("task_id") == t.entity_id for r in rig.records("last_good")),
            "chain_ok": rig.store.verify_chain().ok}


def _ended_runs_ok(rig: Rig) -> list[str]:
    problems = []
    with rig.store.read() as u:
        t = u.projections.get("task", rig.ids["task"])
        runs = {r.entity_id: r for r in u.projections.list("execution_run") if r.data.get("task_id") == t.entity_id}
        resumed_after_end = [e for e in u.events.since(0) if e.subject_id in runs
                             and e.envelope.get("transition_id") in ("R06", "R07")]
    for rid, r in runs.items():
        if rid != t.data.get("current_run_id") and r.state not in ("EXPIRED", "SUPERSEDED", "FAILED", "CANCELLED",
                                                                     "REJECTED"):
            problems.append(f"earlier run {rid} left {r.state}")
        prev = r.data.get("restart_of")
        if prev is not None and runs.get(prev) is not None and runs[prev].state not in ("EXPIRED", "SUPERSEDED",
                                                                                         "FAILED"):
            problems.append(f"restart {rid} of run {prev} in {runs[prev].state}")
    if resumed_after_end:
        problems.append(f"runs resumed: {[e.subject_id for e in resumed_after_end]}")
    return problems


def drill(tmp: Path, kind: str, kill_at: int, reference: dict) -> dict:
    """One crash drill; returns its measurements (problems empty = no divergence)."""
    ids = _ids(kind)
    got = _spawn(tmp, f"{kind}-{kill_at}-{ids['task'][-6:]}", kind, kill_at, ids)
    problems: list[str] = []
    if got["returncode"] != -signal.SIGKILL:
        problems.append(f"child did not die at point {kill_at}: rc {got['returncode']} {got['stderr']}")
    rig = Rig(got["db"], got["ws"], got["ext"], ids, now=T0)
    try:
        out = rig.recovery.start()                                         # restarted at once, leases still live
        if not out.chain_ok or out.read_only:
            problems.append("recovery found a broken chain or went read-only")
        if not out.within_rto:
            problems.append(f"recovery took {out.elapsed_s:.1f} s (RTO {RTO_LIMIT_S} s)")
        with rig.store.read() as u:
            live = u.projections.digest()
        if rebuild(rig.store) != live:
            problems.append("live projections diverge from the projections rebuilt from the log")
        acked = [json.loads(line) for line in got["ack"].read_text().splitlines()] if got["ack"].exists() else []
        with rig.store.read() as u:
            for a in acked:
                ev = u.events.get(a["id"])
                if ev is None or ev.seq != a["seq"] or ev.envelope.get("hash") != a["hash"]:
                    problems.append(f"acknowledged event {a['id']} lost or changed (RPO)")
        rig.now = T0 + LEASE_TTL + 1                                       # one lease TTL later
        later = rig.recovery.start()
        stuck = [t.entity_id for t in _tasks(rig) if t.state in ("LEASED", "RUNNING")]
        if stuck:
            problems.append(f"tasks still LEASED/RUNNING one lease TTL after the crash: {stuck}")
        with rig.store.read() as u:                                        # step 6: re-dispatched, nothing left
            left = [(o.effect, o.state) for o in u.outbox.due(float("inf"), 100)]
        if left:
            problems.append(f"outbox rows not re-dispatched by recovery: {left}")
        try:
            rig.drive(ids["kind"])
        except AssertionError as exc:
            problems.append(str(exc))
            return {"kind": kind, "kill_at": kill_at, "problems": problems}
        end = summary(rig, got["ext"])
        if end != reference:
            problems.append(f"end state {end} differs from the reference {reference}")
        problems += _ended_runs_ok(rig)
        return {"kind": kind, "kill_at": kill_at, "acked": len(acked), "rto_s": out.elapsed_s,
                "rebuilt": out.rebuilt, "expired": len(later.expired), "intents_unknown": len(out.intents_unknown),
                "problems": problems}
    finally:
        rig.close()


def _tasks(rig: Rig):
    with rig.store.read() as u:
        return list(u.projections.list("task"))


def reference_run(tmp: Path, kind: str) -> tuple[dict, list[str]]:
    ids = _ids(kind)
    got = _spawn(tmp, f"{kind}-reference", kind, 0, ids)
    assert got["returncode"] == 0, got["stderr"]
    rig = Rig(got["db"], got["ws"], got["ext"], ids, now=T0)
    try:
        return summary(rig, got["ext"]), json.loads(got["trace"].read_text())
    finally:
        rig.close()


def kill_points(total: int, kind: str) -> list[int]:
    rng = random.Random(f"{SEED}:{kind}")
    return sorted(rng.sample(range(1, total + 1), min(KILLS_PER_TYPE, total)))


# ------------------------------------------------------------------------------------------- tests

@pytest.mark.parametrize("run_type", sorted(RUN_TYPES))
def test_kill_9_at_random_points_leaves_no_divergence(tmp_path, run_type):
    kind = RUN_TYPES[run_type]
    reference, names = reference_run(tmp_path, kind)
    assert reference["task"] == "SUCCEEDED" and reference["open_outbox_rows"] == 0 and reference["chain_ok"]
    assert reference["last_good"] and reference["external_performed_once"]
    points = kill_points(len(names), kind)
    assert len(points) == KILLS_PER_TYPE, f"only {len(names)} kill points in a {kind} run"
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda k: drill(tmp_path, kind, k, reference), points))
    report = [{**r, "point": names[r["kill_at"] - 1]} for r in results]
    bad = [r for r in report if r["problems"]]
    assert not bad, json.dumps(bad, indent=1)  # AT-FR-CP-05: POSITIVE kill-9-at-random-points-no-divergence-and-nothing-stuck
    kinds_hit = {r["point"] for r in report}
    assert {"txn.before_commit", "txn.after_commit"} <= kinds_hit or len(points) < 20, kinds_hit
    if os.environ.get("ASMH_CRASH_REPORT"):
        with open(os.environ["ASMH_CRASH_REPORT"], "a") as f:
            f.write(json.dumps({"run_type": run_type, "seed": SEED, "points": len(names), "drills": report}) + "\n")


def test_every_kill_point_kind_is_exercised_for_implementation_runs(tmp_path):
    """The external crash (performed, response never recorded) and an open transaction are both recovered: the
    MERGE is reconciled as PRESENT, never performed twice."""
    kind = "IMPLEMENTATION"
    reference, names = reference_run(tmp_path, kind)
    picks = [names.index("external.after_perform") + 1]
    picks.append(next(i + 1 for i, n in enumerate(names) if n == "txn.before_commit" and i + 1 > picks[0]))
    for k in picks:
        r = drill(tmp_path, kind, k, reference)
        assert not r["problems"], r
    assert drill(tmp_path, kind, picks[0], reference)["intents_unknown"] == 1


def test_a_broken_chain_stops_recovery_read_only(tmp_path):
    ids = _ids("PLANNING")
    got = _spawn(tmp_path, "tamper", "PLANNING", 0, ids)
    assert got["returncode"] == 0, got["stderr"]
    import sqlite3
    con = sqlite3.connect(got["db"])
    con.executescript("DROP TRIGGER events_no_update; "
                      "UPDATE events SET actor='{\"id\":\"forged\",\"kind\":\"service\"}' WHERE seq=3;")
    con.close()
    alerts = []
    rig = Rig(got["db"], got["ws"], got["ext"], ids, now=T0 + LEASE_TTL + 1)
    try:
        rig.recovery.alert = alerts.append
        before = rig.store.iter_events()
        n = sum(1 for _ in before)
        out = rig.recovery.start()
        assert out.read_only and not out.chain_ok and alerts  # AT-FR-CP-05: NEGATIVE broken-chain-stops-recovery-read-only
        assert sum(1 for _ in rig.store.iter_events()) == n                 # steps 3-7 wrote nothing
    finally:
        rig.close()


if __name__ == "__main__":
    child(sys.argv[1:])
