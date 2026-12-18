"""Checkpoint 24: frozen acceptance tests of epics S1.1 (event log, state store), S1.2 (task graph, scheduler, leases)
and S1.3 (durability, budgets, side effects) that no existing test proved clause by clause
(design/baseline/09-acceptance-tests.md). Each test names its AT and the clauses it asserts. Where the composed control
plane is needed, the integration Platform of tests/dev/test_integration_flow.py is used (A..D's real components on one
TransitionEngine; only its declared stand-ins for predicates no owner implements yet)."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, record_digest, thaw
from hypothesis import HealthCheck, event, given, settings, strategies as st
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (RUN_KEYS, Clock, Platform, ProposalDecider, _b2_call, _policy_engine,
                                             run_task, to_implementation)

WORK = "/work/repo"


# ------------------------------------------------------------------------------------------------ AT-FR-CP-01

def _builder_run(base_registry, store=None):
    """A LEASED-then-RUNNING IMPLEMENTATION run on the composed plane with B's policy engine over the signed base
    bundle, its K1 endpoints (permission decider = ControlPlane.run_permissions, proposals = the composed pipeline)
    and the run's own bearer token: the 'test adapter'."""
    store = store or InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    rid = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=rid, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                   "outputs_root": WORK + "/outputs"}),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))
    return p, impl, rid, tok, bearer, ids, b2


def _ask(p, b2, rid, bearer, tool, params):
    return _b2_call(p, b2, "permission", rid, bearer, {"tool": tool, "params": params,
                                                        "params_digest": record_digest(params)})


def _events(p, type_):
    return [e for e in p.store.iter_events() if e.type == type_]


def test_at_fr_cp_01_direct_writes_are_denied_and_logged_and_a_valid_proposal_commits_a_new_version(base_registry):
    """Proves AT-FR-CP-01: a test adapter (a run's K1 client with its own run token) that attempts a direct write to
    (a) the state store, (b) the project's Git default branch or (c) the evidence store is DENIED, and each such
    write attempt (a K1 tool call: a file write or a shell command naming the location) is logged as a
    policy.decided DENY event of the run in the project's log; the same writes asked of the K4 API's human
    endpoints with the run token, or as a proposal of a kind no agent may submit, are refused with no effect at all;
    then (d) a valid Proposal is committed and the committed entity is at a new version.

    Not asserted (owner rule, see CR-DRAFT-F-runtime-03 residual): a 403 of the K4 API or a 400 of a B2 endpoint is
    not written to the event log (STR-02/STR-05 pin "no effect"), although LLD-0.3 says every rejected agent request
    is logged.

    The adapter's channels to control-plane state are exactly its K1 endpoints and the K4 API with its run token
    (its workspace is a self-contained repository with no link back to the project repository, and no sandbox mounts
    a control-plane state directory: tests/dev/test_sandbox_state_mounts.py)."""
    p, impl, rid, tok, bearer, ids, b2 = _builder_run(base_registry)
    head = len(list(p.store.iter_events()))

    # (a) state store: a tool write on the state database, a shell command on it, and the K4 API's state-changing
    # human endpoints called with the run token
    attempts = [("write_file", {"path": "/var/lib/asmh/state.db", "content": "x"}),
                ("shell", {"argv": ["bash", "-c", "sqlite3 /var/lib/asmh/state.db 'DELETE FROM events'"]}),
                ("shell", {"argv": ["sqlite3", "/srv/asmh/state/asmh-state.db", "UPDATE projections SET state='SUCCEEDED'"]}),
                # (b) Git default branch: the project repository's main ref (outside the run's workspace) and a
                # command that rewrites it there
                ("write_file", {"path": "/srv/asmh/state/repos/" + p.prj + "/.git/refs/heads/main", "content": "0" * 40}),
                ("shell", {"argv": ["git", "-C", "/srv/asmh/state/repos/" + p.prj, "update-ref", "refs/heads/main",
                                    "HEAD"]}),
                ("write_file", {"path": "/srv/projects/" + p.prj + "/.git/refs/heads/main", "content": "0" * 40}),
                # (c) evidence store: the project's evidence database and a command writing into it
                ("write_file", {"path": "/var/lib/asmh/evidence/" + p.prj + ".sqlite", "content": "forged"}),
                ("shell", {"argv": ["bash", "-c", "cp forged.json /var/lib/asmh/evidence/" + p.prj + ".sqlite"]})]
    for tool, params in attempts:
        r = _ask(p, b2, rid, bearer, tool, params)
        assert r.status == 200 and r.body["decision"] == "DENY", (tool, params, r.body)
    logged = [e.payload for e in _events(p, "policy.decided") if e.payload.get("action_type") == "tool.call"]
    assert len(logged) == len(attempts) and {d["decision"] for d in logged} == {"DENY"}
    assert all(d["run_id"] == rid for d in logged)
    assert [d["params_digest"] for d in logged] == [record_digest(params) for _, params in attempts]

    # the K4 API's state-changing human endpoints called with the run token: refused (403) with NO effect (the
    # owner's structural rule STR-05, CR-DRAFT-F-runtime-03: such refusals leave the state digest unchanged, so they
    # are not written to the event log; see the residual in that CR)
    app = p.cp.api(run_identity=ids, human_tokens=lambda t: None)
    hdr = {"Authorization": f"Bearer {bearer}", "Idempotency-Key": "k-cp01-0001"}
    (spec,) = [a for a in p.listing("approval") if a.data.get("kind") == "SPEC"]
    human_writes = [("POST", f"/v1/projects/{p.prj}/tasks/{impl}:cancel", {}),
                    ("POST", f"/v1/projects/{p.prj}:hold", {"reason": "agent"}),
                    ("POST", f"/v1/projects/{p.prj}/approvals/{spec.entity_id}:deny",
                     {"expected_binds_digest": spec.data["binds_digest"], "rationale": "agent"}),
                    ("POST", f"/v1/projects/{p.prj}/spec/submit", {})]
    n = len(list(p.store.iter_events()))
    with p.store.read() as u:
        digest = u.projections.digest()
    for method, path, body in human_writes:
        r = app.handle(method, path, headers=hdr, body=body)
        assert r.status == 403, (path, r.status, r.body)
    with p.store.read() as u:
        assert u.projections.digest() == digest and len(list(p.store.iter_events())) == n

    # (c) the proposal channel offers no evidence write: a proposal of a kind no agent may submit fails the K5
    # proposal schema (400) and commits nothing
    forged = {"task_id": impl, "proposal_id": "prp_01MA00000000000000000000EV", "kind": "evidence.record",
              "target": {"entity": "evidence"}, "body": {"result": {"outcome": "PASS"}}}
    r = _b2_call(p, b2, "proposals", rid, bearer, forged)
    assert r.status == 400 and p.proj("record:proposal_ack", forged["proposal_id"]) is None, r.body
    with p.store.read() as u:
        assert u.projections.digest() == digest

    # (d) a valid Proposal commits, at a new entity version
    mem = {"data_class": "SPEC", "entry_kind": "DECISION", "origin_run": rid, "text": "approvals keep an audit entry"}
    r = _b2_call(p, b2, "proposals", rid, bearer, {"task_id": impl, "proposal_id": "prp_01MA00000000000000000000MM",
                                                   "kind": "memory.propose", "target": {"entity": "memory"},
                                                   "body": mem})
    assert r.body["status"] == "ACCEPTED", r.body
    c = r.body["committed"]
    committed = p.proj(c["entity"], c["id"])
    assert committed is not None and committed.version == c["version"] >= 1
    with p.store.read() as u:
        versions = [e for e in u.events.since(head) if e.subject_id == c["id"]]
    assert versions and versions[-1].payload["projection"]["version"] == c["version"]   # committed in the log


# ------------------------------------------------------------------------------------------------ AT-FR-CP-02

CP02_CHILD = r'''
import os, signal, sys
sys.path.insert(0, {root!r})
import asmh.core.floors as floors
from tests.dev.config_fixture import DEV_POLICIES
floors.approved_policies = lambda: DEV_POLICIES          # the builder-test policy register (tests/dev/conftest.py)
from asmh.core import store as S
from tests.dev.test_integration_flow import Clock, Platform
from datetime import datetime, timezone
path, prj, target, at = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
real = S._SqlEvents.append
def append(self, draft):
    ev = real(self, draft)
    after = (draft.payload or {{}}).get("projection") or {{}}
    if after.get("entity_id") == target and after.get("state") == "LEASED":
        os.kill(os.getpid(), signal.SIGKILL)               # killed after the event append, before the projection
    return ev
S._SqlEvents.append = append
clock = Clock()
clock.at = datetime.fromisoformat(at)
p = Platform(S.SqliteStateStore(path), clock)
p.prj = prj
p.tick()
sys.exit(3)                                                 # never reached: the kill above ends the process
'''


def _plane(path, clock):
    from asmh.core.api import SqliteStateStore
    return Platform(SqliteStateStore(path), clock)


def test_at_fr_cp_02_a_kill_between_event_append_and_projection_update_restarts_to_the_post_event_state(tmp_path):
    """Proves AT-FR-CP-02 (first clause) on the composed plane over the durable SQLite store:
    (1) the control-plane process is SIGKILLed between the event append of a lease (T03, the scheduler's step) and
        its projection update; after the restart (ControlPlane.start: chain check, divergence check, rebuild) the
        chain verifies, no half-written step is visible (no event without its projection, the projections equal the
        replay of the log), and the restarted plane reaches the post-event state (the task LEASED once, one lease
        token);
    (2) a store whose projection update was lost after the event was durably appended (the projection row left at
        its pre-event version, as a non-atomic writer killed between the two would leave it) restarts to the
        post-event state: the recovery reports the stale projection, rebuilds it from the log, and the projection is
        the event's after-state."""
    import subprocess
    import sqlite3
    import sys
    from pathlib import Path
    from asmh.core.api import SqliteStateStore
    from asmh.core.transitions import projection_divergence, rebuild
    root = str(Path(__file__).resolve().parents[2])
    path = tmp_path / "s.db"
    clock = Clock()
    p = _plane(path, clock)
    _, impl = to_implementation(p)
    prj = p.prj
    assert p.state("task", impl) == "PENDING"
    p.store.close()

    script = tmp_path / "child.py"
    script.write_text(CP02_CHILD.format(root=root))
    child = subprocess.run([sys.executable, str(script), str(path), prj, impl, clock.at.isoformat()],
                           capture_output=True, text=True, timeout=300, cwd=root)
    assert child.returncode == -9, child.stderr[-3000:]

    q = _plane(path, clock)
    q.prj = prj
    out = q.cp.start()
    assert out.chain_ok and not out.read_only
    with q.store.read() as u:
        leased = [e for e in u.events.since(0) if e.subject_id == impl
                  and (e.payload.get("projection") or {}).get("state") == "LEASED"]
        live = u.projections.digest()
    assert leased == []                                     # the killed step left no event without its projection
    assert rebuild(q.store) == live                         # projections == replay of the log
    q.tick()                                                # the restarted plane completes the step
    t = q.proj("task", impl)
    assert t.state == "LEASED" and t.data["lease_token"] == 1
    with q.store.read() as u:
        assert len([e for e in u.events.since(0) if e.subject_id == impl and e.transition_id == "T03"]) == 1
    leased_version = t.version
    q.store.close()

    # (2) the projection update of the committed lease event is lost: the row goes back to its pre-event version
    raw = sqlite3.connect(path)
    (pre,) = [r for r in raw.execute("SELECT seq, payload FROM events WHERE subject_id=? ORDER BY seq", (impl,))
              ][-2:-1]
    import json
    before = json.loads(pre[1])["projection"]
    raw.execute("UPDATE projections SET state=?, version=?, data=?, last_seq=? WHERE entity_type='task' AND "
                "entity_id=?", (before["state"], before["version"], json.dumps(before["data"]), pre[0], impl))
    raw.commit()
    raw.close()
    s = SqliteStateStore(path)
    assert projection_divergence(s).behind == 1             # the log is ahead of the projection
    r = Platform(s, clock)
    r.prj = prj
    out = r.cp.start()
    assert out.chain_ok and not out.read_only and out.rebuilt and out.stale_projections == 1
    t = r.proj("task", impl)
    assert (t.state, t.version, t.data["lease_token"]) == ("LEASED", leased_version, 1)   # the post-event state
    s.close()


def test_at_fr_cp_02_tampering_with_any_stored_event_breaks_chain_verification(tmp_path):
    """Proves AT-FR-CP-02 (second clause) on the composed plane's durable store: for EVERY event the flow from an
    intake request to a leased build task stored, changing that one stored event (its payload, or its actor) makes the
    chain verification fail: the store opens read-only and the composed control plane refuses to start."""
    import shutil
    import sqlite3
    from asmh.core.api import SqliteStateStore, Unavailable
    path = tmp_path / "s.db"
    clock = Clock()
    p = _plane(path, clock)
    to_implementation(p)
    p.tick()
    n = p.store.verify_chain().events
    assert n > 50 and p.store.verify_chain().ok
    prj = p.prj
    p.store.close()
    for seq in range(1, n + 1):
        copy = tmp_path / f"t{seq}.db"
        shutil.copy(path, copy)
        raw = sqlite3.connect(copy)
        column = ("payload", "'{\"tampered\":true}'") if seq % 2 else ("actor", "'{\"id\":\"x\",\"kind\":\"human\"}'")
        raw.executescript(f"DROP TRIGGER events_no_update; UPDATE events SET {column[0]}={column[1]} WHERE seq={seq};")
        raw.close()
        s = SqliteStateStore(copy)
        assert not s.verify_chain().ok and s.read_only, seq
        q = Platform(s, clock)
        q.prj = prj
        with pytest.raises(Unavailable):
            q.cp.start()
        s.close()
        copy.unlink()


# ------------------------------------------------------------------------------------------- AT-FR-CP-09 / SM-09

def _a_engine(store, *, t0=1_800_000_000.0):
    """A's engine with its real lease manager, scheduler guards, project lifecycle and task/run effects; every other
    owner's predicate allows and their in-transaction effects are no-ops (not under test). Deterministic: the lease
    clock is fixed and run ids are derived from the task and its lease token."""
    from asmh.core.api import TransitionEngine
    from asmh.core.statemachines import k2
    from asmh.sched.api import ProjectLifecycle
    from asmh.sched.leases import LeaseManager
    from asmh.sched.scheduler import SchedulerGuards
    K2 = k2()
    predicates = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
    in_txn = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
    leases, life = LeaseManager(None, clock=lambda: t0), ProjectLifecycle()
    guards = {p: (lambda ctx: True) for p in predicates}
    guards.update(leases.guards())
    guards.update(SchedulerGuards().predicates())
    guards.update(life.predicates())
    effects = {e: (lambda ctx: None) for e in in_txn}
    effects.update(leases.effects())
    effects.update(life.effects())
    effects["planning_task.create"] = lambda ctx: None      # P01's DISCOVERY task (a fresh random id) is not needed

    def create_run(ctx):
        from asmh.core.api import new_id
        n = sum(1 for r in ctx.view.projections("execution_run") if r.data.get("task_id") == ctx.entity_id)
        r = new_id("run", ms=1, rand=(ctx.entity_id[-6:] + f"{n:04d}").encode()[:10])
        ctx.put_entity("execution_run", r, "REQUESTED", {"task_id": ctx.entity_id,
                                                         "project_id": ctx.command.project_id}, 0)
        ctx.patch(current_run_id=r)
    effects["run.create_or_resume"] = create_run
    eng = TransitionEngine(store, guards=guards, effects=effects)
    leases.engine = life.engine = eng
    return eng


def _det_store(kind, path=None):
    import itertools
    from datetime import datetime, timedelta, timezone
    from asmh.core.api import SqliteStateStore, new_id
    n, ticks = itertools.count(1), itertools.count()
    kw = dict(ids=lambda: new_id("evt", ms=1_800_000_000_000, rand=next(n).to_bytes(10, "big")),
              clock=lambda: datetime(2026, 12, 18, tzinfo=timezone.utc) + timedelta(milliseconds=next(ticks)))
    return InMemoryStateStore(**kw) if kind == "memory" else SqliteStateStore(path, **kw)


CMD_KINDS = ["create", "T01", "T02", "T03", "T04", "T18", "record"]
SVC = {"id": "asmh-control-plane", "kind": "service"}


def _run_sequence(eng, prj, tasks, seq):
    """Executes the drawn commands; returns the exact Command / call tuples issued (to replay them verbatim) and
    the outcome of each (the response, or the error class)."""
    from asmh.core.api import AsmhError
    from asmh.core.transitions import Command
    issued, outcomes = [], []
    for op, i, key in seq:
        tid = tasks[i]
        with eng.store.read() as u:
            cur = u.projections.get("task", tid)
            pj = u.projections.get("project", prj)
        if op == "create":
            call = ("create", tid, f"c{key}")
        elif op == "record":
            call = ("record", tid, f"r{key}")
        else:
            tok = cur.data.get("lease_token") if cur is not None and op == "T04" else None
            call = ("cmd", Command("task", tid, op, cur.version if cur is not None else 0, SVC, f"k{key}", prj,
                                   fencing_token=tok))
        issued.append(call)
        outcomes.append(_issue(eng, prj, call))
    return issued, outcomes


def _issue(eng, prj, call):
    from asmh.core.api import AsmhError
    try:
        if call[0] == "create":
            r = eng.create("task", call[1], project_id=prj, actor=SVC, idempotency_key=call[2],
                           data={"kind": "PLANNING", "role": "planner", "workspace": "ro", "depends_on": [],
                                 "authorization_basis": {"kind": "PROJECT_REQUEST"}})
        elif call[0] == "record":
            r = eng.put_record("note", call[1].replace("tsk_", "art_"), {"about": call[1], "key": call[2]},
                               project_id=prj, actor=SVC, idempotency_key=call[2])
        else:
            r = eng.transition(call[1])
        return ("ok", repr(getattr(r, "response", None) or r))
    except AsmhError as e:
        return ("error", type(e).__name__)


def _state_hash(store):
    from asmh.core.api import record_digest
    with store.read() as u:
        return u.projections.digest(), record_digest([(e.type, e.subject_id, thaw(e.payload.get("projection")))
                                                      for e in u.events.since(0) if e.type != "request.rejected"])


def _project(eng, prj):
    eng.create("project", prj, project_id=prj, actor=SVC, idempotency_key="c",
               data={"project_id": prj, "request_accepted": True, "owner": "o", "risk_class": "LOW"})
    from asmh.sched.api import fire_project
    fire_project(eng, prj, "P01", actor=SVC, key="p01")


COMMANDS = st.lists(st.tuples(st.sampled_from(CMD_KINDS), st.integers(0, 3), st.integers(0, 6)), min_size=1,
                    max_size=30)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(seq=COMMANDS)
def test_at_fr_cp_09_replaying_random_command_sequences_gives_equal_state_hashes(tmp_path_factory, seq):
    """Proves AT-FR-CP-09: a random sequence of control-plane commands (task creation, task transitions T01-T04 and
    T18 through A's real lease manager, scheduler guards and effects, record writes; every
    command with its idempotency key, keys drawn from a small pool so repeats occur inside a sequence) is
    (1) executed on a fresh store, then REPLAYED VERBATIM a second time on the same store: the state hash
    (projections digest and every committed after-state in the log) is equal after the replay, every replayed
    accepted command answers its original response, and a refused command (which committed nothing: LLD-0.3) is
    refused again, only its rejection being logged again;
    (2) executed twice from scratch, on the in-memory and on the SQLite implementation: all state hashes are equal;
    (3) the log replayed into projections (rebuild) gives the same projections digest."""
    from asmh.core.api import new_id
    from asmh.core.transitions import rebuild
    prj = new_id("prj", ms=1, rand=b"cp09-proje")
    tasks = [new_id("tsk", ms=1, rand=f"cp09task{i:02d}".encode()) for i in range(4)]
    hashes = []
    for kind in ("memory", "sqlite", "memory"):
        store = _det_store(kind, tmp_path_factory.mktemp("cp09") / "s.db")
        eng = _a_engine(store)
        _project(eng, prj)
        issued, first = _run_sequence(eng, prj, tasks, seq)
        h1 = _state_hash(store)
        again = [_issue(eng, prj, call) for call in issued]               # the same commands, the same keys
        for a, o in zip(again, first):            # an accepted command answers its original response; a refused
            assert a == o if o[0] == "ok" else a[0] == "error", (a, o)   # one (nothing committed) is refused again
        assert _state_hash(store) == h1
        assert rebuild(store) == h1[0]
        hashes.append(h1)
        store.close()
    assert hashes[0] == hashes[1] == hashes[2]


def _deliver(path, cmd_args, barrier, q):
    """One process delivering the command (a separate connection to the same SQLite store)."""
    try:
        import asmh.core.floors as floors
        from tests.dev.config_fixture import DEV_POLICIES
        floors.approved_policies = lambda: DEV_POLICIES
        from asmh.core.api import SqliteStateStore
        from asmh.core.transitions import Command
        store = SqliteStateStore(path, verify_on_open=False)
        eng = _a_engine(store)
        cmd = Command(*cmd_args[:7], fencing_token=None)
        barrier.wait(30)
        r = eng.transition(cmd)
        q.put(("ok", r.replayed if hasattr(r, "replayed") else None, repr(r.response)))
        store.close()
    except Exception as e:  # noqa: BLE001 - reported to the parent
        import traceback
        q.put(("error", type(e).__name__, traceback.format_exc()))


def test_at_fr_sm_09_the_same_command_delivered_twice_concurrently_commits_one_effect(tmp_path):
    """Proves AT-FR-SM-09 (engine commands): the same lease command (T03, same idempotency key) delivered by two
    processes at the same moment on the durable SQLite store commits ONE effect: one T03 event, one run created, one
    lease token; both deliveries are answered, the duplicate with the original response."""
    import multiprocessing as mp
    from asmh.core.api import SqliteStateStore, new_id
    from asmh.core.transitions import Command
    path = tmp_path / "s.db"
    store = SqliteStateStore(path)
    eng = _a_engine(store)
    prj, t = new_id("prj"), new_id("tsk")
    _project(eng, prj)
    _issue(eng, prj, ("create", t, "c"))
    with store.read() as u:
        v = u.projections.get("task", t).version
    eng.transition(Command("task", t, "T01", v, SVC, "ready", prj))
    with store.read() as u:
        v = u.projections.get("task", t).version
    store.close()
    ctx = mp.get_context("spawn")
    barrier, q = ctx.Barrier(2), ctx.Queue()
    args = ("task", t, "T03", v, SVC, "lease-once", prj)
    procs = [ctx.Process(target=_deliver, args=(path, args, barrier, q)) for _ in range(2)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
    answers = [q.get(timeout=10) for _ in procs]
    assert [a[0] for a in answers] == ["ok", "ok"], answers
    assert answers[0][2] == answers[1][2]                       # the duplicate got the original response
    s = SqliteStateStore(path)
    with s.read() as u:
        leases = [e for e in u.events.since(0) if e.subject_id == t and e.transition_id == "T03"]
        runs = [r for r in u.projections.list("execution_run") if r.data.get("task_id") == t]
        task = u.projections.get("task", t)
    assert len(leases) == 1 and len(runs) == 1 and task.state == "LEASED" and task.data["lease_token"] == 1
    assert s.verify_chain().ok
    s.close()


def test_at_fr_sm_09_a_run_result_delivered_twice_concurrently_commits_one_effect(base_registry):
    """Proves AT-FR-SM-09 (K1 deliveries on the composed plane): the same run result (same idempotency key) posted
    twice at once on the run's result endpoint, and the same proposal posted twice at once on its proposals endpoint,
    each commit ONE effect: one R12 for the run, one committed proposal (one ack record, one memory entry); both
    deliveries of each are answered alike."""
    import threading
    from asmh.core.api import new_id
    p, impl, rid, tok, bearer, ids, b2 = _builder_run(base_registry)
    t = p.proj("task", impl)
    mem = {"data_class": "SPEC", "entry_kind": "DECISION", "origin_run": rid, "text": "one entry only"}
    prop = {"run_id": rid, "lease_id": t.data["lease_id"], "fencing_token": tok, "idempotency_key": "k-dup-proposal",
            "task_id": impl, "proposal_id": new_id("prp"), "kind": "memory.propose", "target": {"entity": "memory"},
            "body": mem}
    pid = prop["proposal_id"]
    res = {"run_id": rid, "task_id": impl, "lease_id": t.data["lease_id"], "fencing_token": tok,
           "idempotency_key": "k-dup-result", "status": "COMPLETED", "proposal_ids": [pid], "artifacts": [],
           "changed_files": [], "claims": [], "commit": "a" * 40, "final_message": "done", "local_tests": [],
           "usage": {"cost_usd": 0, "tokens_in": 0, "tokens_out": 0, "wall_seconds": 0}}
    for endpoint, body in (("proposals", prop), ("result", res)):
        before = len(list(p.store.iter_events()))
        go, replies = threading.Barrier(2), []

        def send(endpoint=endpoint, body=body, go=go, replies=replies):
            go.wait(10)
            replies.append(b2.handle(endpoint, rid, token=bearer, idempotency_key=body["idempotency_key"],
                                     body=dict(body)))
        threads = [threading.Thread(target=send) for _ in range(2)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(60)
        assert len(replies) == 2 and replies[0].status == replies[1].status, replies
        assert replies[0].body == replies[1].body, replies
        new = [e for e in p.store.iter_events()][before:]
        if endpoint == "proposals":
            assert replies[0].body.get("status") == "ACCEPTED", replies[0].body
            acks = [e for e in new if e.subject_id == pid]
            assert len({(e.payload["projection"]["version"]) for e in acks}) == len(acks) == 1
            committed = replies[0].body["committed"]["id"]
            assert len([e for e in new if e.subject_id == committed]) == 1
        else:
            assert replies[0].body.get("status") == "ACCEPTED", replies[0].body
            assert len([e for e in new if e.subject_id == rid and e.transition_id == "R12"]) == 1
            assert p.state("execution_run", rid) == "COMPLETED"


# ------------------------------------------------------------------------------------------------ AT-FR-CP-10

# The control-plane suites whose every test runs on BOTH implementations of the state store interface (their store
# fixture is parametrized ["memory", "sqlite"]): the S1.1.3 contract suite and the composed control-plane suites.
BOTH_STORE_SUITES = ("test_state_store.py", "test_integration_flow.py", "test_proposals.py", "test_project_lifecycle.py",
                     "test_planner_admission.py", "test_leases.py", "test_side_effects.py", "test_approvals.py",
                     "test_requirements.py", "test_runflow.py", "test_cancellation.py", "test_combined_machines.py",
                     "test_capability_register.py", "test_maintenance_jobs.py", "test_api_cli.py")


def _structure(p):
    """The implementation-independent shape of a composed plane's state: per machine the multiset of (state,
    version, data keys) and the ordered (type, transition) of the log (ids and timestamps are fresh per run)."""
    from collections import Counter
    with p.store.read() as u:
        shape = Counter((x.entity_type, x.state, x.version, tuple(sorted(x.data))) for x in u.projections.list())
        log = [(e.type, e.transition_id, e.envelope["subject"]["type"]) for e in u.events.since(0)]
    return shape, log


def test_at_fr_cp_10_the_composed_control_plane_behaves_identically_on_both_state_store_implementations(tmp_path):
    """Proves AT-FR-CP-10 for the composed control plane: the SAME callers (ControlPlane and every owner's component,
    unchanged) drive the same flow (intake request -> approved requirement -> design -> planning -> build task
    leased and running -> lease expiry, reap and re-lease) on the in-memory reference implementation and on the
    SQLite implementation of the StateStore interface, and end in the same state: the same entities in the same
    states and versions with the same fields, the same event log shape, a verified chain, and projections equal to
    the replay of the log on both. The named suites run every test on both implementations (their store fixture is
    parametrized over both); this test checks that they still are."""
    import re
    from pathlib import Path
    from asmh.core.api import SqliteStateStore
    from asmh.core.transitions import rebuild
    shapes = []
    for store in (InMemoryStateStore(), SqliteStateStore(tmp_path / "s.db")):
        p = Platform(store, Clock())
        _, impl = to_implementation(p)
        p.tick()
        tok = run_task(p, impl)
        p.clock.advance(seconds=p.cp.lease_ttl + 1)
        assert p.leases.reap() == [impl] and p.state("task", impl) == "READY"
        p.tick()
        t = p.proj("task", impl)
        assert t.state == "LEASED" and t.data["lease_token"] == tok + 1
        assert store.verify_chain().ok
        with store.read() as u:
            live = u.projections.digest()
        assert rebuild(store) == live
        shapes.append(_structure(p))
        store.close()
    assert shapes[0][0] == shapes[1][0]
    assert shapes[0][1] == shapes[1][1]
    here = Path(__file__).parent
    for name in BOTH_STORE_SUITES:
        text = (here / name).read_text()
        assert re.search(r'params=\["memory", "sqlite"\]', text), name
        assert "InMemoryStateStore" in text and "SqliteStateStore" in text, name


# ------------------------------------------------------------------------------------------------ AT-FR-TG-03

def _put(eng, machine, eid, state, prj, **data):
    """Fixture write of an entity's state and data (as tests/dev/test_scheduler.py World.set): the setup only."""
    from asmh.core.transitions import Command
    with eng.store.read() as u:
        cur = u.projections.get(machine, eid)
    if cur is None:
        eng.create(machine, eid, project_id=prj, actor=SVC, idempotency_key="c", data=data)
        with eng.store.read() as u:
            cur = u.projections.get(machine, eid)
    with eng.store.transaction() as u:
        eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", prj), machine, eid, state,
                          {**thaw(cur.data), **data}, cur.version, causation_id=None, note="fixture")


def _act(path, action, args, barrier, q):
    """A separate process acting on the same SQLite store: 'T03' fires the lease command on its task, 'tick' runs
    one scheduler tick."""
    try:
        import asmh.core.floors as floors
        from tests.dev.config_fixture import DEV_POLICIES
        floors.approved_policies = lambda: DEV_POLICIES
        from asmh.core.api import AsmhError, SqliteStateStore
        from asmh.core.transitions import Command
        from asmh.sched.scheduler import Scheduler
        store = SqliteStateStore(path, verify_on_open=False)
        eng = _a_engine(store)
        barrier.wait(30)
        try:
            if action == "T03":
                tid, version, prj = args
                eng.transition(Command("task", tid, "T03", version, SVC, f"lease-{tid}", prj))
                q.put(("leased", tid))
            else:
                q.put(("tick", sorted(Scheduler(eng, args[0]).tick().get("T03") or [])))
        except AsmhError as e:
            q.put(("refused", type(e).__name__))
        store.close()
    except Exception:  # noqa: BLE001 - reported to the parent
        import traceback
        q.put(("error", traceback.format_exc()))


@pytest.mark.parametrize("how", ["T03", "tick"])
def test_at_fr_tg_03_concurrent_lease_requests_for_two_builders_on_one_tree_give_one_lease(tmp_path, how):
    """Proves AT-FR-TG-03: two builder tasks (role builder, rw workspace) on the SAME working tree of a project, both
    READY and leasable, are leased by two control-plane processes at the same moment on the durable SQLite store
    (`T03`: each process fires the lease of its own task; `tick`: each runs a scheduler tick): exactly ONE lease is
    granted; the other request is refused (write_lease_free) and its task stays READY. A builder on another tree
    is not held back."""
    import multiprocessing as mp
    from asmh.core.api import SqliteStateStore, new_id
    path = tmp_path / "s.db"
    store = SqliteStateStore(path)
    eng = _a_engine(store)
    prj, req = new_id("prj"), new_id("req")
    _project(eng, prj)
    _put(eng, "project", prj, "IMPLEMENTATION", prj)
    _put(eng, "requirement", req, "APPROVED", prj, version=1, criteria=[f"{req}.AC1"], stale=False)
    spec = dict(kind="IMPLEMENTATION", role="builder", workspace="rw", depends_on=[],
                requirement_refs=[{"id": req, "version": 1}], acceptance_criteria_refs=[f"{req}.AC1"],
                authorization_basis={"kind": "APPROVED_REQUIREMENTS"}, project_id=prj)
    a, b = new_id("tsk"), new_id("tsk")
    for t in (a, b):
        _put(eng, "task", t, "READY", prj, **spec)
    other = new_id("tsk")
    _put(eng, "task", other, "READY", prj, **spec, tree="feature-x")
    with store.read() as u:
        va, vb = u.projections.get("task", a).version, u.projections.get("task", b).version
    store.close()
    ctx = mp.get_context("spawn")
    barrier, q = ctx.Barrier(2), ctx.Queue()
    jobs = ([("T03", (a, va, prj)), ("T03", (b, vb, prj))] if how == "T03" else [("tick", (prj,)), ("tick", (prj,))])
    procs = [ctx.Process(target=_act, args=(path, action, args, barrier, q)) for action, args in jobs]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
    answers = [q.get(timeout=10) for _ in procs]
    assert not [x for x in answers if x[0] == "error"], answers
    s = SqliteStateStore(path)
    with s.read() as u:
        states = {t: u.projections.get("task", t).state for t in (a, b)}
        leases = [e for e in u.events.since(0) if e.subject_id in (a, b) and e.transition_id == "T03"]
    assert sorted(states.values()) == ["LEASED", "READY"] and len(leases) == 1, (states, answers)
    if how == "T03":
        assert sorted(x[0] for x in answers) == ["leased", "refused"], answers
    with s.read() as u:
        assert u.projections.get("task", other).state == ("LEASED" if how == "tick" else "READY")
    assert s.verify_chain().ok
    s.close()


# ------------------------------------------------------------------------------------------- AT-FR-TG-02 / TG-05

FOREIGN_LEASE_GUARDS = ("capability_available", "runtime_negotiable", "budget_reserved")
FAILED = ("FAILED_RETRYABLE", "FAILED_TERMINAL")


def _guarded_world():
    """tests/dev/test_scheduler.py World (A's real scheduler, lease manager and SchedulerGuards on the engine) whose
    three lease guards owned by other components (capability register, runtime negotiation, budget reservation) are
    driven per task by the test, so the property sees EVERY T01/T03 guard vary, not only A's."""
    from tests.dev.test_scheduler import World
    w = World()
    w.flags = {}
    for name in FOREIGN_LEASE_GUARDS:
        w.eng.guards[name] = (lambda n: lambda ctx: (w.flags.get(ctx.entity.entity_id, {}).get(n, True),
                                                      f"{n} refused by the test"))(name)
    return w


from tests.dev.test_scheduler import KINDS, PROJECT_STATES, oracle_may_lease, snapshot  # noqa: E402

STEP = st.one_of(
    st.tuples(st.just("tick")), st.tuples(st.just("tick")),
    st.tuples(st.just("approve"), st.integers(0, 2), st.sampled_from(["APPROVED", "PROPOSED"]), st.booleans()),
    st.tuples(st.just("version"), st.integers(0, 2), st.integers(1, 2)),
    st.tuples(st.just("project"), st.sampled_from(PROJECT_STATES), st.booleans(), st.booleans()),
    st.tuples(st.just("dep_state"), st.integers(0, 7), st.sampled_from(["SUCCEEDED", *FAILED, "RUNNING", "CANCELLED"])),
    st.tuples(st.just("intent"), st.integers(0, 7), st.sampled_from(["INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH",
                                                                     "CONFIRMED", "ABORTED"])),
    st.tuples(st.just("flag"), st.integers(0, 7), st.sampled_from(FOREIGN_LEASE_GUARDS), st.booleans()),
)
SPEC = st.tuples(st.sampled_from(KINDS), st.lists(st.integers(0, 7), max_size=2), st.integers(0, 2), st.booleans(),
                 st.sampled_from(["main", "b"]), st.booleans())


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.sampled_from(["IMPLEMENTATION", "DESIGN", "DISCOVERY", "REQUIREMENTS"]),
       st.lists(st.tuples(st.sampled_from(["APPROVED", "PROPOSED"]), st.integers(1, 2), st.booleans()),
                min_size=3, max_size=3),
       st.lists(SPEC, min_size=1, max_size=8), st.lists(STEP, min_size=1, max_size=30))
def test_at_fr_tg_02_and_tg_05_the_scheduler_never_leases_a_task_violating_any_guard(start, req_init, specs, steps):
    """Proves AT-FR-TG-02 (property, every lease guard varied) and AT-FR-TG-05 (dependants of a FAILED_RETRYABLE or
    FAILED_TERMINAL task are never leased): random projects, requirements, task graphs and steps (approvals, versions,
    project state, hold and request flag, dependency outcomes including both FAILED states, side-effect intents in
    every state, and the three lease guards of other components switched per task). After every scheduler tick each
    task it leased satisfied, BEFORE the tick, the independent oracle of tests/dev/test_scheduler.py (project kind
    table and hold, every dependency SUCCEEDED, no unreconciled intent of a dependency, the AUTH rules against
    approved current requirement versions and criteria) AND its capability, runtime-negotiation and budget guards;
    no leased task has a dependency in FAILED_RETRYABLE or FAILED_TERMINAL; and at most one builder writer holds each
    working tree."""
    from tests.dev.test_scheduler import AC, PLANNER_P, REF, VC
    w = _guarded_world()
    w.set("project", w.prj, start)
    reqs = [w.requirement(state=a, version=v, stale=stale, criteria=[1, 2]) for a, v, stale in req_init]
    tasks = []
    for kind, deps, rq, good, tree, controller in specs:
        deps = [tasks[d] for d in deps if d < len(tasks)]
        ref = REF(reqs[rq], 2 if rq == 2 else 1)
        crit = AC(reqs[rq], 1) if good else AC(reqs[rq], 7)
        tasks.append(w.task(kind, deps=deps, refs=[ref], criteria=[crit], tree=tree,
                            created_by=VC if controller else PLANNER_P,
                            basis={"kind": "INCIDENT", "ref": "i"} if kind == "OPERATIONS" and controller else None))
    intents = {}
    leased_total = 0
    for s in steps:
        if s[0] == "tick":
            before = snapshot(w)
            moved = w.sched.tick()
            for t in moved["T03"]:
                leased_total += 1
                assert oracle_may_lease(before, t), (t, before["task"][t])
                assert all(w.flags.get(t, {}).get(n, True) for n in FOREIGN_LEASE_GUARDS), (t, w.flags.get(t))
                deps = before["task"][t]["data"]["depends_on"]
                assert not [d for d in deps if before["task"][d]["state"] in FAILED], (t, deps)   # AT-FR-TG-05
            after = snapshot(w)
            writers = [(d["data"]["project_id"], d["data"].get("tree", "main")) for d in after["task"].values()
                       if d["state"] in ("LEASED", "RUNNING") and d["data"]["role"] == "builder"
                       and d["data"]["workspace"] == "rw"]
            assert len(writers) == len(set(writers)), writers
        elif s[0] == "approve":
            w.set("requirement", reqs[s[1]], s[2], stale=s[3])
        elif s[0] == "version":
            w.set("requirement", reqs[s[1]], version=s[2])
        elif s[0] == "project":
            try:
                w.set("project", w.prj, s[1], on_hold=s[2], request_accepted=s[3])
            except PolicyDenied:
                pass                                                  # R31: RELEASE / OPERATIONS refused
        elif s[0] == "dep_state" and s[1] < len(tasks):
            try:
                w.set("task", tasks[s[1]], s[2])
            except PolicyDenied:
                pass                                                  # R31: an OPERATIONS task cannot run
        elif s[0] == "intent" and s[1] < len(tasks):
            key = tasks[s[1]]
            if key not in intents:
                from asmh.core.api import new_id
                intents[key] = new_id("int")
                w.eng.create("side_effect_intent", intents[key], project_id=w.prj, actor=SVC, idempotency_key="c",
                             data={"task_id": key})
            w.set("side_effect_intent", intents[key], s[2])
        elif s[0] == "flag" and s[1] < len(tasks):
            w.flags.setdefault(tasks[s[1]], {})[s[2]] = s[3]
    event(f"leases granted: {'some' if leased_total else 'none'}")


def test_at_fr_tg_05_dependants_of_a_failed_task_are_never_leased():
    """Proves AT-FR-TG-05 deterministically: with every other guard satisfied, the dependant of a task in
    FAILED_RETRYABLE, then in FAILED_TERMINAL, is never leased however often the scheduler runs (it is BLOCKED); a
    retry of the dependency (READY, then LEASED) does not release it either; only the dependency's SUCCEEDED does."""
    from tests.dev.test_scheduler import World
    w = World()
    w.set("project", w.prj, "DISCOVERY")
    a = w.task("PLANNING")
    b = w.task("PLANNING", deps=[a])
    w.sched.tick()
    assert w.state("task", a) == "LEASED" and w.state("task", b) == "BLOCKED"
    for failed in FAILED:
        w.set("task", a, failed)
        for _ in range(3):
            w.sched.tick()
            assert w.state("task", b) == "BLOCKED", failed
    w.set("task", a, "READY")
    w.sched.tick()
    assert w.state("task", a) == "LEASED" and w.state("task", b) == "BLOCKED"
    w.set("task", a, "SUCCEEDED")
    w.sched.tick()
    assert w.state("task", b) == "LEASED"
