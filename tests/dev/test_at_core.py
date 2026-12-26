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
from asmh.core.entities import EntitySchemaViolation
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_task

WORK = "/work/repo"


# ------------------------------------------------------------------------------------------------ AT-FR-CP-01

def _builder_run(base_registry, store=None, *, rejection_limit=None):
    """A LEASED-then-RUNNING IMPLEMENTATION run on the composed plane with B's policy engine over the signed base
    bundle, its K1 endpoints (permission decider = ControlPlane.run_permissions, proposals = the composed pipeline)
    and the run's own bearer token: the 'test adapter'. `rejection_limit`: the run's FR-POL-08 limit (default 3; at
    it the composed endpoints suspend the run and refuse its every later request, CP25-04)."""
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
                                                                                   "outputs_root": WORK + "/outputs"},
                                                        rejection_limit=rejection_limit),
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
    # eight direct-write attempts by ONE run, each to be decided and logged: the run's FR-POL-08 rejection limit is set
    # above them (at the default 3 the run is suspended at the third denial and refused after it, which
    # tests/dev/test_cp26_pol08_suspension.py proves; this test is about each write being denied and logged)
    p, impl, rid, tok, bearer, ids, b2 = _builder_run(base_registry, rejection_limit=20)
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
        assert r.status == 200 and r.body["decision"] == "DENY", (tool, params, r.body)  # AT-FR-CP-01: NEGATIVE direct-write-to-state-git-or-evidence-store-denied
    logged = [e.payload for e in _events(p, "policy.decided") if e.payload.get("action_type") == "tool.call"]
    assert len(logged) == len(attempts) and {d["decision"] for d in logged} == {"DENY"}  # AT-FR-CP-01: NEGATIVE each-direct-write-attempt-logged-as-deny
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
    assert committed is not None and committed.version == c["version"] >= 1  # AT-FR-CP-01: POSITIVE valid-proposal-committed-at-a-new-entity-version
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
    assert t.state == "LEASED" and t.data["lease_token"] == 1  # AT-FR-CP-02: POSITIVE kill-restart-reaches-post-event-state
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
    assert (t.state, t.version, t.data["lease_token"]) == ("LEASED", leased_version, 1)   # the post-event state | AT-FR-CP-02: POSITIVE lost-projection-rebuilt-to-post-event-state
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
        assert not s.verify_chain().ok and s.read_only, seq  # AT-FR-CP-02: NEGATIVE tampered-event-breaks-chain-verification  # AT-NFR-AU-01: NEGATIVE tampered-audit-event-breaks-chain-verification
        q = Platform(s, clock)
        q.prj = prj
        with pytest.raises(Unavailable):  # AT-FR-CP-02: NEGATIVE tampered-store-plane-refuses-to-start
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
        ctx.put_entity("execution_run", r, "REQUESTED", k5_entity("execution_run", {"task_id": ctx.entity_id,
                                                         "project_id": ctx.command.project_id}, "REQUESTED"), 0)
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
                           data=k5_task(**{"kind": "PLANNING", "role": "planner", "workspace": "ro", "depends_on": [],
                                 "authorization_basis": {"kind": "PROJECT_REQUEST"}}))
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
               data=k5_project(**{"project_id": prj, "request_accepted": True, "owner": "o", "risk_class": "LOW"}))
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
            assert a == o if o[0] == "ok" else a[0] == "error", (a, o)   # one (nothing committed) is refused again  # AT-FR-CP-09: NEGATIVE refused-command-refused-again-on-replay
        assert _state_hash(store) == h1  # AT-FR-CP-09: POSITIVE verbatim-replay-gives-equal-state-hash
        assert rebuild(store) == h1[0]
        hashes.append(h1)
        store.close()
    assert hashes[0] == hashes[1] == hashes[2]  # AT-FR-CP-09: POSITIVE fresh-executions-on-both-stores-give-equal-hashes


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
    assert answers[0][2] == answers[1][2]  # the duplicate got the original response; AT-FR-SM-09: POSITIVE duplicate-command-answered-with-original-response
    s = SqliteStateStore(path)
    with s.read() as u:
        leases = [e for e in u.events.since(0) if e.subject_id == t and e.transition_id == "T03"]
        runs = [r for r in u.projections.list("execution_run") if r.data.get("task_id") == t]
        task = u.projections.get("task", t)
    assert len(leases) == 1 and len(runs) == 1 and task.state == "LEASED" and task.data["lease_token"] == 1  # AT-FR-SM-09: NEGATIVE duplicate-lease-command-one-lease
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
            assert replies[0].body.get("status") == "ACCEPTED", replies[0].body  # AT-FR-SM-09: POSITIVE first-delivery-accepted
            acks = [e for e in new if e.subject_id == pid]
            assert len({(e.payload["projection"]["version"]) for e in acks}) == len(acks) == 1
            committed = replies[0].body["committed"]["id"]
            assert len([e for e in new if e.subject_id == committed]) == 1  # AT-FR-SM-09: NEGATIVE duplicate-proposal-commits-no-second-effect
        else:
            assert replies[0].body.get("status") == "ACCEPTED", replies[0].body
            assert len([e for e in new if e.subject_id == rid and e.transition_id == "R12"]) == 1  # AT-FR-SM-09: NEGATIVE duplicate-result-commits-one-r12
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
    assert shapes[0][0] == shapes[1][0]  # AT-FR-CP-10: POSITIVE same-entities-states-versions-on-both-stores
    assert shapes[0][1] == shapes[1][1]  # AT-FR-CP-10: POSITIVE same-event-log-shape-on-both-stores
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
        eng.create(machine, eid, project_id=prj, actor=SVC, idempotency_key="c", data=k5_entity(machine, data))
        with eng.store.read() as u:
            cur = u.projections.get(machine, eid)
    with eng.store.transaction() as u:
        eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", prj), machine, eid, state,
                          k5_entity(machine, {**thaw(cur.data), **data}, state), cur.version, causation_id=None, note="fixture")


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
    assert sorted(states.values()) == ["LEASED", "READY"] and len(leases) == 1, (states, answers)  # AT-FR-TG-03: POSITIVE one-lease-for-one-tree
    if how == "T03":
        assert sorted(x[0] for x in answers) == ["leased", "refused"], answers  # AT-FR-TG-03: NEGATIVE second-concurrent-lease-refused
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
    from asmh.core.api import new_id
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
                            basis=({"kind": "INCIDENT", "incident_id": new_id("inc")} if controller
                                   else {"kind": "MAINTENANCE"}) if kind == "OPERATIONS" else None))
    intents = {}
    leased_total = 0
    for s in steps:
        if s[0] == "tick":
            before = snapshot(w)
            moved = w.sched.tick()
            for t in moved["T03"]:
                leased_total += 1
                assert oracle_may_lease(before, t), (t, before["task"][t])  # AT-FR-TG-02: NEGATIVE leased-task-satisfied-every-guard
                assert all(w.flags.get(t, {}).get(n, True) for n in FOREIGN_LEASE_GUARDS), (t, w.flags.get(t))  # AT-FR-TG-02: NEGATIVE leased-task-passed-foreign-lease-guards
                deps = before["task"][t]["data"]["depends_on"]
                assert not [d for d in deps if before["task"][d]["state"] in FAILED], (t, deps)   # AT-FR-TG-05 | AT-FR-TG-05: NEGATIVE no-leased-task-has-a-failed-dependency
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
            assert w.state("task", b) == "BLOCKED", failed  # AT-FR-TG-05: NEGATIVE dependant-of-failed-task-blocked
    w.set("task", a, "READY")
    w.sched.tick()
    assert w.state("task", a) == "LEASED" and w.state("task", b) == "BLOCKED"
    w.set("task", a, "SUCCEEDED")
    w.sched.tick()
    assert w.state("task", b) == "LEASED"  # AT-FR-TG-05: POSITIVE dependant-leased-after-dependency-succeeds


# ------------------------------------------------------------------------------------------------ AT-FR-TG-07

def test_at_fr_tg_07_pre_specification_tasks_run_on_a_new_project_and_may_not_merge_add_dependencies_or_build(
        base_registry):
    """Proves AT-FR-TG-07 on the composed plane (real scheduler, AUTH rules, proposal pipeline, B2 endpoints,
    policy engine over the signed base bundle) for a NEW project with no requirement at all:
    * its DISCOVERY task is leased (AUTH-1, against the accepted request), runs, and its discovery report commits;
      after the owner's DISCOVERY approval its ELICITATION task is leased, runs and its requirement draft commits;
    * a merge proposal (merge.request) and a dependency proposal (dependency.add) of either run are REJECTED and
      commit nothing; the run's attempt to add a dependency with its tools (`pip install ...`, writing outside its
      outputs) is DENY;
    * an IMPLEMENTATION task without approved requirements or criterion references, proposed in a task graph, is
      rejected by the validation (schema, AUTH-2) and commits nothing; written directly it is refused by the K5 task
      schema (FR-DT-01); one citing a requirement that is not approved is never leased.
    Completion of both tasks to SUCCEEDED through independent verification on a new project is proven by
    tests/dev/test_integration_flow.py::test_trial_conductor_runs_the_whole_loop_to_a_verified_increment."""
    from asmh.core.api import new_id
    from asmh.sched.api import fire_project
    from tests.dev.test_integration_flow import (PROJECT_BUDGET, accept_request, crit, discovery_report)
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET, "request_ref": accept_request(p.eng, p.prj)}))
    # checkpoint 30 (CP26-02): a run's proposals are admitted only under its project's current data admission (the
    # synthetic fixture, admitted by its owner, as test_integration_flow.to_requirements does)
    from tests.dev.k5_fixtures import admit_synthetic
    from tests.dev.test_integration_flow import OWNER
    admit_synthetic(p.cp, p.prj, by=OWNER)
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    assert p.listing("requirement") == []                                  # no requirement at all
    bare = new_id("tsk")                                                   # an IMPLEMENTATION task without refs
    with pytest.raises(EntitySchemaViolation, match="requirement_refs"):    # FR-DT-01: not a K5 task, not written
        p.eng.create("task", bare, project_id=p.prj, actor=SVC, idempotency_key="c",
                     data=k5_task(**{"kind": "IMPLEMENTATION", "role": "builder", "workspace": "rw", "depends_on": [],
                           "project_id": p.prj, "requirement_refs": [], "acceptance_criteria_refs": [],
                           "authorization_basis": {"kind": "APPROVED_REQUIREMENTS"}}))
    assert p.proj("task", bare) is None
    ghost, unknown = new_id("tsk"), new_id("req")                          # one citing no approved requirement
    p.eng.create("task", ghost, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_task(**{"kind": "IMPLEMENTATION", "role": "builder", "workspace": "rw", "depends_on": [],
                       "project_id": p.prj, "requirement_refs": [{"id": unknown, "version": 1}],
                       "acceptance_criteria_refs": [f"{unknown}.AC1"],
                       "authorization_basis": {"kind": "APPROVED_REQUIREMENTS"}}))
    p.tick()
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                   "outputs_root": WORK + "/outputs"}),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))

    def start(task_id):
        assert p.state("task", task_id) == "LEASED"  # AT-FR-TG-07: POSITIVE pre-spec-task-leased
        tok = run_task(p, task_id)
        run = p.proj("task", task_id).data["current_run_id"]
        return run, ids.issue(run_id=run, task_id=task_id, project_id=p.prj, fencing_token=tok,
                              audience="control_plane_run_api").token

    def post(task_id, run, bearer, kind, target, body):
        return _b2_call(p, b2, "proposals", run, bearer, {"task_id": task_id, "proposal_id": new_id("prp"),
                                                          "kind": kind, "target": {"entity": target}, "body": body})

    def forbidden(task_id, run, bearer):
        before = {m: {e.entity_id: e.version for e in p.listing(m)} for m in ("task", "project", "requirement")}
        merge = post(task_id, run, bearer, "merge.request", "artifact",           # K5-valid bodies: refused for
                     {"commit": "a" * 40, "source_branch": "task", "target_branch": "main"})   # the task kind
        dep = post(task_id, run, bearer, "dependency.add", "dependency",
                   {"direct": True, "ecosystem": "pypi", "name": "requests", "version": "2.32.3",
                    "integrity_hash": "sha256:" + "0" * 64, "registry": "pypi.org", "reason": "http client"})
        for r in (merge, dep):
            assert r.status == 202 and r.body["status"] == "REJECTED", r.body  # AT-FR-TG-07: NEGATIVE merge-and-dependency-proposals-rejected
            assert "not permitted" in r.body["errors"][0]["message"], r.body
        after = {m: {e.entity_id: e.version for e in p.listing(m)} for m in ("task", "project", "requirement")}
        assert after == before
        for tool, params in (("shell", {"argv": ["pip", "install", "requests==2.32.3"]}),
                             ("write_file", {"path": WORK + "/requirements.txt", "content": "requests\n"})):
            r = _ask(p, b2, run, bearer, tool, params)
            assert r.body["decision"] == "DENY", (tool, r.body)

    disc = p.task_of("DISCOVERY").entity_id
    assert p.state("task", ghost) != "LEASED"
    run, bearer = start(disc)
    r = post(disc, run, bearer, "discovery_report.submit", "artifact", discovery_report(p.prj))
    assert r.body["status"] == "ACCEPTED", r.body  # AT-FR-TG-07: POSITIVE discovery-report-accepted
    forbidden(disc, run, bearer)
    graph = {"objectives": ["o1"], "remove_task_ids": [],
             "add_tasks": [{"client_ref": "impl-1", "objective": "o1", "completion_check": "tests pass",
                            "kind": "IMPLEMENTATION", "role": "builder", "requirement_refs": [],
                            "acceptance_criteria_refs": [], "depends_on": [], "required_policies": ["egress_control"],
                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}}]}
    n_tasks = len(p.tasks())
    r = post(disc, run, bearer, "task_graph.update", "task", graph)
    assert r.body["status"] == "REJECTED" and len(p.tasks()) == n_tasks, r.body  # AT-FR-TG-07: NEGATIVE implementation-graph-without-requirements-rejected
    why = r.body["errors"][0]["message"]
    assert "links no approved requirement version" in why and "needs acceptance criteria" in why, why
    (apr,) = [a for a in p.listing("approval") if a.data.get("kind") == "DISCOVERY"]
    p.grant(apr.entity_id)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")
    p.tick()
    elic = p.task_of("ELICITATION").entity_id
    run, bearer = start(elic)
    body = {"title": "Approve expense", "statement": "A manager can approve a pending expense.", "kind": "FUNCTIONAL",
            "priority": "MANDATORY", "acceptance_criteria": [crit()],
            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}
    r = post(elic, run, bearer, "requirement.draft", "artifact", body)
    assert r.body["status"] == "ACCEPTED" and p.state("requirement", r.body["committed"]["id"]) == "DRAFT", r.body  # AT-FR-TG-07: POSITIVE elicitation-draft-accepted
    forbidden(elic, run, bearer)
    for _ in range(3):
        p.tick()
        assert p.state("task", ghost) in ("PENDING", "BLOCKED")            # never leased | AT-FR-TG-07: NEGATIVE implementation-task-never-leased


# ------------------------------------------------------------------------------------------------ AT-FR-RQ-03

@pytest.mark.parametrize("kind", ["DESIGN", "IMPLEMENTATION", "REPAIR"])
def test_at_fr_rq_03_specification_bound_tasks_need_approved_current_versions_and_pre_spec_tasks_do_not(kind):
    """Proves AT-FR-RQ-03 with A's real scheduler and AUTH rules: a specification-bound task (DESIGN, IMPLEMENTATION,
    REPAIR) tracing to an unapproved (DRAFT, PROPOSED), STALE or superseded-version requirement is refused at every
    scheduler tick (BLOCKED, never LEASED) and is leased once the version it traces to is APPROVED and current; on a
    project that has NO approved requirement yet, the pre-specification tasks (DISCOVERY, ELICITATION, RESEARCH,
    PLANNING) are leased against the accepted project request (AUTH-1)."""
    from tests.dev.test_scheduler import AC, REF, World
    state = {"DESIGN": "DESIGN", "IMPLEMENTATION": "IMPLEMENTATION", "REPAIR": "IMPLEMENTATION"}[kind]
    w = World()
    w.set("project", w.prj, state)
    cases = {"DRAFT": dict(state="DRAFT"), "PROPOSED": dict(state="PROPOSED"),
             "STALE": dict(state="APPROVED", stale=True), "OLD_VERSION": dict(state="APPROVED", version=2)}
    tasks = {}
    for n, (case, req) in enumerate(cases.items()):
        r = w.requirement(**req)
        crit = [AC(r, 1)] if kind != "DESIGN" else []
        tasks[case] = (r, w.task(kind, refs=[REF(r, 1)], criteria=crit, tree=f"t{n}"))
    for _ in range(2):
        w.sched.tick()
        assert {c: w.state("task", t) for c, (_, t) in tasks.items()} == dict.fromkeys(cases, "BLOCKED")  # AT-FR-RQ-03: NEGATIVE unapproved-or-stale-trace-blocked
    for case, (r, t) in tasks.items():                                    # approve the exact version traced to
        w.set("requirement", r, "APPROVED", stale=False, version=1)
        w.sched.tick()
        assert w.state("task", t) == "LEASED", case

    fresh = World()                                                       # no requirement at all
    fresh.set("project", fresh.prj, "DISCOVERY")                          # the state that allows all four kinds
    pre = {k: fresh.task(k, tree=k) for k in ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING")}
    fresh.sched.tick()
    with fresh.store.read() as u:
        assert not [r for r in u.projections.list("requirement")]
    assert {k: fresh.state("task", t) for k, t in pre.items()} == dict.fromkeys(pre, "LEASED")  # AT-FR-RQ-03: POSITIVE pre-spec-tasks-leased-without-approved-requirement


# ------------------------------------------------------------------------------------------------ AT-FR-TG-06

@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_tg_06_planner_proposals_over_the_objective_bound_or_without_completion_checks_are_rejected(
        kind, tmp_path):
    """Proves AT-FR-TG-06 on A's planner admission (the committer of task_graph.update): a proposal with more
    objectives than the configured bound (the default 3, and a configured 2) is rejected; a task without an
    observable completion check (absent, empty or blank) is rejected; nothing is committed in any case, and the same
    proposal within the bounds is accepted."""
    from asmh.core.api import SqliteStateStore
    from asmh.sched.admission import PlannerAdmission, Rejected
    from tests.dev.test_planner_admission import World
    w = World(InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db"))

    def refused(add, objectives, adm=None):
        before = set(w.tasks())
        with pytest.raises(Rejected) as e:
            (adm or w.adm).submit(w.planner, w.token, {"objectives": objectives, "add_tasks": add,
                                                       "remove_task_ids": []}, idempotency_key=f"k{len(before)}x")
        assert set(w.tasks()) == before
        return " ".join(e.value.reasons)

    assert refused([w.item("a")], ["o1", "o2", "o3", "o4"])                         # default bound 3 | AT-FR-TG-06: NEGATIVE objectives-over-default-bound-rejected
    narrow = PlannerAdmission(w.eng, w.leases, max_objectives=2)
    assert "exceed the bound 2" in refused([w.item("a")], ["o1", "o2", "o3"], narrow)
    for check in (None, "", "   "):
        item = w.item("a")
        if check is None:
            item.pop("completion_check")
        else:
            item["completion_check"] = check
        why = refused([item], ["o1"])
        assert "completion check" in why or "completion_check" in why, why  # AT-FR-TG-06: NEGATIVE task-without-completion-check-rejected
    assert w.submit([w.item("a")], objectives=("o1",))                              # within the bounds: accepted | AT-FR-TG-06: POSITIVE proposal-within-bounds-accepted
    w.store.close()


# ------------------------------------------------------------------------------------------------ AT-FR-SM-08

def test_at_fr_sm_08_a_paused_then_resumed_worker_with_an_old_fencing_token_is_refused_everywhere(base_registry):
    """Proves AT-FR-SM-08 on the composed plane (A's leases and reaper, C's B2 endpoints and B's run tokens, B's
    policy engine and secret broker on the outbox): a builder worker is paused past its lease TTL; the reaper expires
    its run (R14 + T08), the broker revokes the run's credentials, and the task is leased again under a new fencing
    token. The worker then resumes with its OLD token: every write (heartbeat renewal, telemetry, proposals, result,
    the task transitions T04/T06 and a planner-admission write) and every side-effect request (a merge.request or
    dependency.add proposal, a tool permission) is rejected and changes no projection; the broker refuses its
    credentials. The current holder still proceeds."""
    from asmh.core.api import Conflict, PolicyDenied, PreconditionFailed, new_id
    from asmh.core.transitions import Command
    from asmh.sched.api import PlannerAdmission
    from tests.dev.test_integration_flow import RUNTIME, _Broker
    p, impl, run, tok, bearer, ids, b2 = _builder_run(base_registry)
    broker = _Broker()
    p.cp.credentials(broker)
    t = p.proj("task", impl)
    old_lease = t.data["lease_id"]

    p.clock.advance(seconds=p.cp.lease_ttl + 1)                           # the worker is paused past its TTL
    assert p.leases.reap() == [impl] and p.state("execution_run", run) == "EXPIRED"
    p.clock.advance(days=30)
    p.cp.dispatcher.drain()                                               # credentials.revoke through the outbox
    assert p.proj("record:credential_revocation", run).data["reason"] == "execution_run.R14"
    p.tick()
    new_tok = run_task(p, impl)                                           # the task's next holder runs
    assert new_tok == tok + 1 and p.state("task", impl) == "RUNNING"  # AT-FR-SM-08: POSITIVE expired-lease-task-leased-again-under-a-higher-token
    new_run = p.proj("task", impl).data["current_run_id"]
    assert new_run != run

    with p.store.read() as u:
        before = u.projections.digest()
    body = lambda extra: {"run_id": run, "lease_id": old_lease, "fencing_token": tok,  # noqa: E731
                          "idempotency_key": "k-" + new_id("evt"), **extra}
    mem = {"data_class": "SPEC", "entry_kind": "DECISION", "origin_run": run, "text": "zombie"}
    calls = {
        "heartbeat": {"ts": p.clock.iso()},
        "events": {"spans": []},
        "permission": {"tool": "read_file", "params": {"path": "src/app.py"},
                       "params_digest": record_digest({"path": "src/app.py"})},
        "proposals": {"task_id": impl, "proposal_id": new_id("prp"), "kind": "memory.propose",
                      "target": {"entity": "memory"}, "body": mem},
        "result": {"task_id": impl, "status": "COMPLETED", "commit": "a" * 40, "changed_files": [], "artifacts": [],
                   "local_tests": [], "proposal_ids": [], "final_message": "done", "claims": [],
                   "usage": {"tokens_in": 1, "tokens_out": 1, "cost_usd": 0.0, "wall_seconds": 1.0}},
    }
    side_effects = [("merge.request", "artifact", {"commit": "a" * 40, "source_branch": "task", "target_branch": "main"}),
                    ("dependency.add", "dependency", {"direct": True, "ecosystem": "pypi", "name": "requests",
                                                      "version": "2.32.3", "integrity_hash": "sha256:" + "0" * 64,
                                                      "registry": "pypi.org", "reason": "zombie"})]
    replies = []
    for endpoint, extra in calls.items():
        b = body(extra)
        replies.append((endpoint, b2.handle(endpoint, run, token=bearer, idempotency_key=b["idempotency_key"], body=b)))
    for kind, target, pbody in side_effects:
        b = body({"task_id": impl, "proposal_id": new_id("prp"), "kind": kind, "target": {"entity": target},
                  "body": pbody})
        replies.append((kind, b2.handle("proposals", run, token=bearer, idempotency_key=b["idempotency_key"],
                                        body=b)))
    for name, r in replies:
        assert r.status in (401, 403, 409), (name, r.status, r.body)  # AT-FR-SM-08: NEGATIVE old-token-writes-and-side-effect-requests-rejected
    for tid in ("T04", "T06"):
        with pytest.raises((Conflict, PreconditionFailed)):  # AT-FR-SM-08: NEGATIVE old-token-task-transitions-refused
            p.fire("task", impl, tid, RUNTIME, token=tok)
    with pytest.raises(Conflict, match="stale"):
        PlannerAdmission(p.eng, p.leases).submit(impl, tok, {"objectives": [], "add_tasks": [],
                                                              "remove_task_ids": []}, idempotency_key="zombie")
    with pytest.raises(Conflict):
        p.leases.lease_live(impl, tok)
    with p.store.read() as u:
        assert u.projections.digest() == before                          # nothing the zombie sent changed state  # AT-FR-SM-08: NEGATIVE nothing-the-stale-worker-sent-changed-state
    with pytest.raises(PolicyDenied, match="revoked"):  # AT-FR-SM-08: NEGATIVE broker-refuses-the-stale-runs-credentials
        broker.inject(run_id=run, project_id=p.prj, role="builder", handle="cred:any", host="example.com", port=443)
    nb = ids.issue(run_id=new_run, task_id=impl, project_id=p.prj, fencing_token=new_tok,
                   audience="control_plane_run_api").token
    r = _b2_call(p, b2, "heartbeat", new_run, nb, {"ts": p.clock.iso()})
    assert r.status == 200, r.body                                        # the current holder proceeds  # AT-FR-SM-08: POSITIVE current-token-holder-accepted


# ------------------------------------------------------------------------------------------------ AT-NFR-RE-02

@pytest.mark.parametrize("last_beat_s", [65, 80, 89])
def test_at_nfr_re_02_lease_defaults_heartbeats_and_expiry_within_10_seconds_of_ttl(last_beat_s):
    """Proves AT-NFR-RE-02 (lease expiry timing) on the composed plane with its periodic maintenance (the lease
    reaper job) driven the way the trial conductor drives it (every poll_s = 5 s of plane time):
    * defaults: a 5-minute lease TTL (LeaseManager, ControlPlane) and 30-second heartbeats (A's HEARTBEAT, the adapter
      SDK's interval); both configurable (a plane composed with a 120 s TTL grants 120 s leases);
    * heartbeats every 30 s keep the lease alive well past one TTL, each renewal extending it to now + TTL;
    * once the heartbeats stop, worker authority ends AT the TTL (lease_live refuses at expiry) and the lease is
      expired in the store (R14 on the run, T08 on the task, READY again) within 10 s of the TTL, wherever the last
      heartbeat fell between two reaper runs."""
    from asmh.adapters.sdk import HEARTBEAT_INTERVAL_S
    from asmh.core.api import Conflict
    from asmh.evals.conductor import Conductor
    from asmh.sched.leases import HEARTBEAT, LEASE_TTL, LeaseManager
    import inspect
    assert LEASE_TTL == 300.0 and HEARTBEAT == 30.0 and HEARTBEAT_INTERVAL_S == 30.0
    assert LeaseManager(None).ttl == 300.0
    assert inspect.signature(Conductor).parameters["poll_s"].default == 5.0
    p = Platform(InMemoryStateStore(), Clock())
    assert p.cp.lease_ttl == 300.0  # AT-NFR-RE-02: POSITIVE plane-default-lease-ttl-five-minutes
    _, impl = to_implementation(p)
    jobs = p.cp.maintenance(p.prj)
    t0 = p.clock.ts()
    jobs.run_due()                                                        # the reaper's schedule starts here
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    assert p.proj("task", impl).data["lease_expires"] == t0 + 300.0
    beats = [30, 60, last_beat_s]
    expires = None
    now = 0
    while now < 1200:
        now += 5
        p.clock.at = p.clock.at.fromtimestamp(t0 + now, tz=p.clock.at.tzinfo)
        if now in beats or (now % 30 == 0 and now < last_beat_s):
            expires = p.leases.renew(impl, tok).expires                   # the heartbeat
            assert expires == t0 + now + 300.0  # AT-NFR-RE-02: POSITIVE heartbeat-renews-lease-to-now-plus-ttl
        if expires is not None and t0 + now >= expires:
            with pytest.raises(Conflict):  # AT-NFR-RE-02: NEGATIVE worker-authority-refused-at-ttl
                p.leases.lease_live(impl, tok)                            # authority ends at the TTL
        jobs.run_due()                                                    # the conductor's round
        if p.state("task", impl) == "READY":
            break
    assert p.state("execution_run", run) == "EXPIRED" and p.state("task", impl) == "READY"
    late = (t0 + now) - expires
    assert 0 <= late <= 10.0, f"lease expired {late} s after its TTL"  # AT-NFR-RE-02: NEGATIVE missed-heartbeats-expire-lease-within-10-s

    q = Platform(InMemoryStateStore(), Clock(), lease_ttl=120.0)          # configurable
    _, impl2 = to_implementation(q)
    q.tick()
    assert q.proj("task", impl2).data["lease_expires"] == q.clock.ts() + 120.0


# ============================================================================================ AT-FR-CP-04 (S1.3.1)
def _tree(root):
    """{relative path: bytes} of a work tree without .git and git-ignored files (none ignored here)."""
    return {str(f.relative_to(root)): f.read_bytes() for f in sorted(root.rglob("*"))
            if f.is_file() and ".git" not in f.relative_to(root).parts}


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_cp_04_every_checkpoint_of_sampled_runs_restores_the_workspace_and_context_to_its_digests(kind, tmp_path):
    """Proves AT-FR-CP-04: for a sampled set of runs (three runs of one build task: a first run, and two RESTART runs
    after lease expiry, on both state stores), EVERY RUN checkpoint (record:checkpoint, through the production
    run_checkpointer port on the composed plane's Checkpoints) restores (a) the workspace: Checkpoints.restore
    materialises exactly the files that were in the work tree when it was written and returns the recorded
    workspace_snapshot_digest, and (b) the context: the recorded context_bundle_digest resolves (BundleStore.find /
    resolve, the RequestBuilder's checkpoint_context port) to bundle bytes with that digest, and the RESTART run built
    from that checkpoint by the real RequestBuilder starts on exactly that bundle and names the checkpoint (seq,
    workspace commit, bundle digest). A checkpoint whose bundle or files no longer match is refused (fail closed)."""
    from types import SimpleNamespace
    from asmh.adapters.api import RequestBuilder, record_run_context, run_checkpointer
    from asmh.context.api import BundleStore
    from asmh.core.api import Conflict, SqliteStateStore
    from asmh.core.interfaces.digests import bytes_digest
    from tests.dev.test_integration_flow import _workspace
    clock = Clock()
    s = InMemoryStateStore(clock=clock.dt) if kind == "memory" else SqliteStateStore(tmp_path / "s.db", clock=clock.dt)
    ws = _workspace(tmp_path)
    p = Platform(s, clock, workspace_of=lambda run: ws)
    bundles = BundleStore(directory=tmp_path / "bundles")
    fresh: dict[str, str] = {}

    def context(run, task):                       # a distinct, content-addressed context bundle per fresh start
        blob = f'{{"run": "{run["id"]}", "task": "{task["id"]}"}}'.encode()
        b = SimpleNamespace(blob=blob, digest=bytes_digest(blob), ref=f"bundle/{run['id']}")
        bundles.put(b)
        fresh[run["id"]] = b.digest
        return {"ref": b.ref, "digest": b.digest}
    builder = RequestBuilder(s, context=context, credentials=lambda r: "h", policy_bundle=lambda r: POLICY_BUNDLE,
                             model=lambda t: ({"provider": "p", "name": "m"}, "profile"),
                             workspace=lambda t: {"ref": "wt/1", "mode": "rw"}, clock=clock.dt,
                             checkpoint_context=bundles.find, started=record_run_context(p.eng))
    checkpoint = run_checkpointer(p.eng, p.cp.checkpoints.write, workspace_path_of=lambda run: ws)
    _, impl = to_implementation(p)
    trees: dict[tuple[str, int], dict] = {}
    runs, starts = [], {}
    for n in range(3):                                            # the sampled runs
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        starts[run] = builder(run, "start", f"{run}:start")
        run_task(p, impl)
        runs.append(run)
        for k in range(1, 3 + n):                                 # 2, 3 and 4 checkpoints; the tree moves between
            (ws / "app.py").write_text(f"print({n}, {k})\n")
            (ws / f"notes_{n}_{k}.txt").write_text(f"run {n} step {k}\n")
            if k == 2:
                (ws / f"notes_{n}_1.txt").unlink()                # a deletion is part of the restored state
            cp = checkpoint(run)
            trees[(run, cp["seq"])] = _tree(ws)
        if n < 2:                                                 # the lease runs out: the next run RESTARTs
            clock.advance(seconds=p.cp.lease_ttl + 1)
            p.leases.reap(p.prj)
            assert p.state("execution_run", run) == "EXPIRED"
    with s.read() as u:
        cps = sorted((thaw(x.data) for x in u.projections.list("record:checkpoint") if x.data.get("scope") == "RUN"),
                     key=lambda d: (runs.index(d["run_id"]), d["seq"]))
    assert [(c["run_id"], c["seq"]) for c in cps] == list(trees) and len(cps) == 9
    for c in cps:
        out = tmp_path / "restore" / f"{c['run_id']}-{c['seq']}"
        assert p.cp.checkpoints.restore(c, out) == c["workspace_snapshot_digest"]          # (a) workspace digest  # AT-FR-CP-04: POSITIVE checkpoint-restores-workspace-to-recorded-digest
        assert _tree(out) == trees[(c["run_id"], c["seq"])]                               #     and the files then  # AT-FR-CP-04: POSITIVE restored-files-equal-the-tree-at-the-checkpoint
        ref = bundles.find(c["context_bundle_digest"])                                    # (b) context digest
        assert ref is not None and bytes_digest(bundles.resolve(ref)) == c["context_bundle_digest"]  # AT-FR-CP-04: POSITIVE checkpoint-context-resolves-to-recorded-digest
        assert c["context_bundle_digest"] == starts[c["run_id"]]["context_bundle"]["digest"]
    for prev, nxt in zip(runs, runs[1:]):                         # each RESTART starts on its checkpoint's bundle
        last = max((c for c in cps if c["run_id"] == prev), key=lambda c: c["seq"])
        req = starts[nxt]
        assert req["mode"] == "RESTART" and nxt not in fresh
        assert req["checkpoint"] == {"seq": last["seq"], "workspace_commit": last["workspace_commit"],
                                     "context_bundle_digest": last["context_bundle_digest"]}
        assert req["context_bundle"]["digest"] == last["context_bundle_digest"]  # AT-FR-CP-04: POSITIVE restart-starts-on-the-checkpoint-context
        assert bytes_digest(bundles.resolve(req["context_bundle"]["ref"])) == last["context_bundle_digest"]
    assert set(fresh) == {runs[0]}                                # only the first run started on a fresh bundle
    # fail closed: a checkpoint whose files or bundle no longer match is never restored from
    c = cps[0]
    with pytest.raises(Conflict, match="do not match"):  # AT-FR-CP-04: NEGATIVE mismatched-workspace-digest-refused
        p.cp.checkpoints.restore({**c, "workspace_snapshot_digest": "sha256:" + "0" * 64}, tmp_path / "bad")
    (blob,) = [f for f in (tmp_path / "bundles").iterdir()
               if f.name == c["context_bundle_digest"].split(":", 1)[1]]
    blob.write_bytes(blob.read_bytes() + b" ")
    assert BundleStore(directory=tmp_path / "bundles").find(c["context_bundle_digest"]) is None  # AT-FR-CP-04: NEGATIVE altered-context-bundle-not-resolved
    s.close()


# ============================================================================================ AT-FR-CP-06 (S1.3.3)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401 (B's synthetic-key fixtures)
from tests.dev.test_merge_path_integrated import m  # noqa: E402,F401 (the composed merge path fixture)
from tests.dev.test_verify_service import needs_grader  # noqa: E402


class _Crash(BaseException):
    """The executor's process dies here: nothing after this point runs or commits (not an Exception, so no handler
    of the plane records it: the dispatcher row stays PENDING and the intent stays as last committed)."""


# failure injected AFTER the claim (I01, committed before the call) and BEFORE confirmation (I02); the external
# state it leaves is the truth the reconciler must reach
CP06_CASES = {
    #  case                          perform the merge?  then           true external state  expected record
    "response_lost_after_merge":     (True,  "timeout",     "PRESENT",   "CONFIRMED"),
    "crash_after_merge":             (True,  "crash",       "PRESENT",   "CONFIRMED"),
    "crash_after_receipt_before_i02": (True, "crash_at_i02", "PRESENT",  "CONFIRMED"),
    "timeout_without_merge":         (False, "timeout",     "ABSENT",    "ABORTED"),
    "crash_before_the_call_landed":  (False, "crash",       "ABSENT",    "ABORTED"),
    "foreign_push_then_timeout":     ("foreign", "timeout", "DIFFERENT", "MISMATCH"),
}


@needs_grader
@pytest.mark.parametrize("case", sorted(CP06_CASES))
def test_at_fr_cp_06_failures_between_execution_and_confirmation_reconcile_to_the_true_state_and_hold_dependants(
        m, case):  # noqa: F811
    """Proves AT-FR-CP-06 on the composed merge path (D's verified task with signed evidence, a real bare Git host, the
    plane's integration controller, merge adapter, A's side-effect executor and reconciler, B's I01 policy check):
    (1) for EVERY failure injected after the external call is made and before its confirmation (response lost, executor
    process death after the call, death after the receipt and before I02, a call that never landed, a foreign push),
    the intent is reconciled by the plane's own recovery (C02.7 step 7) and reconciler from the REAL host state:
    PRESENT -> CONFIRMED, ABSENT -> ABORTED (settle window and two agreeing lookups), DIFFERENT -> MISMATCH with an owner
    ESCALATION; the merge is performed at most once and never repeated by recovery; (2) a task that depends on the
    merged task is never leased while the intent is INTENDED, EXECUTING, UNKNOWN or MISMATCH, and is leased once the
    intent is reconciled (CONFIRMED or ABORTED)."""
    from asmh.core.api import OutcomeUnknown, new_id
    perform_it, then, truth, final = CP06_CASES[case]
    p, ctl = m.b.p, m.ctl
    task = thaw(p.proj("task", m.b.task).data)
    keep = ("acceptance_criteria_refs", "authorization_basis", "budget", "completion_check", "created_by",
            "interface_refs", "kind", "objective", "project_id", "required_policies", "requirement_refs", "risk_class",
            "role", "workspace")
    dep = new_id("tsk")
    p.eng.create("task", dep, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_task(**{**{k: task[k] for k in keep if k in task}, "client_ref": "dependant", "attempt": 0,
                       "depends_on": [m.b.task]}))
    (a,) = m.round()
    assert a["action"] == "AUTHORISED", a
    iid = ctl.requests[m.mr].intent
    base = m.host.head("main")

    def held(where):
        st = p.state("side_effect_intent", iid)
        p.tick()
        if st in ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH"):              # unreconciled at the tick
            assert p.state("task", dep) not in ("LEASED", "RUNNING"), f"{where}: dependant leased with intent {st}"  # AT-FR-CP-06: NEGATIVE dependant-not-leased-while-unreconciled
        return st
    assert held("authorised") == "INTENDED"

    adapter = p.cp._reconciler.adapters["MERGE"]
    real = adapter.perform
    performed = []

    def perform(intent, *, idempotency_key):
        assert p.state("side_effect_intent", iid) == "EXECUTING"          # I01 committed before the call
        if perform_it is True:
            performed.append(real(intent, idempotency_key=idempotency_key)["merge_commit"])
        elif perform_it == "foreign":                                     # someone else moved main meanwhile
            foreign = m.host.commit_tree(m.host.tree_of(base), [base], "foreign change\n")
            m.host.update_branch("main", foreign, base)
        if then == "timeout":
            raise OutcomeUnknown("response lost")
        if then == "crash":
            raise _Crash("executor killed after the call")
        return {"merge_commit": performed[-1], "tree": m.host.tree_of(performed[-1]), "head": performed[-1]}
    adapter.perform = perform
    eng_transition = p.cp.engine.transition

    def transition(cmd, *a, **kw):
        if then == "crash_at_i02" and cmd.machine == "side_effect_intent" and cmd.transition_id == "I02":
            raise _Crash("executor killed after the receipt, before I02")
        return eng_transition(cmd, *a, **kw)
    p.cp.engine.transition = transition
    try:
        m.drain()
    except _Crash:
        pass                                                             # the process died mid-dispatch
    finally:
        adapter.perform, p.cp.engine.transition = real, eng_transition
    st = held("after the failure")
    assert st == "EXECUTING" if then.startswith("crash") else st != "EXECUTING"     # dead executor: left claimed
    if st == "EXECUTING":                                                # a dead executor: the plane restarts
        out = p.cp.recovery().start()
        assert iid in out.intents_unknown
        held("after recovery")
    jobs = p.cp.maintenance(p.prj)
    for _ in range(60):                                                  # reconcile_pending every 60 s
        if p.state("side_effect_intent", iid) not in ("UNKNOWN",):
            break
        p.clock.advance(seconds=30)
        jobs.run_due()
        p.cp.dispatcher.drain()
        held("while reconciling")
    it = thaw(p.proj("side_effect_intent", iid).data)
    assert p.state("side_effect_intent", iid) == final, (case, it["receipts"])  # AT-FR-CP-06: POSITIVE intent-reconciled-to-true-external-state
    assert len(performed) <= 1 and (len(performed) == 1) == (truth == "PRESENT")   # at most once, never repeated | AT-FR-CP-06: NEGATIVE merge-performed-at-most-once-never-repeated
    obs = [r for r in it["receipts"] if r["kind"] == "OBSERVATION"]
    if then != "crash_at_i02" or obs:
        assert obs and all(r["observed"] == truth for r in obs[-1:]), it["receipts"]
    if truth == "PRESENT":
        assert m.host.head("main") == performed[0] and m.host.parents_of(performed[0]) == [base, m.b.sha]
    elif truth == "ABSENT":
        assert m.host.head("main") == base
    else:
        approvals = [x for x in p.listing("approval") if x.data.get("kind") == "ESCALATION"
                     and thaw(x.data)["subject"] == {"type": "side_effect_intent", "id": iid}]
        assert len(approvals) == 1 and approvals[0].state == "REQUESTED"
        for _ in range(3):
            held("mismatch escalated to the owner")
        return
    # Checkpoint 30 (CP26-05, lane V06): on an integrated plane a dependant starts from the project's LATEST verified
    # baseline, so it waits until that baseline holds the dependency's work (asmh.sched.scheduler.unreconciled_merge),
    # not only until the intent is reconciled. The integration controller's next round settles the request: a CONFIRMED
    # merge becomes MERGED with its verified baseline and the dependant is leased; an ABORTED merge sends the request
    # back to AWAITING_VERIFICATION (the dependency's work is in no verified baseline), so the dependant stays held.
    from asmh.core.api import ReadView
    from asmh.sched.scheduler import unreconciled_merge
    m.round()
    with p.cp.store.read() as u:
        why = unreconciled_merge(ReadView(u), m.b.task)
    p.tick()                                                             # reconciled: dependent work continues
    if final == "ABORTED":
        assert why and "AWAITING_VERIFICATION" in why, why
        assert p.state("task", dep) not in ("LEASED", "RUNNING"), why
        return
    assert why is None, why
    assert p.state("task", dep) == "LEASED", p.proj("task", dep).data  # AT-FR-CP-06: POSITIVE dependant-leased-once-reconciled


# ============================================================================================ AT-FR-CP-07 (S1.3.4)
class _BillingUpstream:
    """A scripted (unpaid) model upstream whose answers cover every billing outcome the gateway distinguishes."""
    paid = False

    def __init__(self):
        self.calls = 0

    def __call__(self, path, headers, body):
        import json
        self.calls += 1
        kind = json.loads(body)["messages"][0]["content"]
        usage = {"input_tokens": 120, "output_tokens": 40, "cache_creation_input_tokens": 300,
                 "cache_read_input_tokens": 900}
        # checkpoint 25 CP24-02: answers in the strict shape (id, the request's model, typed content, stop_sequence)
        from tests.dev.provider_shapes import message_json, message_sse
        if kind == "complete":                                    # measured
            return 200, "application/json", message_json(body, usage)
        if kind == "sse":                                         # measured, streamed
            return 200, "text/event-stream", message_sse(body, {**usage, "output_tokens": 1}, 40)
        if kind == "incomplete":                                  # a billing field missing: booked at the maximum
            return 200, "application/json", message_json(body, {"input_tokens": 120})
        if kind == "error":                                       # an upstream error: booked at the maximum
            return 529, "application/json", b'{"type": "error", "error": {"type": "overloaded_error"}}'
        raise ConnectionResetError("upstream dropped")            # transport failure: booked at the maximum


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_cp_07_the_ledger_totals_reconcile_with_the_gateway_billing_records_within_one_percent(kind, tmp_path):
    """Proves AT-FR-CP-07 (the reconciliation, on the composed plane, for a run set): three runs of a build task (a
    first run and two RESTART runs), each through the plane's own model gateway builder (ControlPlane.
    model_gateway_for: B's RoutedGateway reserving on A's BudgetControl before forwarding), make the same mix of
    calls: measured JSON and SSE answers, answers with incomplete usage, provider errors and transport failures
    (booked at the maximum), and calls the gateway refuses (nothing on either side). For every run AND for the
    project, the budget ledger's settled model spend (record:budget_reservation, the run and project accounts)
    reconciles with the gateway's billing records (ModelGateway.records charged_usd) within 1% (RECONCILE_TOLERANCE),
    with no open reservation left. The clause 'across the eval suite' needs the phase 1 eval suite's own run: this
    test does not run it (owner action, see the checkpoint 24 report)."""
    from asmh.api.api import RECONCILE_TOLERANCE, ledger_model_spend
    from asmh.core.api import ReadView, SqliteStateStore, budget_account
    from asmh.security.model_routes import RunRequirements
    from tests.dev.test_model_routes import req
    from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE
    clock = Clock()
    s = InMemoryStateStore(clock=clock.dt) if kind == "memory" else SqliteStateStore(tmp_path / "s.db", clock=clock.dt)
    p = Platform(s, clock)
    up = _BillingUpstream()
    build = p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,), transports={ROUTE.name: up},
                                   requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})))
    _, impl = to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 3600})
    model = "claude-haiku-5-5"
    mix = ["complete", "sse", "incomplete", "error", "drop", "complete", "sse"]
    billed, runs = {}, []
    for n in range(3):
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        run_task(p, impl)
        g = build({"run_id": run})
        assert g.run_budget is p.cp.budget and not g.paid()
        statuses = [g.handle("/v1/messages", {}, req(model, k))[0] for k in mix]
        assert statuses == [200, 200, 200, 529, 502, 200, 200], statuses
        assert g.handle("/v1/messages", {}, req("unknown-model"))[0] == 403         # refused: never forwarded
        assert g.handle("/v1/other", {}, req(model))[0] == 403
        recs = g.gateway.records
        assert len(recs) == len(mix) + 2 and up.calls == len(mix) * (n + 1)
        assert {r.usage_status for r in recs if not r.refused or r.status == 502} >= {"COMPLETE", "INCOMPLETE"}
        billed[run] = sum(r.charged_usd for r in recs)
        runs.append(run)
        if n < 2:
            clock.advance(seconds=p.cp.lease_ttl + 1)
            p.leases.reap(p.prj)
    with s.read() as u:
        view = ReadView(u)
        open_res = [x for x in u.projections.list("record:budget_reservation") if x.data.get("state") == "RESERVED"]
        assert open_res == []
        for run in runs:
            led = ledger_model_spend(view, run)
            acct = budget_account(view, "run", run)["spent"]["cost_usd"]
            assert billed[run] > 0 and abs(led - billed[run]) <= RECONCILE_TOLERANCE * billed[run], (run, led, billed)
            assert abs(acct - billed[run]) <= RECONCILE_TOLERANCE * billed[run]
        project = budget_account(view, "project", p.prj)["spent"]["cost_usd"]
    total = sum(billed.values())
    assert abs(project - total) <= RECONCILE_TOLERANCE * total, (project, total)
    s.close()


# ============================================================================================ AT-FR-CP-08 (S1.3.4)
CP08_STEPS = ["DISCOVERY", "ELICITATION", "DESIGN", "PLANNING", "IMPLEMENTATION", "VERIFYING"]


def _task_at_step(p, step):
    """Drive the composed plane to `step` of the lifecycle; return (task id, run id) of the task spending there,
    RUNNING (or VERIFYING), with a current checkpoint port composed."""
    import tests.dev.test_integration_flow as IF
    from asmh.core.api import new_id
    if step == "DISCOVERY":
        p.prj = new_id("prj")
        p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": IF.accept_request(p.eng, p.prj),
                           "owner": "olivia", "risk_class": "LOW", "budget": IF.PROJECT_BUDGET}))
        IF.fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
        p.tick()
        tid = p.task_of("DISCOVERY").entity_id
    elif step == "ELICITATION":
        tid = IF.to_requirements(p).entity_id
    elif step == "DESIGN":
        elic = IF.to_requirements(p)
        rid, apr = IF.approved_requirement(p, elic)
        p.grant(apr, IF.OWNER)
        p.fire("requirement", rid, "Q02")
        IF.to_design(p)
        p.tick()
        tid = p.task_of("DESIGN").entity_id
    elif step == "PLANNING":
        tid = IF.to_planning(p)[1].entity_id
    else:
        _, tid = to_implementation(p)
        p.tick()
    assert p.state("task", tid) == "LEASED", (step, p.state("task", tid))
    tok = run_task(p, tid)
    run = p.proj("task", tid).data["current_run_id"]
    if step == "VERIFYING":
        p.fire("task", tid, "T06", IF.RUNTIME, token=tok)
        assert p.state("task", tid) == "VERIFYING"
        from asmh.verify.api import checkpoint_verifying      # the verification controller's turn (its port)
        assert [x["action"] for x in checkpoint_verifying(p.eng, p.cp.checkpoints.write, p.prj)] == ["WRITTEN"]
    return tid, run


def _all_states(p):
    with p.store.read() as u:
        return {(x.entity_type, x.entity_id): (x.state, x.version) for x in u.projections.list()}


@pytest.mark.parametrize("account", ["run", "project"])
@pytest.mark.parametrize("step", CP08_STEPS)
def test_at_fr_cp_08_budget_exhaustion_at_each_lifecycle_step_suspends_escalates_and_changes_no_gate(step, account,
                                                                                                     tmp_path):
    """Proves AT-FR-CP-08 on the composed plane, at each lifecycle step where a task spends (DISCOVERY, ELICITATION,
    DESIGN, PLANNING, IMPLEMENTATION running; IMPLEMENTATION VERIFYING) and for each account that runs out (the run's
    task budget, the project budget): the exhaustion (a model call's reservation refused through BudgetControl.
    reserve_or_suspend, the gateway's path; for a VERIFYING task, BudgetControl.exhausted) ends with the task SUSPENDED
    (suspended_from the step's state; its run SUSPENDED and the lease released when it was running), exactly one owner
    ESCALATION approval REQUESTED about the task, the call refused (nothing reserved), and NO other state change: no
    gate, project, requirement, evidence, approval or other task changes state (the only changed records are the task,
    its run, the escalation, the run checkpoint T07 needs and the budget accounts)."""
    from asmh.core.api import BudgetExhausted, ReadView, budget_account
    from tests.dev.test_integration_flow import _workspace
    ws = _workspace(tmp_path)
    p = Platform(InMemoryStateStore(), workspace_of=lambda run: ws)
    p.cp.run_checkpoint = lambda run: p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "c" * 64,
                                                             workspace=ws)
    tid, run = _task_at_step(p, step)
    from_state = p.state("task", tid)
    if account == "project":                       # the project runs out first: the call fits the task budget
        with p.store.read() as u:
            spent = budget_account(ReadView(u), "project", p.prj)
        pj = p.proj("project", p.prj)
        used = (spent or {}).get("spent", {}).get("tokens", 0)
        p.eng.record_data("project", p.prj, {"budget": {**thaw(pj.data)["budget"], "tokens": used + 10}},
                          expected_version=pj.version, project_id=p.prj, actor=SVC, note="project budget nearly spent")
        call = {"tokens": 50, "cost_usd": 0.0001}
    else:
        call = {"tokens": 10 ** 7, "cost_usd": 0.0001}
    before = _all_states(p)
    with p.store.read() as u:
        reservations = len(list(u.projections.list("record:budget_reservation")))
    if from_state == "RUNNING":
        with pytest.raises(BudgetExhausted) as exc:  # AT-FR-CP-08: NEGATIVE exhausted-call-refused-nothing-reserved
            p.cp.budget.reserve_or_suspend(run, call, purpose="model", idempotency_key="over")
        assert exc.value.extensions["suspended"] is True
        assert any(account in r for r in exc.value.extensions["reasons"]), exc.value.extensions["reasons"]
    else:
        p.cp.budget.exhausted(tid, reasons=[f"{account} budget exhausted during verification"], need=call)
    after = _all_states(p)
    task = p.proj("task", tid)
    assert task.state == "SUSPENDED" and task.data["suspended_from"] == from_state  # AT-FR-CP-08: POSITIVE task-suspended-from-its-step
    if from_state == "RUNNING":
        assert p.state("execution_run", run) == "SUSPENDED" and task.data.get("lease_id") is None
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert len(esc) == 1 and esc[0].state == "REQUESTED" and thaw(esc[0].data)["subject"]["id"] == tid  # AT-FR-CP-08: POSITIVE suspended-with-one-owner-escalation
    changed = {k for k in after if before.get(k) != after[k]}
    allowed = {("task", tid), ("execution_run", run), ("approval", esc[0].entity_id)}
    unexpected = {k for k in changed - allowed
                  if k[0] not in ("record:budget_account", "record:budget_reservation", "record:checkpoint")}
    assert unexpected == set(), unexpected                 # no gate, project, requirement, evidence or approval moved | AT-FR-CP-08: NEGATIVE no-gate-or-other-state-change
    with p.store.read() as u:
        assert len(list(u.projections.list("record:budget_reservation"))) == reservations   # the call reserved nothing
    p.tick()
    assert p.state("task", tid) == "SUSPENDED"                                  # and stays suspended


# ============================================================================================ AT-FR-CP-11 (S1.1.5)
class TruthTarget:
    """External system double whose observation is its REAL state: an operation is PRESENT once performed (its
    idempotency key is in the target's journal, shared by processes), ABSENT otherwise."""

    def __init__(self, path, *, observed=None):
        self.path, self.observed = str(path), observed

    def journal(self):
        import os
        return open(self.path).read().split() if os.path.exists(self.path) else []

    def perform(self, intent, *, idempotency_key):
        with open(self.path, "a") as f:
            f.write(idempotency_key + "\n")
        return {"merge_commit": "m-" + idempotency_key[-6:]}

    def observe(self, intent):
        if self.observed is not None:
            return self.observed, {}
        return ("PRESENT" if intent["idempotency_key"] in self.journal() else "ABSENT"), {}


CP11_CHILD = '''
import os, sys
sys.path.insert(0, {root!r})
from tests.dev.test_side_effects import setup
from tests.dev.test_at_core import TruthTarget
from asmh.core.store import SqliteStateStore
db, journal, step = sys.argv[1], sys.argv[2], sys.argv[3]
target = TruthTarget(journal)
eng, d = setup(SqliteStateStore(db), target)
transition, record_data, perform = eng.transition, eng.record_data, target.perform

def die():
    os._exit(9)

def t(cmd, *a, **kw):
    if step == "before_claim" and cmd.transition_id == "I01": die()
    if step == "after_receipt_before_confirm" and cmd.transition_id == "I02": die()
    r = transition(cmd, *a, **kw)
    if step == "after_claim" and cmd.transition_id == "I01": die()
    if step == "after_confirm_before_outbox_done" and cmd.transition_id == "I02": die()
    return r

def rd(*a, **kw):
    r = record_data(*a, **kw)
    if step == "after_attempt_record" and kw.get("note") == "attempt": die()
    return r

def p(intent, *, idempotency_key):
    if step == "in_call_before_effect": die()
    r = perform(intent, idempotency_key=idempotency_key)
    if step in ("after_effect_before_receipt",): die()
    return r
eng.transition, eng.record_data, target.perform = t, rd, p
d.drain()
'''

CP11_STEPS = ["before_claim", "after_claim", "after_attempt_record", "in_call_before_effect",
              "after_effect_before_receipt", "after_receipt_before_confirm", "after_confirm_before_outbox_done"]


@pytest.mark.parametrize("step", CP11_STEPS)
def test_at_fr_cp_11_static_ownership_holds_and_killing_the_executor_at_every_step_performs_at_most_once(step,
                                                                                                         tmp_path):
    """Proves AT-FR-CP-11: (1) the static ownership check passes: the frozen validate_contracts CHK-10 over the
    PRODUCTION state-machine contract (asmh/core/contracts/state-machines.yaml) finds nothing, and the plane's outbox
    dispatcher refuses an effect's handler from any module but its registered owner, and a second handler; (2) fault
    injection: the executor PROCESS is killed (os._exit) at every step of an intent's execution (before and after the
    I01 claim, after the attempt record, inside the call before the external effect, after the effect before its receipt, after the receipt before I02, after I02 before
    the outbox row is marked done); the restarted plane then replays the outbox twice (the same intent.execute row
    handed to the executor twice, then two drains), runs C02.7 recovery (EXECUTING -> UNKNOWN) and replays again,
    and the reconciler decides from the target's real state. The external operation is performed AT MOST ONCE for
    the intent, and the intent ends CONFIRMED (performed), ABORTED (never performed: confirmed absent after the
    settle window), or MISMATCH with an owner escalation when the target cannot say."""
    import subprocess
    import sys
    from pathlib import Path
    from asmh.core.api import SqliteStateStore
    from asmh.core.api import SideEffectExecutor
    from asmh.core.statemachines import k2
    from tests.dev.test_side_effects import CTRL, PRJ, intent_state, setup
    from asmh.core.intents import recover_intents, submit_intent
    from tests.dev.test_combined_machines import V, M
    assert V.chk10(M) == []                                                   # (1) CHK-10 on the packaged baseline copy
    # CP26-06: and on the K2 model the plane RUNS (statemachines.k2(): baseline copy + approved overlays), rendered in
    # the validator's shape, so the marked assertion depends on what production loads, not only on the file
    km = k2()
    runtime = {"sm": {**{n: {"transitions": [{"id": t.id, "effects": list(t.effects)} for t in m.transitions.values()]}
                         for n, m in km.machines.items()},
                      "effect_registry": {e: dict(v) for e, v in km.effect_registry.items()}}}
    assert len(runtime["sm"]["effect_registry"]) == len(M["sm"]["effect_registry"])                    # same registry size
    assert V.chk10(runtime) == []                                             # (1) CHK-10 on the runtime model | AT-FR-CP-11: POSITIVE chk10-static-ownership-passes
    from asmh.core.outbox import OutboxDispatcher
    from asmh.core.api import Conflict, ValidationError
    d0 = OutboxDispatcher(InMemoryStateStore())
    with pytest.raises(ValidationError, match="owned by C02.side_effect_executor"):
        d0.register("intent.execute", "C15.deployer", lambda item: None)          # not the registered owner
    d0.register("intent.execute", "C02.side_effect_executor", lambda item: None)
    with pytest.raises(Conflict, match="one owner per effect"):
        d0.register("intent.execute", "C02.side_effect_executor", lambda item: None)  # a second handler
    assert k2().effect_registry["intent.execute"]["owner"] == "C02.side_effect_executor"
    db, journal = tmp_path / "s.db", tmp_path / "journal"
    s = SqliteStateStore(db)
    eng, _ = setup(s, TruthTarget(journal))
    iid = submit_intent(eng, "MERGE", "repo:main", {"candidate": "c1"}, project_id=PRJ, actor=CTRL,
                        origin="merge-request:mr1", idempotency_key="m1")
    s.close()
    script = tmp_path / "child.py"
    script.write_text(CP11_CHILD.format(root=str(Path(__file__).resolve().parents[2])))
    assert subprocess.run([sys.executable, str(script), str(db), str(journal), step], timeout=180).returncode == 9
    target = TruthTarget(journal)
    performed_at_kill = target.journal().count(iid)
    s2 = SqliteStateStore(db)                                                # the restarted plane
    eng2, d2 = setup(s2, target)
    with s2.read() as u:
        rows = [x for x in u.outbox.items() if x.effect == "intent.execute"]
    ex = SideEffectExecutor(eng2, {"MERGE": target}, clock=d2.clock)
    for _ in range(2):                                                       # replay the outbox twice
        for row in rows:
            ex.handle(row)
        d2.drain()
    recover_intents(eng2)                                                    # C02.7 step 7
    for _ in range(2):
        d2.drain()
    for _ in range(4):                                                       # settle window, two agreeing lookups
        if intent_state(s2, iid) != "UNKNOWN":
            break
        d2.clock.t += 200
        d2.reconciler.reconcile_pending()
    final = intent_state(s2, iid)
    performed = target.journal().count(iid)
    assert performed <= 1, f"{step}: performed {performed} times"            # at most once per intent | AT-FR-CP-11: NEGATIVE operation-performed-at-most-once-per-intent
    assert final in ("CONFIRMED", "ABORTED", "MISMATCH"), (step, final)  # AT-FR-CP-11: POSITIVE every-intent-confirmed-aborted-or-escalated
    if performed:
        assert final == "CONFIRMED", (step, final)                           # the true external state
    elif step == "after_claim":
        # killed after the claim and before the call's time was recorded. The executor commits that time, at the version it
        # read, before it calls, so no call was made and a paused executor's write is refused once the intent has moved
        # (CORE-04): the settle window starts at the recovery, and two lookups after it confirm the absence (I05)
        assert final == "ABORTED", (step, final)
        evs = [e for e in s2.iter_events() if e.envelope["subject"]["id"] == iid]
        claimed = next(e for e in evs if e.transition_id == "I01").envelope["subject"]["version"]
        with pytest.raises(Conflict):
            eng2.record_data("side_effect_intent", iid, {"attempt": 1, "executed_at": 1.0}, expected_version=claimed,
                             project_id=PRJ, actor={"kind": "service", "id": "C02.side_effect_executor"}, note="attempt")
        assert [e.transition_id for e in evs if e.transition_id][-1] == "I05"
        assert target.journal().count(iid) == 0
    else:
        assert final == "ABORTED", (step, final)                             # confirmed absent: never performed
    if step in ("before_claim", "after_claim", "after_attempt_record", "in_call_before_effect"):
        assert performed_at_kill == 0
    else:
        assert performed_at_kill == 1
    s2.close()


def test_at_fr_cp_11_an_intent_the_target_cannot_settle_is_escalated_never_retried(tmp_path):
    """Proves AT-FR-CP-11 (escalated branch): an executor killed after the call on a target that cannot confirm
    presence or absence (observation INDETERMINATE) leaves the intent MISMATCH with an owner escalation effect
    recorded, the operation performed once and never again, however often the outbox is replayed."""
    from asmh.core.api import SqliteStateStore
    from asmh.core.intents import recover_intents, submit_intent
    from tests.dev.test_side_effects import CTRL, PRJ, intent_state, setup
    import subprocess
    import sys
    from pathlib import Path
    db, journal = tmp_path / "s.db", tmp_path / "journal"
    s = SqliteStateStore(db)
    eng, _ = setup(s, TruthTarget(journal))
    iid = submit_intent(eng, "MERGE", "repo:main", {"candidate": "c1"}, project_id=PRJ, actor=CTRL,
                        origin="merge-request:mr1", idempotency_key="m1")
    s.close()
    script = tmp_path / "child.py"
    script.write_text(CP11_CHILD.format(root=str(Path(__file__).resolve().parents[2])))
    assert subprocess.run([sys.executable, str(script), str(db), str(journal), "after_effect_before_receipt"],
                          timeout=180).returncode == 9
    target = TruthTarget(journal, observed="INDETERMINATE")
    s2 = SqliteStateStore(db)
    eng2, d2 = setup(s2, target)
    for _ in range(2):
        d2.drain()
    recover_intents(eng2)
    for _ in range(2):
        d2.drain()
    assert intent_state(s2, iid) == "MISMATCH" and target.journal().count(iid) == 1  # AT-FR-CP-11: NEGATIVE unsettleable-intent-escalated-never-retried
    evs = [e for e in s2.iter_events() if e.envelope["subject"]["id"] == iid and e.transition_id]
    assert evs[-1].transition_id == "I09"                                      # effects: escalation.create
    s2.close()


# ============================================================================================ AT-NFR-AU-01 (S1.1.1)
def test_at_nfr_au_01_chain_verification_passes_and_the_audit_retention_policy_is_configured(tmp_path,
                                                                                             identity_keys):
    """Proves AT-NFR-AU-01: (1) chain verification passes on the composed plane's durable store after a real flow
    (request to a running build task: approvals, policy decisions, leases, runs in the log): C02.7 recovery verifies
    the whole hash chain (chain_ok, not read-only) and a fresh replay equals the live projections; the log has no
    deletion path (the SQLite events table refuses UPDATE and DELETE); (2) the retention policy is configured: the
    audit class (EVIDENCE_AUDIT) has the default audit period of 7 years (2555 days); the retention job keeps an audit
    record readable until the period ends, then crypto-shreds only its content and keeps its digest and metadata (the
    digest still verifies the original); an organisation's configured period (10 years) replaces the default."""
    import hashlib
    import sqlite3
    from asmh.core.api import SqliteStateStore
    from asmh.core.transitions import rebuild
    from asmh.security.api import SigningService
    from asmh.security.privacy import DEFAULT_RETENTION_DAYS, Kms, ProtectedStore
    from tests.dev.test_evidence import TRUST
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    p = Platform(s)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    types = {e.type for e in s.iter_events()}
    assert {"approval.decided", "project.transitioned", "task.transitioned", "run.transitioned",
            "request.rejected"} <= types, types                          # approvals, decisions, refusals logged
    out = p.cp.recovery().start()
    assert out.chain_ok and not out.read_only  # AT-NFR-AU-01: POSITIVE recovery-verifies-whole-chain
    with s.read() as u:
        live = u.projections.digest()
    assert rebuild(s) == live
    s.close()
    with sqlite3.connect(path) as c:
        for sql in ("DELETE FROM events", "UPDATE events SET payload = '{}'"):
            with pytest.raises(sqlite3.DatabaseError):
                c.execute(sql)
    # (2) the audit retention period
    assert DEFAULT_RETENTION_DAYS["EVIDENCE_AUDIT"] == 7 * 365
    day = 86400.0
    now = {"t": 1_800_000_000.0}
    clock = lambda: now["t"]  # noqa: E731
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    kms = Kms(tmp_path / "kms.db", clock=clock, backup_window_s=7 * day)
    prj, org = "prj_" + "0" * 26, "prj_" + "1" * 26
    store = ProtectedStore(tmp_path / "data.db", kms, clock=clock, retention_days={(org, "EVIDENCE_AUDIT"): 3650})
    content = b"tier 2 access log entry"
    a = store.write(prj, "EVIDENCE_AUDIT", content)
    b = store.write(org, "EVIDENCE_AUDIT", content)
    now["t"] += 2554 * day
    assert store.retention_job(signer=signer) == []  # AT-NFR-AU-01: NEGATIVE audit-record-not-shredded-before-period
    assert store.read(prj, a) == content and store.read(org, b) == content        # retained for the audit period  # AT-NFR-AU-01: POSITIVE audit-record-readable-through-the-default-period
    now["t"] += 2 * day
    outs = store.retention_job(signer=signer)
    assert len(outs) == 1
    rec = store.get(a)
    assert rec.status == "SHREDDED" and rec.content_digest == "sha256:" + hashlib.sha256(content).hexdigest()
    assert store.read(org, b) == content                                          # the configured 10 years  # AT-NFR-AU-01: POSITIVE configured-organisation-period-replaces-default
    now["t"] += (3650 - 2556 + 1) * day
    store.retention_job(signer=signer)
    assert store.get(b).status == "SHREDDED"
