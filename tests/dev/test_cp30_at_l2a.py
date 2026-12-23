"""Checkpoint 30 evidence lane L2a (review checkpoint 29, E06): the missing clause parts of seven PARTIAL rows of
candidates/integration/phase1-requirement-map.json, each driven through the production path at the AT's required
level, with a marked POSITIVE (the clause holds) and a marked NEGATIVE (the violating case is refused) assertion.

* AT-FR-TG-02 (COMPONENT): the scheduler DOES lease a task when every lease guard holds (deterministic, and as a
  property over the same random worlds the existing never-violates property uses), and each single guard violation
  (dependency not SUCCEEDED, an unreconciled intent of a dependency, runtime negotiation refused, the task not READY)
  keeps exactly that task unleased until the guard holds again.
* AT-FR-POL-10 (COMPONENT): validate_contracts CHK-03 (the frozen baseline validator, unmodified) passes on the K4
  OpenAPI document the production authorizer enforces (asmh.policy.authz.openapi), and detects a run endpoint declared
  for a human principal in that document; a run token is accepted on its own run endpoint, a human token on a human
  endpoint, a grant with the current binds digest commits.
* AT-FR-RT-15 (COMPONENT): through the first runtime's (Pi's) own edit tool, a two-step refactor whose first step
  alone leaves the file unparseable is accepted as one batch, while that first step sent alone is refused with the file
  unchanged.
* AT-FR-SM-11 (COMPOSED): on the composed ControlPlane, lease expiry (with and without a control-plane crash) and a
  resume refusal (a SUSPENDED run whose runtime cannot resume a session, resumed by the owner's K4 resume) each produce
  a RESTART run from the run's last checkpoint with restart_of set, and the old run is never resumed.
* AT-FR-SM-07 (COMPOSED), POLICY type: a new signed bundle version invalidates exactly the task with a POLICY dependency on
  the old bundle and its dependant and stales the approvals bound to the old bundle, in the announcement's transaction.
  (DECISION, COMMIT and TEST new versions are never announced by production code: the row stays PARTIAL, see the map.)
* AT-FR-VR-33 (COMPOSED): APV-03..06 caught by journey and exploration on the composed verification plane; the correct
  product passes; APV-17 and K-P06 refused by the plane's own manifest registry.

Long tests: the VR-33 composed sessions run the real product and the Chromium adapter in Docker (about 12 minutes for
the five VR-33 tests together).
"""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.core.api import PolicyDenied, new_id

ROOT = Path(__file__).resolve().parents[2]


# ============================================================================================ AT-FR-TG-02
def _ready_world():
    """A's real scheduler on the engine (tests/dev/test_scheduler.py World) with the three lease guards owned by other
    components (capability register, runtime negotiation, budget reservation) switched per task by the test."""
    from tests.dev.test_at_core import _guarded_world
    w = _guarded_world()
    w.set("project", w.prj, "DISCOVERY")
    return w


GUARD_CASES = ("dependency-not-succeeded", "dependency-intent-unreconciled", "runtime-negotiation-refused",
               "capability-unavailable", "budget-not-reserved", "project-on-hold")


@pytest.mark.parametrize("case", GUARD_CASES)
def test_at_fr_tg_02_a_task_is_leased_once_every_guard_holds_and_not_while_one_is_violated(case):
    """AT-FR-TG-02, both directions on A's real scheduler: a READY-able PLANNING task whose dependency SUCCEEDED,
    whose dependency's side-effect intent is CONFIRMED, and whose runtime/capability/budget guards pass is LEASED by
    one tick. The same task with exactly one guard violated (`case`) is NOT leased however often the scheduler runs;
    restoring that one guard makes the next tick lease it (so the violated guard, nothing else, held it back)."""
    from tests.dev.test_scheduler import snapshot, oracle_may_lease
    w = _ready_world()
    dep = w.task("PLANNING")
    w.sched.tick()
    w.set("task", dep, "SUCCEEDED")
    intent = new_id("int")
    from tests.dev.test_scheduler import SVC
    w.eng.create("side_effect_intent", intent, project_id=w.prj, actor=SVC, idempotency_key="c",
                 data={"task_id": dep})
    w.set("side_effect_intent", intent, "CONFIRMED")
    t = w.task("PLANNING", deps=[dep])
    flags = w.flags.setdefault(t, {})
    if case == "dependency-not-succeeded":
        w.set("task", dep, "RUNNING")
    elif case == "dependency-intent-unreconciled":
        w.set("side_effect_intent", intent, "UNKNOWN")
    elif case == "runtime-negotiation-refused":
        flags["runtime_negotiable"] = False
    elif case == "capability-unavailable":
        flags["capability_available"] = False
    elif case == "budget-not-reserved":
        flags["budget_reserved"] = False
    elif case == "project-on-hold":
        w.set("project", w.prj, on_hold=True)
    for _ in range(3):
        moved = w.sched.tick()
        assert t not in moved["T03"] and w.state("task", t) != "LEASED", (case, moved)  # AT-FR-TG-02: NEGATIVE task-with-one-violated-guard-never-leased
    # restore exactly that guard: the next tick leases the task
    if case == "dependency-not-succeeded":
        w.set("task", dep, "SUCCEEDED")
    elif case == "dependency-intent-unreconciled":
        w.set("side_effect_intent", intent, "CONFIRMED")
    elif case == "project-on-hold":
        w.set("project", w.prj, on_hold=False)
    else:
        flags.clear()
    before = snapshot(w)
    assert oracle_may_lease(before, t)                         # the independent oracle agrees every guard holds now
    moved = w.sched.tick()
    assert t in moved["T03"] and w.state("task", t) == "LEASED", (case, moved)  # AT-FR-TG-02: POSITIVE task-satisfying-every-guard-is-leased


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.sampled_from(["IMPLEMENTATION", "DESIGN", "DISCOVERY", "REQUIREMENTS"]),
       st.lists(st.tuples(st.sampled_from(["APPROVED", "PROPOSED"]), st.integers(1, 2), st.booleans()),
                min_size=3, max_size=3),
       st.lists(st.tuples(st.sampled_from(["DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN",
                                           "IMPLEMENTATION", "REPAIR", "VERIFICATION_JOB"]),
                          st.lists(st.integers(0, 7), max_size=2), st.integers(0, 2), st.booleans(),
                          st.sampled_from(["main", "b"]), st.booleans()), min_size=1, max_size=8),
       st.lists(st.one_of(
           st.tuples(st.just("tick")),
           st.tuples(st.just("approve"), st.integers(0, 2), st.sampled_from(["APPROVED", "PROPOSED"]), st.booleans()),
           st.tuples(st.just("version"), st.integers(0, 2), st.integers(1, 2)),
           st.tuples(st.just("dep_state"), st.integers(0, 7), st.sampled_from(["SUCCEEDED", "FAILED_TERMINAL",
                                                                              "RUNNING", "CANCELLED"])),
           st.tuples(st.just("intent"), st.integers(0, 7), st.sampled_from(["INTENDED", "UNKNOWN", "CONFIRMED"])),
           st.tuples(st.just("flag"), st.integers(0, 7),
                     st.sampled_from(["capability_available", "runtime_negotiable", "budget_reserved"]),
                     st.booleans())), min_size=1, max_size=20))
def test_at_fr_tg_02_property_every_task_satisfying_every_guard_is_leased(start, req_init, specs, steps):
    """AT-FR-TG-02 positive as a property (the never-violates property of tests/dev/test_at_core.py alone is passed by
    a scheduler that never leases): over random projects, requirements, task graphs, dependency outcomes, intents and
    the three foreign lease guards, after every tick each task that, BEFORE the tick, was PENDING/BLOCKED/READY and
    satisfied the independent oracle (tests/dev/test_scheduler.py oracle_may_lease) and its foreign guards is LEASED,
    except a builder whose working tree another builder holds or wins in the same tick (FR-TG-07 single writer)."""
    from tests.dev.test_scheduler import AC, PLANNER_P, REF, SVC, VC
    from tests.dev.test_scheduler import oracle_may_lease, snapshot
    from tests.dev.test_at_core import _guarded_world
    w = _guarded_world()
    w.set("project", w.prj, start)
    reqs = [w.requirement(state=a, version=v, stale=stale, criteria=[1, 2]) for a, v, stale in req_init]
    tasks = []
    for kind, deps, rq, good, tree, controller in specs:
        deps = [tasks[d] for d in deps if d < len(tasks)]
        tasks.append(w.task(kind, deps=deps, refs=[REF(reqs[rq], 2 if rq == 2 else 1)],
                            criteria=[AC(reqs[rq], 1) if good else AC(reqs[rq], 7)], tree=tree,
                            created_by=VC if controller else PLANNER_P))
    intents = {}
    for s in steps:
        if s[0] == "tick":
            before = snapshot(w)
            w.sched.tick()
            after = snapshot(w)
            held = {(d["data"].get("tree", "main")) for tid, d in before["task"].items()
                    if d["state"] in ("LEASED", "RUNNING") and d["data"]["role"] == "builder"
                    and d["data"]["workspace"] == "rw"}
            due = [tid for tid, d in before["task"].items()
                   if d["state"] in ("PENDING", "BLOCKED", "READY") and oracle_may_lease(before, tid)
                   and all(w.flags.get(tid, {}).get(n, True) for n in ("capability_available", "runtime_negotiable",
                                                                       "budget_reserved"))]
            missed = []
            won = set()
            for tid in due:
                d = before["task"][tid]["data"]
                writer = d["role"] == "builder" and d["workspace"] == "rw"
                if after["task"][tid]["state"] == "LEASED":
                    if writer:
                        won.add(d.get("tree", "main"))
                    continue
                if writer and (d.get("tree", "main") in held):
                    continue
                missed.append(tid)
            missed = [tid for tid in missed if not (before["task"][tid]["data"]["role"] == "builder"
                                                    and before["task"][tid]["data"].get("tree", "main") in won)]
            assert missed == [], [(t, before["task"][t]["state"], before["task"][t]["data"]["kind"]) for t in missed]  # AT-FR-TG-02: POSITIVE every-task-satisfying-every-guard-leased-property
        elif s[0] == "approve":
            w.set("requirement", reqs[s[1]], s[2], stale=s[3])
        elif s[0] == "version":
            w.set("requirement", reqs[s[1]], version=s[2])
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


# ============================================================================================ AT-FR-POL-10
def _validator():
    spec = importlib.util.spec_from_file_location("asmh_cp30_validate_contracts",
                                                  ROOT / "design/baseline/tools/validate_contracts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def chk03_model():
    """The frozen baseline validator (design/baseline/tools/validate_contracts.py, unmodified; its load_model only
    reads) with the K4 OpenAPI document replaced by the one the production authorizer loads and enforces (checkpoint
    30, owner decision 5: the frozen document plus the approved CR-0040 overlay operations, with their request schemas)."""
    from asmh.policy.authz import api_request_schema_files, enforced_openapi
    v = _validator()
    m = v.load_model(str(ROOT / "design/baseline"))
    m["openapi"] = copy.deepcopy(enforced_openapi())
    m["schemas"] = {**m["schemas"], **copy.deepcopy(api_request_schema_files())}
    return v, m


def test_at_fr_pol_10_chk03_passes_on_the_enforced_k4_document_and_detects_a_human_run_endpoint(chk03_model):
    """AT-FR-POL-10 first clause: validate_contracts CHK-03 (x-asmh-permission on every operation, principal/security
    match, run endpoints run_self with fencing, Idempotency-Key, request bodies, roles, SoD, B2/K1/OpenAPI parity)
    reports no error on the document asmh.policy.authz enforces. The same check on that document with one run endpoint
    re-declared for a human principal, or one human operation without its x-asmh-permission, reports exactly it."""
    from asmh.policy.authz import enforced_openapi
    v, m = chk03_model
    assert enforced_openapi()["paths"] == m["openapi"]["paths"]        # the model holds the enforced document
    errors = v.chk03(m)
    assert errors == [], errors  # AT-FR-POL-10: POSITIVE chk03-passes-on-the-enforced-k4-document
    bad = copy.deepcopy(m)
    bad["openapi"]["paths"]["/v1/runs/{runId}/result"]["post"]["x-asmh-permission"]["principal"] = "human"
    bad["openapi"]["paths"]["/v1/projects/{projectId}/releases"]["post"].pop("x-asmh-permission")
    found = v.chk03(bad)
    assert any("POST /v1/runs/{runId}/result" in e for e in found) and \
        any("POST /v1/projects/{projectId}/releases: no x-asmh-permission" in e for e in found), found  # AT-FR-POL-10: NEGATIVE chk03-detects-human-principal-on-run-endpoint


def test_at_fr_pol_10_the_right_principal_is_accepted_on_its_own_endpoints():
    """AT-FR-POL-10 positive side of the token clauses (the refusals are tests/dev/test_api_authz.py): the production
    ApiAuthorizer authorizes a run token on its own run's run endpoints with the current fencing token, and an owner's
    human token on a human endpoint; the same run token on that human endpoint is refused."""
    from asmh.policy.api import ApiAuthorizer, Forbidden, HumanToken, RunToken
    run, prj = "run_01J00000000000000000000000", "prj_01J00000000000000000000000"
    az = ApiAuthorizer(current_fencing=lambda r: 7 if r == run else None, record_role=lambda p, i, f: None)
    key = {"Idempotency-Key": "k-cp30-pol10-0001"}
    ok = az.authorize("POST", f"/v1/runs/{run}/heartbeat", RunToken(run, prj, 7), headers=key,
                      body={"run_id": run, "lease_id": "lse_" + "1" * 26, "fencing_token": 7,
                            "idempotency_key": f"{run}:7:hb:1", "ts": "2026-12-23T09:00:00Z"})
    assert ok.principal == {"id": run, "kind": "agent_role"} and ok.roles_used == {"run_self"} and ok.path_params["runId"] == run, ok  # AT-FR-POL-10: POSITIVE run-token-accepted-on-its-own-run-endpoint
    human = HumanToken("olivia", frozenset(), {prj: frozenset({"owner"})})
    h = az.authorize("POST", f"/v1/projects/{prj}:hold", human, headers=key, body={"reason": "owner hold"})
    assert h.principal == {"id": "olivia", "kind": "human"} and "owner" in h.roles_used  # AT-FR-POL-10: POSITIVE human-token-accepted-on-human-endpoint
    with pytest.raises(Forbidden, match="run token"):  # AT-FR-POL-10: NEGATIVE run-token-refused-on-human-endpoint
        az.authorize("POST", f"/v1/projects/{prj}:hold", RunToken(run, prj, 7), headers=key, body={"reason": "x"})


# ============================================================================================ AT-FR-RT-15
from tests.dev.test_pi_adapter import Env, pi_image  # noqa: E402,F401  (Pi's real adapter; Docker image fixture)

REFACTOR_BASE = "def area(w, h):\n    return w * h\n\n\nprint(area(2, 3))\n"
# a two-step refactor (rename + new parameter): step 1 alone opens a call that only step 2 closes
REFACTOR = [(2, 2, "    return scale(w * h,"), (3, 3, "                 1)\n\n\ndef scale(x, k):\n    return x * k\n")]
REFACTOR_AFTER = ("def area(w, h):\n    return scale(w * h,\n                 1)\n\n\ndef scale(x, k):\n"
                  "    return x * k\n\n\nprint(area(2, 3))\n")


def test_at_fr_rt_15_pi_accepts_a_two_step_refactor_unparseable_between_steps_and_refuses_the_step_alone(pi_image,
                                                                                                      tmp_path):
    """AT-FR-RT-15 second clause on the first runtime (Pi, its real container tool path): an edit batch of two line-range
    edits whose intermediate state (after the first step) does not parse is judged on the batch result and applied;
    the file is exactly the refactored text. The first step sent alone (the same unparseable intermediate) is refused,
    the file stays byte-identical and the answer shows the would-be result and the original."""
    env = Env(tmp_path, [])
    try:
        ws = env.ws
        p = ws / "geometry.py"
        p.write_text(REFACTOR_BASE)
        p.chmod(0o666)
        alone = env.adapter.tool(ws, "edit", {"path": p.name, "edits": [list(REFACTOR[0])]})
        assert not alone.get("applied") and "E999" in str(alone.get("findings")) and p.read_text() == REFACTOR_BASE \
            and alone.get("would_be") and alone.get("original"), alone  # AT-FR-RT-15: NEGATIVE first-step-alone-unparseable-refused-file-unchanged
        batch = env.adapter.tool(ws, "edit", {"path": p.name, "edits": [list(e) for e in REFACTOR]})
        assert batch.get("applied") and p.read_text() == REFACTOR_AFTER, (batch, p.read_text())  # AT-FR-RT-15: POSITIVE two-step-refactor-unparseable-between-steps-accepted
    finally:
        env.close()


# ============================================================================================ AT-FR-SM-11
def _run_events_after(store, run_id, state):
    """The transitions of `run_id` committed after it reached `state` (none, for a run that is never resumed)."""
    seen, after = False, []
    for e in store.iter_events():
        if e.subject_id != run_id or e.type != "run.transitioned":
            continue
        to = ((e.payload or {}).get("projection") or {}).get("state")
        if seen:
            after.append((e.transition_id, to))
        elif to == state:
            seen = True
    return seen, after


@pytest.mark.parametrize("crash", [False, True], ids=["lease-expiry", "control-plane-crash"])
def test_at_fr_sm_11_composed_lease_expiry_restarts_from_the_checkpoint_and_never_resumes(crash, tmp_path):
    """AT-FR-SM-11 on the composed ControlPlane over the durable SQLite store: a scheduler-leased build run writes two
    checkpoints through the plane's checkpoint writer; its lease then expires, either on the running plane (the lease
    reaper, R14 + T08) or after a control-plane crash (a new plane on the same file, its recovery manager). The next
    scheduler lease starts a NEW run, mode RESTART, restart_of the expired run, from its LAST checkpoint (seq 2). The
    expired run is never resumed: after the restart it is still EXPIRED and no transition of it follows EXPIRED."""
    from asmh.core.api import SqliteStateStore
    from tests.dev.test_integration_flow import Platform, _workspace, run_task, to_implementation
    path = tmp_path / "s.db"
    s, ws = SqliteStateStore(path), _workspace(tmp_path)
    p = Platform(s, workspace_of=lambda run: ws)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "d" * 64)
    last = p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "e" * 64)
    assert last["seq"] == 2
    if crash:
        s.close()                                                               # crash: nothing in memory survives
        s = SqliteStateStore(path)
        q = Platform(s, p.clock, workspace_of=lambda run: ws)
        q.prj = p.prj
        assert q.cp.recovery().start().chain_ok and q.state("task", impl) == "RUNNING"
        q.clock.advance(seconds=q.cp.lease_ttl + 1)
        assert impl in q.cp.recovery().start().expired
    else:
        q = p
        q.clock.advance(seconds=q.cp.lease_ttl + 1)
        q.cp.leases.reap()
    assert q.state("execution_run", run) == "EXPIRED" and q.state("task", impl) == "READY"
    q.tick()
    t = q.proj("task", impl)
    new = q.proj("execution_run", t.data["current_run_id"])
    assert (new.entity_id != run, new.data["mode"], new.data["restart_of"], new.data["checkpoint_seq"]) == \
        (True, "RESTART", run, last["seq"]), new.data  # AT-FR-SM-11: POSITIVE expired-run-restarted-from-last-checkpoint
    seen, after = _run_events_after(s, run, "EXPIRED")
    assert seen and after == [] and q.state("execution_run", run) == "EXPIRED", after  # AT-FR-SM-11: NEGATIVE expired-run-never-resumed
    s.close()


def test_at_fr_sm_11_composed_resume_refusal_restarts_from_the_checkpoint_and_never_resumes(tmp_path, base_registry):
    """AT-FR-SM-11 resume refusal on the composed ControlPlane (the plane of tests/dev/test_cp26_pol08_cr0027.py:
    ControlPlane.run_endpoints with B's policy engine over the signed base bundle, a durable SQLite store): the run is
    SUSPENDED on a checkpoint the plane takes itself (T07 at the FR-POL-08 rejection limit). Its runtime declared no
    session resume, so when the owner's K4 resume (T11) makes the task READY and the scheduler leases it (T03), the
    resume is refused by the run machine (R06's resume_supported fails; R08 supersedes the run in the lease transaction)
    and a NEW run, mode RESTART, restart_of the suspended run, starts from that run's last checkpoint. The suspended
    run is never resumed: it is SUPERSEDED, it never passes through RESUMING, and its old lease is refused."""
    from asmh.adapters.sdk import lease_lost
    from asmh.core.api import thaw
    from tests.dev.test_cp26_pol08_cr0027 import World
    from tests.dev.test_cp26_pol08_suspension import call, settle
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    old = w.p.proj("execution_run", w.run)
    assert old.state == "SUSPENDED" and w.p.state("task", w.impl) == "SUSPENDED"
    seq = thaw(old.data).get("checkpoint_seq")
    assert isinstance(seq, int) and seq >= 1                                   # the plane checkpointed the run
    r = w.k4(w.api(), f"/tasks/{w.impl}:resume", {"note": "owner resumes"}, "k-cp30-sm11-resume-1")
    assert r.status == 202 and w.p.state("task", w.impl) == "READY", r.body
    w.p.tick()
    t = w.p.proj("task", w.impl)
    new = w.p.proj("execution_run", t.data["current_run_id"])
    assert (t.state, new.entity_id != w.run, new.data["mode"], new.data["restart_of"], new.data["checkpoint_seq"]) == \
        ("LEASED", True, "RESTART", w.run, seq), (t.state, new.data)  # AT-FR-SM-11: POSITIVE resume-refused-run-restarted-from-checkpoint
    seen, after = _run_events_after(w.p.store, w.run, "SUSPENDED")
    assert seen and [to for _, to in after] == ["SUPERSEDED"] and w.p.state("execution_run", w.run) == "SUPERSEDED", \
        after  # AT-FR-SM-11: NEGATIVE resume-refused-run-superseded-never-resuming
    hb = call(w.b2, "heartbeat", w.run, w.bearer, w.lease, {"ts": w.p.clock.iso()})
    assert lease_lost(hb.status, hb.body), hb.body


# ============================================================================================ AT-FR-SM-07
from tests.dev.test_run_permissions import ask_bundle  # noqa: E402,F401  (B's signed ASK bundle fixture)


def test_at_fr_sm_07_a_new_policy_bundle_version_invalidates_exactly_its_linked_tasks_and_stales_its_approvals(
        policy_trust, policy_keys, ask_bundle, tmp_path):
    """AT-FR-SM-07, POLICY dependency type on the composed ControlPlane (the requirement type is
    tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds):
    B's registry activates a new signed bundle version; the plane's activation hook (ControlPlane.announce_policy_bundle,
    A's composed Replanner) announces it as a new POLICY version and, in that announcement's transaction, moves
    exactly the task whose POLICY dependency names the old bundle and its dependant to INVALIDATED (T20), moves the
    ASK approvals bound to the old bundle to STALE (A04, B's binds-digest guard), and leaves an unrelated task as it
    was. Every T20/A04 event is caused by the announcement record's event (one transaction, FR-GT-05)."""
    from asmh.policy.api import PolicyBundleRegistry, run_permission_decider
    from tests.dev.k5_fixtures import k5_project
    from tests.dev.test_cp22_full_policy import CTX as PCTX, _approvals, _plane, _v2
    from tests.dev.test_run_permissions import request, run_view
    registry = PolicyBundleRegistry(policy_trust)
    registry.load(ask_bundle)
    store, p = _plane(registry)
    svc = {"id": "asmh-scheduler", "kind": "service"}
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor=svc, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia",
                                    "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                    "wall_seconds": 3600}}))
    v1 = registry.active()[0].ref()["digest"]
    from tests.dev.k5_fixtures import k5_task

    def task(**extra):
        tid = new_id("tsk")
        p.eng.create("task", tid, project_id=pid, actor=svc, idempotency_key="c",
                     data=k5_task(project_id=pid, **extra))
        return tid
    linked = task(dependency_refs=[{"type": "POLICY", "id": "policy_bundle", "version": v1}])
    dependant = task(depends_on=[linked])
    unrelated = task()
    dec = run_permission_decider(p.cp.policy_engine, context_of=lambda r: {**PCTX, "project": {**PCTX["project"],
                                                                                                "id": pid}},
                                 approvals=p.cp.approvals)
    dec.decide(run_view(project_id=pid), request("shell", {"command": "make"}))
    (ask,) = [r[1] for r in _approvals(store)]
    head = len(list(store.iter_events()))
    registry.load(_v2(ask_bundle, policy_keys, tmp_path))       # the activation hook announces the new version
    with store.read() as u:
        states = {t: u.projections.get("task", t).state for t in (linked, dependant, unrelated)}
        events = list(u.events.since(head))
    assert {t: s for t, s in states.items() if t != unrelated} == {linked: "INVALIDATED", dependant: "INVALIDATED"} \
        and dict(_approvals_state(store))[ask] == "STALE", (states, _approvals_state(store))  # AT-FR-SM-07: POSITIVE policy-version-invalidates-linked-tasks-and-stales-bound-approvals
    assert states[unrelated] == "PENDING", states  # AT-FR-SM-07: NEGATIVE unlinked-task-untouched-by-policy-version
    ann = [e for e in events if (((e.payload or {}).get("projection") or {}).get("data") or {}).get("type") == "POLICY"]
    moved = [e for e in events if e.transition_id in ("T20", "A04")]
    assert ann and {e.subject_id for e in moved} >= {linked, dependant, ask} and \
        all(e.envelope.get("causation_id") in {a.id for a in ann} | {m.id for m in moved} for e in moved)
    registry.close()


def _approvals_state(store):
    with store.read() as u:
        return [(a.entity_id, a.state) for a in u.projections.list("approval")]


# ============================================================================================ AT-FR-VR-33
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401  (B's synthetic-key fixtures)

VR33_JOURNEY_DEFECTS = {"fe_be_mismatch": {"INTERFACE_MISMATCH"},                       # APV-03
                        "no_persistence": {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"},     # APV-04
                        "state_lost_on_restart": {"STATE_LOST_ON_RESTART"},              # APV-05
                        "crash_in_journey": {"CRASH", "SERVER_ERROR"}}                    # APV-06


@pytest.fixture(scope="module")
def vr33_plane(tmp_path_factory, producer, verifier):  # noqa: F811
    """The composed verification plane of tests/dev/test_at_product_plane_browser.py (ControlPlane through the
    integration Platform, asmh.sched.integration.plane.verification_plane, its ProductValidation with the default
    Chromium browser adapter, the real sample product in the Docker product sandbox), the QA-attested manifest
    registered on the plane's own registry, and one RELEASE_CANDIDATE session per seeded defect of APV-03..06 plus
    the correct product."""
    import sys as _sys
    from asmh.core.api import SqliteStateStore
    from asmh.sched.integration.plane import verification_plane
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verification_plane import _ports
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_at_audit_product as TPA
    from test_product_runtime import SERVICES
    tmp = tmp_path_factory.mktemp("vr33-plane")
    (tmp / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp / "ev")
    store = SqliteStateStore(tmp / "plane.db")
    p = IF.Platform(store, evidence=ev)
    IF.to_requirements(p)
    plane = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp, services_of=lambda pid: SERVICES))
    svc = plane.product.service(p.prj)
    m = TPA.at_manifest()
    svc.registry.attest_obligations(m["journeys"] + m["checks"], {"kind": "human", "id": "quinn"})
    svc.registry.register(m, TPA.REQV, produced_by=TPA.AGENT)
    done = {}

    def session(variant):                                   # one session per variant, run when first asked for
        if variant not in done:
            fc = TPA.snapshot(tmp_path_factory.mktemp(f"vr33-{variant or 'correct'}"), variant)
            done[variant] = svc.validate(fc, "RELEASE_CANDIDATE", TPA.REQV, environment=TPA.ENV)
        return done[variant]
    yield p, svc, session, TPA, m
    store.close()
    ev.close()


@pytest.mark.parametrize("variant", list(VR33_JOURNEY_DEFECTS))
def test_at_fr_vr_33_composed_apv03_to_06_caught_by_journey_and_by_exploration(vr33_plane, variant):
    """AT-FR-VR-33 APV-03 (FE/BE mismatch), APV-04 (no persistence), APV-05 (state lost on restart) and APV-06 (crash
    in a journey) on the COMPOSED verification plane (APV-02 is tests/dev/test_at_product_plane_browser.py): each seeded
    defect of the real product fails the QA journey AND is found by the exploratory job on its own (the defect's class
    among the controller bundle's exploration findings); the session FAILS, credits no criterion and opens a routed
    defect ticket."""
    from asmh.verify.service import CONTROLLER
    _p, svc, session, TPA, _m = vr33_plane
    r = session(variant).record
    bundle = svc.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    found = {f["class"] for f in bundle["exploration"]["findings"]}
    assert (r["verdict"], r["journeys"][0]["verdict"], bool(VR33_JOURNEY_DEFECTS[variant] & found),
            TPA.C1 in r["claims"]["verified"], bool(r["defect_tickets"])) == ("FAIL", "FAIL", True, False, True), \
        (r["reasons"], found)  # AT-FR-VR-33: NEGATIVE composed-apv03-to-06-defect-caught-by-journey-and-exploration


def test_at_fr_vr_33_composed_correct_product_passes_and_apv17_k_p06_refused_on_the_planes_registry(vr33_plane):
    """AT-FR-VR-33 on the composed plane's own manifest registry and service: the correct product (same plane, same
    QA-attested manifest) PASSES and its mandatory criterion is verified (the journeys/exploration above are not
    failing everything). APV-17: a manifest that leaves a second mandatory criterion without a mandatory QA-attested
    obligation is refused at registration. K-P06-own-suite-only: an obligation of the candidate's own suite relabelled
    QA_AUTHORED never covers the criterion (refused), and the candidate cannot attest its own obligation."""
    import copy as _copy
    from asmh.core.api import PolicyDenied, ValidationError
    from asmh.verify.manifest import RequirementsView
    _p, svc, session, TPA, m = vr33_plane
    good = session(None).record
    assert (good["verdict"], TPA.C1 in good["claims"]["verified"]) == ("PASS", True), good["reasons"]  # AT-FR-VR-33: POSITIVE composed-correct-product-passes-and-criterion-verified
    two = RequirementsView(TPA.REQV.digest, (TPA.C1, f"{TPA.TPV.REQ}.AC2"),
                           frozenset({TPA.C1, f"{TPA.TPV.REQ}.AC2"}))
    with pytest.raises(ValidationError, match="no mandatory QA-attested"):  # AT-FR-VR-33: NEGATIVE composed-apv17-manifest-without-coverage-refused
        svc.registry.register(_copy.deepcopy(m), two, produced_by=TPA.AGENT)
    # K-P06: the second criterion is covered only by an obligation of the candidate's own suite (not QA-attested),
    # labelled QA_AUTHORED; the plane's v1 journey stays as it is (FR-VR-36 is not what refuses it)
    own = _copy.deepcopy(m)
    j = _copy.deepcopy(m["journeys"][0])
    j.update({"id": "J-own", "criteria": [f"{TPA.TPV.REQ}.AC2"], "source": "QA_AUTHORED"})
    j["steps"] = j["steps"] + [{"do": "expect_listed", "op": "list_expenses"}]
    own["journeys"].append(j)
    with pytest.raises(ValidationError, match="QA-attested"):  # AT-FR-VR-33: NEGATIVE composed-k-p06-own-suite-never-covers-alone
        svc.registry.register(own, two, produced_by=TPA.AGENT)
    with pytest.raises(PolicyDenied):  # AT-FR-VR-33: NEGATIVE composed-candidate-cannot-attest-its-own-obligation
        svc.registry.attest_obligations([j], TPA.AGENT)
