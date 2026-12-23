"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-SM-01 and AT-FR-SM-02 on the COMPOSED control plane.

The older tests (tests/dev/test_task_run_machines.py, tests/dev/test_k2_tables.py) prove the K2 tables on a bare
TransitionEngine whose guards all return True and whose foreign effects are stubs (component level). Here every
transition request goes to the production ControlPlane's own engine (asmh.sched.composition.ControlPlane through the
integration Platform of tests/dev/test_integration_flow.py): its real guard owners, its real in-transaction effects,
its K5 entity checks and its rejection log.

How "listed transitions succeed when guards hold" is shown: an entity is placed in the from-state (a fixture write of
creation/version events, never a transition) and the listed transition is requested with the composed guards. When the
composed guards do not hold for the seeded entity, the refusal must be a PreconditionFailed that names ONLY guard
predicates of that same K2 transition (never "not enabled", never another transition's guard); exactly those
predicates are then made to hold (their composed functions answer True for this one request, restored afterwards) and
the same request must commit to the K2 target state with the plane's real effects. A transition that needs a human
decision (approval A01/A02, waiver W01/W02, requirement Q02/Q06) is seeded with the decided fields its K5 after-state
needs, as the decide path records them.

How "all others are rejected" is shown: for every state pair that K2 does not list, every transition into the target
(or, for a target nothing enters, a transition not enabled from the state) is refused with Conflict "not enabled",
the entity is unchanged and the refusal is logged as request.rejected in the hash-chained log."""
from __future__ import annotations

import contextlib

import pytest

from asmh.core.api import thaw
from asmh.core.interfaces import Conflict, PreconditionFailed, new_id
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import Command
from tests.dev.k5_fixtures import k5_decided, k5_entity
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import SVC, Platform, crit, evidence, to_implementation  # noqa: F401

K2 = k2()
PREFIX = {"task": "tsk", "execution_run": "run", "approval": "apr", "waiver": "apr", "requirement": "req",
          "side_effect_intent": "int", "release": "rel"}
DECIDED = {"A01", "A02", "W01", "W02"}                      # the K5 after-state records the decision (approver, time)
APPROVED_BY = {"Q02", "Q06"}                                 # the K5 APPROVED requirement names its approver
ENGINE_MACHINES = ("execution_run", "approval", "waiver", "requirement", "side_effect_intent")


def _plane(evidence):
    p = Platform(InMemoryStateStore(), evidence=evidence)
    p.rid, _ = to_implementation(p)                          # a real project in IMPLEMENTATION with its own tasks
    return p


def _new_requirement_version(p):
    """C's requirement service: a new DRAFT version of the project's APPROVED requirement (its real content)."""
    elic = p.tasks("ELICITATION")[0]
    return p.req.new_version(p.rid, {**thaw(elic.data), "id": elic.entity_id},
                             {"title": "Approve expense", "statement": "A manager can approve or reject an expense.",
                              "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                              "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                              "assumption_ids": []}, idempotency_key=new_id("evt"))


def _seed(p, machine, state, data=None, eid=None):
    """Fixture write: the entity in `state` (creation and version events only, never a transition)."""
    eng, eid = p.cp.engine, eid or new_id(PREFIX[machine])
    data = {"id": eid, **dict(data or {})} if machine == "requirement" else dict(data or {})
    eng.create(machine, eid, project_id=p.prj, actor=SVC, idempotency_key="seed",
               data=k5_entity(machine, {"project_id": p.prj, **data}))
    cur = p.proj(machine, eid)
    with p.store.transaction() as u:
        eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", p.prj), machine, eid, state,
                          k5_entity(machine, {**dict(cur.data), **data}, state), cur.version, causation_id=None,
                          note="fixture")
    return eid


def _seed_data(tid):
    if tid in DECIDED:
        return k5_decided()
    if tid in APPROVED_BY:
        return {"approver": {"id": "olivia", "kind": "human"}}
    return {}


def _request(p, machine, eid, tid):
    kw = {"payload": {"reason": "LOOP_DETECTED"}} if tid == "T07" else {}    # FR-DT-01: a suspension names why
    return p.cp.engine.transition(Command(machine, eid, tid, p.proj(machine, eid).version, SVC, new_id("evt"), p.prj,
                                          **kw))


@contextlib.contextmanager
def _holding(p, predicates):
    """The composed guard functions of exactly these predicates answer True for one request (restored after)."""
    g = p.cp.engine.guards
    names = [n for n in g if n.split("(")[0] in {x.split("(")[0] for x in predicates}]
    saved = {n: g[n] for n in names}
    g.update({n: (lambda ctx: True) for n in names})
    try:
        yield
    finally:
        g.update(saved)


def _fire_listed(p, machine, eid, tid):
    """Request a listed transition with the composed guards; on a guard refusal, the failed predicates (all of them
    the transition's own) are held and the request repeated. Returns (projection after, failed predicates)."""
    try:
        _request(p, machine, eid, tid)
        return p.proj(machine, eid), []
    except PreconditionFailed as exc:
        failed = sorted({f.split(":")[0].strip() for f in exc.extensions["failed"]})
    with _holding(p, failed):
        _request(p, machine, eid, tid)
    return p.proj(machine, eid), failed


def _rejections(p, eid):
    return [e for e in p.store.iter_events() if e.subject_id == eid and e.type == "request.rejected"]


def _unlisted_requests(machine, s, d):
    m = K2.machines[machine]
    into = [x for x, tr in m.transitions.items() if tr.to == d]
    return into or [next(x for x, tr in m.transitions.items() if s not in tr.from_states)]


# ------------------------------------------------------------------------------------------------ AT-FR-SM-01

def test_at_fr_sm_01_all_144_task_state_pairs_on_the_composed_control_plane(evidence):
    """AT-FR-SM-01 on the composed plane: exactly twelve task states; each of the 144 (from, to) pairs is either a
    K2-listed transition, which commits to its target when its guards hold (and is refused, naming only its own guards,
    while they do not), or an unlisted pair, every request of which is rejected as not enabled, changes nothing and is
    logged as request.rejected."""
    p = _plane(evidence)
    task = K2.machines["task"]
    assert len(task.states) == 12 and len(set(task.states)) == 12
    pairs = [(s, d) for s in task.states for d in task.states]
    listed: dict[tuple, list[str]] = {}
    for tid, tr in task.transitions.items():
        for s in tr.from_states:
            listed.setdefault((s, tr.to), []).append(tid)
    seen, held = 0, 0
    for s, d in pairs:
        if (s, d) in listed:
            for tid in listed[(s, d)]:
                own = {x.split("(")[0] for x in task.transitions[tid].pre}
                t = _seed(p, "task", s)
                after, failed = _fire_listed(p, "task", t, tid)
                assert {f.split("(")[0] for f in failed} <= own, (tid, s, failed)  # AT-FR-SM-01: NEGATIVE listed-transition-refused-only-by-its-own-failing-guards
                assert after.state == d, (tid, s, d, after.state, failed)  # AT-FR-SM-01: POSITIVE listed-transition-commits-when-guards-hold
                held += bool(failed)
        else:
            t = _seed(p, "task", s)
            before = p.proj("task", t)
            for tid in _unlisted_requests("task", s, d):
                with pytest.raises(Conflict, match="not enabled"):  # AT-FR-SM-01: NEGATIVE unlisted-pair-rejected
                    _request(p, "task", t, tid)
            assert p.proj("task", t) == before and len(_rejections(p, t)) == len(_unlisted_requests("task", s, d))  # AT-FR-SM-01: NEGATIVE unlisted-pair-rejection-logged-and-no-effect
        seen += 1
    assert seen == 144 and sum(len(v) for v in listed.values()) == sum(len(t.from_states)
                                                                       for t in task.transitions.values())
    assert 0 < held < sum(len(v) for v in listed.values())   # some commit on the composed guards as they stand


# ------------------------------------------------------------------------------------------------ AT-FR-SM-02

@pytest.mark.parametrize("machine", ENGINE_MACHINES)
def test_at_fr_sm_02_engine_machine_tables_on_the_composed_control_plane(machine, evidence):
    """AT-FR-SM-02 on the composed plane for the K2 machines whose entities the transition engine holds (execution
    run, approval, waiver, requirement, side-effect intent): every listed (from-state, transition) commits to its K2
    target when its guards hold (refused, naming only its own guards, while they do not), and every (state,
    transition) cell K2 does not enable is rejected as not enabled, with no effect, and logged."""
    p = _plane(evidence)
    m = K2.machines[machine]
    listed = 0
    for tid, tr in m.transitions.items():
        own = {x.split("(")[0] for x in tr.pre}
        for s in sorted(tr.from_states):
            if (machine, tid) == ("requirement", "Q01"):
                # Q01's own effect asks B for a SPEC approval bound to the requirement's reviewed content, so the
                # request is C's real submit (review attached) of a real new version, not a seeded entity
                e = _new_requirement_version(p)
                p.req.submit_spec(e, review=p.req.current_review(e), elicitation_report=None,
                                  idempotency_key=new_id("evt"))
                after, failed = p.proj(machine, e), []
            elif tid == "R10":        # a restart is of the task's CURRENT run (run.create_restart): the run's task
                t = new_id("tsk")
                e = _seed(p, machine, s, {"task_id": t})
                _seed(p, "task", "RUNNING", {"current_run_id": e, "lease_token": 1, "lease_id": "x#1",
                                             "lease_expires": 4_000_000_000.0}, eid=t)
            else:
                e = _seed(p, machine, s, _seed_data(tid))
            if (machine, tid) != ("requirement", "Q01"):
                after, failed = _fire_listed(p, machine, e, tid)
            assert {f.split("(")[0] for f in failed} <= own, (tid, s, failed)  # AT-FR-SM-02: NEGATIVE listed-transition-refused-only-by-its-own-failing-guards
            assert after.state == tr.to, (machine, tid, s, after.state, failed)  # AT-FR-SM-02: POSITIVE listed-transition-commits-when-guards-hold
            listed += 1
    illegal = 0
    for s in m.states:
        for tid, tr in m.transitions.items():
            if s in tr.from_states or tr.from_any:
                continue
            e = _seed(p, machine, s)
            before = p.proj(machine, e)
            with pytest.raises(Conflict, match="not enabled"):  # AT-FR-SM-02: NEGATIVE illegal-transition-rejected
                _request(p, machine, e, tid)
            assert p.proj(machine, e) == before and len(_rejections(p, e)) == 1  # AT-FR-SM-02: NEGATIVE illegal-transition-logged-and-no-effect
            illegal += 1
    assert listed == sum(len(t.from_states) for t in m.transitions.values()) and illegal > 0


def test_at_fr_sm_02_the_release_machine_is_refused_on_the_phase_1_composed_plane(evidence):
    """The release machine is enabled from phase 4 (R31, asmh.core.enablement): on the phase 1 composed plane no
    release entity can be created, so no release transition can be requested at all. Its transition table is checked
    on the K2 model only (tests/dev/test_k2_tables.py, component); the composed release table is a phase 4 proof."""
    from asmh.core.api import PolicyDenied
    p = _plane(evidence)
    with pytest.raises(PolicyDenied, match="disabled until phase 4"):  # AT-FR-SM-02: NEGATIVE release-entity-refused-in-phase-1
        _seed(p, "release", "DRAFT")
    assert not [e for e in p.store.iter_events() if e.envelope["subject"]["type"] == "release"
                and e.type != "request.rejected"]


def test_at_fr_sm_02_the_gate_machine_on_the_composed_control_plane(evidence):
    """The gate machine has no engine entity (K5 keeps a gate's state in its subject): its transitions are the ones
    C14's GateService records over the composed plane (ControlPlane.gates over B's signed evidence store). Every gate
    state the phase 1 plane can reach (PENDING, PASS, STALE, FAIL, BLOCKED) is entered by exactly the K2 edge of the
    composed engine's own gate table, in the hash-chained log; an evaluation with NO K2 edge from the current state
    (STALE from BLOCKED: G07 is not enabled there) is refused and the gate stays where it is. WAIVED (G06, G08) needs
    a waiver, and waivers are off in phase 1 (their table is the component test tests/dev/test_gate_evaluator.py)."""
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.thread.api import CurrentVersions
    from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence
    from tests.dev import test_integration_flow as IF
    p = _plane(evidence)
    gate_k2 = p.cp.engine.k2.machine("gate")
    edges = {tid: (set(t.from_states) | ({"*"} if t.from_any else set()), t.to) for tid, t in gate_k2.transitions.items()}
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    ctx = ApplicabilityContext("MEDIUM", {"CODE"})
    inputs = {"x": GateInputs("PRE_STAGING_CHECKS", ctx, current)}
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs["x"], evidence_store=evidence.store(p.prj))
    ids = {}
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        rec = gate_evidence(p.prj, item)
        evidence.store(p.prj).append_evidence(evidence.producer.produce(rec))
        ids[item] = rec["id"]
    rel = new_id("rel")
    full = dict(required_artifacts=GART)
    steps = [({}, "PENDING"), (full, "PASS"), (dict(full, stale_bindings=("requirement/x",)), "STALE"),
             (full, "PASS"), (dict(full, blocked_inputs=("design",)), "BLOCKED")]
    seen = []
    for kw, want in steps:
        inputs["x"] = GateInputs("PRE_STAGING_CHECKS", ctx, current, **kw)
        prev = (svc.status(rel).get("gates", {}).get("ARCHITECTURE") or {}).get("state")
        ev, moves = svc.record(rel, "ARCHITECTURE")
        seen.append((prev, ev.state, moves))
    # the gate leaves BLOCKED only by an edge K2 lists; STALE has none from BLOCKED
    inputs["x"] = GateInputs("PRE_STAGING_CHECKS", ctx, current, **dict(full, stale_bindings=("requirement/x",)))
    ev, moves = svc.record(rel, "ARCHITECTURE")
    stuck = svc.status(rel)["gates"]["ARCHITECTURE"]
    assert ev.state == "STALE" and moves == () and stuck["state"] == "BLOCKED" \
        and "BLOCKED" not in edges["G07"][0]  # AT-FR-SM-02: NEGATIVE gate-transition-without-a-k2-edge-refused-and-the-gate-stays
    inputs["x"] = GateInputs("PRE_STAGING_CHECKS", ctx, current, **full)
    svc.record(rel, "ARCHITECTURE")                          # BLOCKED -> PASS (G04 from *)
    evidence.store(p.prj).append_revocation(evidence.producer.revoke(ids["ARC-2"], "VERIFIER_DEFECT", dict(IF.VERIFIER)))
    assert svc.current(rel, "ARCHITECTURE").state == "FAIL"   # PASS -> STALE (G07, revocation) -> FAIL (G05)
    with p.store.read() as u:
        logged = [c for e in u.events.since(0) if e.subject_id == rel
                  for c in (thaw(e.payload)["projection"]["data"].get("state_changes") or [])]
    walk = [(c["from"], c["to"], tuple(c["transitions"])) for c in logged]
    illegal = []
    for frm, to, tids in walk:
        cur = frm
        for tid in tids:
            src, dst = edges[tid]
            if not ("*" in src or cur in src):
                illegal.append((frm, to, tids))
            cur = dst
        if cur != to or not tids:
            illegal.append((frm, to, tids))
    entered = {to for _, to, _ in walk}
    used = {tid for _, _, tids in walk for tid in tids}
    assert [s[:2] for s in seen] == [(None, "PENDING"), ("PENDING", "PASS"), ("PASS", "STALE"), ("STALE", "PASS"),
                                     ("PASS", "BLOCKED")] and illegal == [] \
        and entered == {"PENDING", "PASS", "STALE", "FAIL", "BLOCKED"} \
        and used == {"G02", "G03", "G04", "G05", "G07"}  # AT-FR-SM-02: POSITIVE every-gate-change-is-a-listed-k2-edge-in-the-log
