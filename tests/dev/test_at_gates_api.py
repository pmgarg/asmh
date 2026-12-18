"""Checkpoint 24: frozen acceptance tests of epics S1.11 to S1.16 (gates, digital thread, privacy, API, core contracts)
that no existing test proved clause by clause. Each test names the AT it proves and the clauses it asserts; clauses
that another test already asserts are named in that test's docstring, never here.

What these tests trust (TRUST-ANCHOR rule):
* the real engine (asmh.core.transitions), the real intents module (executor, reconciler, recovery, guards I01-I09)
  and a real SQLite store reopened after every simulated crash; the external target is a test double that records
  each effect it applies (the ground truth the assertions count), never the intent's own receipts;
* the frozen baseline validator (design/baseline/tools/validate_contracts.py, run unmodified on a scratch copy by
  tools/run_contract_validator.py after its release-manifest integrity check) for the design-level clauses (CHK-xx,
  NT-Gxx negative tests);
* the composed ControlPlane of tests/dev/test_integration_flow.py (Platform) for the derived-requirement, verification
  and versioning clauses. Where a clause needs a part the plane does not compose in phase 1 (release machine guards,
  runtime-disabled until phase 4), the test asserts the phase 1 refusal and the docstring says so.
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from asmh.core.intents import (INTENT_GUARDS, OutcomeUnknown, Reconciler, SideEffectExecutor, intent_binds,
                               intent_guards, recover_intents, resolve_mismatch, submit_intent)
from asmh.core.interfaces import Conflict, PreconditionFailed
from asmh.core.outbox import OutboxDispatcher
from asmh.core.store import SqliteStateStore
from asmh.core.transitions import Command, ReadView, TransitionEngine
from tests.dev import test_side_effects as SE

ROOT = Path(__file__).resolve().parents[2]
MACHINE = "side_effect_intent"
OWNER_H = {"id": "olivia", "kind": "human"}


# ============================================================================================ AT-FR-CP-14 (S1.16.2)
class Crash(BaseException):
    """The process dies here: nothing after it runs (the executor's own `except Exception` cannot see it)."""


class Target:
    """The external system. `effects` counts what really happened per operation fingerprint (the ground truth);
    `plan` says what the next call does: OK, CRASH_BEFORE (dies before the call leaves), CRASH_AFTER (the effect lands,
    then the process dies before the response is recorded), TIMEOUT_LANDED / TIMEOUT_LOST (outcome unknown to the
    caller; the effect did or did not land). `observe` looks the operation up by the intent's key (MERGE: Asmh-Intent
    trailer); `different` makes it report another state."""

    def __init__(self):
        self.effects: Counter = Counter()
        self.landed: set[str] = set()
        self.calls: Counter = Counter()
        self.plan: list[str] = []
        self.different: set[str] = set()

    def perform(self, intent, *, idempotency_key):
        mode = self.plan.pop(0) if self.plan else "OK"
        self.calls[intent["fingerprint"]] += 1
        if mode == "CRASH_BEFORE":
            raise Crash(mode)
        if mode in ("OK", "CRASH_AFTER", "TIMEOUT_LANDED"):
            self.effects[intent["fingerprint"]] += 1
            self.landed.add(idempotency_key)
        if mode == "CRASH_AFTER":
            raise Crash(mode)
        if mode.startswith("TIMEOUT"):
            raise OutcomeUnknown(mode)
        return {"ref": idempotency_key}

    def observe(self, intent):
        if intent["idempotency_key"] in self.different:
            return "DIFFERENT", {"head": "moved"}
        return ("PRESENT" if intent["idempotency_key"] in self.landed else "ABSENT"), {}


class Node:
    """One control-plane process on the shared SQLite file: engine, outbox dispatcher, executor, reconciler."""

    def __init__(self, path, target, clock, **gover):
        self.store = SqliteStateStore(path)
        g = SE.guards(**gover)
        g["confirmed_absent"] = intent_guards(clock=clock)["confirmed_absent"]
        self.eng = TransitionEngine(self.store, guards=g, effects=SE.effects())
        adapters = {"MERGE": target, "MESSAGE": target}
        self.d = OutboxDispatcher(self.store, clock=lambda: 1e12)
        self.d.register("intent.execute", "C02.side_effect_executor",
                        SideEffectExecutor(self.eng, adapters, clock=clock).handle)
        self.rec = Reconciler(self.eng, adapters, clock=clock)
        self.d.register("reconciler.enqueue", "C02.reconciler", self.rec.handle)

    def intents(self):
        with self.store.read() as u:
            return list(u.projections.list(MACHINE))

    def state(self, iid):
        with self.store.read() as u:
            return u.projections.get(MACHINE, iid).state

    def close(self):
        self.store.close()


OPS = [("MERGE", "repo:main", {"candidate": "c1"}), ("MERGE", "repo:main", {"candidate": "c2"}),
       ("MERGE", "repo:docs", {"candidate": "c1"}), ("MESSAGE", "chat:ops", {"text": "deployed"})]


def _submit(node, op, n):
    kind, target, params = op
    return submit_intent(node.eng, kind, target, params, project_id=SE.PRJ, actor=SE.CTRL,
                         origin=f"walk:{kind}:{target}:{params}", idempotency_key=f"k{n}")


def _inv13(node, target):
    """INV-13 and exactly-once, from the store and from the target's own record."""
    live = Counter(p.data["fingerprint"] for p in node.intents() if p.state != "ABORTED")
    assert all(n <= 1 for n in live.values()), f"INV-13: two non-aborted intents for one operation {live}"
    assert all(n <= 1 for n in target.effects.values()), f"an operation took effect twice {target.effects}"


def _walk(tmp_path, seed, steps=120):
    rnd = random.Random(seed)
    path, clock, target = tmp_path / f"walk{seed}.db", SE.Clock(), Target()
    node = Node(path, target, clock)
    seen = Counter()
    for n in range(steps):
        act = rnd.choice(["submit", "submit", "dispatch", "dispatch", "dispatch", "wait", "reconcile", "restart"])
        if act == "submit":
            op = rnd.choice(OPS)
            try:
                _submit(node, op, n)
                seen["submitted"] += 1
            except Conflict as e:
                assert "INV-13" in str(e)
                seen["refused_duplicate"] += 1
        elif act == "dispatch":
            target.plan = [rnd.choice(["OK", "OK", "CRASH_BEFORE", "CRASH_AFTER", "TIMEOUT_LANDED", "TIMEOUT_LOST"])]
            try:
                node.d.dispatch_once()
            except Crash as c:                                       # the process died mid-dispatch: restart it
                seen[str(c)] += 1
                node.close()
                node = Node(path, target, clock)
                seen["recovered"] += len(recover_intents(node.eng))
            target.plan = []
        elif act == "wait":
            clock.t += rnd.choice([30, 90, 130, 400])
        elif act == "reconcile":
            node.rec.reconcile_pending()
            node.d.drain()
        else:
            node.close()
            node = Node(path, target, clock)
            seen["recovered"] += len(recover_intents(node.eng))
        _inv13(node, target)
    # settle everything: no automatic retry of a NONE-class (MESSAGE) operation, a successor only after ABORTED
    for _ in range(12):
        node.d.drain()
        clock.t += 200
        node.rec.reconcile_pending()
        node.d.drain()
        _inv13(node, target)
    states = Counter(p.state for p in node.intents())
    seen.update({f"end:{s}": c for s, c in states.items()})
    by_fp: dict[str, list] = {}
    for p in node.intents():
        by_fp.setdefault(p.data["fingerprint"], []).append(p)
    for fp, its in by_fp.items():
        done = [p for p in its if p.state in ("CONFIRMED", "RECONCILED")]
        assert len(done) <= 1
        if done and done[0].state == "CONFIRMED":
            assert target.effects[fp] == 1, (fp, target.effects[fp])           # confirmed = exactly one effect
        if all(p.state == "ABORTED" for p in its):
            assert target.effects[fp] == 0                                   # absence was confirmed: none landed
        if its[0].data["kind"] == "MESSAGE":
            assert all(p.state != "ABORTED" for p in its)                    # NONE: never confirmed absent
            assert target.calls[fp] <= 1                                     # and never retried automatically
    node.close()
    return seen


def test_at_fr_cp_14_random_walks_keep_inv_13_and_one_effect_per_operation(tmp_path):
    """Proves AT-FR-CP-14: "INV-13 holds in every random walk" and "crashes before and after the external call produce
    exactly one effect per fingerprint", on the real engine, executor, reconciler and recovery over a SQLite file that
    is reopened after every crash: after EVERY step at most one non-aborted intent per operation fingerprint, no
    operation takes effect twice (counted by the target), a CONFIRMED operation took effect exactly once, an operation
    whose intents all ended ABORTED never took effect, and a NONE-class (MESSAGE) intent is never ABORTED and never
    retried automatically. Eight seeded walks; together they must hit both crash kinds, recoveries and refused
    duplicates."""
    total = Counter()
    for seed in range(8):
        total += _walk(tmp_path, seed)
    for k in ("CRASH_BEFORE", "CRASH_AFTER", "recovered", "refused_duplicate", "end:CONFIRMED", "end:ABORTED",
              "end:MISMATCH"):
        assert total[k] > 0, (k, dict(total))


def test_at_fr_cp_14_crash_before_and_after_the_call_end_in_exactly_one_effect(tmp_path):
    """Proves AT-FR-CP-14 (duplicate_effects / interrupted_deployment on MERGE, the phase 1 intent kind; the deploy
    kinds are runtime-disabled until phase 4): a crash BEFORE the call leaves the intent EXECUTING; recovery moves it to
    UNKNOWN; absence is confirmed only after the settle window and two ABSENT observations (ABORTED); only then is a
    successor for the same operation accepted, and it performs once. A crash AFTER the call is reconciled PRESENT and
    never performed again; a second intent for the same operation is refused (INV-13). One effect per fingerprint.
    RX3-02 / RX3-02b: I02 on an EXECUTING intent whose call never happened (no executor receipt) and I04 on an UNKNOWN
    intent without a PRESENT observation are refused for any caller."""
    path, clock, target = tmp_path / "s.db", SE.Clock(), Target()
    node = Node(path, target, clock)
    a = _submit(node, OPS[0], 1)
    target.plan = ["CRASH_BEFORE"]
    with pytest.raises(Crash):
        node.d.drain()
    node.close()
    node = Node(path, target, clock)                                         # the restarted process
    assert node.state(a) == "EXECUTING" and target.effects[node.intents()[0].data["fingerprint"]] == 0
    for who in (SE.CTRL, {"id": "side-effect-executor", "kind": "service"}, OWNER_H):
        with pytest.raises(PreconditionFailed):                              # RX3-02b: no receipt of this call
            node.eng.transition(Command(MACHINE, a, "I02", node.intents()[0].version, who, f"i02-{who['id']}",
                                        SE.PRJ))
    assert recover_intents(node.eng) == [a]
    node.d.drain()                                                           # first observation: ABSENT, unsettled
    assert node.state(a) == "UNKNOWN"
    with pytest.raises(PreconditionFailed):                                  # RX3-02: I04 without PRESENT
        node.eng.transition(Command(MACHINE, a, "I04", node.intents()[0].version, SE.CTRL, "i04", SE.PRJ))
    with pytest.raises(Conflict, match="INV-13"):
        _submit(node, OPS[0], 2)                                             # not absent yet: no successor
    clock.t += 121
    node.rec.reconcile_pending()
    assert node.state(a) == "UNKNOWN"                                        # one settled ABSENT is not enough
    node.rec.reconcile_pending()
    assert node.state(a) == "ABORTED"
    b = _submit(node, OPS[0], 3)                                             # the successor
    node.d.drain()
    assert node.state(b) == "CONFIRMED"
    fp = node.intents()[0].data["fingerprint"]
    assert target.effects[fp] == 1 and target.calls[fp] == 2

    c = _submit(node, OPS[2], 4)
    target.plan = ["CRASH_AFTER"]
    with pytest.raises(Crash):
        node.d.drain()
    node.close()
    node = Node(path, target, clock)
    node.d.drain()                                                           # redelivered execute: not performed
    assert recover_intents(node.eng) == [c]
    node.d.drain()
    assert node.state(c) == "CONFIRMED"
    with pytest.raises(Conflict, match="INV-13"):
        _submit(node, OPS[2], 5)
    fp2 = next(p.data["fingerprint"] for p in node.intents() if p.entity_id == c)
    assert target.effects[fp2] == 1 and target.calls[fp2] == 1
    node.close()


def test_at_fr_cp_14_a_mismatch_leaves_only_by_an_owners_recorded_resolution(tmp_path):
    """Proves AT-FR-CP-14 reviewer cases RX2-A2 and RX4-02 on the real engine: a MERGE whose target moved is MISMATCH;
    I07 fired directly (no recorded resolution) is refused even for the owner with a session; a resolution by a
    non-owner human, by a principal that only names the owner (agent_role / service), by the owner without an
    authenticated session, or by the owner without a GRANTED ESCALATION bound to the intent is refused; nothing is
    performed meanwhile. Only the owner, authenticated, with the ESCALATION, moves it to RECONCILED, and the recorded
    resolution keeps what the owner observed (ABSENT here). Trusted: B's Directory for roles (real); the ESCALATION
    check is a stand-in that is true only for a grant recorded over the intent's current binds (as
    test_side_effects.py); the composed plane's B approval path for ESCALATION is test_approvals.py
    ::test_escalation_on_an_indeterminate_side_effect_intent. RX2-A2b's L14 half (an ABSENT resolution never counts
    as DEPLOYED, predicate intent_confirmed) is a release-machine guard, runtime-disabled until phase 4."""
    from asmh.policy.api import Directory
    directory = Directory({"olivia": {"kind": "human", "roles": ["owner"]},
                           "rita": {"kind": "human", "roles": ["reviewer"]}})
    granted: list = []

    def approval_ok(ctx, kind):
        return (kind == "ESCALATION" and intent_binds(ctx.view, ctx.entity.entity_id) in granted), "no ESCALATION"
    path, clock, target = tmp_path / "m.db", SE.Clock(), Target()
    node = Node(path, target, clock, mismatch_resolution_recorded=intent_guards(
        approval_ok=approval_ok, directory=directory)["mismatch_resolution_recorded"])
    i = _submit(node, OPS[1], 1)
    target.plan = ["TIMEOUT_LOST"]
    with node.store.read() as u:
        key = u.projections.get(MACHINE, i).data["idempotency_key"]
    target.different.add(key)
    node.d.drain()
    assert node.state(i) == "MISMATCH"

    def version():
        with node.store.read() as u:
            return u.projections.get(MACHINE, i).version
    with pytest.raises(PreconditionFailed):                                  # RX2-A2: unguarded I07
        node.eng.transition(Command(MACHINE, i, "I07", version(), OWNER_H, "i07", SE.PRJ,
                                    guard_inputs={"session": True}))
    with pytest.raises(PreconditionFailed):                                  # owner, no ESCALATION yet
        resolve_mismatch(node.eng, i, observed="ABSENT", observation_ref="git:log", by=OWNER_H)
    with node.store.read() as u:
        granted.append(intent_binds(ReadView(u), i))
    for by in ({"id": "rita", "kind": "human"}, {"id": "olivia", "kind": "agent_role"},
               {"id": "olivia", "kind": "service"}):                         # RX4-02: naming the owner is not enough
        with pytest.raises(PreconditionFailed):
            resolve_mismatch(node.eng, i, observed="PRESENT", observation_ref="git:log", by=by)
        with node.store.read() as u:
            granted.append(intent_binds(ReadView(u), i))                     # the stand-in grant follows the binds
    with pytest.raises(PreconditionFailed):                                  # no authenticated session
        node.eng.transition(Command(MACHINE, i, "I07", version(), OWNER_H, "i07-nosession", SE.PRJ))
    assert node.state(i) == "MISMATCH" and sum(target.effects.values()) == 0
    resolve_mismatch(node.eng, i, observed="ABSENT", observation_ref="git:log", by=OWNER_H)
    with node.store.read() as u:
        it = u.projections.get(MACHINE, i)
    assert it.state == "RECONCILED" and it.data["resolution"]["observed"] == "ABSENT"
    assert sum(target.calls.values()) == 1                                    # never retried automatically
    node.close()


# ============================================================================================ AT-FR-SM-12 (S1.16.1)
@pytest.fixture
def gate_evidence_store(producer, verifier, tmp_path):  # noqa: F811
    from tests.dev import test_integration_flow as IF
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401 (B's synthetic-key fixtures)


@pytest.mark.parametrize("why", ["superseded", "revoked"])
def test_at_fr_sm_12_rx3_09_a_stale_gate_never_re_passes_on_its_pre_staleness_evidence(gate_evidence_store, why):
    """Proves AT-FR-SM-12 reviewer case RX3-09 (and NT-G06h's property on the real code: G07 drops the gate's evidence)
    on A's composed plane with D's gate service over B's signed evidence store: a PASS gate bound to a requirement goes
    STALE when the requirement is superseded (or a record it rests on is revoked); re-evaluating it on the unchanged,
    pre-staleness evidence never returns PASS (the gate needs fresh evidence); fresh signed evidence passes it again
    (G04 from STALE stays reachable). Trusted: the gate's own record:gate_status written by C14.evaluator through the
    engine (the evidence it rested on when marked STALE), B's signed store (re-verified on read)."""
    from asmh.core.api import InMemoryStateStore, new_id
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.thread.api import CurrentVersions
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence
    ev = gate_evidence_store
    p = IF.Platform(InMemoryStateStore(), evidence=ev)
    rid, _ = IF.to_implementation(p)
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    rel = new_id("rel")
    inputs = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                        required_artifacts=GART, binds=({"type": "REQUIREMENT", "id": rid},))
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj))
    ids = [ev.store(p.prj).append_evidence(ev.producer.produce(gate_evidence(p.prj, item)))
           for item in ("ARC-1", "ARC-2", "ARC-3")]
    assert svc.record(rel, "ARCHITECTURE")[0].state == "PASS"
    if why == "superseded":
        IF.approved_new_version(p, rid)
        p.fire("requirement", rid, "Q04", IF.OWNER)
    else:
        ev.store(p.prj).append_revocation(ev.producer.revoke(ids[1], "VERIFIER_DEFECT", IF.VERIFIER))
    assert svc.status(rel)["gates"]["ARCHITECTURE"]["state"] == "STALE"
    for _ in range(2):                                                        # current() and record() alike
        assert svc.current(rel, "ARCHITECTURE").state != "PASS"
        assert svc.record(rel, "ARCHITECTURE")[0].state != "PASS"
    assert svc.status(rel)["gates"]["ARCHITECTURE"]["state"] != "PASS"
    for item in ("ARC-1", "ARC-2", "ARC-3"):                                  # fresh evidence after the staleness
        ev.store(p.prj).append_evidence(ev.producer.produce(gate_evidence(p.prj, item)))
    # superseded: fresh evidence decides again; revoked: the revoked record itself keeps failing its item (D's rule,
    # test_gate_service.py::test_revoked_evidence_counts_unverifiable_and_fails_the_gate)
    assert svc.current(rel, "ARCHITECTURE").state == ("PASS" if why == "superseded" else "FAIL")


# ============================================================================== design-level clauses (frozen validator)
AT_NEGATIVES = {                       # negative test -> the acceptance test that names it
    "NT-G20c": "AT-FR-CP-14", "NT-G20d": "AT-FR-CP-14", "NT-G20e": "AT-FR-CP-14",
    "NT-G06g": "AT-FR-SM-12", "NT-G06i": "AT-FR-SM-12",
    "NT-G09b": "AT-FR-RT-16", "NT-G09c": "AT-FR-RT-16",
}
AT_CHECKS = {"CHK-11": "AT-FR-GT-06", "CHK-12": "AT-FR-VR-22 (ISO-5)", "CHK-15": "AT-FR-SM-12"}


def test_at_design_checks_and_negative_tests_named_by_the_acceptance_tests(tmp_path):
    """Proves the design-level clauses: AT-FR-CP-14 "NT-G20c detects a prose-only I07; NT-G20d and NT-G20e detect I02
    and I04 without receipts"; AT-FR-SM-12 "CHK-15 passes" and "NT-G06g and NT-G06i detect the removed guards";
    AT-FR-RT-16 "NT-G09b (unpinned digest) is detected; NT-G09c detects T07 without a checkpoint written through
    mw.checkpoint"; AT-FR-VR-22 "ISO-5 in CHK-12 passes"; AT-FR-GT-06 "the release machine passes the reachability and
    non-circularity check (validate_contracts CHK-11)". The frozen validator runs unmodified on a scratch copy of the
    baseline after its release-manifest integrity check (tools/run_contract_validator.py). NT-G06h (CHK-17, a STALE
    gate re-PASSes on kept evidence) takes the whole lifecycle simulation to detect and runs in CI's full validator
    shards; its property on the real code is test_at_fr_sm_12_rx3_09_a_stale_gate_never_re_passes_on_its_pre_staleness_
    evidence."""
    out = tmp_path / "v.json"
    env = {**os.environ, "TMPDIR": str(tmp_path)}
    r = subprocess.run([sys.executable, str(ROOT / "tools/run_contract_validator.py"), "--checks", ",".join(AT_CHECKS),
                        "--negatives", ",".join(AT_NEGATIVES), "--json", str(out)], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    res = json.loads(out.read_text())
    assert {c["id"]: c["status"] for c in res["checks"]} == {c: "PASS" for c in AT_CHECKS}
    assert {n["id"]: n["detected"] for n in res["negative_tests"]} == {n: True for n in AT_NEGATIVES}
