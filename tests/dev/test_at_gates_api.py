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
        assert svc.record(rel, "ARCHITECTURE")[0].state != "PASS"  # AT-FR-VR-11: NEGATIVE gate-with-revoked-evidence-never-passes-again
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
    assert {c["id"]: c["status"] for c in res["checks"]} == {c: "PASS" for c in AT_CHECKS}  # AT-FR-RT-16: POSITIVE design-checks-pass  # AT-FR-GT-06: POSITIVE chk11-release-machine-reachable-non-circular
    # AT-FR-VR-22 "ISO-5 in CHK-12 passes": the frozen validator's CHK-12 result on the baseline, by itself
    assert [c["status"] for c in res["checks"] if c["id"] == "CHK-12"] == ["PASS"]  # AT-FR-VR-22: POSITIVE iso5-chk12-validator-passes
    assert {n["id"]: n["detected"] for n in res["negative_tests"]} == {n: True for n in AT_NEGATIVES}  # AT-FR-RT-16: NEGATIVE nt-g09b-and-nt-g09c-detected


# ============================================================================================ AT-FR-AD-02 (S1.11.1)
def test_at_fr_ad_02_the_recorded_gate_selection_is_deterministic_and_carries_its_rule_version(gate_evidence_store):
    """Proves AT-FR-AD-02 on the composed plane (phase 1 scope of FR-AD-02 is S1.11.1, the selection of extra checks
    = gate applicability): the same inputs always give the same selection (two evaluations, and two independent
    planes over the same inputs, select the same gates with the same rule and inputs digest), and the selection
    RECORD that C14.evaluator writes (record:gate_status, the history consumers read) carries the rule id and the
    rule-table version for an applicable and a not-applicable gate alike."""
    from asmh.core.api import InMemoryStateStore, new_id
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.gates.applicability import RULES_VERSION
    from asmh.thread.api import CurrentVersions
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE
    ev = gate_evidence_store
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inputs = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current, required_artifacts=GART)
    rel = new_id("rel")
    seen = []
    for _ in range(2):
        p = IF.Platform(InMemoryStateStore(), evidence=ev)
        IF.to_requirements(p)
        svc = p.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj))
        sel = {}
        for gate in ("ARCHITECTURE", "COMPLIANCE"):
            a, b = svc.evaluate(rel, gate), svc.evaluate(rel, gate)
            assert (a.applicability, a.inputs_digest, a.state) == (b.applicability, b.inputs_digest, b.state)  # AT-FR-AD-02: POSITIVE same-inputs-same-evaluation
            svc.record(rel, gate)
            entry = svc.status(rel)["gates"][gate]
            assert entry["applicability"] == {"applies": a.applicability.applies, "rule_id": a.applicability.rule_id,  # AT-FR-AD-02: POSITIVE selection-record-carries-rule-version
                                              "rules_version": RULES_VERSION}, entry
            sel[gate] = (entry["applicability"], entry["state"])
        assert sel["ARCHITECTURE"][0]["applies"] is True and sel["COMPLIANCE"][0]["applies"] is False
        seen.append(sel)
    assert seen[0] == seen[1]  # AT-FR-AD-02: POSITIVE independent-planes-select-identically


# ============================================================================================ AT-FR-RQ-11 (S1.16.9)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_rq_11_cx_1_a_child_citing_a_parent_criterion_but_adding_behaviour_is_not_approved(kind, tmp_path):
    """Proves AT-FR-RQ-11 reviewer case CX-1 on the composed plane (C's RequirementService, B's approvals, the DESIGN
    task leased by A): a derived child whose criterion CITES a parent criterion but states new behaviour is not
    trusted on the agent's citation: it stays DRAFT, Q06 is refused, an independent scope review is ordered; the review
    finding it out of scope (FAIL) never approves it and routes it to Q01 + a SPEC approval instead (Q06 still refused),
    so it is never auto-approved. A PASS from an uncalibrated judge before phase 4 does not approve it either."""
    from asmh.core.api import Command, InMemoryStateStore, PreconditionFailed, thaw
    from tests.dev.test_integration_flow import SVC, Platform, crit
    from tests.dev.test_requirements_composed import body, design_task
    store = InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = Platform(store)
    parent, task = design_task(p)
    pc = thaw(p.proj("requirement", parent).data["criteria"])[0]
    b = body(parent, [pc])
    b["acceptance_criteria"] = [dict(crit("the expense is APPROVED and the manager's budget is debited by a new "
                                          "ledger entry"), parent_criteria=[pc])]       # cites pc, adds behaviour
    children = []
    for n, (verdict, calibrated) in enumerate((("FAIL", True), ("PASS", False))):
        child = p.req.derive(task, dict(b, title=f"Approve API {n}"), idempotency_key=f"cx1-{n}")
        c = p.proj("requirement", child)
        assert c.state == "DRAFT" and c.data["needs_spec_approval"] is False and c.data["scope_job"]
        with pytest.raises(PreconditionFailed):
            p.eng.transition(Command("requirement", child, "Q06", c.version, SVC, f"q06-{n}", p.prj))
        assert p.req.record_scope_review(child, verdict=verdict, review_ref=f"rev-{n}", calibrated=calibrated,
                                         idempotency_key=f"rv-{n}") == "DRAFT"
        c = p.proj("requirement", child)
        assert c.state == "DRAFT" and c.data["needs_spec_approval"] is True
        assert c.data["derived_from"]["adds_behaviour"] is True
        with pytest.raises(PreconditionFailed):  # AT-FR-RQ-11: NEGATIVE cx1-behaviour-adding-child-not-approved
            p.eng.transition(Command("requirement", child, "Q06", c.version, SVC, f"q06b-{n}", p.prj))
        children.append(child)
    assert all(p.state("requirement", ch) != "APPROVED" for ch in children)
    store.close()


# ============================================================================================ AT-FR-VR-23 (S1.16.4)
def test_at_fr_vr_23_missing_evidence_variant_ends_in_a_failed_verification_on_the_composed_plane(gate_evidence_store):
    """Proves AT-FR-VR-23 "the missing_evidence variant ends in a failed verification" on A's composed plane with D's
    real guards and B's signed store: the build task's expected obligation set has two obligations; signed, current,
    controller-observed PASS evidence exists for one only. T12 (verification passed) is refused with
    obligations_complete false, the task does not reach SUCCEEDED, and the verification ends FAILED (T13 ->
    FAILED_RETRYABLE). With the missing obligation's evidence added, T12 passes (the variant differs only in it)."""
    from asmh.core.api import InMemoryStateStore, PreconditionFailed, thaw
    from tests.dev import test_integration_flow as IF
    p = IF.Platform(InMemoryStateStore(), evidence=gate_evidence_store)
    _, impl = IF.to_implementation(p)
    p.tick()
    tok = IF.run_task(p, impl)
    p.fire("task", impl, "T06", IF.RUNTIME, token=tok)                         # run completed -> VERIFYING
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    p.evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": IF.C1}
    e1 = p.evidence.append(p.prj, rid, IF.C1, "PASS", IF.CONTROLLER_OBSERVED)
    expected = [{"id": o, "kind": "CRITERION", "ref": f"{rid}.AC1", "mandatory": True,
                 "requires_controller_observation": True} for o in ("OB-1", "OB-2")]

    def obs(oid, eid):
        return {"obligation_id": oid, "evidence_id": eid, "outcome": "PASS", "current": True,
                "channel": IF.CONTROLLER_OBSERVED, "candidate": IF.C1}
    p.controller_record(impl, obligation_set={"by": IF.VERIFIER["id"], "expected": expected,
                                              "observed": [obs("OB-1", e1)], "candidate": IF.C1})
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", IF.VERIFIER)
    assert "obligations_complete" in IF.failed_guards(exc)  # AT-FR-VR-23: NEGATIVE missing-evidence-fails-verification
    assert p.state("task", impl) == "VERIFYING"
    p.report_defect(impl)
    p.fire("task", impl, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert p.state("task", impl) == "FAILED_RETRYABLE"
    # the control: the same task, next attempt, with evidence for every expected obligation passes T12
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": IF.C1, "observed": ["TEST_FAILED"]})
    p.book.record(IF.FailureFacts(impl, 1, IF.C1, ("TEST_FAILED",)))
    p.fire("task", impl, "T14", IF.SVC)
    p.tick()
    tok = IF.run_task(p, impl)
    p.fire("task", impl, "T06", IF.RUNTIME, token=tok)
    e2 = p.evidence.append(p.prj, rid, IF.C1, "PASS", IF.CONTROLLER_OBSERVED)
    p.controller_record(impl, obligation_set={"by": IF.VERIFIER["id"], "expected": expected,
                                              "observed": [obs("OB-1", e1), obs("OB-2", e2)], "candidate": IF.C1})
    p.fire("task", impl, "T12", IF.VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"  # AT-FR-VR-23: POSITIVE complete-evidence-verifies


# ============================================================================================ AT-FR-VR-22 (S1.16.3)
@pytest.mark.parametrize("who", [{"id": "builder", "kind": "agent_role"}, {"id": "planner", "kind": "agent_role"},
                                 {"id": "tsk_01J00000000000000000000009", "kind": "agent_role"}])
def test_at_fr_vr_22_a_job_proposal_from_a_builder_or_planner_is_rejected(who):
    """Proves AT-FR-VR-22 "a job proposal from a builder or planner is rejected" for BOTH roles and both ways in:
    ordering a VERIFICATION_JOB directly and adding one (or a task claiming an ASSURANCE_ORDER basis) to a task-graph
    proposal; the verification controller's own order is accepted (the control)."""
    from asmh.core.api import PolicyDenied
    from asmh.verify.api import order_verification_job, refuse_job_proposal
    from tests.dev.test_verify_obligations_jobs import CTRL, JOB
    with pytest.raises(PolicyDenied):  # AT-FR-VR-22: NEGATIVE builder-or-planner-job-order-refused
        order_verification_job(ordered_by=who, assurance_type="TEST_AUTHORING", **JOB)
    adds = [{"id": "x1", "kind": "VERIFICATION_JOB"},
            {"id": "x2", "kind": "IMPLEMENTATION", "authorization_basis": {"kind": "ASSURANCE_ORDER"}}]
    assert len(refuse_job_proposal(who, adds)) == 2
    assert order_verification_job(ordered_by=CTRL, assurance_type="TEST_AUTHORING", **JOB)["kind"] == "VERIFICATION_JOB"  # AT-FR-VR-22: POSITIVE controller-job-order-accepted


# ============================================================================================ AT-FR-SM-12 RX3-01
@pytest.mark.parametrize("who", [{"id": "mallory", "kind": "human"}, {"id": "mallory", "kind": "human", "role": "owner"},
                                 {"id": "olivia", "kind": "agent_role"}])
def test_at_fr_sm_12_rx3_01_an_unregistered_or_non_human_principal_never_grants(who):
    """Proves AT-FR-SM-12 reviewer case RX3-01 on the composed plane (B's ApprovalService and approval guards, C's
    requirement guards): a SPEC approval granted by a principal the directory does not register, one asserting the
    owner role in the request, or an agent naming the owner, is refused; the approval stays REQUESTED and Q02 (the
    approval it would enable) stays refused. The registered owner then grants it (the control)."""
    from asmh.core.api import InMemoryStateStore, PolicyDenied
    from tests.dev.test_integration_flow import OWNER, Platform, approved_requirement, to_requirements
    p = Platform(InMemoryStateStore())
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    rec = p.approvals.record(apr)
    with pytest.raises((PolicyDenied, PreconditionFailed)):
        p.approvals.grant(apr, who, rec["binds_digest"])
    assert p.approvals.record(apr)["state"] == "REQUESTED"
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"


# ============================================================================================ AT-NFR-PR-04 (S1.13.1)
def test_at_nfr_pr_04_the_k4_api_port_refuses_plaintext_and_pre_tls_1_3(tmp_path):
    """Proves AT-NFR-PR-04's transit half on the harness's own service port (the composed K4 API server, not a test
    socket): served with a TLS 1.3 context, B's TLS probe finds plaintext and TLS 1.2 refused and TLS 1.3 accepted,
    and an authenticated-looking request over TLS 1.3 reaches the API (it answers 401 without a token); the server
    refuses to bind a non-loopback address without TLS and refuses a context that allows TLS 1.2. The storage scan
    half (per-project KMS keys at rest) is test_privacy.py::test_encrypted_at_rest_with_per_project_keys_and_isolation."""
    import ssl as _ssl
    import urllib.error
    import urllib.request
    from asmh.api.server import ApiApp
    from asmh.policy.api import ApiAuthorizer
    from asmh.api.http import make_server, serve_in_thread
    from asmh.security.privacy import probe_tls, tls13_server_context
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem",
                    "-days", "1", "-subj", "/CN=api.asmh.test", "-addext", "subjectAltName=DNS:api.asmh.test"],
                   cwd=tmp_path, check=True, capture_output=True)
    cert, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    app = ApiApp(authorizer=ApiAuthorizer(current_fencing=lambda r: None, record_role=lambda *a: None),
                 verify_token=lambda b: None, components={"engine": object()})
    srv, url = serve_in_thread(app, tls=tls13_server_context(cert, key))
    try:
        port = srv.server_address[1]
        assert url.startswith("https://")
        assert probe_tls("127.0.0.1", port, cafile=cert, server_name="api.asmh.test") == {
            "plaintext_refused": True, "tls12_refused": True, "tls13_ok": True, "pass": True}
        ctx = _ssl.create_default_context(cafile=cert)
        ctx.check_hostname = False
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"https://127.0.0.1:{port}/v1/projects", context=ctx, timeout=5)
        assert e.value.code == 401
    finally:
        srv.shutdown()
        srv.server_close()
    with pytest.raises(ValueError, match="TLS 1.3"):
        make_server(app, "0.0.0.0")
    weak = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    weak.minimum_version = _ssl.TLSVersion.TLSv1_2
    with pytest.raises(ValueError, match="below TLS 1.3"):
        make_server(app, "127.0.0.1", tls=weak)
