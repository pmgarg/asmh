"""S1.16.5 (FR-SM-13): the reference kernel (design/baseline/tools/asmh_ref, read-only, with the approved overlays
CR-0009 and CR-0011) is the conformance oracle of the durable TransitionEngine.

Both are driven by the same event sequences: seeded random walks over all 106 K2 transitions of the nine machines.
One project, one task-run pair and one entity of every other machine are created identically on both sides. Every
seventh step the world is re-seeded into a random INV-01..06-consistent combination of states. Each step fires one
transition, 80% of the time one enabled from the entity's current state. Every guard predicate of the step is
decided by ONE shared fact table, drawn per step, so the kernel's PRED table and the engine's guard registry say the
same thing. Effects are inert on both sides.

After every step the two must agree on:
* the outcome: committed, or the rejection class (not enabled, guard names failed, coupling refused);
* the state of every entity, including the task's suspended_from.

Over all seeds, every one of the 106 transitions must have committed at least once on both sides. Guard semantics
and effects are the owners' own suites; this test covers the machines, the couplings in one transaction (INV-17) and
the pair invariants. The engine runs with enabled_phase=8 because release and operations machines are disabled at
runtime phase 1; that is allowed only in contract tests.
"""
from __future__ import annotations

import random
import sys
from collections import Counter
from pathlib import Path

import pytest

from asmh.core.interfaces import AsmhError, Conflict, PreconditionFailed, new_id
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine
from tests.dev.k5_fixtures import k5_entity
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    """Later-phase machines run under the verified phase 1 data profile (tests/dev/later_phase_data.py, CP27-01)."""
    use_phase1_data_profile_for_later_phases(monkeypatch)


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import asmh_ref_cr0011 as CR11  # noqa: E402  (CR-0009 + CR-0011 overlays over the frozen kernel)

K2 = k2()
PREDICATES = sorted({p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre})
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
ALL = sorted(K2.transitions)
ACT = {"id": "asmh-conformance", "kind": "service"}
ENGINE_PREFIX = {"gate": "art", "waiver": "apr"}              # LLD-0.2 prefixes (no gate/waiver prefix of their own)
SEEDS = (1, 2, 3, 4, 5, 6, 7, 8)
STEPS = 4000


def _kernel():
    with CR11.applied():
        from asmh_ref.kernel import Kernel, Rejected        # noqa: PLC0415
        K = Kernel(str(CR11.BASELINE))
    return K, Rejected


class Twin:
    def __init__(self, store, seed: int):
        self.rng, self.facts = random.Random(seed), {}
        K, self.Rejected = _kernel()
        oracle = lambda name: (lambda K_, m, e, a, c: (self.facts[name], "fact false"))  # noqa: E731
        K.PRED = {p: oracle(p) for p in set(PREDICATES) | set(K.PRED)}
        K.effect = lambda eff, m, e, ctx: None              # inert effects on both sides
        K._authenticate = lambda m, tid, ctx: ctx           # authentication is B's suite, not the machines'
        K._record_derived = lambda *a: None
        K._serving_update = lambda *a: None
        K._ops_ready = False
        self.K, self.store = K, store
        self.eng = TransitionEngine(store, guards={p: self._guard(p) for p in PREDICATES},
                                    effects={e: (lambda ctx: None) for e in IN_TXN}, enabled_phase=8)
        # FR-DT-01: Q02/Q06 record the K5 approver of the APPROVED requirement (stand-ins for B's spec_approver and
        # C's derived_approver, whose grant/parent this fact-driven world does not model)
        human = {"id": "olivia", "kind": "human"}
        self.eng.state_recorders.update({q: (lambda view, cmd, cur, data: {"approver": dict(human)})
                                         for q in ("Q02", "Q06")})
        self.prj = new_id("prj")
        self.ents = {"project": self.prj}
        self._both("project", self.prj, {}, {})
        t, r = new_id("tsk"), new_id("run")
        self._both("task", t, {"run": r, "project": self.prj}, {"current_run_id": r, "depends_on": []})
        self._both("execution_run", r, {"task": t}, {"task_id": t})
        self.ents.update(task=t, execution_run=r)
        for m in ("gate", "approval", "waiver", "requirement", "side_effect_intent", "release"):
            i = new_id(ENGINE_PREFIX.get(m, K.PFX[m]))
            self._both(m, i, {}, {})
            self.ents[m] = i
        self.covered: Counter = Counter()

    def _guard(self, name):
        return lambda ctx: (self.facts[name], "fact false")

    def _both(self, m, i, kdata, edata):
        self.K.create(m, i, **kdata)
        self.eng.create(m, i, project_id=self.prj, actor=ACT, idempotency_key=f"c-{i}",
                        data=k5_entity(m, {"project_id": self.prj, **edata}))

    def proj(self, m, i):
        with self.store.read() as u:
            return u.projections.get(m, i)

    def _set(self, m, i, state, extra=None):
        self.K.db[m][i]["state"] = state
        self.K.db[m][i].update(extra or {})
        p = self.proj(m, i)
        data = {**dict(p.data), **(extra or {})}
        if data.get("suspended_from", "") is None:          # K5: a task not SUSPENDED records no suspended_from
            del data["suspended_from"]
        with self.store.transaction() as u:                 # fixture write, never a transition
            self.eng._write_entity(u, Command(m, i, "", 0, ACT, "", self.prj), m, i, state,
                                   k5_entity(m, data, state), p.version, causation_id=None, note="reseed")

    def reseed(self):
        K, rng = self.K, self.rng
        for m, i in self.ents.items():
            if m not in ("task", "execution_run"):
                self._set(m, i, rng.choice(K.sm[m]["states"]))
        t, r = self.ents["task"], self.ents["execution_run"]
        ts, rs = rng.choice(self.pairs())                    # uniform over the INV-01..06 consistent pairs
        self._set("task", t, ts, {"suspended_from": rng.choice(["RUNNING", "VERIFYING"]) if ts == "SUSPENDED" else None})
        self._set("execution_run", r, rs)

    def pairs(self):
        if not hasattr(self, "_pairs"):
            K, t, r = self.K, self.ents["task"], self.ents["execution_run"]
            keep = (K.db["task"][t]["state"], K.db["execution_run"][r]["state"])
            self._pairs = []
            for ts in K.sm["task"]["states"]:
                for rs in K.sm["execution_run"]["states"]:
                    K.db["task"][t]["state"], K.db["execution_run"][r]["state"] = ts, rs
                    if K.task_run_ok(K.db["task"][t]):
                        self._pairs.append((ts, rs))
            K.db["task"][t]["state"], K.db["execution_run"][r]["state"] = keep
        return self._pairs

    def states(self):
        k = {m: (self.K.db[m][i]["state"], self.K.db[m][i].get("suspended_from") if m == "task" else None)
             for m, i in self.ents.items()}
        e = {}
        for m, i in self.ents.items():
            p = self.proj(m, i)
            e[m] = (p.state, p.data.get("suspended_from") if m == "task" else None)
        return k, e

    @staticmethod
    def _names(reasons):
        return sorted({x.split(":")[1].strip().split("(")[0] if x.count(":") >= 2 else x.split(":")[0].split("(")[0]
                       for x in reasons})

    def kernel_fire(self, m, i, tid):
        try:
            self.K.fire(m, i, tid)
            return ("COMMITTED",)
        except self.Rejected as r:
            if r.layer == "guard" and any(" needs [" in x for x in r.reasons):
                return ("NOT_ENABLED",)
            if r.layer == "guard":
                return ("GUARD", self._names(r.reasons))
            return (r.layer.upper(),)

    def engine_fire(self, m, i, tid):
        p = self.proj(m, i)
        try:
            self.eng.transition(Command(m, i, tid, p.version, ACT, new_id("evt"), self.prj,
                                        guard_inputs={"failure_class": "TIMEOUT"},
                                        # FR-DT-01: a K5 SUSPENDED task records why it was suspended
                                        payload={"reason": "LOOP_DETECTED"} if tid in ("T07", "R05") else {}))
            return ("COMMITTED",)
        except Conflict as e:
            return ("NOT_ENABLED",) if "not enabled" in str(e) else ("CONFLICT", str(e))
        except PreconditionFailed as e:
            failed = (e.extensions or {}).get("failed")
            if failed:
                return ("GUARD", sorted({x.split(":")[0].split("(")[0].strip() for x in failed}))
            return ("COUPLING",) if "violates INV" in str(e) else ("PRECONDITION", str(e))
        except AsmhError as e:
            return (type(e).__name__, str(e))

    def walk(self, steps):
        for step in range(steps):
            if step % 7 == 0:
                self.reseed()
            m = self.rng.choice(sorted(self.ents))
            i = self.ents[m]
            cur = self.K.db[m][i]["state"]
            enabled = [x for x, t in self.K.T[m].items() if "*" in t["from"] or cur in t["from"]]
            tid = self.rng.choice(enabled) if enabled and self.rng.random() < 0.8 else self.rng.choice(sorted(self.K.T[m]))
            self.facts = {p: self.rng.random() < 0.85 for p in PREDICATES}
            before = self.states()[0]
            ko, eo = self.kernel_fire(m, i, tid), self.engine_fire(m, i, tid)
            ks, es = self.states()
            assert ko == eo and ks == es, (
                f"step {step}: {m}.{tid} from {before[m]} -> kernel {ko} vs engine {eo}; "
                f"states differ: kernel {ks} engine {es}; false facts {sorted(k for k, v in self.facts.items() if not v)}")
            if ko == ("COMMITTED",):
                self.covered[tid] += 1


@pytest.fixture(scope="module")
def coverage():
    return Counter()


@pytest.mark.parametrize("seed", SEEDS)
def test_engine_and_kernel_agree_on_every_step(seed, coverage):
    w = Twin(InMemoryStateStore(), seed)
    w.walk(STEPS)
    coverage.update(w.covered)


def test_engine_and_kernel_agree_on_sqlite(tmp_path):
    s = SqliteStateStore(tmp_path / "s.db")
    try:
        Twin(s, 99).walk(800)
    finally:
        s.close()


def test_every_transition_was_committed_on_both_sides(coverage):
    if not coverage:                                         # run alone: walk the seeds here
        for seed in SEEDS:
            w = Twin(InMemoryStateStore(), seed)
            w.walk(STEPS)
            coverage.update(w.covered)
    assert len(ALL) == 106
    assert sorted(set(ALL) - set(coverage)) == []


def _choices(K):
    """Every coupled choice the kernel would make: (primary, partner state) -> first enabled partner transition."""
    out = {}
    for m, table in K.T.items():
        for tid, t in table.items():
            by: dict[str, list[str]] = {}
            for c in t.get("couples") or []:
                by.setdefault(K.machine_of(c), []).append(c)
            for pm, cands in by.items():
                for st in K.sm[pm]["states"]:
                    match = [c for c in cands if "*" in K.T[pm][c]["from"] or st in K.T[pm][c]["from"]]
                    if match:
                        out[(tid, st)] = match[0]
    return out


def test_cr_0011_changes_exactly_one_coupled_choice():
    """Approved CR-0011: the only coupled choice the overlay changes is T10 on a NEGOTIATING run (R16 CANCELLED, whose
    trigger names task.T10, instead of R14 EXPIRED, triggered by lease.expired)."""
    kernel, _ = CR11.CR9._ref()
    with CR11.CR9.applied():
        stock = kernel.Kernel(str(CR11.BASELINE))
    aligned, _ = _kernel()
    a, b = _choices(stock), _choices(aligned)
    assert {k: (a[k], b[k]) for k in a if a[k] != b[k]} == {("T10", "NEGOTIATING"): ("R14", "R16")}


def test_the_oracle_detects_an_engine_that_breaks_a_coupling():
    """Mutation check: without the P13 <-> L14 partner resolver the engine moves the project to OPERATIONS and
    leaves the release PROMOTING; the kernel deploys the release in the same transaction."""
    w = Twin(InMemoryStateStore(), 7)
    w.eng.partner_resolvers.pop(("project", "release"))
    w._set("project", w.prj, "RELEASE")
    w._set("release", w.ents["release"], "PROMOTING")
    w.facts = {p: True for p in PREDICATES}
    assert w.kernel_fire("project", w.prj, "P13") == w.engine_fire("project", w.prj, "P13") == ("COMMITTED",)
    k, e = w.states()
    assert k["release"] == ("DEPLOYED", None) and e["release"] == ("PROMOTING", None)
