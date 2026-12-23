"""S1.16.8 (FR-SM-14, AT-FR-SM-14): capability register and phase fallbacks.

The early_phase_fallbacks variant of the reference kernel (asmh_ref.negatives) is replayed on the real transition
engine with the real `capability_available` guard: each fallback path completes WITH its approval or route and is
refused WITHOUT it. Every other predicate is a recording stand-in that passes, so a refusal can only come from the
guard under test."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

from asmh.arch.capabilities import (CapabilityRegister, design_record_digest, register, register_bytes,
                                    register_problems)
from asmh.core.api import (Command, InMemoryStateStore, PreconditionFailed, SqliteStateStore, TransitionEngine,
                           new_id, thaw)
from asmh.core.statemachines import k2
from tests.dev.k5_fixtures import k5_approval, k5_decided, k5_entity, k5_project, k5_task

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "design/baseline"
K2 = k2()
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
SVC = {"id": "asmh-control-plane", "kind": "service"}


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


class World:
    def __init__(self, store, phase=1):
        self.store = store
        self.reg = CapabilityRegister(deployed_phase=phase)
        guards = {p: (lambda ctx: True) for p in PREDICATES}
        guards.update(self.reg.guards())
        self.eng = TransitionEngine(store, guards=guards, effects={e: (lambda ctx: None) for e in IN_TXN})
        self.pid = new_id("prj")
        self.eng.create("project", self.pid, project_id=self.pid, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"project_id": self.pid, "research_depth": 2}))
        self.set_state("project", self.pid, "DESIGN")

    def set_state(self, machine, eid, state, **data):
        with self.store.transaction() as u:
            cur = u.projections.get(machine, eid)
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, new_id("evt"), self.pid), machine, eid, state,
                                   k5_entity(machine, {**thaw(cur.data), **data}, state), cur.version, causation_id=None, note="fixture")

    def task(self, **data):
        t = new_id("tsk")
        self.eng.create("task", t, project_id=self.pid, actor=SVC, idempotency_key="c",
                        data=k5_task(**{"project_id": self.pid, **data}))
        return t

    def fire(self, machine, eid, tid):
        with self.store.read() as u:
            v = u.projections.get(machine, eid).version
        return self.eng.transition(Command(machine, eid, tid, v, SVC, new_id("evt"), self.pid))

    def state(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid).state

    def design_record(self, content, *, rid=None, version=0):
        rid = rid or new_id("art")
        self.eng.put_record("design_compilation", rid, {"project_id": self.pid, "content": content},
                            project_id=self.pid, actor={"id": "designer", "kind": "human"},
                            idempotency_key=new_id("evt"), expected_version=version)
        return rid

    def review(self, subject_id, digest, state="GRANTED", kind="REVIEW"):
        a = new_id("apr")
        self.eng.create("approval", a, project_id=self.pid, actor=SVC, idempotency_key="c",
                        data=k5_approval(**{"project_id": self.pid, "kind": kind,
                                            "subject": {"type": "artifact", "id": subject_id},
                                            "binds": {"artifact_digests": [digest]}}))
        if state != "REQUESTED":
            self.set_state("approval", a, state, **(k5_decided() if state in ("GRANTED", "DENIED", "REVOKED") else {}))
        return a


def refused(w, machine, eid, tid, why):
    with pytest.raises(PreconditionFailed) as e:
        w.fire(machine, eid, tid)
    assert why in str(e.value.extensions.get("failed")) + str(e.value), e.value.extensions


# --------------------------------------------------------------------------------------------- the register
def test_packaged_register_is_the_frozen_contract_and_passes_chk16():
    assert register_bytes() == (BASE / "05-contracts/capability-availability.yaml").read_bytes()
    assert register_problems(register()) == []  # AT-FR-SM-14: POSITIVE chk16-passes-on-the-packaged-register


def test_chk16_rejects_a_use_before_availability_without_fallback_or_story():
    for mutate, msg in [
        (lambda r: r["capabilities"][0].update(fallback="NONE_NEEDED"), "without a fallback"),
        (lambda r: r["capabilities"][0].pop("story"), "no delivering story"),
        (lambda r: r["capabilities"][1].update(fallback="SILENT_PASS"), "unknown fallback"),
        (lambda r: r["capabilities"].append(copy.deepcopy(r["capabilities"][0])), "duplicated"),
    ]:
        r = copy.deepcopy(register())
        mutate(r)
        assert any(msg in p for p in register_problems(r)), msg  # AT-FR-SM-14: NEGATIVE chk16-rejects-a-use-before-availability-without-fallback
        with pytest.raises(ValueError):
            CapabilityRegister(reg=r)


def test_phase_one_status_names_each_fallback():
    st = {c["capability"]: c for c in CapabilityRegister(deployed_phase=1).status()}
    assert st["design_compiler"]["fallback"] == "MANUAL_DESIGN_RECORD"
    assert st["research_level2"]["fallback"] == "EXPERT_REVIEW_ROUTE"
    assert st["calibrated_judge"]["fallback"] == "HUMAN_REVIEW"
    assert st["independent_trace_discovery"]["fallback"] == "STRUCTURAL_ONLY"
    assert st["nversion"]["fallback"] == "SINGLE_VERSION"
    assert st["protected_test_authoring"]["available"] and st["reconciler"]["available"]
    reg = CapabilityRegister(deployed_phase=1)
    assert reg.judge_calibrated() is False and reg.trace_mode() == "STRUCTURAL_ONLY"
    later = CapabilityRegister(deployed_phase=5)
    assert later.judge_calibrated() and later.trace_mode() == "FULL" and all(c["available"] for c in later.status())


# --------------------------------------------------------------------------------------------- the variant
def test_research_level2_needs_the_expert_review_route(store):
    w = World(store)
    plain = w.task(kind="RESEARCH")
    refused(w, "task", plain, "T01", "capability_available")
    expert = w.task(kind="RESEARCH", route="EXPERT_REVIEW")
    w.fire("task", expert, "T01")
    assert w.state("task", expert) == "READY"
    w.set_state("project", w.pid, "DESIGN", research_depth=1)          # level 1 research needs no route
    w.fire("task", plain, "T01")
    assert w.state("task", plain) == "READY"


def test_p07_needs_a_granted_review_of_the_current_manual_design_record(store):
    w = World(store)
    refused(w, "project", w.pid, "P07", "capability_available")      # no record
    rid = w.design_record({"interfaces": ["POST /expenses"]})
    refused(w, "project", w.pid, "P07", "capability_available")      # record, no review
    with store.read() as u:
        rec = u.projections.get("record:design_compilation", rid)
    w.review(rid, design_record_digest(rec.data), state="REQUESTED")
    refused(w, "project", w.pid, "P07", "capability_available")      # review requested, not granted
    w.review(rid, design_record_digest(rec.data), state="DENIED")
    refused(w, "project", w.pid, "P07", "capability_available")
    w.review(rid, design_record_digest(rec.data), kind="SPEC")       # wrong approval kind
    refused(w, "project", w.pid, "P07", "capability_available")
    w.design_record({"interfaces": ["POST /expenses", "GET /audit"]}, rid=rid, version=rec.version)
    w.review(rid, design_record_digest(rec.data))                     # binds the OLD content
    refused(w, "project", w.pid, "P07", "capability_available")
    with store.read() as u:
        cur = u.projections.get("record:design_compilation", rid)
    w.review(rid, design_record_digest(cur.data))
    w.fire("project", w.pid, "P07")
    assert w.state("project", w.pid) == "IMPLEMENTATION"


def test_design_binds_provider_binds_the_current_record_content(store):
    from asmh.arch.api import design_binds
    w = World(store)
    rid = w.design_record({"interfaces": ["POST /expenses"]})
    with store.read() as u:
        from asmh.core.api import ReadView
        view = ReadView(u)
        rec = view.projection("record:design_compilation", rid)
        assert design_binds(view, rid) == {"artifact_digests": [design_record_digest(rec.data)]}
        assert design_binds(view, new_id("art")) is None
    w.design_record({"interfaces": ["GET /audit"]}, rid=rid, version=rec.version)
    with store.read() as u:
        assert design_binds(ReadView(u), rid) != {"artifact_digests": [design_record_digest(rec.data)]}


def test_trace_discovery_and_nversion_work_is_refused_not_silently_passed(store):
    w = World(store)
    refused(w, "task", w.task(kind="VERIFICATION_JOB", assurance_type="TRACE_DISCOVERY"), "T01", "capability_available")
    refused(w, "task", w.task(kind="IMPLEMENTATION", nversion_group={"group_id": "NV-1", "candidate_no": 1, "n": 2}), "T01", "capability_available")
    ok = w.task(kind="VERIFICATION_JOB", assurance_type="TEST_AUTHORING")
    w.fire("task", ok, "T01")
    assert w.state("task", ok) == "READY"


def test_after_the_delivering_phase_the_guard_needs_no_fallback(store):
    w = World(store, phase=5)
    for data in ({"kind": "RESEARCH"}, {"kind": "VERIFICATION_JOB", "assurance_type": "TRACE_DISCOVERY"},
                 {"kind": "IMPLEMENTATION", "nversion_group": {"group_id": "NV-1", "candidate_no": 1, "n": 2}}):
        t = w.task(**data)
        w.fire("task", t, "T01")
        assert w.state("task", t) == "READY"
    w.fire("project", w.pid, "P07")
    assert w.state("project", w.pid) == "IMPLEMENTATION"


def test_reference_kernel_variant_agrees():
    """The same variant on the reference kernel (differential oracle) passes every expectation."""
    sys.path.insert(0, str(BASE / "tools"))
    try:
        from asmh_ref import negatives
        case = negatives.early_phase_fallbacks(str(BASE))
    finally:
        sys.path.remove(str(BASE / "tools"))
    assert len(case.checks) >= 8 and case.passed, [c for c in case.checks if not c["pass"]]
