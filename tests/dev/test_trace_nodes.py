"""S1.16.1 (SR-11, G13): current versions of trace nodes, read from one store transaction, for B's trace graph and
the P10 trace report. A missing node is None; an edited interface, obligation, ADR or requirement changes its
version, so every link to the old version goes stale."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from asmh.core.api import InMemoryStateStore, new_id, record_digest
from asmh.core.transitions import ReadView, TransitionEngine
from asmh.sched.trace_nodes import trace_node_versions
from tests.dev.k5_fixtures import k5_requirement, k5_task

ROOT = Path(__file__).resolve().parents[2]
SVC = {"id": "asmh-control-plane", "kind": "service"}


def k5_adr(aid, prj, title):
    """A K5 architecture decision record (the schema's minimal example) with this test's id, project and title."""
    adr = json.loads((ROOT / "asmh/schemas/examples/entities/architecture-decision/valid-min.json").read_text())
    return dict(adr, id=aid, project_id=prj, title=title)


def world():
    store = InMemoryStateStore()
    eng = TransitionEngine(store, guards={}, effects={})
    prj, other = new_id("prj"), new_id("prj")
    rid = new_id("req")
    eng.create("requirement", rid, project_id=prj, actor=SVC, idempotency_key="r",
               data=k5_requirement(**{"project_id": prj, "criteria": [f"{rid}.AC1"], "version": 2}))
    comp = json.loads((ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    comp["interfaces"][0]["id"] = "IF-APPROVE"
    did = new_id("art")
    d = eng.put_record("design_compilation", did, {"project_id": prj, "content": comp}, project_id=prj, actor=SVC,
                       idempotency_key="d")
    adr = new_id("adr")
    eng.put_record("architecture_decision", adr, k5_adr(adr, prj, "storage"), project_id=prj, actor=SVC,
                   idempotency_key="a")
    eng.put_record("verified_baseline", new_id("art"), {"commit": "c" * 40, "verified_commit": "b" * 40},
                   project_id=prj, actor=SVC, idempotency_key="b")
    tid = new_id("tsk")
    eng.create("task", tid, project_id=prj, actor=SVC, idempotency_key="t", data=k5_task(**{"project_id": prj}))
    otid = new_id("tsk")
    eng.create("task", otid, project_id=other, actor=SVC, idempotency_key="t", data=k5_task(**{"project_id": other}))
    return store, eng, prj, rid, comp, did, d, adr, tid, otid




def test_each_node_type_resolves_from_the_transaction_view():
    store, eng, prj, rid, comp, did, d, adr, tid, otid = world()
    with store.read() as u:
        cur = trace_node_versions(ReadView(u), prj)
        assert cur("REQUIREMENT", rid) == "2"
        assert cur("CRITERION", f"{rid}.AC1") == "2" and cur("CRITERION", f"{rid}.AC9") is None
        assert cur("INTERFACE", "IF-APPROVE") == record_digest(comp["interfaces"][0])
        assert cur("TEST_OBLIGATION", "TO-1") == record_digest(comp["test_obligations"][0])
        assert cur("INTERFACE", "IF-NONE") is None
        assert cur("DECISION", adr) == "1"
        assert cur("COMMIT", "c" * 40) == "c" * 40 and cur("COMMIT", "b" * 40) == "b" * 40
        assert cur("COMMIT", "d" * 40) is None
        assert cur("TASK", tid) == "1" and cur("TASK", otid) is None            # another project's task
        assert cur("TEST", "t_1") is None and cur("CODE_FILE", "a.py") is None   # no port: absent
        assert trace_node_versions(ReadView(u), new_id("prj"))("REQUIREMENT", rid) is None
    with store.read() as u:
        ext = trace_node_versions(ReadView(u), prj, extra=lambda t, i: "sha256:x" if t == "TEST" else None)
        assert ext("TEST", "t_1") == "sha256:x" and ext("EVIDENCE", "evd_1") is None


def test_an_edit_changes_the_version_so_old_links_go_stale():
    store, eng, prj, rid, comp, did, d, adr, tid, otid = world()
    with store.read() as u:
        before = trace_node_versions(ReadView(u), prj)("INTERFACE", "IF-APPROVE")
    edited = copy.deepcopy(comp)
    edited["interfaces"][0]["semantics"]["postconditions"] = ["the expense is APPROVED"]
    eng.put_record("design_compilation", did, {"project_id": prj, "content": edited}, project_id=prj, actor=SVC,
                   idempotency_key="d2", expected_version=d.version)
    eng.put_record("architecture_decision", adr, k5_adr(adr, prj, "storage v2"), project_id=prj, actor=SVC,
                   idempotency_key="a2", expected_version=1)
    with store.read() as u:
        cur = trace_node_versions(ReadView(u), prj)
        assert cur("INTERFACE", "IF-APPROVE") not in (None, before)
        assert cur("DECISION", adr) == "2"
