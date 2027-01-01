"""S2.5.1, S2.5.2, S2.6.5, S2.7.5: trace construction, independent validation, assurance levels, behavioural kinds
(FR-DT-04 .. FR-DT-07; LLD C18.3-C18.6; P16 TraceDev).

Acceptance:
* S2.5.1 (AT-FR-DT-04): builder links stay PROPOSED until validation; a VALIDATED link without evidence is rejected by
  the schema.
* S2.5.2 (AT-FR-DT-05): on a seeded repository the validator finds every planted orphan, unused interface and
  unjustified change; REQ-2 fails while a blocking finding remains.
* S2.6.5 (AT-FR-DT-06): an edge outside the rules is rejected; a link without every listed assurance level stays
  unvalidated; INDEPENDENT_DISCOVERY from a non-discovery identity is rejected; links are append-only and checked at
  their versions.
* S2.7.5 (AT-FR-DT-07): structural-only links stay STRUCTURAL; a seeded wrong transition order is caught; gaps route
  to the owning role.
"""
from __future__ import annotations

import copy

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.thread.trace import VALIDATOR_ID, TraceGraph
from asmh.thread import trace_behaviour as TB
from asmh.thread.trace_builder import (DERIVER, from_ast, from_compilation, from_coverage, from_provenance,
                                       from_trailers, link, propose_all, python_symbols)
from asmh.thread.trace_validator import Baseline, TraceValidator, apply, req2

PRJ = new_id("prj")
AT = "2026-12-14T00:00:00.000Z"
REQ_PAY, REQ_ORPHAN, REQ_CHILD = new_id("req"), new_id("req"), new_id("req")
C_PAY, C_ORPHAN = f"{REQ_PAY}.AC1", f"{REQ_ORPHAN}.AC1"
TASK = new_id("tsk")
COMMIT = "c" * 40
COMMIT2 = "d" * 40
COMP_REF = {"artifact_id": new_id("art"), "digest": "sha256:" + "11" * 32}
IV = COMP_REF["digest"]
VALIDATOR = {"id": VALIDATOR_ID, "kind": "service"}

SRC = {"app/pay.py": "def pay(order_id: str, amount: int) -> bool:\n    return amount > 0\n",
       "app/admin.py": "def wipe():\n    pass\n"}
COMP = {"project_id": PRJ, "requirement_versions": [{"id": REQ_PAY, "version": 2}, {"id": REQ_ORPHAN, "version": 1},
                                                    {"id": REQ_CHILD, "version": 1}],
        "nodes": [{"id": "RN-1", "requirement": {"id": REQ_PAY, "version": 2}, "children": ["RN-2"]},
                  {"id": "RN-2", "requirement": {"id": REQ_CHILD, "version": 1}, "children": []}],
        "interfaces": [{"id": "IF-PAY", "name": "pay", "signature": {"params": ["order_id", "amount"], "returns": "bool"},
                        "realises": [C_PAY]},
                       {"id": "IF-UNUSED", "name": "unused", "signature": {"params": []}, "realises": [C_PAY]}],
        "test_obligations": [{"id": "TO-PAY", "criteria": [C_PAY], "interfaces": ["IF-PAY"], "test_ref": "tests/test_pay.py::test_pay"}]}


class Versions(dict):
    def __call__(self, t, i):
        return self.get((t, i))


def world():
    syms = python_symbols(SRC, COMMIT)
    cur = Versions({("REQUIREMENT", REQ_PAY): "2", ("REQUIREMENT", REQ_ORPHAN): "1", ("REQUIREMENT", REQ_CHILD): "1",
                    ("CRITERION", C_PAY): "2", ("CRITERION", C_ORPHAN): "1", ("INTERFACE", "IF-PAY"): IV,
                    ("INTERFACE", "IF-UNUSED"): IV, ("TEST_OBLIGATION", "TO-PAY"): IV, ("TASK", TASK): "3",
                    ("COMMIT", COMMIT): COMMIT, ("COMMIT", COMMIT2): COMMIT2, ("TEST", "tests/test_pay.py::test_pay"): COMMIT})
    for s in syms:
        cur[("CODE_SYMBOL", s["id"])] = COMMIT
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    return syms, cur, TraceGraph(eng, cur, phase=2)


def build(syms, cur):
    links = from_compilation(COMP, COMP_REF, at=AT, commit=COMMIT)
    links += from_trailers(PRJ, [{"sha": COMMIT, "message": f"pay\n\nASMH-Task: {TASK}\nASMH-Req: {REQ_PAY}\n"},
                                 {"sha": COMMIT2, "message": "drive-by change"}], cur, at=AT)
    links += from_ast(PRJ, syms, COMP["interfaces"], interface_version=IV, at=AT, commit=COMMIT)
    links += from_coverage(PRJ, {"tests/test_pay.py::test_pay": ["app/pay.py::pay"]}, {s["id"]: COMMIT for s in syms},
                           {"tests/test_pay.py::test_pay": COMMIT}, COMP["test_obligations"], obligation_version=IV,
                           at=AT, commit=COMMIT)
    return links


# ------------------------------------------------------------------------------------------------ S2.5.1
def test_builder_links_stay_proposed():
    syms, cur, g = world()
    links = build(syms, cur)
    edges = {(x["from"]["type"], x["edge"], x["to"]["type"], x["origin"]) for x in links}
    assert ("INTERFACE", "realises", "CRITERION", "COMPILER_DERIVED") in edges
    assert ("TEST_OBLIGATION", "covers", "INTERFACE", "COMPILER_DERIVED") in edges
    assert ("REQUIREMENT", "derives", "REQUIREMENT", "COMPILER_DERIVED") in edges
    assert ("COMMIT", "produced_by", "TASK", "COMMIT_TRAILER") in edges
    assert ("TASK", "depends_on", "REQUIREMENT", "COMMIT_TRAILER") in edges
    assert ("CODE_SYMBOL", "implements", "INTERFACE", "STRUCTURAL_ANALYSIS") in edges
    assert ("TEST", "tests", "CODE_SYMBOL", "STRUCTURAL_ANALYSIS") in edges
    assert ("TEST", "tests", "TEST_OBLIGATION", "STRUCTURAL_ANALYSIS") in edges
    assert not any(x["from"]["id"] == "app/admin.py::wipe" for x in links)       # name/signature must match
    ids = propose_all(g, links)
    assert len(ids) == len(links) and propose_all(g, links) == []                 # idempotent round
    assert {x["validation"]["status"] for x in g.links(PRJ, statuses=("PROPOSED", "VALIDATED"))} == {"PROPOSED"}
    v = copy.deepcopy(links[0])
    v["link_id"], v["validation"] = new_id("art"), {"status": "VALIDATED", "by": DERIVER, "at": AT}
    with pytest.raises(PolicyDenied):
        g.propose(v, actor=DERIVER, idempotency_key="x")
    v["evidence"] = []
    with pytest.raises(ValidationError, match="K5"):                               # VALIDATED without evidence
        g.propose(v, actor=DERIVER, idempotency_key="y")


def test_agent_provenance_is_a_proposal_and_edge_rules_hold():
    agent = {"id": "builder", "kind": "agent_role"}
    lk = from_provenance(PRJ, [{"node_type": "CODE_FILE", "node_id": "app/pay.py", "node_version": COMMIT,
                                "interface": "IF-PAY", "commit": COMMIT, "ref": "run_1"}],
                         interface_version=IV, at=AT, by=agent)
    assert lk[0]["origin"] == "AGENT_PROPOSED" and lk[0]["validation"] == {"status": "PROPOSED"}
    with pytest.raises(ValidationError):
        link(PRJ, "implements", ("TEST", "t", "1"), ("INTERFACE", "IF-PAY", IV), origin="STRUCTURAL_ANALYSIS", at=AT,
             commit=COMMIT, digest=IV, evidence=[])


# ------------------------------------------------------------------------------------------------ S2.5.2 / S2.6.5
def baseline(syms, **kw):
    base = dict(project_id=PRJ, source_commit=COMMIT, requirement_set_digest="sha256:" + "22" * 32, compilation=COMP_REF,
                requirements={REQ_PAY: {"version": "2", "priority": "MANDATORY", "criteria": [C_PAY]},
                              REQ_ORPHAN: {"version": "1", "priority": "MANDATORY", "criteria": [C_ORPHAN]}},
                interfaces={"IF-PAY": {"version": IV, "signature": COMP["interfaces"][0]["signature"]},
                            "IF-UNUSED": {"version": IV, "signature": {"params": []}, "in_scope": False}},
                symbols={s["id"]: s for s in syms},
                coverage={"tests/test_pay.py::test_pay": ["app/pay.py::pay"]},
                changed_regions=[{"path": "app/pay.py", "lines": "1-2", "commit": COMMIT, "symbols": ["app/pay.py::pay"]},
                                 {"path": "app/admin.py", "lines": "1-2", "commit": COMMIT2, "symbols": ["app/admin.py::wipe"]},
                                 {"path": ".github/workflows/ci.yml", "lines": "3", "commit": COMMIT2, "symbols": []}],
                protected_paths=[".github/*", ".github/**"],
                obligations={C_PAY: [{"id": "TO-PAY", "kind": "TRANSITION_SEQUENCE"}]},
                behaviour_kinds={C_PAY: "STATE_MACHINE"})
    base.update(kw)
    return Baseline(**base)


def evidence_link(cur, kind="verifies"):
    ev_id = new_id("evd")
    cur[("EVIDENCE", ev_id)] = "sha256:" + "33" * 32
    return link(PRJ, kind, ("EVIDENCE", ev_id, cur[("EVIDENCE", ev_id)]), ("CRITERION", C_PAY, "2"),
                origin="STRUCTURAL_ANALYSIS", at=AT, commit=COMMIT, digest=cur[("EVIDENCE", ev_id)],
                evidence=[{"method": "TEST_RESULT", "ref": ev_id}])


def observed(lk, verdict="PASS", kind="TRANSITION_SEQUENCE", release=None):
    return {"obligation": "TO-PAY", "kind": kind, "verdict": verdict, "observed_by": "asmh-verification-controller",
            "artifact_versions": {f"EVIDENCE:{lk['from']['id']}": lk["from"]["version"], f"CRITERION:{C_PAY}": "2"},
            "release": release}


def discovery(lk):
    d = copy.deepcopy(lk)
    d["link_id"], d["origin"] = new_id("art"), "INDEPENDENT_DISCOVERY"
    d["produced_by"] = {"principal": dict(VALIDATOR)}
    return d


def test_seeded_repository_findings_and_req2():
    syms, cur, g = world()
    links = build(syms, cur)
    real = next(x for x in links if x["edge"] == "realises" and x["from"]["id"] == "IF-PAY")
    ev = evidence_link(cur)
    links += [ev, discovery(real)]
    b = baseline(syms, observations=[observed(ev)])
    res = TraceValidator(b, cur, phase=2).run(links, version=1, created_at=AT)
    rep = res["report"]
    assert rep["orphan_requirements"] == [REQ_ORPHAN]                              # planted orphan
    assert rep["unrealised_criteria"] == [C_ORPHAN]
    assert rep["unused_design_elements"] == ["IF-UNUSED"]                           # planted unused interface
    paths = {u["path"] for u in rep["unjustified_changes"]}
    assert paths == {"app/admin.py", ".github/workflows/ci.yml"}                    # planted scope creep
    assert rep["unimplemented_interfaces"] == []                                    # IF-UNUSED is out of scope
    assert rep["verdict"] == "INCOMPLETE" and rep["blocking_findings"] == 3          # orphan + criterion + protected path
    assert req2(rep, candidate_commit=COMMIT)
    st = {d["link_id"]: d["status"] for d in res["decisions"]}
    assert st[real["link_id"]] == "VALIDATED" and st[ev["link_id"]] == "VALIDATED"
    # remove the planted defects: COMPLETE and REQ-2 passes
    b2 = baseline(syms, observations=[observed(ev)],
                  requirements={REQ_PAY: b.requirements[REQ_PAY]},
                  changed_regions=[b.changed_regions[0]])
    rep2 = TraceValidator(b2, cur, phase=2).run(links, version=2, created_at=AT)["report"]
    assert rep2["verdict"] == "COMPLETE" and req2(rep2, candidate_commit=COMMIT) == []
    assert req2(rep2, candidate_commit="e" * 40)                                    # bound to the exact commit


def test_unused_interface_found_without_any_realising_link():
    syms, cur, _ = world()
    links = [x for x in build(syms, cur) if not (x["edge"] == "realises" and x["from"]["id"] == "IF-UNUSED")]
    res = TraceValidator(baseline(syms), cur, phase=2).validate(links)
    assert "IF-UNUSED" in res["findings"]["unused_design_elements"]


def test_semantic_level_needed_and_abstain_never_valid():
    syms, cur, _ = world()
    real = next(x for x in build(syms, cur) if x["edge"] == "realises" and x["from"]["id"] == "IF-PAY")
    v = TraceValidator(baseline(syms), cur, phase=2)
    assert v.assess(real)["status"] == "PROPOSED"                     # no discovery, no reviewer: unvalidated
    tr = (real["from"]["id"], "realises", real["to"]["id"])
    assert TraceValidator(baseline(syms, judge={tr: "ABSTAIN"}), cur, phase=2).assess(real)["status"] == "PROPOSED"
    assert TraceValidator(baseline(syms, judge={tr: "NO_MATCH"}), cur, phase=2).assess(real)["status"] == "REJECTED"
    assert TraceValidator(baseline(syms, confirmations=[tr]), cur, phase=2).assess(real)["status"] == "VALIDATED"
    forged = discovery(real) | {"produced_by": {"principal": {"id": "builder", "kind": "agent_role"}}}
    res = TraceValidator(baseline(syms), cur, phase=2).validate([real, forged])
    assert {d["link_id"]: d["status"] for d in res["decisions"]}[real["link_id"]] == "PROPOSED"


def test_edge_outside_rules_and_signature_mismatch_rejected():
    syms, cur, g = world()
    bad = link(PRJ, "implements", ("CODE_SYMBOL", "app/admin.py::wipe", COMMIT), ("INTERFACE", "IF-PAY", IV),
               origin="AGENT_PROPOSED", at=AT, commit=COMMIT, digest=IV, evidence=[{"method": "PROVENANCE_RECORD", "ref": "r"}])
    d = TraceValidator(baseline(syms), cur, phase=2).assess(bad)
    assert d["status"] == "REJECTED" and "signature" in d["reason"]
    outside = copy.deepcopy(bad)
    outside["edge"] = "verifies"
    d = TraceValidator(baseline(syms), cur, phase=2).assess(outside)
    assert d["status"] == "REJECTED" and "trace-edge-rules" in d["reason"]
    with pytest.raises(PolicyDenied):                                              # and the store refuses it
        g.propose(outside, actor=DERIVER, idempotency_key="o")


def test_stale_and_release_bound():
    syms, cur, _ = world()
    built = [x for x in build(syms, cur) if x["edge"] == "produced_by"][0]
    v = TraceValidator(baseline(syms), cur, phase=2)
    assert v.assess(built)["status"] == "VALIDATED"
    cur[("TASK", TASK)] = "4"
    assert v.assess(built)["status"] == "STALE"


def test_apply_through_tracegraph_append_only():
    syms, cur, g = world()
    links = build(syms, cur)
    propose_all(g, links)
    res = TraceValidator(baseline(syms), cur, phase=2).validate(links)
    out = apply(g, res["decisions"], at=AT)
    assert out and all(x["validation"]["by"]["id"] == VALIDATOR_ID for x in out)
    assert all(x["version"] == 2 for x in out)                                     # a status change is a new version


# ------------------------------------------------------------------------------------------------ S2.7.5
def test_structural_only_stays_structural_and_routes_gap():
    syms, cur, _ = world()
    ev = evidence_link(cur)
    d = TraceValidator(baseline(syms), cur, phase=2).assess(ev)
    assert d["status"] == "PROPOSED" and d["assurance"]["behavioural"] == "NOT_ASSESSED"
    assert d["gap"]["role"] == "VERIFICATION_JOB"
    no_obl = TraceValidator(baseline(syms, obligations={}), cur, phase=2).assess(ev)
    assert no_obl["gap"]["role"] == "DESIGN"
    wrong_kind = TraceValidator(baseline(syms, observations=[observed(ev, kind="MESSAGE_SEQUENCE")]), cur, phase=2).assess(ev)
    assert wrong_kind["status"] == "PROPOSED"                                      # only the matching kind counts
    failed = TraceValidator(baseline(syms, observations=[observed(ev, verdict="FAIL")]), cur, phase=2).assess(ev)
    assert failed["status"] == "REJECTED" and failed["gap"]["role"] == "IMPLEMENTATION"
    other_release = TraceValidator(baseline(syms, observations=[observed(ev, release="rel_x")], release="rel_y"),
                                   cur, phase=2).assess(ev)
    assert other_release["status"] == "PROPOSED"                                   # bound to the exact release


def test_seeded_wrong_transition_order_caught():
    expected = ["SUBMITTED", "APPROVED", "PAID"]
    good = [("DRAFT", "SUBMITTED"), ("SUBMITTED", "APPROVED"), ("APPROVED", "PAID")]
    wrong = [("DRAFT", "SUBMITTED"), ("SUBMITTED", "PAID"), ("PAID", "APPROVED")]
    assert TB.check_transition_sequence(expected, good)["verdict"] == "PASS"
    assert TB.check_transition_sequence(expected, wrong)["verdict"] == "FAIL"
    assert TB.check_transition_sequence(expected, [("A", "B"), ("C", "D")])["verdict"] == "FAIL"
    assert TB.check_transition_sequence(expected, [])["verdict"] == "UNKNOWN"


def test_other_behaviour_kinds():
    ms = [{"name": "order.placed"}, {"name": "payment.taken"}]
    assert TB.check_message_sequence(ms, [{"name": "order.placed"}, {"name": "x"}, {"name": "payment.taken"}])["verdict"] == "PASS"
    assert TB.check_message_sequence(ms, [{"name": "payment.taken"}, {"name": "order.placed"}])["verdict"] == "FAIL"
    flow = [{"producer": "orders", "event": "placed", "consumer": "billing"}]
    ok = [{"op": "PRODUCE", "component": "orders", "event": "placed", "digest": "d1"},
          {"op": "CONSUME", "component": "billing", "event": "placed", "digest": "d1"}]
    assert TB.check_data_flow(flow, ok)["verdict"] == "PASS"
    assert TB.check_data_flow(flow, [ok[0], ok[1] | {"digest": "d2"}])["verdict"] == "FAIL"
    assert TB.check_interleaving([{"schedule": i, "invariant_held": True} for i in range(3)], 10)["verdict"] == "UNKNOWN"
    assert TB.check_interleaving([{"schedule": 1, "invariant_held": False}], 1)["verdict"] == "FAIL"
    assert TB.check_timing([10, 20, 30], 25, 3)["verdict"] == "FAIL"
    assert TB.check_timing([10, 20], 25, 3)["verdict"] == "UNKNOWN"
    assert TB.check_timing([10, 20, 24], 25, 3)["verdict"] == "PASS"
