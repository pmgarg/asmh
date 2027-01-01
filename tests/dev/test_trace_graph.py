"""S1.12.1 versioned trace links and impact queries (FR-DT-01, FR-DT-02; LLD C18.1/C18.2/C18.5; SR-11).
Acceptance: a backward query from a digest reaches the approved requirements."""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.core.interfaces import Conflict, PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import TransitionEngine, rebuild
from asmh.thread.trace import VALIDATOR_ID, Node, TraceGraph, edge_rules, triple_allowed

ROOT = Path(__file__).resolve().parents[2]
PRJ = new_id("prj")
AGENT = {"id": "run-agent", "kind": "agent_role"}
VALIDATOR = {"id": VALIDATOR_ID, "kind": "service"}
HUMAN = {"id": "olivia", "kind": "human"}
AT = "2026-12-12T00:00:00.000Z"
DIGEST = "sha256:" + "ab" * 32
COMMIT = "c" * 40


class Versions(dict):
    def __call__(self, t, i):
        return self.get((t, i))


@pytest.fixture(params=["memory", "sqlite"])
def g(request, tmp_path):
    store = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    eng = TransitionEngine(store, guards={}, effects={})
    cur = Versions({("REQUIREMENT", "req_1"): "2", ("CRITERION", "req_1.AC1"): "2", ("INTERFACE", "if_pay"): "1",
                    ("COMMIT", COMMIT): COMMIT, ("ARTIFACT", DIGEST): DIGEST, ("APPROVAL", "apr_1"): "1",
                    ("REQUIREMENT", "req_2"): "1", ("TEST", "t_pay"): "1"})
    graph = TraceGraph(eng, cur, phase=1)
    graph.cur, graph.eng, graph.store = cur, eng, store
    return graph


IDS: dict = {}


def lid_(name):
    return IDS.setdefault(name, new_id("art"))


def link(lid, f, edge, t, origin="AGENT_PROPOSED", by=AGENT, **kw):
    d = {"artifact_type": "TraceLink", "schema_version": "1.0.0-draft.3", "project_id": PRJ, "version": 1,
         "created_at": AT, "produced_by": {"principal": dict(by)}, "link_id": lid_(lid),
         "from": {"type": f[0], "id": f[1], "version": f[2]}, "to": {"type": t[0], "id": t[1], "version": t[2]},
         "edge": edge, "origin": origin,
         "artifact_version": {"source_commit": COMMIT, "artifact_digest": DIGEST},
         "evidence": [{"method": "EXPLICIT_ANNOTATION", "ref": "x"}], "validation": {"status": "PROPOSED"}}
    d.update(kw)
    return d


def chain(g):
    """artifact -built_from-> commit -implements-> interface -realises-> criterion <-derives- requirement;
    approval -approves-> requirement."""
    L = [link("l1", ("ARTIFACT", DIGEST, DIGEST), "built_from", ("COMMIT", COMMIT, COMMIT)),
         link("l2", ("COMMIT", COMMIT, COMMIT), "implements", ("INTERFACE", "if_pay", "1")),
         link("l3", ("INTERFACE", "if_pay", "1"), "realises", ("CRITERION", "req_1.AC1", "2")),
         link("l4", ("REQUIREMENT", "req_1", "2"), "derives", ("CRITERION", "req_1.AC1", "2"),
              origin="COMPILER_DERIVED"),
         link("l5", ("APPROVAL", "apr_1", "1"), "approves", ("REQUIREMENT", "req_1", "2"), origin="HUMAN", by=HUMAN),
         link("l6", ("TEST", "t_pay", "1"), "verifies", ("CRITERION", "req_1.AC1", "2"))]
    for lk in L:
        g.propose(lk, actor=lk["produced_by"]["principal"], idempotency_key=lk["link_id"])
    return L


def test_rules_are_the_frozen_contract():
    assert (ROOT / "asmh/thread/contracts/trace-edge-rules.yaml").read_bytes() == \
        (ROOT / "design/baseline/05-contracts/trace-edge-rules.yaml").read_bytes()
    assert len(edge_rules()) == 19
    assert triple_allowed("COMMIT", "implements", "INTERFACE")
    assert not triple_allowed("REQUIREMENT", "implements", "INTERFACE")


def test_backward_query_from_a_digest_reaches_the_approved_requirement(g):
    """Proves AT-FR-DT-02 (phase 1 part): a backward query from an artifact digest reaches the approved requirement version and never an unapproved one."""
    chain(g)
    for lid, need in (("l1", {"semantic": "PASS", "release_bound": "PASS"}), ("l2", {}), ("l3", {"semantic": "PASS"}),
                      ("l4", {}), ("l5", {})):
        assert g.validate(lid_(lid), by=VALIDATOR, at=AT, assurance=need)["validation"]["status"] == "VALIDATED", lid
    start = Node("ARTIFACT", DIGEST, DIGEST)
    assert g.requirements_for(PRJ, start, validated_only=True) == {Node("REQUIREMENT", "req_1", "2")}
    # an unapproved requirement reached the same way is not returned
    g.cur[("REQUIREMENT", "req_9")] = "1"
    g.propose(link("l7", ("REQUIREMENT", "req_9", "1"), "derives", ("CRITERION", "req_1.AC1", "2")), actor=AGENT,
              idempotency_key="l7")
    assert g.requirements_for(PRJ, start) == {Node("REQUIREMENT", "req_1", "2")}


def test_impact_lists_everything_that_traces_to_a_requirement(g):
    chain(g)
    hit = g.impact(PRJ, Node("REQUIREMENT", "req_1", "2"))
    assert {Node("CRITERION", "req_1.AC1", "2"), Node("INTERFACE", "if_pay", "1"), Node("COMMIT", COMMIT, COMMIT),
            Node("ARTIFACT", DIGEST, DIGEST), Node("TEST", "t_pay", "1")} <= hit
    assert g.downstream(PRJ, Node("ARTIFACT", DIGEST, DIGEST), ["built_from"]) == {Node("COMMIT", COMMIT, COMMIT)}
    assert Node("COMMIT", COMMIT, COMMIT) in g.upstream(PRJ, Node("INTERFACE", "if_pay", "1"))


def test_agents_only_propose_and_never_submit_assurance(g):
    lk = link("x1", ("COMMIT", COMMIT, COMMIT), "implements", ("INTERFACE", "if_pay", "1"))
    with pytest.raises((PolicyDenied, ValidationError)):            # K5 N13 and SR-11
        g.propose({**lk, "validation": {"status": "VALIDATED", "by": AGENT, "at": AT}}, actor=AGENT,
                  idempotency_key="a")
    with pytest.raises(PolicyDenied):
        g.propose({**lk, "validation": {"status": "VALIDATED", "by": VALIDATOR, "at": AT}}, actor=VALIDATOR,
                  idempotency_key="a2")
    with pytest.raises(PolicyDenied):
        g.propose({**lk, "validation": {"status": "PROPOSED", "assurance": {"structural": "PASS", "semantic": "PASS",
                                                                "behavioural": "PASS", "release_bound": "PASS"}}}, actor=AGENT,
                  idempotency_key="b")
    with pytest.raises(PolicyDenied):
        g.propose({**lk, "origin": "INDEPENDENT_DISCOVERY"}, actor=AGENT, idempotency_key="c")
    with pytest.raises(PolicyDenied):
        g.propose(lk, actor={"id": "someone-else", "kind": "agent_role"}, idempotency_key="d")
    g.propose(lk, actor=AGENT, idempotency_key="e")
    with pytest.raises(PolicyDenied):
        g.validate(lid_("x1"), by=AGENT, at=AT, assurance={})
    with pytest.raises(PolicyDenied):
        g.validate(lid_("x1"), by=VALIDATOR, at=AT, assurance={"structural": "PASS"})


def test_triples_and_endpoints_are_checked(g):
    with pytest.raises(PolicyDenied):
        g.propose(link("y1", ("REQUIREMENT", "req_1", "2"), "implements", ("INTERFACE", "if_pay", "1")),
                  actor=AGENT, idempotency_key="y1")
    with pytest.raises(ValidationError):
        g.propose(link("y2", ("COMMIT", "d" * 40, "d" * 40), "implements", ("INTERFACE", "if_pay", "1")),
                  actor=AGENT, idempotency_key="y2")
    bad = link("y3", ("COMMIT", COMMIT, COMMIT), "implements", ("INTERFACE", "if_pay", "1"))
    del bad["to"]["version"]
    with pytest.raises(ValidationError):                       # endpoint versions are mandatory (K5)
        g.propose(bad, actor=AGENT, idempotency_key="y3")


def test_links_are_never_overwritten(g):
    lk = link("z1", ("COMMIT", COMMIT, COMMIT), "implements", ("INTERFACE", "if_pay", "1"))
    g.propose(lk, actor=AGENT, idempotency_key="k1")
    with pytest.raises(Conflict):
        g.propose({**lk, "edge": "implements", "evidence": [{"method": "AST_MATCH", "ref": "y"}]}, actor=AGENT,
                  idempotency_key="k2")


def test_required_levels_decide_validation_and_abstain_never_validates(g):
    chain(g)
    g.phase = 2                                                   # semantic assurance required from phase 2
    assert g.validate(lid_("l3"), by=VALIDATOR, at=AT, assurance={})["validation"]["status"] == "PROPOSED"
    assert g.validate(lid_("l3"), by=VALIDATOR, at=AT, assurance={"semantic": "ABSTAIN"})["validation"]["status"] == \
        "PROPOSED"
    assert g.validate(lid_("l3"), by=HUMAN, at=AT, assurance={"semantic": "FAIL"})["validation"]["status"] == "REJECTED"
    assert g.validate(lid_("l6"), by=VALIDATOR, at=AT, assurance={})["validation"]["status"] == "PROPOSED"   # behavioural
    assert g.validate(lid_("l6"), by=VALIDATOR, at=AT, assurance={"behavioural": "PASS"})["validation"]["status"] == \
        "VALIDATED"


def test_phase_1_validates_realises_structurally_but_an_assessed_semantic_level_still_decides(g):
    chain(g)
    assert g.phase == 1                                           # STRUCTURAL_ONLY fallback before phase 2
    v = g.validate(lid_("l3"), by=VALIDATOR, at=AT, assurance={})["validation"]
    assert v["status"] == "VALIDATED" and v["assurance"]["semantic"] == "NOT_ASSESSED"
    assert g.validate(lid_("l3"), by=VALIDATOR, at=AT, assurance={"semantic": "ABSTAIN"})["validation"]["status"] == \
        "PROPOSED"
    assert g.validate(lid_("l3"), by=HUMAN, at=AT, assurance={"semantic": "FAIL"})["validation"]["status"] == "REJECTED"


def test_endpoint_version_change_makes_links_stale_and_drops_them_from_queries(g):
    chain(g)
    for lid in ("l1", "l2", "l4", "l5"):
        g.validate(lid_(lid), by=VALIDATOR, at=AT, assurance={"semantic": "PASS", "release_bound": "PASS"})
    g.validate(lid_("l3"), by=VALIDATOR, at=AT, assurance={"semantic": "PASS"})
    start = Node("ARTIFACT", DIGEST, DIGEST)
    assert g.requirements_for(PRJ, start)
    g.cur[("INTERFACE", "if_pay")] = "2"                        # interface changed: l2 and l3 are stale
    assert {lk["link_id"] for lk in g.links(PRJ, statuses=("STALE",))} == {lid_("l2"), lid_("l3")}
    assert g.requirements_for(PRJ, start) == set()
    assert g.validate(lid_("l2"), by=VALIDATOR, at=AT, assurance={})["validation"]["status"] == "REJECTED"   # structural


def test_every_write_is_an_event_and_rebuilds(g):
    chain(g)
    g.validate(lid_("l2"), by=VALIDATOR, at=AT, assurance={})
    with g.store.read() as u:
        before = {(p.entity_id, p.version) for p in u.projections.list("record:trace_link")}
    rebuild(g.store)
    with g.store.read() as u:
        after = {(p.entity_id, p.version) for p in u.projections.list("record:trace_link")}
    assert before == after and (lid_("l2"), 2) in after
