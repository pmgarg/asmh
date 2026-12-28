"""Paper contract freeze (S5.3.4 AT-FR-RS-12 first part; S5.4.2 AT-FR-VR-27, mandatory: AU7-H05n, n2, n3 FAIL, H05p PASS). The reference
kernel's own H05 cases run on the same rules in test_phase5_rules.py; here they run through the controller's submit and freeze steps."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import Conflict, NotFound, PolicyDenied, Unavailable, ValidationError, bytes_digest, record_digest, thaw
from asmh.research.paper import contract as PC
from tests.dev.paper_world import AGENT, EXPERT, OWNER, PAPER, World, changed, unit


def test_a_consistent_contract_freezes_and_is_projected_into_files():
    """AT-FR-VR-27 (H05p) and the honest case of AT-FR-RS-12: no person is needed when the paper states everything."""
    w = World()
    d = w.frozen()
    assert d["contract"]["frozen"] and d["contract"]["freeze_validation"] == {"status": "PASS", "violations": [], "by": PC.CONTROLLER}
    files = {f["path"]: f for f in d["file_contracts"]}
    assert files["src/newton.py"]["units"] == ["unit_001", "unit_002"] and files["src/newton.py"]["owner_package"] == "wp_core"
    assert files["src/noise.py"]["evidence_ids"] == ["REF-1"] and files["src/newton.py"]["evidence_ids"] == []
    assert {"symbol": "sqrt", "signature": "sqrt(a, tol)"} in files["src/newton.py"]["exports"]
    assert "reproduce.py" not in files                                     # a helper file: no unit is realised in it
    assert d["contract"]["validation_plan"]["scientific_rubric"] == {"artifact_id": w.cid, "digest": record_digest(d["rubric"])}
    assert w.freeze().version == w.contracts._get(w.prj, w.cid).version    # repeating the step changes nothing


@pytest.mark.parametrize("path,value,rule", [
    (("units", 1, "unit_id"), "unit_001", "DUPLICATE_UNIT_ID"),                                      # H05n
    (("work_packages", 1, "depends_on"), ["wp_none"], "PACKAGE_DEPENDS_ON_UNKNOWN_PACKAGE"),         # H05n
    (("work_packages", 1, "evidence_ids"), ["REF-404"], "PACKAGE_EVIDENCE_UNRESOLVED"),              # H05n
    (("work_packages", 0, "depends_on"), ["wp_eval"], "PACKAGE_DEPENDENCY_CYCLE"),                   # H05n2
    (("units", 0, "implementation_surfaces"), ["src/elsewhere.py"], "SURFACE_NOT_IN_FILE_TREE"),     # H05n3
    (("validation_plan", "unit_checks"), [{"unit_id": "unit_009", "check": "c"}], "PLAN_CHECK_UNKNOWN_UNIT"),
    (("reference_evidence", 0, "units"), ["unit_001"], "EVIDENCE_UNIT_OUTSIDE_PACKAGE"),
    (("work_packages", 1, "id"), "wp_core", "DUPLICATE_PACKAGE_ID"),
])
def test_a_broken_graph_is_never_frozen(path, value, rule):
    """AT-FR-VR-27."""
    w = World()
    assert rule in w.rules(changed(w.contract(), path, value))
    with pytest.raises(Conflict, match="not frozen"):
        w.contracts.frozen(w.prj, w.cid)


@pytest.mark.parametrize("path,value,rule", [
    (("validation_plan", "requirement_review"), False, "REQUIREMENT_REVIEW_DISABLED"),
    (("validation_plan", "replay_command"), " ", "REPLAY_COMMAND_MISSING"),
    (("validation_plan", "replay_command"), "python3 'x", "REPLAY_COMMAND_MISSING"),
    (("units", 1, "verification_targets", 0, "metric"), "residual", "DUPLICATE_METRIC_TARGET"),
    (("units", 0, "paper_evidence"), ["x_{k+1} = x_k + a"], "PASSAGE_NOT_IN_PAPER"),
    (("units", 2, "paper_evidence"), ["REF-1"], "NO_SOURCE_PASSAGE"),
    (("units", 0, "owner_packages"), ["wp_eval"], "OWNER_PACKAGE_MISMATCH"),
    (("units", 2, "implementation_surfaces"), ["src/newton.py::residual"], "FILE_OF_TWO_PACKAGES"),
    (("architecture", "dependency_graph"), [["reproduce.py", "src/noise.py"], ["src/noise.py", "reproduce.py"]], "FILE_DEPENDENCY_CYCLE"),
    (("architecture", "dependency_graph"), [["reproduce.py", "numpy"]], "DEPENDENCY_GRAPH_NAMES_NO_FILE"),
    (("architecture", "entry_points"), ["main.py"], "ENTRY_POINT_NOT_IN_FILE_TREE"),
    (("architecture", "file_tree"), ["../x.py", "reproduce.py", "src/newton.py", "src/noise.py"], "FILE_TREE_PATH_NOT_RELATIVE"),
    (("units", 1, "statement"), "the  Newton step", None),
    (("validation_plan", "runtime_checks"), [], "RUNTIME_CHECK_MISSING"),
    (("validation_plan", "runtime_checks"), ["IMPORT", "SMOKE", "BENCHMARK"], "RUNTIME_CHECK_MISSING"),
    (("architecture", "dependencies"), ["attrs"], "RUNTIME_CHECK_MISSING"),
])
def test_sr03_refuses_an_incomplete_contract_with_the_rule_by_name(path, value, rule):
    """AT-FR-RS-12: SR-03 rejects freezing an incomplete contract."""
    w = World()
    got = w.rules(changed(w.contract(), path, value))
    assert rule in got if rule else got == set()                 # same words, another unit type: two units, not one stated twice


def test_a_unit_stated_twice_and_a_metric_without_seeds_are_named():
    w = World()
    c = changed(w.contract(), ("units", 1, "type"), "ALGORITHM_STEP")
    c["units"][1]["statement"] = "the newton  STEP"
    del c["units"][2]["stochastic"]
    assert {"UNIT_STATED_TWICE", "STOCHASTIC_PROTOCOL_MISSING"} <= w.rules(c)


def test_a_paper_nobody_fetched_is_no_source():
    w = World()
    assert "PAPER_NOT_HELD" in w.rules(changed(w.contract(), ("paper", "content_digest"), bytes_digest(b"another paper")))
    with pytest.raises(NotFound):
        w.contracts.prepare(bytes_digest(b"another paper"))


def test_only_the_controller_freezes():
    """AT-FR-RS-12: an agent-submitted frozen contract is rejected; so is a verdict in a unit's status."""
    w = World()
    for more in ({"frozen": True}, {"frozen_at": "2026-12-28T00:00:00.000Z"}, {"freeze_validation": {"status": "PASS", "violations": [], "by": AGENT}}):
        with pytest.raises(PolicyDenied, match="only by the controller"):
            w.submit(w.contract(**more))
    with pytest.raises(PolicyDenied, match="requirement review"):
        w.submit(changed(w.contract(), ("units", 0, "status"), "PASS"))
    with pytest.raises(PolicyDenied, match="another project"):
        w.submit(w.contract(project_id="prj_01J00000000000000000000000"))
    with pytest.raises(NotFound):
        w.freeze()


def test_a_rejected_contract_is_corrected_and_then_freezes():
    w = World()
    assert w.rules(changed(w.contract(), ("work_packages", 0, "depends_on"), ["wp_eval"])) == {"PACKAGE_DEPENDENCY_CYCLE"}
    assert w.frozen()["contract"]["version"] == 2


def test_a_frozen_contract_no_longer_changes_until_a_person_takes_it_back():
    w = World()
    d = w.frozen()
    with pytest.raises(Conflict, match="frozen"):
        w.submit(changed(w.contract(), ("repair_budget",), 9))
    for who in (AGENT, {"id": "dev", "kind": "human"}, {"id": "olga", "kind": "service"}):
        with pytest.raises(PolicyDenied):
            w.contracts.withdraw(project_id=w.prj, contract_id=w.cid, principal=who, reason="x", idempotency_key="w")
    w.contracts.withdraw(project_id=w.prj, contract_id=w.cid, principal=OWNER, reason="equation 1 was misread", idempotency_key="w")
    with pytest.raises(Conflict):
        w.contracts.frozen(w.prj, w.cid)
    again = w.frozen(changed(w.contract(), ("repair_budget",), 9))
    assert again["contract"]["repair_budget"] == 9 and again["history"][0]["digest"] == d["digest"]


def test_what_the_paper_does_not_state_waits_for_a_person_and_a_yes_covers_only_what_was_shown():
    """LLD C09.12: tolerances not stated by the paper need an expert approval before the contract freezes."""
    w = World()
    c = changed(w.contract(), ("units", 1, "verification_targets", 0, "tolerance"), {"abs": 1e-3, "mode": "ABS", "source": "EXPERT_APPROVED"})
    w.submit(c)
    assert w.freeze().data["status"] == "AWAITING_APPROVAL"
    ask, = w.contracts.open_questions(w.prj)
    assert ask["subject"] == ("paper_contract", w.cid) and "tolerance of sqrt2" in ask["questions"][0] and ask["authors"] == [AGENT["id"]]
    w.approvals.grant("REVIEW", w.cid, ask["binds"]["artifact_digests"][0])
    looser = copy.deepcopy(c)
    looser["units"][1]["verification_targets"][0]["tolerance"]["abs"] = 1.0
    w.submit(looser)
    assert w.freeze().data["status"] == "AWAITING_APPROVAL"                 # the yes was for another tolerance
    w.submit(c)
    assert w.freeze().data["status"] == "FROZEN"
    assert w.contracts.open_questions(w.prj) == []


def test_a_no_is_a_violation_the_agent_can_answer_with_a_new_contract():
    w = World()
    c = changed(w.contract(), ("units", 1, "verification_targets", 0, "tolerance", "source"), "STATISTICAL")
    w.submit(c)
    w.freeze()
    ask, = w.contracts.open_questions(w.prj)
    w.approvals.no.add((w.cid, ask["binds"]["artifact_digests"][0]))
    assert thaw(w.freeze().data["violations"]) == [{"unit_id": "*", "rule": "REFUSED_BY_A_PERSON"}]
    assert w.frozen()["status"] == "FROZEN"


def test_a_value_the_quoted_passage_does_not_state_is_a_question():
    w = World()
    w.submit(changed(w.contract(), ("units", 1, "verification_targets", 0, "paper_value"), 1.5))
    assert "states the paper value 1.5" in w.freeze().data["questions"][0]


def test_a_unit_is_left_out_only_with_an_approval_of_its_own():
    """C13.18: DESCOPED needs a GRANTED approval that names this unit and binds its definition."""
    w = World()
    c = w.contract()
    c["units"].append(unit("unit_004", "METHOD", "The cube root", ["We compute square roots"], ["src/newton.py::cbrt"], "wp_core"))
    c["units"][-1].update(status="DESCOPED", descope_approval="apr_made_up")
    w.submit(c)
    assert w.freeze().data["status"] == "AWAITING_APPROVAL"
    ask, = w.contracts.open_questions(w.prj)
    assert ask["subject"] == ("paper_unit", f"{w.cid}#unit_004")
    w.approvals.grant("REVIEW", f"{w.cid}#unit_001", ask["binds"]["artifact_digests"][0])          # another unit's
    w.approvals.grant("REVIEW", w.cid, ask["binds"]["artifact_digests"][0])                        # the whole contract's
    assert w.freeze().data["status"] == "AWAITING_APPROVAL"
    yes = w.approvals.grant("RISK_ACCEPTANCE", f"{w.cid}#unit_004", ask["binds"]["artifact_digests"][0])
    p = w.freeze()
    assert p.data["status"] == "FROZEN" and p.data["contract"]["units"][3]["descope_approval"] == yes
    assert "M-unit_004" not in {x["id"] for x in p.data["rubric"]}


def test_a_refused_descope_is_named():
    w = World()
    c = changed(w.contract(), ("units", 0, "status"), "DESCOPED")
    w.submit(c)
    w.approvals.no.add((f"{w.cid}#unit_001", PC.unit_digest(c["units"][0])))
    assert "DESCOPE_REFUSED_BY_A_PERSON" in {v["rule"] for v in w.freeze().data["violations"]}


@pytest.mark.parametrize("licence,read,status", [
    ("MIT", "MIT", "FROZEN"), ("MIT", None, "AWAITING_APPROVAL"), ("MIT", "GPL-3.0", "FREEZE_REJECTED"),
    ("GPL-3.0", "GPL-3.0", "FREEZE_REJECTED"), ("GPL-3.0", None, "FREEZE_REJECTED")])
def test_reused_code_needs_a_licence_somebody_else_read(licence, read, status):
    """C09.12: the licence of a reference repository is checked before any LOCAL_REUSE; the agent's own word is a question."""
    w = World()
    w.licences["https://example.org/roots"] = read
    c = changed(w.contract(), ("reference_evidence", 0, "role"), "LOCAL_REUSE")
    c["reference_evidence"][0]["licence"] = licence
    w.submit(c)
    assert w.freeze().data["status"] == status


def test_an_experts_rubric_replaces_the_derived_one_and_a_weak_one_is_refused():
    w = World()
    w.submit()
    leaves = thaw(PC._rules().draft_rubric(w.contract()))
    put = lambda rows, who=EXPERT, k="r": w.contracts.register_rubric(project_id=w.prj, contract_id=w.cid, leaves=rows, principal=who, idempotency_key=k)
    with pytest.raises(PolicyDenied):
        put(leaves, OWNER)
    for change, why in (((lambda x: x[4].update(mandatory=False)), "asked by no mandatory leaf"), ((lambda x: x[3].update(evidence_needed=["unit:unit_001"])), "EXECUTION leaf needs"),
                        ((lambda x: x[0].update(evidence_needed=["looks fine"])), "is scored from"), ((lambda x: x[0].update(score=1)), "no score"),
                        ((lambda x: x.append(dict(x[0]))), "two leaves of one id"), ((lambda x: x[0].update(weight=True)), "not usable")):
        bad = copy.deepcopy(leaves)
        change(bad)
        with pytest.raises(ValidationError, match=why):
            put(bad)
    leaves.append({"id": "M-clean", "stage": "MODELING", "requirement": "readable", "evidence_needed": ["expert"], "scoring_rule": "EXPERT", "weight": 2, "mandatory": False})
    put(leaves)
    assert thaw(w.freeze().data["rubric"]) == leaves


def test_the_approval_binds_follow_the_contract():
    w = World()
    w.submit(changed(w.contract(), ("units", 1, "verification_targets", 0, "tolerance", "source"), "STATISTICAL"))
    w.freeze()
    ask, = w.contracts.open_questions(w.prj)

    class View:
        def projection(self, t, i):
            with w.store.read() as u:
                return u.projections.get(t, i)
    binds = w.contracts.subject_binds()
    assert binds["paper_contract"](View(), w.cid) == ask["binds"]
    assert binds["paper_contract"](View(), "art_none") is None and binds["paper_unit"](View(), f"{w.cid}#unit_001") is None


def test_the_chunks_hold_every_line_once():
    w = World()
    got = w.contracts.prepare(w.digest)
    assert "\n".join(c["text"] for c in got) == PAPER.rstrip("\n")
    assert [c["heading"] for c in got] == ["Square Roots by Newton Iteration", "Abstract", "1 Method", "2 Results"]
    long = "Title\n" + "\n\n".join(["word " * 200] * 40)
    parts = PC.chunk_paper(long)
    assert len(parts) > 3 and "\n".join(c["text"] for c in parts) == long and max(len(c["text"]) for c in parts) <= PC.MAX_CHUNK


def test_nothing_runs_below_phase_5():
    w = World(phase=2)
    for call in (w.submit, w.freeze, lambda: w.contracts.prepare(w.digest)):
        with pytest.raises(Unavailable, match="phase 5"):
            call()


def test_the_steps_after_the_freeze_refuse_what_came_too_late():
    w = World()
    broken = changed(w.contract(), ["validation_plan", "replay_command"], " ")
    with pytest.raises(ValidationError, match="REPLAY_COMMAND_MISSING"):
        PC.plan_packages(broken, created_at="2026-12-28T00:00:00.000Z")
    d = w.frozen()
    with pytest.raises(Conflict, match="rubric"):
        w.contracts.register_rubric(project_id=w.prj, contract_id=w.cid, leaves=d["rubric"], principal=EXPERT, idempotency_key="late")
    with pytest.raises(ValidationError, match="say why"):
        w.contracts.withdraw(project_id=w.prj, contract_id=w.cid, principal=OWNER, reason=" ", idempotency_key="w")
