"""S2.5.1 on the composed phase 2 plane (FR-DT-04; LLD C18.3): trace links from all five sources of one integrated product.

What it trusts: the design record, the candidate's commit message, the text of the integrated tree, the attempt the
verification controller recorded for the exact merge tree (which tests ran and, as the candidate's process reported it,
what they executed) and, only as a proposal, what the builder run stated. Who can write each: the design controller, the
builder (message, statement), the verification controller. Probed: a wrong builder statement, a statement for another run,
an unknown trailer, a run record somebody altered, phase 1."""
from __future__ import annotations

from asmh.core.api import thaw
from asmh.verify import own_coverage as C
from asmh.verify.service import BOOT
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

UNUSED = "def spare(a: int) -> int:\n    return a\n"
ACKS = {}


def statement(f, **over):
    region = lambda sym, lines: {"path": "calc/__init__.py", "lines": lines, "symbol": sym, "realises": [f.iface],     # noqa: E731
                                 "evidence_ids": [], "inferred_choices": []}
    return {"provenance": {"artifact_type": "ImplementationProvenance", "schema_version": "1.0.0-draft.3", "project_id": f.p.prj,
                           "version": 1, "created_at": f.p.clock.iso(), "source_commit": f.sha, "run_id": f.run,
                           "produced_by": {"principal": {"id": f.run, "kind": "agent_role"}, "run_id": f.run},
                           "regions": [region("add", "1-2"), region("spare", "1-9")]} | over}


def states(f):
    ACKS["foreign"] = f.propose(f.task, f.tok, "implementation_provenance.submit",
                                statement(f, run_id="run_01J00000000000000000000000"), "key-prov-00")
    ACKS["own"] = f.propose(f.task, f.tok, "implementation_provenance.submit", statement(f), "key-prov-01")


@needs_grader
def test_links_come_from_all_five_sources_and_a_builders_statement_validates_nothing(flow):  # noqa: F811
    f = flow(extra={"calc/__init__.py": TVS.GOOD + "\n\n" + UNUSED}, before_merge=states,
             message=lambda f: f"candidate\n\nASMH-Task: {f.task}\nASMH-Req: {f.rid}\nASMH-Req: req_01J00000000000000000000000")
    assert ACKS["foreign"]["status"] == "REJECTED" and ACKS["own"]["status"] == "ACCEPTED", ACKS
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    f.worker("phase2")
    links = f.rows("trace_link")
    assert {x["origin"] for x in links} >= {"COMPILER_DERIVED", "COMMIT_TRAILER", "STRUCTURAL_ANALYSIS", "AGENT_PROPOSED"}
    trailer = [(x["edge"], x["from"]["id"], x["to"]["id"]) for x in links if x["origin"] == "COMMIT_TRAILER"]
    assert ("produced_by", f.sha, f.task) in trailer and ("depends_on", f.task, f.rid) in trailer and len(trailer) == 2
    # ---- coverage: the candidate's own test executed `add`, nothing executed `spare`
    covered = {(x["from"]["id"], x["to"]["id"], x["validation"]["status"]) for x in links if x["edge"] == "tests"
               and x["to"]["type"] == "CODE_SYMBOL"}
    assert covered and {c[1:] for c in covered} == {("calc/__init__.py::add", "VALIDATED")}, covered
    assert all(c[0].startswith("tests/test_calc.py::test_") for c in covered)
    report = f.rows("trace_validation_report")[-1]["report"]
    assert report["untested_functionality"] == [] and report["completeness"]["code_to_test"] == 1.0
    ob = {(x["to"]["id"], x["validation"]["status"]) for x in links if x["edge"] == "tests" and x["to"]["type"] == "TEST_OBLIGATION"}
    assert ob == {("TO-ADD", "VALIDATED")}
    # ---- the builder: the right statement is one more evidence of the analysis' link, the wrong one is refused
    impl = {x["from"]["id"]: x for x in links if x["edge"] == "implements" and x["from"]["type"] == "CODE_SYMBOL"}
    good, bad = impl["calc/__init__.py::add"], impl["calc/__init__.py::spare"]
    assert good["origin"] == "STRUCTURAL_ANALYSIS" and good["validation"]["status"] == "VALIDATED"
    assert {"AST_MATCH", "PROVENANCE_RECORD"} <= {e["method"] for e in good["evidence"]}
    assert bad["origin"] == "AGENT_PROPOSED" and bad["validation"]["status"] == "REJECTED"
    assert bad["validation"]["by"]["id"] == "asmh-verification-controller"
    first = [e for e in f.p.store.iter_events() if e.envelope["subject"]["id"] == bad["link_id"]][0]
    assert thaw(first.payload)["projection"]["data"]["validation"] == {"status": "PROPOSED"}
    assert [e["link_id"] for e in report["invalid_edges"]] == [bad["link_id"]]
    assert [r["result"]["outcome"] for r in f.gate_items("ARC-2")][-1] == "PASS"
    # ---- an altered run record is no source: its coverage is not read again
    trace = f.p.cp.phase2.trace
    base = f.rows("verified_baseline")[-1]
    assert trace._run_of(f.p.prj, base, f.host)["coverage"]
    (att,) = [a for a in f.p.listing("record:verification_attempt") if a.data["subject"]["kind"] == "merge_request"]
    f.p.eng.put_record("verification_attempt", att.entity_id, {**thaw(att.data), "coverage": {"tests/test_calc.py::test_x": [
        "calc/__init__.py::spare"]}}, project_id=f.p.prj, actor=IF.SVC, idempotency_key="alter", expected_version=att.version)
    trace._runs.clear()
    assert trace._run_of(f.p.prj, base, f.host) == {"attempt": None, "coverage": {}, "tests": {}}


@needs_grader
def test_phase_1_records_no_coverage_and_refuses_the_statement(flow):  # noqa: F811
    f = flow(phase=None, before_merge=states)
    assert ACKS["own"]["status"] == "REJECTED"
    f.verify()
    f.merge_phase1 = [f.worker("integration") for _ in range(2)]
    assert f.rows("verification_attempt") and not [a for a in f.rows("verification_attempt") if "coverage" in a]


def test_the_execution_record_is_read_strictly():
    import json
    rec = lambda tests: json.dumps({"format": "asmh-executed/1", "tests": tests})                                # noqa: E731
    got = C.read_record(rec({"t.py::TestA::test_x[1]": [["/ws/./calc.py", "add"], ["/usr/lib/x.py", "x"], ["/ws/../x.py", "x"], ["/ws/calc.py", "f.<locals>.g"],
                                                         ["/ws/calc.py", "<lambda>"], ["/ws/t.py", "TestA.test_x"]]}))
    assert got == {"t.py::TestA.test_x": ["calc.py::add", "calc.py::f.g"]}
    for bad in (None, "", "{", "[]", rec([]), rec({"t.py::a": "x"}), rec({"t.py::a": [["/ws/x.py"]]}), rec({"t.py::a": [[1, 2]]})):
        assert C.read_record(bad) == {}
    assert C.merged([{"t": [str(i) for i in range(C.MAX_PAIRS + 1)]}]) == {}
    assert "pytest.main" in C.collecting_boot(BOOT)


@needs_grader
def test_an_interface_implemented_in_another_language_is_found_and_reported_untested(flow):  # noqa: F811
    f = flow(extra={"native/calc.cpp": "namespace calc {\nint scale(int a, int factor) { return a * factor; }\n}\n",
                    "native/calc.hpp": "namespace calc { int scale(int a, int factor); }\n"},
             signature={"symbol": "calc.scale", "parameters": {"a": "integer", "factor": "integer"}, "returns": "integer"})
    f.verify()
    f.merge()
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    f.worker("phase2")
    impl = [(x["from"]["id"], x["validation"]["status"]) for x in f.rows("trace_link") if x["edge"] == "implements"
            and x["from"]["type"] == "CODE_SYMBOL"]
    assert impl == [("native/calc.cpp::calc.scale", "VALIDATED")]
    assert [r["result"]["outcome"] for r in f.gate_items("ARC-2")][-1] == "PASS"
    assert f.rows("trace_validation_report")[-1]["report"]["untested_functionality"] == ["native/calc.cpp::calc.scale"]
