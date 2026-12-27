"""S1.12.1 / SR-11 / K2 P10: trace validation report and the trace_report_complete guard (LLD C18.4)."""
from __future__ import annotations

from types import SimpleNamespace as NS

from asmh.thread.api import trace_guards, trace_report

PRJ = "prj_01J00000000000000000000000"
REQ = "req_01J00000000000000000000000"
C1, C2 = f"{REQ}.AC1", f"{REQ}.AC2"
VERSIONS = {("CRITERION", C1): "1", ("CRITERION", C2): "1", ("INTERFACE", "if-approve"): "1",
            ("CODE_SYMBOL", "approve()"): "3", ("TEST", "t-approve"): "2"}


def cur(t, i):
    return VERSIONS.get((t, i))


def link(edge, f, t, *, status="VALIDATED", origin="AGENT", **assurance):
    lv = {"structural": "PASS", **assurance}
    return {"project_id": PRJ, "edge": edge, "origin": origin,
            "from": {"type": f[0], "id": f[1], "version": VERSIONS[f]},
            "to": {"type": t[0], "id": t[1], "version": VERSIONS[t]},
            "validation": {"status": status, "assurance": lv}}


IF, CODE, TEST = ("INTERFACE", "if-approve"), ("CODE_SYMBOL", "approve()"), ("TEST", "t-approve")


def full(c=("CRITERION", C1)):
    return [link("realises", IF, c), link("implements", CODE, IF), link("verifies", TEST, c, behavioural="PASS")]


def test_complete_in_phase_1_without_semantic_assurance():
    r = trace_report(full(), [C1], cur, phase=1)
    assert r["verdict"] == "COMPLETE" and r["semantic_assurance"].startswith("NOT_RUN")
    r2 = trace_report(full(), [C1], cur, phase=2)                  # from phase 2 realises needs semantic PASS
    assert r2["verdict"] == "INCOMPLETE" and r2["unrealised_criteria"] == [C1]


def test_a_decision_that_realises_a_criterion_needs_no_code_symbol_of_its_own():
    adr = {**link("realises", IF, ("CRITERION", C1)), "from": {"type": "DECISION", "id": "adr_1", "version": "1"}}
    now = lambda t, i: "1" if t == "DECISION" else cur(t, i)          # noqa: E731
    assert trace_report([*full(), adr], [C1], now, phase=1)["verdict"] == "COMPLETE"
    assert trace_report([full()[0], full()[2], adr], [C1], now, phase=1)["unimplemented_interfaces"] == ["if-approve"]


def test_each_gap_blocks():
    assert trace_report(full()[1:], [C1], cur, phase=1)["unrealised_criteria"] == [C1]
    assert trace_report([full()[0], full()[2]], [C1], cur, phase=1)["unimplemented_interfaces"] == ["if-approve"]
    nobeh = full()[:2] + [link("verifies", TEST, ("CRITERION", C1), behavioural="FAIL")]
    assert trace_report(nobeh, [C1], cur, phase=1)["criteria_without_behavioural_evidence"] == [C1]
    assert trace_report(full(), [C1, C2], cur, phase=1)["verdict"] == "INCOMPLETE"                       # C2 uncovered
    proposed = [dict(lk, validation={"status": "PROPOSED", "assurance": {"structural": "PASS"}}) for lk in full()]
    assert trace_report(proposed, [C1], cur, phase=1)["verdict"] == "INCOMPLETE"
    assert trace_report([], [], cur, phase=1)["verdict"] == "INCOMPLETE"                                # nothing approved


def test_stale_endpoint_never_counts():
    links = full()
    VERSIONS[("CODE_SYMBOL", "approve()")] = "4"                                              # code moved on
    try:
        assert trace_report(links, [C1], cur, phase=1)["unimplemented_interfaces"] == ["if-approve"]
    finally:
        VERSIONS[("CODE_SYMBOL", "approve()")] = "3"


def test_discovered_only_links_are_reported_not_blocking():
    extra = link("verifies", TEST, ("CRITERION", C1), origin="INDEPENDENT_DISCOVERY", behavioural="PASS")
    extra["from"] = {"type": "TEST", "id": "t-other", "version": "1"}
    VERSIONS[("TEST", "t-other")] = "1"
    r = trace_report(full() + [extra], [C1], cur, phase=1)
    assert r["verdict"] == "COMPLETE" and r["discovered_not_proposed"] == [f"t-other -verifies-> {C1}"]


class View:
    def __init__(self, reqs, links):
        self.items = {"requirement": reqs, "record:trace_link": [NS(data=lk, state="RECORDED") for lk in links]}

    def projections(self, t):
        return self.items.get(t, [])


def test_guard_reads_approved_criteria_from_the_view_and_fails_closed():
    req = NS(data={"project_id": PRJ, "criteria": [C1]}, state="APPROVED")
    ctx = NS(machine="project", entity=NS(entity_id=PRJ, data={}), command=NS(project_id=PRJ),
             view=View([req], full()))
    g = trace_guards(lambda view, pid: cur, phase=1)["trace_report_complete"]
    ok, why = g(ctx)
    assert ok and "COMPLETE" in why
    ctx.view = View([req], full()[:2])
    assert g(ctx)[0] is False
    ctx.view = View([NS(data={"project_id": PRJ, "criteria": [C1]}, state="PROPOSED")], full())
    assert g(ctx) == (False, "trace INCOMPLETE: no approved criteria in the project")
    assert trace_guards(None)["trace_report_complete"](ctx)[0] is False
