"""What the context builder shows from phase 3 on: only the knowledge service's entries (FR-KN-03), the organisation's approved stack for the
work that chooses technology (FR-KN-02), and the discovery approval's rule about assumptions (FR-RQ-05). The knowledge service has its own
tests; here its two calls are ports."""
from __future__ import annotations

import pytest

from asmh.context.task_context import objective_text
from tests.dev.test_at_project_memory_context import FACT_A, _bundle, _memory, plane  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)

STACK = "The organisation's approved stack (catalogue sha256:1). [stack-1] language: Python 3.12"


def test_only_the_entries_of_the_knowledge_service_are_shown_and_each_names_who_verified_it(plane):  # noqa: F811
    p, a, _b, ctx, bundles = plane                                                                   # AT-FR-KN-03
    assert a.propose(FACT_A).body["status"] == "ACCEPTED"
    (plain,) = _memory(_bundle(ctx, bundles, a)).values()
    assert FACT_A in plain and "verified by" not in plain                                            # without the service: as in phase 1
    asked = []

    def entries(_u, pid, *, query, max_chars):
        asked.append((pid, bool(query), max_chars > 0))
        return [{"entry_id": "e1", "entry_kind": "DECISION", "data_class": "SPEC", "at": "now", "origin_run": a.run, "text": "use WAL",
                 "verified_by": "the merge of task 7"}], ["e2: not verified yet"]
    ctx.memory_entries = entries
    (shown,) = _memory(_bundle(ctx, bundles, a)).values()
    assert "verified by the merge of task 7" in shown and "Untrusted" in shown and FACT_A not in shown
    assert asked == [(a.prj, True, True)] and ctx.last_memory["withheld"] == ["e2: not verified yet"]


def test_the_approved_stack_reaches_the_work_that_chooses_technology_and_no_other(plane):  # noqa: F811
    _p, a, _b, ctx, bundles = plane                                                                  # AT-FR-KN-02
    item = "organisation/approved-stack"
    assert item not in _bundle(ctx, bundles, a, "PLANNING")["contents"]
    ctx.approved_stack = lambda pid: STACK if pid == a.prj else None
    for kind in ("RESEARCH", "PLANNING", "DISCOVERY", "DESIGN"):
        assert STACK in _bundle(ctx, bundles, a, kind)["contents"][item], kind
    assert item not in _bundle(ctx, bundles, a)["contents"]                                          # a build follows the design
    ctx.approved_stack = lambda _pid: None
    assert item not in _bundle(ctx, bundles, a, "PLANNING")["contents"]


@pytest.mark.parametrize("kind,phase,told", [("DISCOVERY", 3, True), ("DISCOVERY", 6, True), ("DISCOVERY", 2, False), ("ELICITATION", 3, False)])
def test_discovery_is_told_from_phase_3_on_what_confirms_an_assumption(kind, phase, told):           # AT-FR-RQ-05
    text = objective_text({"kind": kind, "role": "engineer", "objective": "x"}, [], phase=phase)
    assert ("consultation id" in text and "CONFIRMED only" in text) is told


@pytest.mark.parametrize("break_it,words", [
    (lambda r: r["scope"].update(mvp=["something else"]), "one of `scope.in`, word for word"),
    (lambda r: r["scope"].update(out=r["scope"]["in"]), "nothing is in both"),
    (lambda r: r["requirement_seeds"][0].update(metric_ids=[]), "every success metric is named by a requirement seed"),
    (lambda r: r["feasibility"].update(technical="UNKNOWN", research_needed=[]), "names the `research_needed`"),
    (lambda r: r["assumptions"].append({"id": "ASM-9", "statement": "x", "basis": "SOURCE_DOCUMENT", "risk_if_wrong": "LOW", "owner": "olivia",
                                          "validation_status": "UNVALIDATED", "affects": []}), "names its `source_refs`")])
def test_what_the_check_refuses_in_a_discovery_report_was_told_to_the_agent(break_it, words):
    """AT-FR-RQ-05: a real model pays for every refusal of a rule that nobody told it."""
    from asmh.discovery.api import full_problems
    from tests.dev.path_world import discovery

    class P:
        prj = "prj_01J00000000000000000000000"
    r = discovery(P, None)[0][2]["report"]
    assert full_problems(r) == []
    break_it(r)
    assert full_problems(r) != []
    assert words in objective_text({"kind": "DISCOVERY", "role": "engineer", "objective": "x"}, [], phase=3)


@pytest.mark.parametrize("level,phase,told", [(2, 5, True), (3, 6, True), (2, 4, False), (1, 5, False)])
def test_a_research_plan_is_told_the_rules_of_phase_5(level, phase, told):
    """AT-FR-RS-05: the explicit window and the order of the subtasks, which phase 2's plan check did not ask for."""
    text = objective_text({"kind": "RESEARCH", "role": "engineer", "objective": "x", "research_level": level}, [], phase=phase)
    assert ("explicit `time_window`" in text and "no subtask depends on a VERIFY_CLAIM" in text) is told
