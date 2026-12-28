"""DEC28-04 (external reviews of 2026-12-28; C4, SR-15; CR-0093): no call of the verification controller's service says whether a protected test
holds a text, neither for one text nor for a whole context. A context gets a receipt that is the same whatever was found; one that held something
ends the project at its next evidence, without a word about it. What is public the service takes from the signed requirements, never from the caller
(asmh/verify/controller_contexts.py).

Trusts: the service's own store, ledger, sealed log and register of reviewers. Probes: the reviewer's own (protected text that the caller declares
public; a guess, one context each time), what a receipt or a refusal gives away, a context of no run, a build whose context was never shown, words
that nobody signed."""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.context.api import CandidateItem, plane_protected_of
from asmh.context.task_context import DENIAL_NOTES, WITHHELD_SENTENCE, TaskContext
from asmh.core.api import AsmhError, NotFound, PolicyDenied, ValidationError, new_id, record_digest
from asmh.verify.api import CONTROLLER
from asmh.verify.controller_contexts import CONTEXT_CALLS, VOID
from asmh.verify.controller_service import CALLS
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key, signed_source_review
from tests.dev.test_controller_bodies import LINE, _no_body_in, held  # noqa: F401 (fixture)
from tests.dev.test_controller_authority import _session
from tests.dev.test_controller_service import PRJ, RUN, TASKS, _publish, verified, zone  # noqa: F401 (fixtures)

TEXTS = {"objective": "Add two numbers.", "design": "one service with one address"}


def _check(held, run=None, task=None, **items):  # noqa: F811
    return held.store.check_context(run=run or new_id("run"), task=task or new_id("tsk"), items={**TEXTS, **items})


def _lines(held, kind):  # noqa: F811
    return [e for e in held.zone.controller.entries(PRJ) if e["kind"] == kind]


def _found(held):  # noqa: F811
    return [e["found_in"] for e in _lines(held, "CONTEXT")]


def test_the_answer_is_the_same_whether_a_protected_text_is_there_or_not(held):  # noqa: F811
    """The reviewer's case: a caller tests guesses. The receipt says what was checked, which the caller sent, and nothing else."""
    run, task = new_id("run"), new_id("tsk")
    for guess in ("nothing of a test", LINE, "add(-2, -3)", LINE[:-1], f"see: {LINE}"):
        got = _check(held, run, task, note=guess)
        digests = {k: record_digest(v) for k, v in {**TEXTS, "note": guess}.items()}
        assert got == {"run": run, "task": task, "context": record_digest(digests)}
    assert _found(held) == [[], ["note"], [], [], ["note"]]                                  # the service's own ledger knows
    assert LINE not in str(_lines(held, "CONTEXT"))
    _no_body_in(held.answers)


def test_nobody_declares_a_protected_text_public(held):  # noqa: F811
    """The reviewer's other case: material found as protected became exempt when the caller called it public."""
    ids = {"run": new_id("run"), "task": new_id("tsk")}
    with pytest.raises(ValidationError, match="unexpected keyword argument 'public'"):
        held.zone.service.ask("check_context", **ids, items={"note": LINE}, public=[LINE])
    with pytest.raises(ValidationError, match="unexpected keyword argument 'public'"):
        held.zone.service.ask("approver_words", signed=_signed(SAID), public=[LINE])
    # nor by a requirement that nobody signed, or that it calls derived from a signed one
    service, base = held.zone.service, SA.requirement(TVS.REQ)
    says = {**SA.requirement(TVS.REQ, version=2), "statement": LINE}
    packet = SA.packet(PRJ, says)
    with pytest.raises(AsmhError):
        service.ask("approve_requirements", packet=packet, signed=SA.decision(packet, day=1, key=owner_key("mallory-owner")), derived=[])
    child = {**SA.requirement("req_child", (1,)), "statement": LINE, "derived_from": {"parent": {"id": TVS.REQ, "version": 1}, "design_task": "tsk_2",
             "adds_behaviour": False, "criterion_trace": [{"child_criterion": "req_child.AC1", "parent_criteria": [f"{TVS.REQ}.AC1"]}]}}
    child["acceptance_criteria"] = [{**base["acceptance_criteria"][0], "id": "req_child.AC1"}]
    packet = SA.packet(PRJ, base)
    service.ask("approve_requirements", packet=packet, signed=SA.decision(packet), derived=[child])
    assert "req_child" in _session(held.zone).approved.derived
    _check(held, note=LINE)
    assert _found(held) == [["note"]]


def test_what_a_signed_requirement_says_is_public_also_after_a_newer_version(held):  # noqa: F811
    v2 = SA.packet(PRJ, {**SA.requirement(TVS.REQ, version=2), "statement": f"Know that {LINE}"})
    held.zone.service.ask("approve_requirements", packet=v2, signed=SA.decision(v2, day=1), derived=[])
    v3 = SA.packet(PRJ, SA.requirement(TVS.REQ, version=3))
    held.zone.service.ask("approve_requirements", packet=v3, signed=SA.decision(v3, day=2), derived=[])
    _check(held, note=LINE)
    assert _found(held) == [[]] and LINE not in str(held.zone.controller.entries(PRJ))


def test_a_project_whose_context_held_a_test_gets_no_evidence_and_is_not_told_why(zone, verified):  # noqa: F811
    """From the first find on, and in words that name neither the context nor the text."""
    line = TVS.PROT1.decode()
    assert _publish(verified, verified.verify())
    run = verified.verify(name="b")
    before = zone.service.ask("check_context", run=new_id("run"), task=new_id("tsk"), items={"note": "nothing"})
    after = zone.service.ask("check_context", run=new_id("run"), task=new_id("tsk"), items={"note": line})
    assert set(before) == set(after)
    with pytest.raises(PolicyDenied) as e:
        _publish(verified, run)
    assert VOID in str(e.value) and not [w for w in ("context", "leak", "protected test", "held", line) if w in str(e.value)]
    with pytest.raises(PolicyDenied, match="signs nothing more"):                            # for good, also in a next session
        _publish(verified, verified.verify(name="c"))
    assert opened_scope(zone) == [VOID]


def opened_scope(zone):  # noqa: F811
    from asmh.verify.controller_reviews import scope_problems
    return scope_problems(_session(zone), Z.BUNDLE)


def test_a_build_whose_context_was_never_shown_gets_no_evidence(zone, verified):  # noqa: F811
    plan = {"task_id": new_id("tsk")}
    (spec,) = TASKS.values()
    verified.verifier.tasks_of = lambda _p: {plan["task_id"]: spec}
    with pytest.raises(PolicyDenied, match="was not shown for its leak check"):
        _publish(verified, verified.verify(name="b", **plan))
    zone.service.ask("check_context", run=RUN, task=new_id("tsk"), items={"objective": "x"})        # the context of another task
    with pytest.raises(PolicyDenied, match="was not shown for its leak check"):
        _publish(verified, verified.verify(name="c", **plan))
    zone.service.ask("check_context", run=RUN, task=plan["task_id"], items={"objective": "x"})
    assert _publish(verified, verified.verify(name="d", **plan))


@pytest.mark.parametrize("change", [{"run": "run_1"}, {"run": None}, {"task": "is this in a test?"}, {"items": {}}, {"items": LINE}, {"items": {"": LINE}},
                                    {"items": {"a": 1}}])
def test_what_is_no_context_of_a_run_is_not_looked_at(held, change):  # noqa: F811
    good = {"run": new_id("run"), "task": new_id("tsk"), "items": {"note": LINE}}
    with pytest.raises(ValidationError) as e:
        held.store.check_context(**{**good, **change})
    assert LINE not in str(e.value) and not _lines(held, "CONTEXT")


def test_no_other_call_takes_a_text_to_compare(held):  # noqa: F811
    """The calls that read the bodies are these; a new one needs its own answer to the question what it tells (avoid-list, kind 46)."""
    assert set(CONTEXT_CALLS) == {"check_context", "approver_words"} and set(CONTEXT_CALLS) <= set(CALLS)
    for gone in ("context_leaks", "context_words", "words_reveal", "protected_leaks"):
        with pytest.raises(NotFound):
            held.zone.service.ask(gone, texts={"": LINE})


# ------------------------------------------------------------------------------------------------------ what a person wrote
def _signed(notes, *, project=PRJ, key=None):
    return signed_source_review(project, "art_1", {
        "check": "SEM-1", "family": "reqs", "checklist": [{"item": "plain", "critical": True}], "criteria": [TVS.C1], "commit": "c" * 40, "tree": "t" * 40,
        "snapshot_digest": "sha256:" + "1" * 64, "checklist_digest": "sha256:" + "2" * 64}, "apr_1", {"plain": "FAIL"}, key=key, notes=notes)


SAID = f"Keep the units in one table.\nThe test says {LINE}.\nDo not add a second service."


def test_a_persons_signed_words_come_back_without_what_they_tell(held):  # noqa: F811
    signed = _signed(SAID)
    want = f"Keep the units in one table.\n{WITHHELD_SENTENCE}\nDo not add a second service."
    assert held.store.approver_words(signed=signed) == want
    assert held.store.approver_words(signed=signed) == want and len(_lines(held, "APPROVER_WORDS")) == 1
    assert held.store.approver_words(signed=_signed("")) is None
    assert held.store.approver_words(signed=_signed(f"see {LINE}")) is None
    _no_body_in(held.answers)


def test_words_that_nobody_signed_are_not_looked_at(held):  # noqa: F811
    changed = _signed("Keep the units in one table.")
    changed["decision"]["body"]["notes"] = SAID
    for lie in (changed, _signed(SAID, key=owner_key("mallory-owner")), _signed(SAID, project=new_id("prj")), {"packet": {}, "decision": {}}, {"notes": SAID}, SAID):
        with pytest.raises(AsmhError) as e:
            held.store.approver_words(signed=lie)
        assert LINE not in str(e.value)
    assert not _lines(held, "APPROVER_WORDS")


def test_the_worker_reads_signed_words_and_is_told_when_others_are_withheld(held):  # noqa: F811
    records = []
    store = SimpleNamespace(read=lambda: nullcontext(SimpleNamespace(projections=SimpleNamespace(
        list=lambda t: records if t == "record:judged_review" else [], get=lambda _t, _i: None))))
    ctx = TaskContext(store, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None, protected_of=plane_protected_of(
        store, lambda _p: held.store, CONTROLLER, qa_reference_of=lambda _p: [], grader_material_of=lambda _p: []))
    said = "Keep the units in one table.\nDo not add a second service."
    note = CandidateItem("DEFECT_REPORT", f"rework/apr_1{DENIAL_NOTES}", f"Why olivia DENIED it:\n{said}", "SPEC", pinned=True)

    def shown():
        (item,) = ctx._withhold_quotes(PRJ, [note])
        return item.text
    assert "could not be checked for it, and are withheld" in shown() and not _lines(held, "APPROVER_WORDS")
    records.append(SimpleNamespace(data={"project_id": PRJ, "approval": "apr_1", "signed": _signed("Other words than those of the denial.")}))
    assert "are withheld" in shown() and not _lines(held, "APPROVER_WORDS")
    records[0].data["signed"] = _signed(said, key=owner_key("mallory-owner"))
    assert "are withheld" in shown()
    records[0].data["signed"] = _signed(said)
    assert shown() == note.text
    task = {"id": new_id("tsk"), "project_id": PRJ}
    ctx._refuse_leaks({"id": new_id("run")}, task, [note], [])
    assert _lines(held, "CONTEXT")[-1]["task"] == task["id"]
    ctx._refuse_leaks({"id": new_id("run")}, task, [CandidateItem("CONSTRAINTS", "x", LINE, "SPEC")], [LINE])     # nor does the plane learn it
    assert _found(held)[-1] == ["x"]
