"""DEC28-04 (external review of 2026-12-28; C4, SR-15; CR-0093): no call of the verification controller's service says whether a protected test
holds a text. It checks one whole context of a run with one answer, closes the project after a few that held something, and gives a person's
words back only when that person signed them (asmh/verify/controller_contexts.py).

Trusts: the service's own store, ledger and register of reviewers. Probes: a protected line rebuilt with the calls alone, the same text asked in
parts, what an answer or a refusal gives away, a context of no run, words that nobody signed, an answer asked again with other public text."""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.context.api import CandidateItem, plane_protected_of
from asmh.context.task_context import DENIAL_NOTES, WITHHELD_SENTENCE, TaskContext
from asmh.core.api import AsmhError, NotFound, PolicyDenied, ValidationError, new_id
from asmh.verify.api import CONTROLLER
from asmh.verify.controller_contexts import CONTEXT_CALLS, MAX_REFUSED
from asmh.verify.controller_service import CALLS
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key, signed_source_review
from tests.dev.test_controller_bodies import LINE, _no_body_in, held  # noqa: F401 (fixture)
from tests.dev.test_controller_service import NOW, PRJ, zone  # noqa: F401 (fixture)

TEXTS = {"objective": "Add two numbers.", "design": "one service with one address"}


def _check(held, public=(), **items):  # noqa: F811
    return held.store.check_context(run=new_id("run"), task=new_id("tsk"), items={**TEXTS, **items}, public=list(public))


def _lines(held, kind):  # noqa: F811
    return [e for e in held.zone.controller.entries(PRJ) if e["kind"] == kind]


def test_one_answer_for_a_whole_context_and_the_log_names_the_items(held):  # noqa: F811
    assert _check(held) is True and _check(held, note=f"see: {LINE}") is False
    assert _check(held, public=[LINE], note=f"see: {LINE}") is True                          # an approved requirement says it
    said = _lines(held, "CONTEXT")
    assert [e["found_in"] for e in said] == [[], ["note"], []] and set(said[1]["items"]) == {*TEXTS, "note"}
    assert LINE not in str(said)
    _no_body_in(held.answers)


def test_a_protected_line_cannot_be_rebuilt_with_the_calls(held):  # noqa: F811
    """The runner tries what it can: a part of the line longer by one word each time, single values, and at last the line itself."""
    words = LINE.split()
    for n in range(1, len(words)):
        assert _check(held, note=" ".join(words[:n])) is True                                # no part of a line is ever confirmed
    for value in ("add(-2, -3)", "-5", "test_add", "assert"):
        assert _check(held, note=f'the test says "{value}"') is True
    wrong = 0
    for n in range(50):                                                                      # guesses of whole lines, each beside a hit
        try:
            assert _check(held, note=f"guess {n}: {LINE}") is False
            wrong += 1
        except PolicyDenied as e:
            assert "begin a new trial" in str(e)
    assert wrong == MAX_REFUSED
    with pytest.raises(PolicyDenied, match="begin a new trial"):                             # nor is a text without any guess looked at
        _check(held)
    _no_body_in(held.answers)


def test_a_task_that_is_tried_again_with_the_same_text_does_not_close_the_project(held):  # noqa: F811
    for _ in range(MAX_REFUSED + 2):
        assert _check(held, note=f"see: {LINE}") is False
    assert _check(held) is True


def test_a_closed_project_gets_no_evidence(held):  # noqa: F811
    from asmh.verify.controller_reviews import scope_problems
    (session,) = held.zone.controller.sessions(PRJ)
    assert scope_problems(session, Z.BUNDLE) == []
    for n in range(MAX_REFUSED):
        _check(held, note=f"{n}: {LINE}")
    assert "begin a new trial" in scope_problems(session, Z.BUNDLE)[0]
    with pytest.raises(PolicyDenied, match="begin a new trial"):
        held.zone.controller.sessions(PRJ)[0].store and held.store.approver_words(signed=_signed("Say it plainly."), public=[])


@pytest.mark.parametrize("change", [{"run": "run_1"}, {"run": None}, {"task": "is this in a test?"}, {"items": {}}, {"items": LINE}, {"items": {"": LINE}},
                                    {"items": {"a": 1}}, {"public": LINE}, {"public": [1]}])
def test_what_is_no_context_of_a_run_is_not_looked_at(held, change):  # noqa: F811
    good = {"run": new_id("run"), "task": new_id("tsk"), "items": {"note": LINE}, "public": []}
    with pytest.raises(ValidationError) as e:
        held.store.check_context(**{**good, **change})
    assert LINE not in str(e.value) and not _lines(held, "CONTEXT")


def test_no_other_call_takes_a_text_to_compare(held):  # noqa: F811
    """The calls that read the bodies are these; a new one needs its own answer to the question what it tells (avoid-list, kind 46)."""
    assert set(CONTEXT_CALLS) == {"check_context", "approver_words"} and set(CONTEXT_CALLS) <= set(CALLS)
    for gone in ("context_leaks", "context_words", "words_reveal", "protected_leaks"):
        with pytest.raises(NotFound):
            held.zone.service.ask(gone, texts={"": LINE}, public=[])


# ------------------------------------------------------------------------------------------------------ what a person wrote
def _signed(notes, *, project=PRJ, key=None):
    return signed_source_review(project, "art_1", {
        "check": "SEM-1", "family": "reqs", "checklist": [{"item": "plain", "critical": True}], "criteria": [TVS.C1], "commit": "c" * 40, "tree": "t" * 40,
        "snapshot_digest": "sha256:" + "1" * 64, "checklist_digest": "sha256:" + "2" * 64}, "apr_1", {"plain": "FAIL"}, key=key, notes=notes)


SAID = f"Keep the units in one table.\nThe test says {LINE}.\nDo not add a second service."


def test_a_persons_signed_words_come_back_without_what_they_tell(held):  # noqa: F811
    signed = _signed(SAID)
    want = f"Keep the units in one table.\n{WITHHELD_SENTENCE}\nDo not add a second service."
    assert held.store.approver_words(signed=signed, public=[]) == want
    # asked again with other public text, to see whether that is what was withheld: the same answer
    assert held.store.approver_words(signed=signed, public=[LINE, SAID]) == want and len(_lines(held, "APPROVER_WORDS")) == 1
    assert held.store.approver_words(signed=_signed(""), public=[]) is None
    assert held.store.approver_words(signed=_signed(f"see {LINE}"), public=[]) is None
    _no_body_in(held.answers)


def test_words_that_nobody_signed_are_not_looked_at(held):  # noqa: F811
    changed = _signed("Keep the units in one table.")
    changed["decision"]["body"]["notes"] = SAID
    for lie in (changed, _signed(SAID, key=owner_key("mallory-owner")), _signed(SAID, project=new_id("prj")), {"packet": {}, "decision": {}}, {"notes": SAID}, SAID):
        with pytest.raises(AsmhError) as e:
            held.store.approver_words(signed=lie, public=[])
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
    with pytest.raises(PolicyDenied, match="the verification controller's log names the items"):
        ctx._refuse_leaks({"id": new_id("run")}, task, [CandidateItem("CONSTRAINTS", "x", LINE, "SPEC")], [])
