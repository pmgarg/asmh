"""V-RCA-01, V-RCA-02 (FR-VR-19, CR-0016, CR-0022 condition 12): a design that is refused again and again ends in ONE named question to the
owner, and what a refused design said about its effects is still there for the reviewer when the accepted one does not say it any more."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView, record_digest, thaw
from asmh.sched import design_stage as DS
from tests.dev.test_cp23_fix2_review import OWNER, _esc, _release
from tests.dev.test_design_stage import _no_request_in_these_fixtures  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence  # noqa: F401
from tests.dev.test_ir2_e2e05_design_contract_slip import contract, design
from tests.dev.test_planner_admission import World
from tests.dev.test_proposals import errors, live_run, pipeline, proposal, wd  # noqa: F401

OPEN, SURE = "the counter goes up", "NETWORK: an email is sent to every member"


def _submit(wd, run, p, **change):  # noqa: F811
    return p.accept(run, proposal(run, "design_compilation.submit", {"compilation": contract(design(wd), **change)}))


def _effect(*effects, **more):
    return {"expected": {"side_effects": list(effects), **more}}


def _read(wd, fn):  # noqa: F811
    with wd.store.read() as u:
        return fn(ReadView(u))


def _design(wd):  # noqa: F811
    return _read(wd, lambda v: DS.current_design_record(v, wd.prj))


def _gaps(wd):  # noqa: F811
    return _read(wd, lambda v: DS.capability_gaps(_design(wd).data["content"], criteria_texts=DS.approved_criterion_texts(v, wd.prj)))


@pytest.mark.parametrize("change", [_effect(OPEN), _effect(events_emitted=["a line is logged"])], ids=["effect", "event"])
def test_what_the_author_never_says_for_certain_becomes_the_owners_question(wd, change):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    for _ in range(DS.MAX_UNSAID_REFUSALS):
        assert "correct this obligation's contract" in errors(_submit(wd, run, p, **change))
    assert _submit(wd, run, p, **change)["status"] == "ACCEPTED"
    (gap,) = _gaps(wd)
    assert str(*next(iter(change["expected"].values()))) in gap
    for _ in range(DS.MAX_UNSAID_REFUSALS):                              # the next version of the design is asked about again
        errors(_submit(wd, run, p, **change))
    assert _submit(wd, run, p, **change)["status"] == "ACCEPTED" and _design(wd).version == 2


def test_every_other_refusal_stays_one_however_often_it_was_said(wd):  # noqa: F811
    """The rule is for the words of effects and events alone, and only when nothing else is wrong with the design."""
    run, p = live_run(wd), pipeline(wd)
    for _ in range(DS.MAX_UNSAID_REFUSALS + 2):
        assert "trigger CLI cannot be performed" in errors(_submit(wd, run, p, trigger={"kind": "CLI", "ref": "IF-1"}))
    for _ in range(DS.MAX_UNSAID_REFUSALS):                              # those refusals did not count for the words
        errors(_submit(wd, run, p, **_effect(OPEN)))
    assert "trigger CLI cannot be performed" in errors(_submit(wd, run, p, trigger={"kind": "CLI", "ref": "IF-1"}))
    bad = contract(design(wd), **_effect(OPEN))
    bad["requirement_versions"] = [{**v, "version": v["version"] + 1} for v in bad["requirement_versions"]]
    said = errors(p.accept(run, proposal(run, "design_compilation.submit", {"compilation": bad})))
    assert "Say it for certain" in said and _design(wd) is None


def test_a_refusal_whose_answer_was_lost_counts_once(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    body = {"compilation": contract(design(wd), **_effect(OPEN))}
    first = proposal(run, "design_compilation.submit", body)
    for _ in range(DS.MAX_UNSAID_REFUSALS + 2):
        errors(p.accept(run, first))
    second = proposal(run, "design_compilation.submit", body)
    for _ in range(2):                                                   # the second refusal, said again after a stop, is no third
        errors(p.accept(run, second))
    assert _submit(wd, run, p, **_effect(OPEN))["status"] == "ACCEPTED"
    assert "Say it for certain" in errors(p.accept(run, first))          # and a late repeat still gets a plain answer


def test_an_effect_that_was_said_and_then_left_out_is_in_the_reviewed_record(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    errors(_submit(wd, run, p, **_effect("sends an email to every member", "creates out.csv in the working directory")))
    assert _submit(wd, run, p, **_effect("Creates  out.csv in the working directory"))["status"] == "ACCEPTED"
    rec = _design(wd)
    (row,) = thaw(rec.data)["said_then_withdrawn"]
    ob = rec.data["content"]["test_obligations"][0]["id"]
    assert row == {"obligation": ob, "field": "side_effects", "said": "sends an email to every member",
                   "now": ["Creates  out.csv in the working directory"]}
    digest = DS.design_record_digest(rec.data)                           # what the REVIEW binds holds it
    assert digest != record_digest({k: v for k, v in thaw(rec.data).items() if k not in ("project_id", "said_then_withdrawn")})
    assert _submit(wd, run, p, **_effect(SURE))["status"] == "ACCEPTED"  # it stays with the next version, with what that one says
    assert [(r["said"], r["now"]) for r in thaw(_design(wd).data)["said_then_withdrawn"]] == [
        ("sends an email to every member", [SURE]), ("creates out.csv in the working directory", [SURE])]


def test_a_design_that_said_nothing_else_before_has_no_such_entry(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    errors(_submit(wd, run, p, trigger={"kind": "CLI", "ref": "IF-1"}, **_effect(SURE, "none")))
    assert _submit(wd, run, p, **_effect(SURE))["status"] == "ACCEPTED" and "said_then_withdrawn" not in _design(wd).data


def test_the_report_and_no_builder_shows_the_withdrawn_effect(wd):  # noqa: F811
    from asmh.context.task_context import TaskContext
    from tests.dev import kvm_real_model_trial as T
    run, p = live_run(wd), pipeline(wd)
    errors(_submit(wd, run, p, **_effect(OPEN)))
    assert _submit(wd, run, p, **_effect())["status"] == "ACCEPTED"
    (row,) = T._design(SimpleNamespace(store=wd.store, prj=wd.prj, cp=SimpleNamespace(deployed_phase=1)))["said_then_withdrawn"]
    assert row["said"] == OPEN and row["now"] == []
    ctx = SimpleNamespace(_records=lambda u, rt, pid: [r for r in u.projections.list(f"record:{rt}") if r.data["project_id"] == pid],
                          _item=lambda kind, ref, title, state, data: data, _project_requirements=lambda u, pid: [])
    with wd.store.read() as u:
        shown = TaskContext._design(ctx, u, wd.prj, {}, {})
    assert shown and OPEN not in str(shown)


def _trial(evidence, base_registry, tmp_path, effects):  # noqa: F811
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_cp23_fix2_review import _composed

    def change(o, e):
        if o["contract"]["trigger"]["kind"] == "CLI":
            return o
        c = o["contract"]
        return dict(o, contract=dict(c, assertions=[]) if e is None else dict(c, expected={**(c.get("expected") or {}), "side_effects": [e]}))

    def author(p, t):
        comp = IF.compilation(p, kind="API_OPERATION")
        return [("design_compilation.submit", "artifact", {"compilation": {**comp, "test_obligations": [
            change(o, e) for o in comp["test_obligations"]]}}) for e in effects]
    return _composed(evidence, base_registry, tmp_path, None, script={**IF.TRIAL_SCRIPT, "DESIGN": author})


@pytest.mark.parametrize("effects", [(OPEN,) * 3, (None,) * 3, ()], ids=["never said", "never in the right form", "nothing submitted"])
def test_the_composed_trial_asks_the_owner_once_and_waits(evidence, base_registry, tmp_path, effects):  # noqa: F811
    """BEFORE: every submission refused, STALLED at DESIGN with nothing pending."""
    store, (p, rec, _, _) = _trial(evidence, base_registry, tmp_path, effects)
    try:
        (esc,) = _esc(p, "REQUESTED")
        assert rec.outcome == "AWAITING_HUMAN" and [x.get("approval") for x in rec.pending_human] == [esc.entity_id], (rec.outcome, rec.pending_human)
        (wait,) = [w for w in p.listing("record:persistent_wait") if w.data.get("status") == "ESCALATED"]
        why = thaw(wait.data)["escalation"]["reason"]
        assert (OPEN in str(wait.data)) if effects and effects[0] else "no design was accepted" in why, why
        if effects and effects[0]:
            return
        before = {t.entity_id for t in p.listing("task")}
        p.clock.advance(days=8)                                          # no answer: asked again, once
        p.cp.approvals.expire_due()
        for _ in range(2):
            p.cp.design_stage.step(p.prj)
        (esc,) = _esc(p, "REQUESTED")
        p.cp.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])
        _release(p)
        for _ in range(2):                                               # yes: one more design task, not two
            p.cp.design_stage.step(p.prj)
        (new,) = [t for t in p.listing("task") if t.entity_id not in before]
        assert new.data["kind"] == "DESIGN" and thaw(new.data["reason"])[0]["type"] == "DESIGN_NOT_ACCEPTED" and not _esc(p, "REQUESTED")
        World.set(SimpleNamespace(proj=p.proj, store=p.store, eng=p.cp.engine, prj=p.prj), "task", new.entity_id, "SUCCEEDED")   # which ends the same way: the owner is asked again, no third task
        for _ in range(2):
            p.cp.design_stage.step(p.prj)
        assert len(_esc(p, "REQUESTED")) == 1 and len(p.listing("task")) == len(before) + 1
    finally:
        store.close()


def test_no_is_the_end_and_is_listed(evidence, base_registry, tmp_path):  # noqa: F811
    store, (p, _, _, _) = _trial(evidence, base_registry, tmp_path, (None,))
    try:
        (esc,) = _esc(p, "REQUESTED")
        before = len(p.listing("task"))
        p.cp.approvals.deny(esc.entity_id, OWNER)
        for _ in range(2):
            p.cp.design_stage.step(p.prj)
        assert not _esc(p, "REQUESTED") and len(p.listing("task")) == before
        assert [d["key"] for d in p.cp.waits.denied(p.prj)] == [DS.stage_wait_key("DESIGN")]
    finally:
        store.close()


# ---------------------------------------------------------------------------------------- the real plane's end (K2 T15)
def _rows(*rows):
    class V:
        def projections(self, kind):
            return [r for k, r in rows if k == kind]

        def projection(self, kind, rid):
            return next((r for k, r in rows if k == kind and r.entity_id == rid), None)
    return V()


def _row(rid, state="RECORDED", seq=1, **data):
    return SimpleNamespace(entity_id=rid, state=state, last_seq=seq, version=1, data=data)


def _ack(rid, seq, status="REJECTED", task="t", kind="design_compilation.submit", *why):
    return "record:proposal_ack", _row(rid, seq=seq, task_id=task, kind=kind, status=status, ack={"errors": [{"message": w} for w in why]})


@pytest.mark.parametrize("acks, says", [
    ([_ack("a", 1, "REJECTED", "t", "design_compilation.submit", "old"), _ack("b", 2, "REJECTED", "t", "design_compilation.submit", "new")], ["new"]),
    ([_ack("a", 1, "REJECTED", "t", "design_compilation.submit", "old"), _ack("b", 2, "ACCEPTED")], None),
    ([_ack("a", 1, "REJECTED", "other", "design_compilation.submit", "x"), _ack("b", 2, "REJECTED", "t", "adr.draft", "y")], [])],
    ids=["the last", "one accepted", "another task's or another kind"])
def test_the_question_about_a_stopped_task_says_why_its_work_was_refused(acks, says):
    from asmh.adapters.api import refused_deliverable
    from contextlib import nullcontext
    task = _row("t", "FAILED_TERMINAL", kind="DESIGN", project_id="p")
    assert refused_deliverable(_rows(*acks), task) == says
    ctl = DS.DesignStageController.__new__(DS.DesignStageController)
    unit = SimpleNamespace(projections=SimpleNamespace(get=_rows(("task", task), *acks).projection, list=_rows(("task", task), *acks).projections))
    ctl.engine = SimpleNamespace(store=SimpleNamespace(read=lambda: nullcontext(unit)))
    need = ctl.refused_work("p")
    assert [(n["task"], n["refused"]) for n in need] == ([("t", says)] if says else []) and ctl.refused_work("other") == []
    task.state = "SUCCEEDED"
    assert ctl.refused_work("p") == []


def test_the_next_design_task_is_told_why_the_earlier_one_failed():
    from asmh.context.task_context import TaskContext
    ctx = SimpleNamespace(max_chars=9999)
    rows = [("task", _row("old", "SUCCEEDED", kind="DESIGN", project_id="p")), _ack("a", 1, "REJECTED", "old", "design_compilation.submit", "no assertion")]
    u = SimpleNamespace(projections=SimpleNamespace(get=_rows(*rows).projection, list=_rows(*rows).projections))
    task = lambda rec: {"reason": [{"type": "DESIGN_NOT_ACCEPTED", "record": rec, "findings": {"refused": ["made up"]}}]}  # noqa: E731
    (item,) = TaskContext._refused_design(ctx, u, "p", task("old"))
    assert "- no assertion" in item.text and "made up" not in item.text and item.pinned
    assert TaskContext._refused_design(ctx, u, "q", task("old")) == [] == TaskContext._refused_design(ctx, u, "p", task("gone"))
