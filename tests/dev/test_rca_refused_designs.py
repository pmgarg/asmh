"""V-RCA-01, V-RCA-02 (FR-VR-19, CR-0016, CR-0022 condition 12): a design that is refused again and again ends in ONE named question to the
owner, and what a refused design said about its effects is still there for the reviewer when the accepted one does not say it any more."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView, record_digest, thaw
from asmh.sched import design_stage as DS
from tests.dev.k5_fixtures import k5_task
from tests.dev.test_cp23_fix2_review import OWNER, _esc, _release
from tests.dev.test_design_stage import SVC, _no_request_in_these_fixtures  # noqa: F401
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
class _Says:
    """The scripted people of the trial, with this owner's answer to every ESCALATION."""
    reask_open = True

    def __init__(self, op, grant, asked, words="the request says nothing of a counter: leave it out"):
        self.op, self.grant, self.asked, self.words = op, grant, asked, words

    def __getattr__(self, name):
        return getattr(self.op, name)

    def decide(self, a):
        from asmh.evals.conductor import HumanDecision
        if a.get("kind") != "ESCALATION":
            return self.op.decide(a)
        self.asked.append(a["question"])
        return HumanDecision(grant=self.grant, principal=dict(OWNER), reason=self.words) if len(self.asked) < 3 else None


@pytest.mark.parametrize("second", ["right", "same", "classed"])
def test_the_owners_no_to_an_open_effect_has_the_design_written_again(evidence, base_registry, tmp_path, second):  # noqa: F811
    """V-UBA-01. BEFORE: a requirements task that had nothing to revise, then STALLED at DESIGN with nothing pending. `classed`, V-WAC-01: the
    author gave the invented effect a class; BEFORE, each no opened one more requirements task and the design was never written again."""
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_cp23_fix2_review import _composed
    asked, seen = [], []

    def author(p, t):
        seen.append(t.entity_id)
        comp = IF.compilation(p, kind="API_OPERATION")
        left_open = {**comp, "test_obligations": [
            o if o["contract"]["trigger"]["kind"] == "CLI" else
            dict(o, contract=dict(o["contract"], expected={**(o["contract"].get("expected") or {}), "side_effects": ["PROCESS_STATE: " * (second == "classed") + OPEN]}))
            for o in comp["test_obligations"]]}
        right = second != "same" and len(set(seen)) > 1
        return [("design_compilation.submit", "artifact", {"compilation": comp})] if right else \
            [("design_compilation.submit", "artifact", {"compilation": left_open})] * 3

    def requirements(p, t):                                              # after the no it finds them right
        return [("elicitation_report.submit", "artifact", {"report": IF.elicitation_report(p.prj)})] if t.data.get("reason") else \
            IF.TRIAL_SCRIPT["ELICITATION"](p, t)
    store, (p, rec, _, _) = _composed(evidence, base_registry, tmp_path, lambda op: _Says(op, False, asked), rounds=40,
                                      script={**IF.TRIAL_SCRIPT, "DESIGN": author, "ELICITATION": requirements})
    try:
        designs = [t for t in p.listing("task") if t.data["kind"] == "DESIGN"]
        classed = second == "classed"
        assert OPEN in asked[0] and ("DENY: a requirements" if classed else "DENY: one more design task") in asked[0] and "You said no" not in asked[0]
        assert sum(t.data["kind"] == "ELICITATION" for t in p.listing("task")) == 1 + classed
        task = min((t for t in designs if t.data.get("reason")), key=lambda t: t.last_seq)
        from asmh.context.task_context import TaskContext
        with store.read() as u:
            shown = "\n".join(i.text for i in TaskContext(store, **dict.fromkeys(
                ("bundles", "model_of", "gateway_allows", "proposal_kinds_of")))._rework(u, p.prj, "DESIGN", thaw(task.data)))
        if second != "same":
            assert len(asked) == 1 + classed and "DENY: one more design task" in asked[-1] and len(designs) == 2
            assert not any(h["kind"] == "ESCALATION" for h in rec.pending_human), rec.pending_human      # phase 2 goes on to its reviews
            assert rec.final_state not in ("DESIGN", "ELICITATION"), rec.final_state
            assert OPEN in shown and shown.count("the request says nothing of a counter") == len(asked)         # the design's words and the owner's
            ctx, (reason,) = TaskContext(store, **dict.fromkeys(("bundles", "model_of", "gateway_allows", "proposal_kinds_of"))), thaw(task.data)["reason"]
            with store.read() as u:                                      # only what is on record for this project and this design
                for pid, r in ((p.prj, {**reason, "digest": "sha256:" + "0" * 64}), ("prj_other", reason), (p.prj, {**reason, "record": "none"})):
                    assert ctx._open_effects(u, pid, {"reason": [r]}) == []
            return
        assert "You said no to this before, and the design still says it" in asked[1]           # another version that says the same
        assert rec.outcome == "AWAITING_HUMAN" and len(rec.pending_human) == 1, (rec.outcome, rec.pending_human)
        assert len(designs) == 3 and [g.data.get("disposition") for g in sorted(
            p.listing("record:verifier_capability_gap"), key=lambda g: g.last_seq)][-1] is None
    finally:
        store.close()


def test_a_no_to_an_open_effect_beside_a_real_gap_goes_to_the_requirements(wd):  # noqa: F811
    """`only_unsaid`: the design task is for gaps that better words can close, all of them."""
    texts = _read(wd, lambda v: DS.approved_criterion_texts(v, wd.prj))
    comp = contract(design(wd), **_effect(OPEN))
    other = {**comp["test_obligations"][0], "id": "TO-9"}
    other["contract"] = {**other["contract"], "expected": {"side_effects": [SURE]}}
    comp["test_obligations"] = [*comp["test_obligations"], other]
    both = DS.capability_gaps(comp, criteria_texts=texts), DS.unsaid_words(comp, criteria_texts=texts)
    assert len(both[0]) == 2 and [e["said"] for e in both[1]] == [OPEN] and not DS._only_unsaid(*both)
    assert DS._only_unsaid([g for g in both[0] if "TO-9" not in g], both[1])


def test_the_words_of_every_kind_of_open_entry():
    from asmh.verify.api import unsaid_entries
    cli = {"contract": {"trigger": {"kind": "CLI", "ref": "x"}, "expected": {"side_effects": ["the old report is gone", "old reports in the working directory are deleted", "creates a.txt in the working directory"],
                                                                         "events_emitted": ["a line is logged"]}}}
    assert unsaid_entries(cli, "NEED_EVENT_SAID") == [("events_emitted", "a line is logged")]
    assert [e for _, e in unsaid_entries(cli, "NEED_EFFECT_SAID")] == ["the old report is gone", "old reports in the working directory are deleted"]


BESIDE = "tsk_" + "0" * 25 + "1"


def _gap(w):
    from tests.dev.test_cr0022_capability_gap import _records
    return _records(w)[0].data


def _ask(w, waits):
    return waits.record(w.prj, _gap(w)["wait"])["escalation"]["approval"]


@pytest.mark.parametrize("ends", ["SUCCEEDED", "CANCELLED", "FAILED_TERMINAL"])
def test_a_no_whose_task_changed_nothing_is_asked_again(ends):
    """Any gap, not only the open effects: a requirements task that found the requirement right."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, _, _ = _wait_gap_world()
    first = _ask(w, waits)
    assert "TO-1" in _reason(w, waits) and "DENY: a requirements revision task; if that changes nothing, your next no" in _reason(w, waits)
    for n in range(1, 3):
        w.patch("approval", _ask(w, waits), state="DENIED")
        ctl.step(w.prj)
        ctl.step(w.prj)                                                  # while the task is at work nobody is asked
        opened = ("REVISION_TASK", "ELICITATION") if n == 1 else ("DESIGN_TASK", "DESIGN")     # V-WAC-01: the requirement is right, so the design is not
        assert len(tasks(w)) == n and (_gap(w)["disposition"], max(tasks(w), key=lambda t: t.last_seq).data["kind"]) == opened
        w.patch("task", max(tasks(w), key=lambda t: t.last_seq).entity_id, state=ends)
        for _ in range(3):
            ctl.step(w.prj)
        if ends == "FAILED_TERMINAL":                                    # that end has its own question (T15)
            assert _gap(w)["disposition"] == "REVISION_TASK" and len(tasks(w)) == n
            return
        assert not _gap(w).get("disposition") and _ask(w, waits) != first and "You said no to this before" in _reason(w, waits)
        assert "DENY: one more design task, which is shown your words" in _reason(w, waits)
    w.patch("approval", _ask(w, waits), state="GRANTED")                 # and a yes after that still ends it
    ctl.step(w.prj)
    ctl.step(w.prj)
    assert _gap(w)["disposition"] == "OWNER_CHANGE" and len(tasks(w)) == 2


@pytest.mark.parametrize("state, asked", [("READY", False), ("FAILED_TERMINAL", True)], ids=["at work", "asked whether it runs again"])
@pytest.mark.parametrize("brings", ["a new design", "nothing"])
def test_a_no_waits_for_the_author_who_is_at_work(brings, state, asked):
    """V-WAC-02. BEFORE: a second design task beside the reviewer's; the later one replaced the design after the merge, STALLED with nothing pending."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, records, _ = _wait_gap_world()
    w.engine.create("task", BESIDE, project_id=w.prj, actor=SVC, idempotency_key="t", data=k5_task(project_id=w.prj, kind="DESIGN"))
    w.patch("task", BESIDE, state=state)
    if asked:
        t15 = w.grant("ESCALATION", BESIDE, "sha256:" + "d" * 64, state="REQUESTED")
    w.patch("approval", _ask(w, waits), state="DENIED")
    for _ in range(3):
        ctl.step(w.prj)
    assert len(tasks(w)) == 1 and not _gap(w).get("disposition")
    if asked:
        w.patch("approval", t15, state="DENIED")
    else:
        w.patch("task", BESIDE, state="SUCCEEDED")
    if brings == "a new design":
        with w.store.read() as u:
            old = ReadView(u).projection("record:design_compilation", _gap(w)["record"])
        w.design(w.compilation(), rid=old.entity_id, version=old.version)
    for _ in range(2):
        ctl.step(w.prj)
    assert (len(tasks(w)), _gap(w)["disposition"]) == ((1, "SUPERSEDED") if brings == "a new design" else (2, "REVISION_TASK"))
    assert _gap(w)["decision"] == "DENIED" and not waits.denied(w.prj)


def test_two_steppers_at_once_open_one_task(monkeypatch):
    """The look at who is at work is made in the write of the task too."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, _, _ = _wait_gap_world()
    w.patch("approval", _ask(w, waits), state="DENIED")
    real = DS._author_at_work

    def late(view, pid):                                                 # the other one's task comes after the first look
        if not tasks(w):
            w.engine.create("task", BESIDE, project_id=w.prj, actor=SVC, idempotency_key="t", data=k5_task(project_id=w.prj, kind="DESIGN"))
            w.patch("task", BESIDE, state="READY")
            return False
        return real(view, pid)
    monkeypatch.setattr(ctl, "_gaps_after_a_no", lambda pid: late(None, pid) or [])
    ctl.step(w.prj)
    assert len(tasks(w)) == 1 and not _gap(w).get("disposition")


def test_an_answer_is_used_once_also_after_a_stop():
    """V-WAC-03: the stop is between the task and the mark that the answer was used."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, _, _ = _wait_gap_world()
    first, real = _ask(w, waits), waits.dispose
    w.patch("approval", first, state="DENIED")

    def stop(*a, **k):
        waits.dispose = real
        raise RuntimeError("stopped here")
    waits.dispose = stop
    with pytest.raises(RuntimeError):
        ctl.step(w.prj)
    (t,) = tasks(w)
    assert t.data["reason"][0]["answer"] == first and waits.denied(w.prj)
    ctl.step(w.prj)
    assert not waits.denied(w.prj)                                       # listed as used, not as a no that waits for the owner
    w.patch("task", t.entity_id, state="SUCCEEDED")
    for _ in range(3):
        ctl.step(w.prj)
    assert len(tasks(w)) == 1 and _ask(w, waits) != first and "You said no" in _reason(w, waits)


def _as_d34497ac_wrote(w, tasks):
    """The records as the code before `answer`, `again` and `opened` left them."""
    from tests.dev.test_cr0022_capability_gap import _records
    for t in tasks(w):
        w.patch("task", t.entity_id, reason=[{k: v for k, v in x.items() if k != "answer"} for x in thaw(t.data["reason"])])
    (g,) = _records(w)
    w.patch(f"record:{DS.CAPABILITY_GAP_RECORD}", g.entity_id, again=None,
            noes=[{k: v for k, v in n.items() if k != "opened"} for n in thaw(g.data).get("noes") or ()])


@pytest.mark.parametrize("answer, ends", [("DENIED", "DESIGN_TASK"), ("GRANTED", "OWNER_CHANGE")])
def test_a_store_of_the_code_before_goes_on(answer, ends):
    """V-YAD-01. BEFORE: the ended task was not found, so nobody was asked again; and the second question's answer, no or yes, met the
    first one's idempotency key at each step and did nothing."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, _, _ = _wait_gap_world()
    first = _ask(w, waits)
    w.patch("approval", first, state="DENIED")
    ctl.step(w.prj)
    _as_d34497ac_wrote(w, tasks)
    w.patch("task", tasks(w)[0].entity_id, state="SUCCEEDED")
    for _ in range(3):
        ctl.step(w.prj)
    assert _ask(w, waits) != first and not _gap(w).get("disposition")
    _as_d34497ac_wrote(w, tasks)
    w.patch("approval", _ask(w, waits), state=answer)
    for _ in range(2):
        ctl.step(w.prj)
    assert _gap(w)["disposition"] == ends and len(tasks(w)) == (2 if answer == "DENIED" else 1) and not waits.denied(w.prj)


@pytest.mark.parametrize("second", ["DENIED", None], ids=["both said no", "the last question was open"])
def test_the_no_is_known_when_the_design_is_replaced_in_the_same_step(second):
    """V-YAD-02. BEFORE: the new question was written before the no, and offered the requirements task that had changed nothing once more."""
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, records, _ = _wait_gap_world()
    w.patch("approval", _ask(w, waits), state="DENIED")
    ctl.step(w.prj)
    w.patch("task", tasks(w)[0].entity_id, state="SUCCEEDED")
    for _ in range(3):
        ctl.step(w.prj)
    if second:                                                           # the reviewer's no is at work already
        w.engine.create("task", BESIDE, project_id=w.prj, actor=SVC, idempotency_key="t", data=k5_task(project_id=w.prj, kind="DESIGN"))
        w.patch("task", BESIDE, state="READY")
        w.patch("approval", _ask(w, waits), state=second)
        ctl.step(w.prj)
        w.patch("task", BESIDE, state="SUCCEEDED")
    (g,) = records(w)
    with w.store.read() as u:
        old = ReadView(u).projection("record:design_compilation", g.data["record"])
    comp = thaw(old.data)["content"]
    w.design({**comp, "test_obligations": [*comp["test_obligations"], {**comp["test_obligations"][0], "id": "TO-9"}]}, rid=old.entity_id, version=old.version)
    ctl.step(w.prj)
    (new,) = [x for x in records(w) if x.entity_id != g.entity_id]
    assert len(new.data["noes"]) == (2 if second else 1)
    why = waits.record(w.prj, new.data["wait"])["escalation"]["reason"]
    assert "You said no to this before" in why and "DENY: one more design task" in why


def test_an_effect_of_a_recorded_design_that_is_left_out_is_shown(wd):  # noqa: F811
    """V-YAD-03: a real gap is recorded, never refused. After the owner's no the next design leaves the effect out."""
    run, p = live_run(wd), pipeline(wd)
    gone = "DATABASE: one row is added"
    for effect, listed in ((gone, []), (SURE, [gone]), ("PROCESS_STATE: the service is ready", [gone, SURE]), (gone, [SURE, "PROCESS_STATE: the service is ready"])):
        assert _submit(wd, run, p, **_effect(effect))["status"] == "ACCEPTED"
        assert [x["said"] for x in thaw(_design(wd).data).get("said_then_withdrawn", ())] == listed


def test_an_earlier_no_is_known_when_the_obligation_has_another_id():
    gap = {"project_id": "p", "decision": "DENIED", "disposition": "REVISION_TASK", "approval": "apr_1", "gaps": ["TO-1: needs a database"]}
    view = SimpleNamespace(projections=lambda _: [SimpleNamespace(data=gap, last_seq=1)])
    noes = DS._noes_before(view, "p", ["TO-7: needs a database"], [])
    assert noes == {"noes": [{"approval": "apr_1", "opened": "REVISION_TASK"}]} and DS._no_opens(noes) == "DESIGN"
    assert DS._noes_before(view, "p", ["TO-7: needs a printer"], []) == {}


def _reason(w, waits):
    return waits.record(w.prj, _gap(w)["wait"])["escalation"]["reason"]


@pytest.mark.parametrize("answer", [None, "DENIED"])
def test_the_question_about_a_design_that_was_replaced_is_over(answer):
    from tests.dev.test_cp23_fix3_evals import _wait_gap_world
    w, ctl, waits, tasks, records, _ = _wait_gap_world()
    if answer:
        w.patch("approval", _ask(w, waits), state=answer)
    (g,) = records(w)
    with w.store.read() as u:
        old = ReadView(u).projection("record:design_compilation", g.data["record"])
    w.design(w.compilation(), rid=old.entity_id, version=old.version)
    key = g.data["wait"]
    for _ in range(2):
        ctl.step(w.prj)
    assert _gap(w)["disposition"] == "SUPERSEDED" and not tasks(w)
    assert waits.record(w.prj, key)["status"] == ("DISPOSED" if answer else "CLEARED") and not waits.denied(w.prj)
    with w.store.read() as u:
        now = ReadView(u).projection("record:design_compilation", old.entity_id)
    w.design(thaw(old.data)["content"], rid=old.entity_id, version=now.version)               # exactly the old design again: its gap is there again
    for _ in range(3):
        ctl.step(w.prj)
    assert not _gap(w).get("disposition") and waits.record(w.prj, key)["status"] == "ESCALATED" and not tasks(w)
    assert ("You said no" in _reason(w, waits)) == bool(answer)


def test_the_question_names_what_it_is_about_and_stays_short():
    q = DS.DesignStageController._gap_question
    long = q({"record": "art_1", "only_unsaid": True, "gaps": ["g"],
              "unsaid": [{"obligation": f"TO-{i}", "field": "side_effects", "said": f"{i} " + "x" * 300} for i in range(30)]})
    assert len(long) < 1000 and "'0 xxx" in long and "(TO-0)" in long and "more. The owner decides (DENY: one more design task" in long and "GRANT:" in long
    same = q({"record": "a", "only_unsaid": True, "gaps": ["g"], "unsaid": [{"obligation": f"TO-{i}", "said": OPEN} for i in range(12)]})
    assert same.count(OPEN) == 1 and "(TO-0, TO-1, TO-2 and 9 more)" in same                  # each wording once
    assert "and 1 more" not in q({"record": "a", "gaps": ["TO-1: a", "TO-2: b"]})


def test_the_refusals_are_counted_for_each_wording(wd):  # noqa: F811
    """The owner is asked about words that the author had refused, not about new ones."""
    run, p = live_run(wd), pipeline(wd)
    for e in (OPEN, OPEN, "the total goes down"):
        assert "Say it for certain" in errors(_submit(wd, run, p, **_effect(e)))
    assert "Say it for certain" in errors(_submit(wd, run, p, **_effect(OPEN, "the total goes down")))
    assert _submit(wd, run, p, **_effect("The  counter goes up", "the total goes down"))["status"] == "ACCEPTED"


def test_an_agent_that_does_as_it_is_told_gets_its_question_to_the_owner(wd):  # noqa: F811
    """An agent's call is named by its content and by how often that was refused (envelope_ids, as the runtime counts it): BEFORE, the
    same design again got the stored refusal and never counted."""
    import re
    from collections import Counter

    from asmh.adapters.proposal_tool import envelope_ids
    run, p = live_run(wd), pipeline(wd)
    kind, body, refused = "design_compilation.submit", {"compilation": contract(design(wd), **_effect(OPEN))}, Counter()

    def call(rationale, again=False):
        pid, key = envelope_ids(run.run_id, kind, {"entity": "artifact"}, body, rationale, refused[rationale] - again)
        refused[rationale] += not again
        return p.accept(run, proposal(run, kind, body, proposal_id=pid, idempotency_key=key, **({"rationale": rationale} if rationale else {})))
    said = None
    for n in range(1, DS.MAX_UNSAID_REFUSALS + 1):
        why = errors(call(said))
        assert errors(call(said, again=True)) == why                     # one call delivered twice: one answer, counted once
        said = re.search("begins with `(not known, refused [0-9]+ times)`", why).group(1)
        assert str(n) in said
    assert call(said)["status"] == "ACCEPTED" and _gaps(wd)
    assert "not known" not in errors(_submit(wd, run, p, trigger={"kind": "CLI", "ref": "IF-1"}))


def test_other_requirements_start_the_count_again(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    for _ in range(DS.MAX_UNSAID_REFUSALS):
        errors(_submit(wd, run, p, **_effect(OPEN)))
    unsaid = [{"said": OPEN}]
    assert _read(wd, lambda v: DS.unsaid_too_often(v, wd.prj, "new", unsaid))
    rid, v = next(iter(_read(wd, lambda v: DS.approved_requirement_versions(v, wd.prj)).items()))
    wd.set("requirement", rid, "APPROVED", version=v + 1)                # the next version of one requirement was approved
    assert not _read(wd, lambda v: DS.unsaid_too_often(v, wd.prj, "new", unsaid))


def test_ever_other_words_end_too(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    for i in range(DS.MAX_UNSAID_ROUNDS):
        assert "Say it for certain" in errors(_submit(wd, run, p, **_effect(f"the counter {'x' * (i + 1)} goes up")))
    assert _submit(wd, run, p, **_effect("the counter goes on"))["status"] == "ACCEPTED"


def test_the_withdrawn_list_looks_at_effects_and_events_and_the_other_obligations(wd):  # noqa: F811
    ob = lambda i, field, *said: {"id": i, "contract": {"expected": {field: list(said)}}}
    view = SimpleNamespace(projections=lambda of: () if of != f"record:{DS.DESIGN_REFUSAL}" else [SimpleNamespace(entity_id="r", last_seq=1, data={
        "project_id": "p", "said": [{"obligation": "A", "field": "events_emitted", "said": "a line is logged"}]})])
    said = lambda *obs: DS.said_then_withdrawn(view, "p", {"test_obligations": list(obs)})
    assert said(ob("A", "side_effects", "a line is logged")) == []                          # moved to the other field
    (row,) = said(ob("A", "side_effects", SURE), ob("B", "events_emitted", "A line is logged"))
    assert row["now"] == [SURE] and row["said_by"] == ["B"]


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
