"""FR-AC-08 second clause on the composed phase 2 plane (C10.13 Alg. 2, C10.15 RV8, C03.4, K2 T20 and P09): implementation feedback
adapts the nearest affected ancestor decision.

TRUST: the feedback records (record:trace_gap, record:defect_route) as the verification controller's last committed write, the
designs as they stand in the event log, and record:design_in_force of the design controller. An agent writes only its submission.
Probed: absent, foreign and altered feedback, a reason whose text claims another decision, a design replaced between the feedback
and the redesign, a second submission of the same task, a denied redesign, an altered design in force, and phase 1."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, ValidationError, new_id, thaw
from asmh.sched import design_stage as DS
from asmh.sched import phase2_adaptation as AD
from asmh.sched.phase2_product import ProductDefects
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.phase2_trial import api, submission
from tests.dev.test_design_stage import adr
from tests.dev.test_p2_product_defects import RC, defect_tasks, service
from tests.dev.test_phase2_architecture import both, end_design_tasks
from tests.dev.test_phase2_design import AGENT, current, designing, p07, review_design

V1, V2, V3 = "1" * 40, "2" * 40, "3" * 40  # the builds: a session names a full source commit

VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}
MORE = [("MANDATORY", {"given": "a manager", "when": "the manager adds an expense of 12 EUR", "then": "the expense is listed"}),
        ("MANDATORY", {"given": "an approved expense of 12 EUR", "when": "the manager opens the report", "then": "the total is 12 EUR"})]
PAYLOAD = {"type": "object", "properties": {"amount": {"type": "integer"}}, "required": ["amount"]}


def page(crit, **kw):
    i = api("IF-PAGE", "GET /page", crit)
    i["signature"]["event_schemas"] = {"added": PAYLOAD}
    return dict(i, consumes=["added"], **kw)


def adder(crit, op="POST /expenses", **sem):
    """What the product calls create_expense; the page shows what it added."""
    i = api("IF-ADD", op, crit, **sem)
    i["signature"]["event_schemas"] = {"added": PAYLOAD}
    return dict(i, produces=["added"], name="create_expense", binding={"language": "OTHER", "encoding": "JSON"})


def report(crit, op="GET /report", **sem):
    return dict(api("IF-REPORT", op, crit, **sem), binding={"language": "OTHER", "encoding": "JSON"})


def project(risk=None):
    """In DESIGN with the page (first criterion), adding an expense (second; its requirement is derived from the page's) and a report
    (third) on its own."""
    p, a = designing(more=MORE, risk=risk, directory=IF.OPERATOR_DIRECTORY)
    p.c = [a, *p.more]
    child, top = (p.proj("requirement", c.split(".")[0]) for c in (p.c[1], p.c[0]))
    p.eng.record_data("requirement", child.entity_id, {"parent": {"id": top.entity_id, "version": 1}}, expected_version=child.version,
                      project_id=p.prj, actor=IF.SVC, note="test: derived requirement")
    return p


def world(risk=None):
    """The project designed, reviewed and in IMPLEMENTATION (with a risk class: still in DESIGN)."""
    p = project(risk)
    first = submission(p, [page([p.c[0]]), adder([p.c[1]]), report([p.c[2]])], domain="GENERIC")
    if risk is None:
        commit(p, first)
        end_design_tasks(p)
        review_design(p)
        assert p07(p) == []
        end_planning(p)
    return p


def commit(p, comp, task=None):
    return p.cp.design_compiler.commit(p.prj, comp, by=AGENT, task_id=task, idempotency_key=new_id("evt"))


def build(p, crit, state="PENDING", depends=()):
    tid = new_id("tsk")
    data = {**IF.build_item(crit.split(".")[0]), "acceptance_criteria_refs": [crit], "depends_on": list(depends), "project_id": p.prj,
            "created_by": {"id": "planner-1", "kind": "agent_role"}, "workspace": "rw", "attempt": 0, "max_attempts": 3,
            "authorization_basis": {"kind": "APPROVED_REQUIREMENTS"}}
    data.pop("client_ref")
    p.eng.put_record("test_marker", new_id("art"), {"task": tid}, project_id=p.prj, actor=IF.SVC, idempotency_key=tid,
                     then=lambda ctx: ctx.put_entity("task", tid, state, data, 0))
    return tid


def gap(p, *crit, why="no TRANSITION_SEQUENCE obligation for this behaviour", tree="t1", role="DESIGN"):
    """The trace validator's decision on the integrated tree, given to the controller's own rework step."""
    live = [{"link_id": c, "edge": "verifies", "to": {"id": c}} for c in crit]
    dec = [{"link_id": c, "gap": {"role": role, "reason": why}, "assurance": {"behavioural": "UNKNOWN"}} for c in crit]
    return p.cp.phase2.trace._gaps(p.prj, {"tree": tree}, current(p), live, dec, {c: "STATE_MACHINE" for c in crit})


def gap_tasks(p):
    return [t for t in p.tasks("DESIGN") if any(r["type"] == "TRACE_GAP" for r in t.data.get("reason") or ())]


def end(p, tid):
    """The run is over: the task moves on without anything else."""
    t = p.proj("task", tid)
    p.eng.put_record("test_marker", new_id("art"), {"task": tid}, project_id=p.prj, actor=IF.SVC, idempotency_key=new_id("evt"),
                     then=lambda ctx: ctx.put_entity("task", tid, "SUCCEEDED", thaw(t.data), t.version))


def decision(task):
    (d,) = thaw(task.data["reason"][0])["adaptation"]["decisions"]
    return d


def only(p, *ifaces):
    return submission(p, list(ifaces), domain="GENERIC")


def states(p, *tasks):
    return [p.state("task", t) for t in tasks]


def test_a_trace_gap_names_the_decision_and_only_it_can_change():                                    # AT-FR-AC-08
    p = world()
    done, rep, waits, other = build(p, p.c[1], "SUCCEEDED"), build(p, p.c[2], "SUCCEEDED"), None, None
    waits, other = build(p, p.c[0], depends=[done]), build(p, p.c[2], depends=[rep])
    assert [x["action"] for x in gap(p, p.c[1])] == ["TRACE_GAP"]
    (t,) = gap_tasks(p)
    d = decision(t)
    assert (d["interfaces"], d["criteria"], d["dependants"], d["root"]) == (["IF-ADD"], [p.c[1]], ["IF-PAGE"], False)
    (g,) = p.listing("record:trace_gap")
    assert thaw(g.data["adaptation"]) == thaw(t.data["reason"][0]["adaptation"])                      # one transaction, one content
    assert g.data["adaptation"]["design"]["digest"] == DS.design_record_digest(current(p).data)
    before = current(p)
    with pytest.raises(ValidationError, match="leaves the decision this task names unchanged: change IF-ADD"):
        commit(p, only(p, adder([p.c[1]])), t.entity_id)
    with pytest.raises(ValidationError, match="unchanged"):                                           # a new name is no change
        commit(p, only(p, dict(adder([p.c[1]], version="2.0"), name="other")), t.entity_id)
    changed = adder([p.c[1]], state_effects=["expense stored"])
    with pytest.raises(ValidationError, match="IF-REPORT is neither the decision this task names"):
        commit(p, only(p, changed, report([p.c[2]], op="GET /totals")), t.entity_id)
    with pytest.raises(ValidationError, match="IF-NEW realises"):
        commit(p, only(p, changed, api("IF-NEW", "GET /new", [p.c[2]])), t.entity_id)
    assert current(p).version == before.version and states(p, done, rep, waits, other) == ["SUCCEEDED", "SUCCEEDED", "PENDING", "PENDING"]
    rec = commit(p, only(p, changed), t.entity_id)                                                    # the rest is left out
    now = {i["id"]: i for i in thaw(rec.data)["content"]["interfaces"]}
    was = {i["id"]: i for i in thaw(before.data)["content"]["interfaces"]}
    same = lambda i: {k: v for k, v in i.items() if k != "reuse"}                                      # noqa: E731
    assert set(now) == set(was) and same(now["IF-REPORT"]) == same(was["IF-REPORT"]) and same(now["IF-PAGE"]) == same(was["IF-PAGE"])
    assert rec.data["compiled"]["adaptation"]["feedback"] == (g.entity_id,)
    # C03.4, K2 T20: who built the changed contract, who calls it, and who waits for them; the report and its evidence stay
    assert states(p, done, rep, waits, other) == ["INVALIDATED", "SUCCEEDED", "INVALIDATED", "PENDING"]
    assert any(x.state == "PENDING" for x in p.tasks("PLANNING"))


def test_two_independent_gaps_are_two_decisions_and_both_have_to_be_answered():
    p = world()
    gap(p, p.c[1], p.c[2])
    (t,) = gap_tasks(p)
    ds = thaw(t.data["reason"][0])["adaptation"]["decisions"]
    assert [d["interfaces"] for d in ds] == [["IF-ADD"], ["IF-REPORT"]]
    a, r = adder([p.c[1]], state_effects=["stored"]), report([p.c[2]], state_effects=["read"])
    with pytest.raises(ValidationError, match="change IF-REPORT"):
        commit(p, only(p, a), t.entity_id)
    commit(p, only(p, a, r), t.entity_id)


def test_a_dependant_follows_the_changed_contract():
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    follow = page([p.c[0]])
    follow["semantics"]["preconditions"] = ["the operation is reachable"]
    with pytest.raises(ValidationError, match="IF-PAGE is neither"):
        commit(p, only(p, follow, adder([p.c[1]])), t.entity_id)                                      # alone it does not
    commit(p, only(p, follow, adder([p.c[1]], state_effects=["stored"])), t.entity_id)


def test_recurrence_climbs_one_step_then_the_root_then_the_owner():
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    assert gap(p, p.c[1]) == []                                                                       # its task is open
    commit(p, only(p, adder([p.c[1]], state_effects=["one"])), t.entity_id)
    end_design_tasks(p)
    end_planning(p)
    assert [x["action"] for x in gap(p, p.c[1], tree="t2")] == ["TRACE_GAP"]
    t2 = gap_tasks(p)[-1] if gap_tasks(p)[-1].entity_id != t.entity_id else gap_tasks(p)[0]
    d = decision(t2)
    assert d["interfaces"] == ["IF-PAGE"] and d["open"] == ["IF-ADD"] and d["targets"][0]["step"] == 1
    with pytest.raises(ValidationError, match="change IF-PAGE"):                                      # the same decision again is refused
        commit(p, only(p, adder([p.c[1]], state_effects=["two"])), t2.entity_id)
    up = page([p.c[0]])
    up["semantics"]["preconditions"] = ["an amount is entered"]
    commit(p, only(p, up, adder([p.c[1]], state_effects=["two"])), t2.entity_id)
    end_design_tasks(p)
    end_planning(p)
    assert [x["action"] for x in gap(p, p.c[1], tree="t3")] == ["TRACE_GAP_ESCALATED"]                # the bound of C18.4
    ask = release(p, "trace-gap:DESIGN")
    assert "another bounded round" in ask
    assert [x["action"] for x in gap(p, p.c[1], tree="t3")] == ["TRACE_GAP"]
    t3 = next(x for x in gap_tasks(p) if x.entity_id not in (t.entity_id, t2.entity_id))
    assert decision(t3)["root"]
    with pytest.raises(ValidationError, match="the submission is the design the project already has"):
        commit(p, only(p, up, adder([p.c[1]], state_effects=["two"]), report([p.c[2]])), t3.entity_id)
    commit(p, only(p, up, adder([p.c[1]], state_effects=["two"]), report([p.c[2]], state_effects=["x"])), t3.entity_id)


def end_planning(p):
    for t in p.tasks("PLANNING"):
        if t.state not in ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL"):
            end(p, t.entity_id)


def release(p, key):
    """The owner grants the escalation and the hold is released. Returns what was asked."""
    w = next(x for x in p.listing("record:persistent_wait") if x.data["key"] == key)
    ask = [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]
    assert ask
    for a in ask:
        p.grant(a.entity_id, IF.OWNER)
    p.cp.lifecycle.release_hold(p.prj, actor=IF.SVC, expected_version=p.proj("project", p.prj).version)
    return w.data["escalation"]["reason"]


def shown(p, tid):
    """The items the DESIGN agent's context gets for its task's reasons, and nothing for any other task."""
    from asmh.context.task_context import TaskContext
    src = TaskContext.__new__(TaskContext)
    src.max_chars = 100_000
    with p.store.read() as u:
        return [i.text for i in src._rework(u, p.prj, "DESIGN", {**thaw(p.proj("task", tid).data), "id": tid})]


def test_the_agent_reads_the_decision_what_may_follow_and_what_stays_and_its_partial_design_is_complete_in_the_run():
    from asmh.adapters.stages import _design_coverage
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    (text,) = shown(p, t.entity_id)
    assert "Decision to adapt: IF-ADD" in text and "POST /expenses" in text and "no TRANSITION_SEQUENCE obligation" in text
    assert "May follow a changed contract of the decision: IF-PAGE." in text and "Fixed: IF-REPORT," in text and "GET /report" not in text
    task = {**thaw(t.data), "id": t.entity_id}
    body = {"compilation": only(p, adder([p.c[1]], state_effects=["stored"]))}
    with p.store.read() as u:
        v = ReadView(u)
        assert _design_coverage(v, task, "design_compilation.submit", body) == []
        assert _design_coverage(v, {**task, "id": new_id("tsk")}, "design_compilation.submit", body)       # any other task designs it all
    other = p.tasks("DESIGN")[0].entity_id
    assert other == t.entity_id or shown(p, other) == []
    (g,) = p.listing("record:trace_gap")                                                              # what is not trusted is not shown
    p.eng.put_record("trace_gap", g.entity_id, {k: v for k, v in thaw(g.data).items() if k != "project_id"}, project_id=p.prj,
                     actor=AGENT, idempotency_key="forged", expected_version=g.version)
    assert shown(p, t.entity_id) == []


def test_an_accepted_decision_record_about_the_interface_is_named():
    p = world()
    c = p.eng.put_record(DS.INTERFACE_CONTRACT, new_id("art"), {"contract": {"interface": {"id": "IF-ADD"}}}, project_id=p.prj, actor=AGENT,
                         idempotency_key="c")
    adrs = [DS.submit_adr(p.eng, adr(p, evidence_refs=[{"id": c.entity_id, "version": 1}]), project_id=p.prj, actor=AGENT,
                          idempotency_key=f"a{n}").entity_id for n in range(2)]
    p.eng.put_record(DS.ADR_ACCEPTANCE, new_id("art"), {"adr": adrs[0]}, project_id=p.prj, actor=DS.DESIGN_CONTROLLER, idempotency_key="k")
    gap(p, p.c[1])
    assert decision(gap_tasks(p)[0])["adrs"] == [adrs[0]] and adrs[0] in shown(p, gap_tasks(p)[0].entity_id)[0]


# ------------------------------------------------------------------------------------------------ what is trusted
def test_the_reason_text_and_a_foreign_altered_or_missing_record_are_not_trusted():
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    (g,) = p.listing("record:trace_gap")
    wide = report([p.c[2]], state_effects=["x"])

    def task(reason, **kw):
        tid = new_id("tsk")
        data = {**thaw(t.data), "reason": reason, **kw}
        p.eng.put_record("test_marker", new_id("art"), {"t": tid}, project_id=p.prj, actor=IF.SVC, idempotency_key=tid,
                         then=lambda ctx: ctx.put_entity("task", tid, "PENDING", data, 0))
        return tid
    # the reason claims another decision: the record decides
    lie = json.loads(json.dumps(thaw(t.data["reason"])))
    lie[0]["adaptation"]["decisions"][0].update(interfaces=["IF-REPORT"], root=True)
    with pytest.raises(ValidationError, match="change IF-ADD"):
        commit(p, only(p, wide), task(lie))
    with pytest.raises(ValidationError, match="is not on record in this project"):
        commit(p, only(p, wide), task([{"type": "TRACE_GAP", "id": new_id("art")}]))
    with pytest.raises(ValidationError, match="is not on record in this project"):
        commit(p, only(p, wide), task([{"type": "DEFECT_TICKET", "id": "dt-none"}]))
    # the record in another identity's name
    body = {k: v for k, v in thaw(g.data).items() if k != "project_id"}
    body["adaptation"]["decisions"][0]["targets"][0]["criterion"] = p.c[2]
    p.eng.put_record("trace_gap", g.entity_id, body, project_id=p.prj, actor=AGENT, idempotency_key="forged", expected_version=g.version)
    with pytest.raises(ValidationError, match="cannot be trusted"):
        commit(p, only(p, wide), t.entity_id)
    # another project's feedback
    foreign = p.eng.put_record("trace_gap", new_id("art"), thaw(g.data), project_id="prj_01J0000000000000000000000Z", actor=VERIFIER,
                               idempotency_key="foreign")
    with pytest.raises(ValidationError, match="is not on record in this project"):
        commit(p, only(p, wide), task([{"type": "TRACE_GAP", "id": foreign.entity_id}]))
    # a task the planner made carries no feedback: nothing is read from its reason
    own = task(lie, created_by={"id": "planner-1", "kind": "agent_role"})
    assert commit(p, only(p, wide), own).data["compiled"].get("adaptation") is None


def test_a_design_replaced_since_the_feedback_is_the_one_that_is_adapted():
    """A stale digest is computed again: the decision is named on the design in force, not on the one of the feedback."""
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    more = dict(api("IF-LIST", "GET /expenses", [p.c[1]]), binding={"language": "OTHER", "encoding": "JSON"})
    commit(p, only(p, page([p.c[0]]), adder([p.c[1]]), more, report([p.c[2]])))                      # a planned design task
    commit(p, only(p, adder([p.c[1]]), dict(more, semantics={**more["semantics"], "state_effects": ["read"]})), t.entity_id)
    ad = thaw(current(p).data)["compiled"]["adaptation"]
    assert ad["decisions"][0]["interfaces"] == ["IF-ADD", "IF-LIST"] and ad["base"]["version"] == current(p).version - 1


def test_a_second_submission_and_a_denied_redesign_answer_to_the_same_design():
    p = world()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    good = adder([p.c[1]], state_effects=["one"])
    commit(p, only(p, good), t.entity_id)
    with pytest.raises(ValidationError, match="IF-REPORT is neither"):                                # the first one widens nothing
        commit(p, only(p, good, report([p.c[2]], op="GET /totals")), t.entity_id)
    with pytest.raises(ValidationError, match="change IF-ADD"):                                       # nor may it go back
        commit(p, only(p, adder([p.c[1]])), t.entity_id)
    end_design_tasks(p)
    p.cp.design_stage.step(p.prj)
    dig = DS.design_record_digest(current(p).data)
    a = next(a for a in p.listing("approval") if a.state == "REQUESTED" and dig in (a.data["binds"].get("artifact_digests") or ()))
    p.approvals.deny(a.entity_id, IF.REVIEWER)
    p.cp.design_stage.step(p.prj)
    rework = next(x for x in p.tasks("DESIGN") if any(r["type"] == "REVIEW_DENIED" for r in x.data.get("reason") or ()))
    with pytest.raises(ValidationError, match="IF-REPORT is neither"):
        commit(p, only(p, good, report([p.c[2]], op="GET /totals")), rework.entity_id)
    commit(p, only(p, adder([p.c[1]], state_effects=["better"])), rework.entity_id)


# ------------------------------------------------------------------------------------------------ C10.13 Alg. 2: compatibility
def required(crit, *fields, **sem):
    i = report(crit, **sem)
    i["signature"]["parameters"] = {"type": "object", "properties": {f: {"type": "string"} for f in ("a", "b")}, "required": list(fields)}
    return i


def with_report(policy=None):
    """The report takes one required field; its contract is in force but nothing is built or integrated yet."""
    p = project()
    p.sem = {"breaking_change_policy": policy} if policy else {}
    commit(p, only(p, page([p.c[0]]), adder([p.c[1]]), required([p.c[2]], "a", **p.sem)))
    end_design_tasks(p)
    review_design(p)
    assert p07(p) == []
    end_planning(p)
    gap(p, p.c[2])
    (t,) = gap_tasks(p)
    return p, t.entity_id


def test_a_breaking_change_needs_a_new_version_and_its_review_before_anything_is_planned():
    p, t = with_report()
    b = build(p, p.c[2], "SUCCEEDED")
    with pytest.raises(ValidationError, match="breaking change to IF-REPORT without a new"):
        commit(p, only(p, required([p.c[2]], "a", "b")), t)
    assert states(p, b) == ["SUCCEEDED"]
    rec = commit(p, only(p, required([p.c[2]], "a", "b", version="2.0")), t)
    assert states(p, b) == ["INVALIDATED"]
    with p.store.read() as u:
        v = ReadView(u)
        assert "IF-REPORT adapts IF-REPORT" in p.cp.design_compiler.review_pending(v, p.prj)
        assert "GRANTED REVIEW of exactly this version" in p.cp._design_first(v, p.prj, IF.build_item(p.c[2].split(".")[0]))[0]
    end_design_tasks(p)
    for _ in range(3):
        p.tick()
    assert {x.state for x in p.tasks("PLANNING")} <= {"SUCCEEDED", "PENDING", "BLOCKED"}                       # nobody plans on it yet
    review_design(p)
    with p.store.read() as u:
        assert p.cp.design_compiler.review_pending(ReadView(u), p.prj) is None
    p.tick()
    assert any(x.state == "LEASED" for x in p.tasks("PLANNING"))
    assert rec.data["compiled"]["pending_reviews"]


def test_a_forbidden_policy_refuses_the_change():
    p, t = with_report("FORBIDDEN")
    with pytest.raises(ValidationError, match="under policy FORBIDDEN"):
        commit(p, only(p, required([p.c[2]], "a", "b", version="2.0", **p.sem)), t)


def test_a_compatible_change_invalidates_its_builder_and_not_its_callers():
    p = world()
    add, pg = build(p, p.c[1], "SUCCEEDED"), build(p, p.c[0], "SUCCEEDED")
    gap(p, p.c[1])
    i = adder([p.c[1]])
    i["semantics"]["postconditions"] = [*i["semantics"]["postconditions"], "the amount is stored"]
    commit(p, only(p, i), gap_tasks(p)[0].entity_id)
    assert thaw(current(p).data)["compiled"]["pending_reviews"] == [] and states(p, add, pg) == ["INVALIDATED", "SUCCEEDED"]


def test_an_altered_design_in_force_lets_no_redesign_in():
    p = world()
    gap(p, p.c[1])
    (r,) = p.listing(f"record:{AD.IN_FORCE}")
    p.eng.put_record(AD.IN_FORCE, r.entity_id, {"id": r.data["id"], "version": 99, "digest": r.data["digest"]}, project_id=p.prj,
                     actor=AGENT, idempotency_key="x", expected_version=r.version)
    with pytest.raises(ValidationError, match="was not written by asmh-design-controller"):
        commit(p, only(p, adder([p.c[1]], state_effects=["x"])), gap_tasks(p)[0].entity_id)


# ------------------------------------------------------------------------------------------------ product defects
FAULT = ["FE_BE_MISMATCH:create_expense"]


def test_a_product_defect_names_the_operation_it_was_found_at_and_climbs_when_it_comes_back():
    p = world()
    s = service(p, {v: FAULT for v in (V1, V2, V3)})
    s.validate(TPV.Snap(V1), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    d = ProductDefects(p.cp, p.prj)
    d.step()
    t = redesign(p)[0]
    route = next(r for r in d.routes().values() if r["route"] == "ARCHITECTURE_REDESIGN")
    assert decision(t)["interfaces"] == ["IF-ADD"] and route["adaptation"]["round"] == 1
    d.step()
    assert len(redesign(p)) == 1
    with pytest.raises(ValidationError, match="change IF-ADD"):
        commit(p, only(p, report([p.c[2]], state_effects=["x"])), t.entity_id)
    commit(p, only(p, adder([p.c[1]], state_effects=["one"])), t.entity_id)
    end_design_tasks(p)
    d.step()
    s.validate(TPV.Snap(V2), "INCREMENT", TPV.REQV, environment=TPV.ENV)                            # a build from before the redesign
    d.step()
    assert len(redesign(p)) == 1
    build(p, p.c[1], "SUCCEEDED")
    s.validate(TPV.Snap(V3), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    d.step()
    t2 = next(x for x in redesign(p) if x.entity_id != t.entity_id)
    assert decision(t2)["interfaces"] == ["IF-PAGE"] and decision(t2)["targets"][0]["step"] == 1
    route = next(r for r in d.routes().values() if r["route"] == "ARCHITECTURE_REDESIGN")
    assert route["status"] == "REOPENED" and route["adaptation"]["round"] == 2
    # this one ends without a redesign: the owner is asked, once, and a grant gives another round on the same decision
    end_design_tasks(p)
    out = d.step()
    assert [x["action"] for x in out if x["action"] == "DEFECT_ESCALATED"] == ["DEFECT_ESCALATED"] and p.proj("project", p.prj).data["on_hold"]
    assert d.step() == [] and len(redesign(p)) == 2
    assert "decision it named is unchanged" in release(p, f"defect-route:{route['ticket']}")
    d.step()
    t3 = next(x for x in redesign(p) if x.entity_id not in (t.entity_id, t2.entity_id))
    assert decision(t3)["interfaces"] == ["IF-PAGE"]


def redesign(p):
    return [t for t in defect_tasks(p) if t.data["kind"] == "DESIGN"]


def test_a_defect_the_design_has_no_name_for_opens_the_whole_design():
    p = world()
    with p.store.read() as u:
        assert AD.localise(ReadView(u), p.prj, {"where": "dependencies", "steps": [{"op": "probe"}], "criteria": []}) == [{}]
        assert AD.localise(ReadView(u), p.prj, {"where": None, "steps": [], "criteria": [p.c[2]]}) == [{"criterion": p.c[2]}]
        assert AD.localise(ReadView(u), p.prj, {"where": "restart", "steps": [{"op": "page", "page": "GET /report"}]}) == [
            {"interface": "IF-REPORT"}]


def test_a_defect_found_in_verification_returns_the_project_to_its_design_stage():
    """K2 P09: a DESIGN task may not run in VERIFICATION."""
    p = world()
    move(p, "VERIFICATION")
    s = service(p, {V1: FAULT})
    s.validate(TPV.Snap(V1), RC, TPV.REQV, environment=TPV.ENV)
    ProductDefects(p.cp, p.prj).step()
    (t,) = redesign(p)
    assert p.state("project", p.prj) == "DESIGN" and t.data["created_by_transition"] == "P09"
    assert decision(t)["interfaces"] == ["IF-ADD"]
    old = build(p, p.c[1], "SUCCEEDED")
    commit(p, only(p, adder([p.c[1]], state_effects=["one"])), t.entity_id)
    assert states(p, old) == ["SUCCEEDED"]                                                            # not in force before P07
    end_design_tasks(p)
    review_design(p)
    assert p07(p) == [] and states(p, old) == ["INVALIDATED"]


def test_a_design_gap_found_in_verification_returns_the_project_to_its_design_stage():
    """K2 P09's guard: an unimplementable interface, or a gap trace validation routed to the DESIGN role (CR-0066)."""
    p = world()
    move(p, "VERIFICATION")
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    assert decision(t)["interfaces"] == ["IF-ADD"] and p.state("project", p.prj) == "DESIGN" and t.data["created_by_transition"] == "P09"
    end_design_tasks(p)
    move(p, "VERIFICATION")                                                                          # the same gap states nothing twice
    rid = next(r["id"] for r in t.data["reason"])
    assert "already opened" in refused(p, rid)
    q = world()
    move(q, "VERIFICATION")
    with q.store.read() as u:
        ad = AD.feedback(ReadView(u), q.prj, [{"criterion": q.c[1], "step": 9}])
    assert ad["decisions"][0]["root"]
    q.eng.put_record("test_marker", new_id("art"), {}, project_id=q.prj, actor=IF.SVC, idempotency_key="open",
                     then=lambda ctx: AD.open_design(q.prj, [{"type": "TRACE_GAP", "id": "x", "adaptation": ad}], ctx))
    assert q.state("project", q.prj) == "DESIGN"


def refused(p, rid, actor=IF.SVC):
    from asmh.core.api import AsmhError
    with pytest.raises(AsmhError) as e:
        p.eng.put_record("test_marker", new_id("art"), {}, project_id=p.prj, actor=actor, idempotency_key=new_id("evt"),
                         then=lambda ctx: ctx.transition("project", p.prj, "P09", guard_inputs={"design_gap": rid, "failure_class": "ARCHITECTURAL_LIMIT"}))
    assert p.state("project", p.prj) == "VERIFICATION"
    return str(e.value) + str(getattr(e.value, "extensions", ""))


@pytest.mark.parametrize("wrong", ["absent", "role", "writer", "design", "older", "validated"])
def test_only_the_controllers_own_current_design_gap_takes_the_project_back(wrong):
    """The stated fact is only a name: the guard reads the record (and no second fact beside it helps)."""
    from asmh.arch.api import current_design_record, design_record_digest
    from asmh.sched.phase2_constraints import VERIFIER
    p = world()
    move(p, "VERIFICATION")
    with p.store.read() as u:
        now = design_record_digest(current_design_record(ReadView(u), p.prj).data)
    put = lambda rid, n, **kw: p.eng.put_record("trace_gap", rid, {"project_id": p.prj, "role": "DESIGN", "attempt": n, "design": now, "criteria": [p.c[1]],  # noqa: E731
                                                "generation": 0, **{k: v for k, v in kw.items() if k != "actor"}}, project_id=p.prj,
                                                actor=kw.get("actor", VERIFIER), idempotency_key=rid, expected_version=0)
    rid = new_id("art")
    if wrong != "absent":
        put(rid, 1, **{"role": {"role": "QA"}, "writer": {"actor": {"id": "planner-1", "kind": "agent_role"}},
                       "design": {"design": "sha256:" + "0" * 64}, "older": {}, "validated": {}}[wrong])
    if wrong == "validated":
        p.eng.put_record("trace_validation_report", new_id("art"), {}, project_id=p.prj, actor=VERIFIER, idempotency_key="later")
    if wrong == "older":
        put(new_id("art"), 2)
    assert {"absent": "no recorded", "role": "no recorded", "writer": "written", "design": "older design", "older": "later one", "validated": "later trace validation"}[wrong] in refused(p, rid)


def move(p, state):
    prj = p.proj("project", p.prj)
    p.eng.put_record("test_marker", new_id("art"), {"s": state}, project_id=p.prj, actor=IF.SVC, idempotency_key=new_id("evt"),
                     then=lambda ctx: ctx.put_entity("project", p.prj, state, thaw(prj.data), prj.version))


# ------------------------------------------------------------------------------------------------ SR-25
def test_a_selected_architecture_is_opened_only_by_the_owner_and_not_brought_back_by_a_comparison():
    p = world(risk="MEDIUM")
    first = only(p, page([p.c[0]]), adder([p.c[1]]), report([p.c[2]]))
    second = only(p, api("IF-ALL", "POST /all", p.c), api("IF-LOG", "GET /log", [p.c[0]]), api("IF-SUM", "GET /sum", [p.c[1]]),
                  api("IF-OUT", "GET /out", [p.c[2]]))
    both(p, first, second)
    for _ in range(3):
        review_design(p)
    assert p07(p) == []
    end_planning(p)
    chosen = current(p)
    ids = {i["id"] for i in thaw(chosen.data)["content"]["interfaces"]}
    with p.store.read() as u:
        assert AD.selection_in_force(ReadView(u), p.prj)
    lone = "IF-OUT" if "IF-OUT" in ids else "IF-REPORT"
    p.eng.put_record("trace_gap", new_id("art"), {"criteria": [p.c[2]], "role": "DESIGN", "attempt": 1, "generation": 0, "gaps": {},
                     "running": [x.entity_id for x in p.listing("task")], "design": "x", "tree": "t0", "adaptation": {**ref(chosen), "decisions": [
                         {"root": True, "interfaces": [], "open": [], "dependants": [], "criteria": [p.c[2]],
                          "targets": [{"criterion": p.c[2], "step": 9, "interfaces": [], "open": []}]}]}},
                     project_id=p.prj, actor=VERIFIER, idempotency_key="prior")
    assert gap(p, p.c[2]) == [] and not gap_tasks(p) and p.proj("project", p.prj).data["on_hold"]
    assert gap(p, p.c[2]) == []                                                                       # held: asked once
    assert "architecture that was selected" in release(p, AD.ROOT_KEY)
    assert [x["action"] for x in gap(p, p.c[2])] == ["TRACE_GAP"]
    (t,) = gap_tasks(p)
    assert decision(t)["root"] and p.state("project", p.prj) == "DESIGN"                              # P07 judges the new architecture
    comp = copy.deepcopy(second if lone == "IF-OUT" else first)
    next(i for i in comp["interfaces"] if i["id"] == lone)["semantics"]["state_effects"] = ["x"]
    commit(p, comp, t.entity_id)
    end_design_tasks(p)
    for _ in range(3):
        p.cp.design_stage.step(p.prj)
    with p.store.read() as u:
        v = ReadView(u)
        away = AD.adapted_away(v, current(p))
        assert away == {AD.content_key(chosen.data)}
        kept = [AD.content_key(x.data) for x in p.cp.design_compiler.architecture.designs(v, p.prj)]
        assert not set(kept) & away and len(kept) == 2
    assert any("comparison" in f or "SR-25" in f for f in p07(p))                                    # not left before it is selected again


def ref(rec):
    return {"design": {"id": rec.entity_id, "version": rec.version, "digest": DS.design_record_digest(rec.data)}}


# ------------------------------------------------------------------------------------------------ phase 1
def test_phase_1_has_none_of_it():
    p = IF.Platform(InMemoryStateStore(), deployed_phase=1)
    assert p.cp.design_compiler is None and p.cp.lifecycle.left_design is None
    IF.to_implementation(p)
    assert not p.listing(f"record:{AD.IN_FORCE}")


@pytest.mark.parametrize("sent", ["left out", "again without its effect", "again with its effect", "again with an empty list"])
def test_an_effect_that_a_redesign_keeps_is_not_listed_as_withdrawn(sent):
    """V-ZBE-01 (FR-AC-08): the criterion is outside the change, so the compiled design keeps its effect whatever was sent of it. BEFORE: the
    reviewer was shown the effect in the design and, beside it, that it was withdrawn."""
    said = "creates report.log in the working directory"

    def saying(comp, *effects):
        comp = copy.deepcopy(comp)
        for o in comp["test_obligations"]:
            if p.c[2] in o["criteria"]:
                o["contract"].setdefault("expected", {})["side_effects"] = list(effects)
        return comp
    p = project()
    commit(p, saying(only(p, page([p.c[0]]), adder([p.c[1]]), report([p.c[2]])), said))
    end_design_tasks(p)
    move(p, "IMPLEMENTATION")
    gap(p, p.c[1])
    (task,) = gap_tasks(p)
    changed = adder([p.c[1]], state_effects=["expense stored"])
    comp = only(p, changed) if sent == "left out" else only(p, page([p.c[0]]), changed, report([p.c[2]]))
    commit(p, saying(comp, said) if "with its" in sent else saying(comp) if "empty" in sent else comp, task.entity_id)
    data = thaw(current(p).data)
    assert [said] in [(o["contract"].get("expected") or {}).get("side_effects") for o in data["content"]["test_obligations"] if p.c[2] in o["criteria"]]
    assert "said_then_withdrawn" not in data
