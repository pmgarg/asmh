"""FR-AC-08, SR-25, SR-27, C10.2 on the composed phase 2 plane (review 4, FD1): a design made after the design stage was left waits for
what P07 would wait for, and whatever it waits for has somebody who can end it.

Every wait a stored design can have (an open extraction, a verifier capability gap, an architecture that is not selected, an adapted
interface without its review) is brought about by a redesign and looked at in every state past DESIGN. TRUST: record:design_in_force as
the design controller's last committed write. Probed: nobody answers, everybody grants, a refused and a lapsed answer, an acceptance
another identity wrote, and an alternative design that must replace nothing before it is selected."""
from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, ValidationError, new_id, thaw
from asmh.sched import design_stage as DS
from asmh.sched import phase2_adaptation as AD
from asmh.sched.phase2_product import ProductDefects
from asmh.sched.phase2_repo import _stable
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.phase2_trial import api, iface
from tests.dev.test_p2_ancestor_adaptation import (FAULT, PAYLOAD, adder, build, commit, decision, end_planning, gap, gap_tasks, move, only, page, redesign, release,
                                                   report, states, world)
from tests.dev.test_p2_product_defects import RC, service
from tests.dev.test_planner_admission import World
from tests.dev.test_phase2_architecture import alternative_task, both, comparisons, end_design_tasks
from tests.dev.test_phase2_design import current, p07, review_design

V1 = "1" * 40  # the builds: a session names a full source commit

BOUND = {"binding": {"language": "OTHER", "encoding": "JSON"}}                        # with a wire format compatibility can be proven


def waits(p):
    with p.store.read() as u:
        return p.cp.design_compiler.review_pending(ReadView(u), p.prj)


def accepted(p):
    f = p.proj(f"record:{AD.IN_FORCE}", _stable(AD.IN_FORCE, p.prj))
    return f.data["accepted"] and (f.data["id"], f.data["version"]) == (current(p).entity_id, current(p).version)


def refused(p, crit):
    with p.store.read() as u:
        return p.cp._design_first(ReadView(u), p.prj, {**IF.build_item(crit.split(".")[0]), "acceptance_criteria_refs": [crit]})


def asked(p, state="REQUESTED"):
    return [a for a in p.listing("approval") if a.state == state]


def actors(p):
    """Who can end a wait now: an open question to a person, or a task of the design or requirements agent that may run."""
    runs = p.state("project", p.prj) in ("DESIGN", "IMPLEMENTATION")
    return [a.data["kind"] for a in asked(p)] + [t.entity_id for k in ("DESIGN", "ELICITATION") for t in p.tasks(k)
                                                 if runs and t.state in ("PENDING", "READY", "LEASED", "RUNNING")]


def redone(p, *ifaces, crit=None, change=None):
    """A trace gap at a nearer decision and the redesign that answers it."""
    gap(p, crit or p.c[1])
    (t,) = gap_tasks(p)
    comp = only(p, *ifaces) if ifaces else change(decision(t))
    commit(p, comp, t.entity_id)
    end_design_tasks(p)


def medium(bound=False):
    """In IMPLEMENTATION with a selected architecture. Returns (project, the selected submission)."""
    p, more = world(risk="MEDIUM"), BOUND if bound else {}
    first = only(p, page([p.c[0]]), adder([p.c[1]]), report([p.c[2]]))
    second = only(p, *(dict(api(i, op, c), **more) for i, op, c in (("IF-ALL", "POST /all", p.c), ("IF-LOG", "GET /log", [p.c[0]]), (
        "IF-SUM", "GET /sum", [p.c[1]]), ("IF-OUT", "GET /out", [p.c[2]]))))
    both(p, first, second)
    for _ in range(3):
        review_design(p)
    assert p07(p) == [] and accepted(p)
    end_planning(p)
    return p, second if any(i["id"] == "IF-OUT" for i in current(p).data["content"]["interfaces"]) else first


def changed(src, d, **sem):
    comp = copy.deepcopy(src)
    for i in comp["interfaces"]:
        if i["id"] in d["interfaces"]:
            i["semantics"].update({k: [*i["semantics"].get(k, ()), v] for k, v in sem.items()})
    return comp


def unselected():
    p, src = medium()
    redone(p, crit=p.c[2], change=lambda d: changed(src, d, state_effects="x"))
    return p


def compatible():
    p, src = medium(bound=True)
    redone(p, crit=p.c[2], change=lambda d: changed(src, d, postconditions="the total is stored"))
    assert not current(p).data["compiled"]["pending_reviews"]
    return p


def alternative():
    p = world()
    comp = only(p, adder([p.c[1]], state_effects=["s"]), dict(api("IF-ALT", "GET /alt", [p.c[1]]), **BOUND))
    comp["realisation_modes"] = [{"criterion": p.c[1], "mode": "ALTERNATIVE", "selected": ["IF-ADD"]}]
    redone(p, change=lambda _d: comp)
    return p


def picture():
    p = world()
    comp = only(p, adder([p.c[1]], state_effects=["s"]))
    rid = p.c[1].split(".")[0]
    node = copy.deepcopy(comp["nodes"][0])
    node.update(id="RN-9", requirement={"id": rid, "version": p.proj("requirement", rid).data["version"]}, sources=[
        {"source_id": "sketch.png", "modality": "IMAGE", "extraction": "the limit is 500 EUR", "confidence": 1.0}])
    comp["nodes"] = [n for n in comp["nodes"] if n["requirement"]["id"] != rid] + [node]
    redone(p, change=lambda _d: comp)
    return p


def unroutable():
    """The redesign answers by a protocol message without a transport any verifier speaks."""
    p = world()
    sig = {"message": "Add", "fields": ["amount"], "encoding": "ASN1", "event_schemas": {"added": PAYLOAD}}
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    comp = only(p, dict(iface("IF-ADD", "PROTOCOL_MESSAGE", sig, [p.c[1]]), produces=["added"]))
    with pytest.raises(ValidationError, match="Try once"):                    # CR-0090: the author gets one attempt first
        commit(p, comp, t.entity_id)
    commit(p, comp, t.entity_id)
    end_design_tasks(p)
    return p


def breaking():
    p = world()
    redone(p, adder([p.c[1]], state_effects=["s"]))
    return p


def proven():
    """A change of a nearer decision whose compatibility is proven: nothing is undecided, and the reviewer still judges it (FD2)."""
    p = world()
    comp = only(p, adder([p.c[1]]))
    add = next(i for i in comp["interfaces"] if i["id"] == "IF-ADD")
    add["semantics"]["postconditions"] = [*add["semantics"]["postconditions"], "the amount is stored"]
    redone(p, change=lambda _d: comp)
    assert not current(p).data["compiled"]["pending_reviews"]
    return p


CASES = {"selection": (unselected, "SR-25"), "selection of a compatible change": (compatible, "SR-25"), "alternative": (alternative, "SR-25"),
         "extraction": (picture, "owner's answer about sketch.png"), "review": (breaking, "SR-27"),
         "review of a compatible change": (proven, "GRANTED REVIEW"),
         "capability gap": (unroutable, "capability gap")}
SELECTED = {"selection", "selection of a compatible change"}                            # CR-0066: these return to DESIGN at once
REACHABLE = ("IMPLEMENTATION", "VERIFICATION")                                         # of AD.SETTLED in phase 2; R31 keeps the others closed


@pytest.mark.parametrize("case", sorted(set(CASES) - SELECTED - {"capability gap"}))                 # that one ends with a changed requirement
def test_a_redesign_is_planned_only_after_what_p07_would_wait_for(case):                                  # AT-FR-AC-08
    make, why = CASES[case]
    p = make()
    assert why in waits(p) and why in refused(p, p.c[1])[0] and not accepted(p)
    for _ in range(4):
        p.tick()                                                                         # planning stays closed, and P10 does too
    assert {t.state for t in p.tasks("PLANNING")} <= {"PENDING", "BLOCKED", "SUCCEEDED", "CANCELLED", "INVALIDATED"}
    assert p.state("project", p.prj) == "IMPLEMENTATION"
    for _ in range(12):                                                                  # every person says yes, no agent does anything
        if waits(p) is None:
            break
        p.cp.design_stage.step(p.prj)
        assert waits(p) is None or actors(p), waits(p)
        if case == "alternative" and alternative_task(p) and not comparisons(p):
            (t,) = alternative_task(p)
            old = thaw(p.proj(f"record:{AD.IN_FORCE}", _stable(AD.IN_FORCE, p.prj)).data)
            done = build(p, p.c[2], "SUCCEEDED")
            commit(p, only(p, api("IF-ONE", "POST /one", p.c[:2]), api("IF-TWO", "GET /two", p.c[2:])), t.entity_id)
            assert states(p, done) == ["SUCCEEDED"]                                      # a design to compare replaces nothing yet
            assert thaw(p.proj(f"record:{AD.IN_FORCE}", _stable(AD.IN_FORCE, p.prj)).data) == old
            end_design_tasks(p)
        for a in asked(p):
            p.grant(a.entity_id, IF.OWNER if a.data.get("required_role") == "owner" else IF.REVIEWER)
    assert waits(p) is None
    p.cp.design_stage.step(p.prj)
    assert accepted(p) and not [r for r in refused(p, p.c[1]) if "SR-2" in r or "INCOMPLETE" in r]


@pytest.mark.parametrize("case", sorted(SELECTED))
def test_a_gap_under_a_selected_architecture_returns_to_design_and_is_selected_again(case):               # AT-FR-AC-08, CR-0066
    p = CASES[case][0]()
    for n in range(4):                                                                   # nobody answers: closed, and somebody is asked
        p.cp.design_stage.step(p.prj)
        assert p.state("project", p.prj) == "DESIGN" and "P09" in waits(p) and refused(p, p.c[1]) and not accepted(p) and actors(p), n
        assert p07(p) != []
        p.clock.advance(hours=30)
        p.approvals.expire_due()
    p = CASES[case][0]()
    for _ in range(12):                                                                  # every person says yes
        p.cp.design_stage.step(p.prj)
        for a in asked(p):
            p.grant(a.entity_id, IF.OWNER if a.data.get("required_role") == "owner" else IF.REVIEWER)
        if p07(p) == []:
            break
    assert p.state("project", p.prj) == "IMPLEMENTATION" and accepted(p) and waits(p) is None
    with p.store.read() as u:
        v, rec = ReadView(u), current(p)
        assert DS.DesignStagePredicates(clock=p.cp.clock.dt, phase=2, compiler=p.cp.design_compiler).alternatives_approved(
            v, p.prj, rec, thaw(rec.data)["content"], DS.approved_criteria(v, p.prj))


@pytest.mark.parametrize("state", REACHABLE)
@pytest.mark.parametrize("case", sorted(set(CASES) - SELECTED))
def test_nobody_answers_and_still_somebody_is_asked_in_every_state(case, state):
    """The class of the finding: after every step, a design that waits has an open question or a task that may run."""
    make, why = CASES[case]
    p = make()
    assert why in waits(p)
    if state != "IMPLEMENTATION":
        move(p, state)
    for n in range(8):
        p.cp.design_stage.step(p.prj)
        assert waits(p) is not None and actors(p), (n, waits(p))
        p.clock.advance(hours=30)                                                       # longer than a question stays open
        p.approvals.expire_due()


def test_no_other_state_past_design_can_be_reached():
    p = world()
    for state in set(AD.SETTLED) - set(REACHABLE):
        with pytest.raises(PolicyDenied, match="is disabled until phase"):
            move(p, state)


def test_a_capability_gap_of_a_redesign_is_the_owners_question():
    p = unroutable()
    assert "CR-0022" in waits(p)
    p.cp.design_stage.step(p.prj)
    (g,) = p.listing("record:verifier_capability_gap")
    p.approvals.deny(g.data["approval"], IF.OWNER)
    for t in p.tasks("ELICITATION"):                                    # the first requirements task has ended by now: an author at work goes first (V-WAC-02)
        World.set(SimpleNamespace(proj=p.proj, store=p.store, eng=p.cp.engine, prj=p.prj), "task", t.entity_id, "SUCCEEDED")
    p.cp.design_stage.step(p.prj)
    assert [t for t in p.tasks("ELICITATION") if any(r["type"] == "VERIFIER_CAPABILITY_GAP_DENIED" for r in t.data.get("reason") or ())]
    assert "CR-0022" in waits(p)


def test_a_reading_the_owner_refuses_goes_back_to_its_author():
    p = picture()
    p.cp.design_stage.step(p.prj)
    (q,) = [a for a in asked(p) if a.data["required_role"] == "owner"]
    p.approvals.deny(q.entity_id, IF.OWNER)
    p.cp.design_stage.step(p.prj)
    (t,) = [t for t in p.tasks("DESIGN") if any(r["type"] == "REVIEW_DENIED" for r in t.data.get("reason") or ())]
    assert "500 EUR" in str(t.data["reason"][0]["findings"]["unresolved_low_confidence"]) and waits(p) is not None
    commit(p, only(p, adder([p.c[1]], state_effects=["s"])), t.entity_id)                # the same decision, without the reading
    assert "SR-27" in waits(p)                                                            # judged against the design P07 accepted, not against the refused one


@pytest.mark.parametrize("make", (proven, breaking, compatible))
def test_a_design_the_reviewer_denied_is_reworked_and_never_planned(make):
    """FD2. A denial, a denial after the rework, a rework that is spent: nothing is planned on it and somebody can always act."""
    p = make()
    for n in range(3):
        for _ in range(3):
            p.cp.design_stage.step(p.prj)
            for a in asked(p):
                if DS.design_record_digest(current(p).data) in (a.data["binds"].get("artifact_digests") or ()):
                    p.approvals.deny(a.entity_id, IF.REVIEWER)                            # a comparison is granted, the design is not
                elif a.data["kind"] == "REVIEW":
                    p.grant(a.entity_id, IF.REVIEWER)
        dig = DS.design_record_digest(current(p).data)
        assert [a for a in asked(p, "DENIED") if dig in (a.data["binds"].get("artifact_digests") or ())]
        assert waits(p) and refused(p, p.c[1]) and not accepted(p) and actors(p), n
        end_design_tasks(p)                                                              # a tick, and the author changes nothing
        assert not [t for t in p.tasks("PLANNING") if t.state in ("READY", "LEASED", "RUNNING")]


def test_a_grant_of_another_version_does_not_count():
    p = proven()
    p.cp.design_stage.step(p.prj)
    (a,) = [a for a in asked(p) if a.data["kind"] == "REVIEW"]
    comp = only(p, adder([p.c[1]], state_effects=["s"]))
    commit(p, comp, gap_tasks(p)[0].entity_id)
    assert p.state("approval", a.entity_id) == "STALE"                                    # nobody can grant the version before now
    p.cp.design_stage.step(p.prj)
    assert waits(p) and not accepted(p)


def test_the_same_change_sent_again_still_needs_its_review():
    p = breaking()
    was = current(p).data["compiled"]["pending_reviews"]
    commit(p, only(p, adder([p.c[1]], state_effects=["s"])), gap_tasks(p)[0].entity_id)
    assert was and current(p).data["compiled"]["pending_reviews"] == was and "SR-27" in waits(p)


def test_a_product_defect_under_a_selected_architecture_returns_to_the_design_stage():
    """K2 P09's guard names this fact: an ARCHITECTURE_REDESIGN route is an architectural limit."""
    p, _src = medium()
    s = service(p, {V1: FAULT})
    s.validate(TPV.Snap(V1), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    d = ProductDefects(p.cp, p.prj)
    d.step()
    if not redesign(p):                                                                  # no nearer decision is named: the owner opens the root
        release(p, AD.ROOT_KEY)
        d.step()
    assert redesign(p) and p.state("project", p.prj) == "DESIGN"
    assert [t for t in p.tasks("PLANNING") if t.state == "PENDING"]                       # the repair of the other defect
    for _ in range(3):
        p.tick()
    assert "P09" in waits(p) and not [t for t in p.tasks("PLANNING") if t.state in ("READY", "LEASED")]


def test_an_acceptance_another_identity_wrote_accepts_nothing():
    p = breaking()
    rid = _stable(AD.IN_FORCE, p.prj)
    f = p.proj(f"record:{AD.IN_FORCE}", rid)
    p.eng.put_record(AD.IN_FORCE, rid, {**{k: v for k, v in thaw(f.data).items() if k != "project_id"}, "accepted": True}, project_id=p.prj,
                     actor={"id": "planner-1", "kind": "agent_role"}, idempotency_key=new_id("evt"), expected_version=f.version)
    assert "SR-27" in waits(p)


def test_the_design_p07_let_pass_does_not_wait_again_when_its_approvals_lapse():
    p, _src = medium()
    p.clock.advance(days=400)
    assert waits(p) is None and accepted(p)


def test_the_increment_does_not_end_while_its_design_is_open():
    """K2 P10: in VERIFICATION no DESIGN task may run, so a design that still changes keeps the project in IMPLEMENTATION."""
    from asmh.core.api import PreconditionFailed
    from asmh.sched.project import fire_project
    p = world()

    def p10():
        with pytest.raises(PreconditionFailed) as e:
            fire_project(p.eng, p.prj, "P10", actor=IF.SVC, key=new_id("evt"))
        return str(e.value.extensions["failed"])
    assert "design" not in p10()
    gap(p, p.c[1])
    (t,) = gap_tasks(p)
    assert "design tasks still open" in p10()
    commit(p, only(p, adder([p.c[1]], state_effects=["s"])), t.entity_id)
    end_design_tasks(p)
    assert "SR-27" in p10()


def test_every_wait_of_a_stored_design_is_covered_here():
    """`review_pending` names each wait once; a new one needs its case above."""
    import inspect
    src = inspect.getsource(type(world().cp.design_compiler).review_pending)
    assert src.count("return f\"") + src.count("return \"") + src.count("return (\"") == 5                # P09, extraction, capability gap, selection, review
