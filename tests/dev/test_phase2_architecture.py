"""S2.6.3, S2.7.9 (SR-25) and S2.7.8 (C10.17, C10.19) in the running design stage: the control plane starts, derives and
finishes the architecture comparison itself, and an ALTERNATIVE realisation counts only after its review.

Trusted: the event log (who wrote a record). Probed: absent, repeated, forged by an agent with matching content, stale
basis, expired and denied reviews, an infeasible design with the best score, a tie."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, new_id, thaw
from asmh.sched import design_stage as DS
from asmh.sched import phase2_architecture as PA
from asmh.sched import phase2_design as PD
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_trial import api, iface, submission
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_design import AGENT, current, designing, p07, problem

ZERO = {d: 0 for d in ("REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY",
                       "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY")}


def end_design_tasks(p):
    """The DESIGN runs are over (their tasks cancelled through the scheduler): the stage acts between runs."""
    for t in p.tasks("DESIGN"):
        if t.state not in ("SUCCEEDED", "CANCELLED", "INVALIDATED"):
            IF._request_cancel(p, t.entity_id)
    p.tick()
    assert all(t.state in ("SUCCEEDED", "CANCELLED", "INVALIDATED") for t in p.tasks("DESIGN"))


def commit(p, comp, task=None, key=None):
    return p.cp.design_compiler.commit(p.prj, comp, by=AGENT, task_id=task, idempotency_key=key or new_id("evt"))


def step(p):
    return p.cp.design_stage.step(p.prj)


def alternative_task(p):
    return [t for t in p.tasks("DESIGN") if any(r["type"] == PA.REASON for r in t.data.get("reason") or ())]


def asks(p, rid):
    return [a for a in p.listing("approval") if (a.data.get("subject") or {}).get("id") == rid]


def comparisons(p):
    return p.listing(f"record:{DS.COMPARISON}")


def one(c):
    return [api("IF-APPROVE", "POST /approve", [c])]


def two(c):
    return [api("IF-DECIDE", "POST /decide", [c]), api("IF-AUDIT", "GET /audit", [c])]


def both(p, first, second):
    """The first design, the alternative the control plane asked for, and the comparison the next step derives."""
    commit(p, first)
    end_design_tasks(p)
    step(p)
    (t,) = alternative_task(p)
    commit(p, second, t.entity_id)
    end_design_tasks(p)
    return step(p)


def test_the_control_plane_asks_for_an_alternative_and_derives_the_selection():            # AT-FR-AC-08, AT-FR-AC-13
    p, c = designing(risk="MEDIUM")
    a = submission(p, one(c))
    commit(p, a)
    step(p)
    assert not alternative_task(p) and not comparisons(p)                                  # the design run is still live
    end_design_tasks(p)
    done = step(p)
    assert "architecture basis frozen" in done and any("another architecture requested" in x for x in done), done
    (t,) = alternative_task(p)
    assert thaw(t.data["reason"])[0]["record"] == current(p).entity_id
    step(p)
    assert alternative_task(p) == [p.proj("task", t.entity_id)]                            # one task, not one per step
    assert not asks(p, current(p).entity_id)                                               # its REVIEW waits
    with pytest.raises(ValidationError, match="asks for ANOTHER architecture"):            # another name is no design
        commit(p, submission(p, [api("IF-OTHER", "POST /approve", [c], operation="other")
                                 | {"signature": one(c)[0]["signature"]}]), t.entity_id)
    commit(p, submission(p, two(c)), t.entity_id)
    end_design_tasks(p)
    assert any("no controller-derived architecture selection" in f for f in p07(p))
    done = step(p)
    assert any(x.startswith("architecture comparison SELECTED") for x in done), done
    (cmp1,) = comparisons(p)
    body = thaw(cmp1.data)["comparison"]
    assert body["outcome"] == "SELECTED" and len(body["alternatives"]) == 2
    assert {f["verdict"] for x in body["alternatives"] for f in x["feasibility"]} == {"PASS"}
    assert [i["id"] for i in thaw(current(p).data)["content"]["interfaces"]] == ["IF-APPROVE"]  # fewer parts score higher
    assert any("not REVIEWED by an architect" in f for f in p07(p))
    (ask,) = asks(p, cmp1.entity_id)
    assert ask.state == "REQUESTED" and ask.data["required_role"] == "reviewer"
    step(p)
    assert len(comparisons(p)) == 1 and len(asks(p, cmp1.entity_id)) == 1                  # idempotent
    p.grant(ask.entity_id, IF.REVIEWER)
    assert not any("architect" in f and "checks" not in f for f in p07(p)), p07(p)
    # a comparison an agent wrote with the same content is refused at P07 and answered by the controller's own
    data = {k: v for k, v in thaw(cmp1.data).items() if k != "project_id"}
    p.eng.put_record(DS.COMPARISON, new_id("art"), data, project_id=p.prj, actor=AGENT, idempotency_key="forged")
    assert any("REVIEWED" in f or "not written" in f for f in p07(p))
    step(p)
    assert len(comparisons(p)) == 3


def test_a_medium_risk_trial_reaches_a_merge_through_a_comparison_nobody_started(          # AT-FR-AC-08
        producer, verifier, base_registry, tmp_path):  # noqa: F811
    """The composed loop at MEDIUM risk with nothing but the planner's submissions and the reviewers' decisions: the
    control plane opens the second DESIGN task, compares, waits for the architect and goes on."""
    store, world = InMemoryStateStore(), []
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")

    def discovery(p, t):
        prj = p.proj("project", p.prj)
        p.eng.record_data("project", p.prj, {"risk_class": "MEDIUM"}, expected_version=prj.version, project_id=p.prj,
                          actor=IF.SVC, note="trial: a medium-risk project")
        return IF.TRIAL_SCRIPT["DISCOVERY"](p, t)

    def design(p, t):
        ((kind, target, body),) = IF.TRIAL_SCRIPT["DESIGN"](p, t)
        if any(r["type"] == PA.REASON for r in t.data.get("reason") or ()):
            ifs = body["compilation"]["interfaces"]
            add = next(i for i in ifs if i["id"] == "IF-ADD")
            body = {"compilation": submission(p, [*ifs, api("IF-PLUS", "GET /plus", add["realises"])])}
        return [(kind, target, body)]
    try:
        p, rec, _op, _agents = IF.trial(store, evidence=ev, rounds=80, work=tmp_path / "w", merges=True,
                                        policy_registry=base_registry, world=world,
                                        script={**IF.TRIAL_SCRIPT, "DISCOVERY": discovery, "DESIGN": design})
        assert not rec.errors, rec.errors
        (cmp1,) = comparisons(p)
        body = thaw(cmp1.data)["comparison"]
        assert body["outcome"] == "SELECTED" and [len(a["feasibility"]) for a in body["alternatives"]] == [2, 2]
        assert len(alternative_task(p)) == 1
        assert "IF-PLUS" not in {i["id"] for i in thaw(current(p).data)["content"]["interfaces"]}
        assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
    finally:
        ev.close()
        store.close()


def test_an_infeasible_top_scoring_alternative_is_never_selected():                        # AT-FR-AC-13 (FA-J02)
    p, c = designing(risk="MEDIUM")
    p.cp.set_architecture_basis(p.prj, weights={**ZERO, "COST": 1}, actor=IF.OWNER)
    job = submission(p, [iface("IF-NIGHTLY", "JOB", {"trigger": "0 2 * * *", "operation": "approve"}, [c])])
    with pytest.raises(ValidationError, match="no verifier route can observe it"):           # CR-0090: told once, then judged as it is
        commit(p, job)
    done = both(p, job, submission(p, two(c)))
    assert any("SELECTED" in x for x in done), done
    alts = {len(a["compilation"]["digest"]) and a["eligible"]: a for a in
            thaw(comparisons(p)[-1].data)["comparison"]["alternatives"]}
    cost = {e: next(d["value"] for d in a["dimensions"] if d["dimension"] == "COST") for e, a in alts.items()}
    assert cost[False] > cost[True]                                                        # the best score, not eligible
    assert any("VERIFIER-ROUTES is FAIL" in r for r in alts[False]["ineligible_reasons"])
    assert {i["id"] for i in thaw(current(p).data)["content"]["interfaces"]} == {"IF-DECIDE", "IF-AUDIT"}


def test_no_eligible_alternative_selects_nothing_and_asks_the_owner():                     # AT-FR-AC-13
    p, c = designing(risk="MEDIUM")
    # the owner's own constraint has no controller evidence: UNKNOWN is never PASS
    p.cp.set_architecture_basis(p.prj, constraints=[{"id": "C-LAT", "statement": "p95 below 200 ms", "target":
                                                     {"metric": "p95_ms", "op": "<", "value": 200}}], actor=IF.OWNER)
    done = both(p, submission(p, one(c)), submission(p, two(c)))
    assert any("NO_ELIGIBLE_ALTERNATIVE" in x for x in done) and "architecture selection escalated to the owner" in done
    assert any("no controller-derived architecture selection" in f or "selected" in f for f in p07(p))
    w = p.cp.waits.record(p.prj, PA.WAIT_KEY)
    assert w["status"] == "ESCALATED" and "C-LAT is UNKNOWN" in str(w)
    n = len(comparisons(p))
    assert not any("architecture" in x for x in step(p)) and len(comparisons(p)) == n
    # a check the controller records for each design decides it, on the same frozen basis
    for a in p.cp.design_compiler.alternatives(p.prj):
        p.cp.design_compiler.record_feasibility(p.prj, "C-LAT", a["id"], "PASS", "load test")
    assert any("comparison SELECTED" in x for x in step(p))


def test_a_tie_goes_to_the_owner_whose_grant_allows_one_more_alternative():
    p, c = designing(risk="HIGH")
    done = both(p, submission(p, one(c)), submission(p, [api("IF-OTHER", "PUT /other", [c])]))
    assert any("HUMAN_TIEBREAK" in x for x in done) and "architecture selection escalated to the owner" in done
    (e,) = [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]
    with pytest.raises(PolicyDenied):
        p.cp.set_architecture_basis(p.prj, weights=ZERO, actor=AGENT)
    p.grant(e.entity_id, IF.OWNER)
    p.cp.lifecycle.release_hold(p.prj, actor=IF.SVC, expected_version=p.proj("project", p.prj).version)
    step(p)
    assert len(alternative_task(p)) == 2                                                   # one more round, by the owner


def test_a_changed_basis_ends_the_selection_until_it_is_compared_again():                  # AT-FR-AC-13 (FA-J02-g, -h)
    """The weights come from the owner's basis alone; a reviewed selection made on an older basis opens nothing."""
    p, c = designing(risk="MEDIUM")
    both(p, submission(p, one(c)), submission(p, two(c)))
    (cmp1,) = comparisons(p)
    p.grant(asks(p, cmp1.entity_id)[0].entity_id, IF.REVIEWER)
    clean = p07(p)
    assert not any("architect" in f and "checks" not in f for f in clean), clean
    for who in (AGENT, IF.REVIEWER):
        with pytest.raises(PolicyDenied):
            p.cp.set_architecture_basis(p.prj, weights={**ZERO, "PERFORMANCE": 1}, actor=who)
    assert p07(p) == clean
    p.cp.set_architecture_basis(p.prj, weights={**ZERO, "COST": 1}, actor=IF.OWNER)
    assert any("basis" in f for f in p07(p)), p07(p)
    step(p)
    assert len(comparisons(p)) == 2 and any("not REVIEWED" in f for f in p07(p))           # compared again, and reviewed again


def test_an_alternative_task_without_another_design_is_the_owners():
    p, c = designing(risk="MEDIUM")
    commit(p, submission(p, one(c)))
    end_design_tasks(p)
    step(p)
    end_design_tasks(p)
    assert "architecture selection escalated to the owner" in step(p)
    assert not comparisons(p) and len(alternative_task(p)) == 1


def test_a_lapsed_architecture_review_is_asked_again_and_a_denied_one_escalates():
    p, c = designing(risk="MEDIUM")
    both(p, submission(p, one(c)), submission(p, two(c)))
    (cmp1,) = comparisons(p)
    p.clock.advance(days=30)
    assert any("not REVIEWED" in f for f in p07(p))
    step(p)
    live = [a for a in asks(p, cmp1.entity_id) if a.state == "REQUESTED" and DS._parse(a.data["expires_at"]) > p.clock.dt()]
    assert len(live) == 1
    p.approvals.deny(live[0].entity_id, IF.REVIEWER)
    assert "architecture selection escalated to the owner" in step(p)
    assert any("not REVIEWED" in f for f in p07(p))


# ------------------------------------------------------------------------------------------------ S2.7.8 (J06)
def alternative_design(p, c, selected, mode="ALTERNATIVE"):
    comp = submission(p, two(c))
    return dict(comp, realisation_modes=[{"criterion": c, "mode": mode, **({"selected": selected} if selected else {})}])


def obligations(p):
    return {tuple(sorted(o["interfaces"])) for o in thaw(current(p).data)["content"]["test_obligations"] if o["tier"] == 2}


def test_an_alternative_realisation_counts_only_after_its_architecture_review():           # AT-FR-AC-14 (FA-J06-b, p2)
    p, c = designing()                                                                     # LOW risk: still compared
    commit(p, alternative_design(p, c, ["IF-DECIDE"]))
    assert thaw(current(p).data)["content"]["realisation_modes"] == [
        {"criterion": c, "mode": "ALTERNATIVE", "selected": ["IF-DECIDE"]}]
    assert obligations(p) == {("IF-DECIDE",)}                                              # only the selected realiser
    end_design_tasks(p)
    step(p)
    assert problem(p) == "design coverage is INCOMPLETE" and any("coverage" in f for f in p07(p))
    (t,) = alternative_task(p)
    # the alternative needs three interfaces: the ALTERNATIVE design scores higher
    commit(p, submission(p, [api(f"IF-S{n}", f"POST /s{n}", [c]) for n in range(3)]), t.entity_id)
    end_design_tasks(p)
    assert any("SELECTED" in x for x in step(p))
    assert obligations(p) == {("IF-DECIDE",)} and problem(p) == "design coverage is INCOMPLETE"
    (ask,) = asks(p, comparisons(p)[-1].entity_id)
    p.grant(ask.entity_id, IF.REVIEWER)
    step(p)
    assert problem(p) is None
    p.clock.advance(days=30)                                                               # an expired grant is none
    step(p)
    assert problem(p) == "design coverage is INCOMPLETE"


def test_joint_is_the_default_and_the_fallback():                                          # FA-J06-a, p1, c; RV12-J06
    p, c = designing()
    commit(p, submission(p, two(c)))
    joint = {("IF-DECIDE",), ("IF-AUDIT",), ("IF-AUDIT", "IF-DECIDE")}
    assert obligations(p) == joint
    commit(p, alternative_design(p, c, None, "JOINT"))
    assert obligations(p) == joint
    for bad in ([], ["IF-DECIDE", "IF-GONE"]):                                             # no or a foreign selection
        commit(p, alternative_design(p, c, bad))
        assert obligations(p) == joint, bad
    comp = alternative_design(p, c, ["IF-DECIDE"])
    with pytest.raises(ValidationError, match="more than one realisation mode"):
        commit(p, dict(comp, realisation_modes=comp["realisation_modes"] * 2))
    with pytest.raises(ValidationError, match="which no interface realises"):
        commit(p, dict(comp, realisation_modes=[{"criterion": f"{c}9", "mode": "JOINT"}]))


# ------------------------------------------------------------------------------------------------ S2.7.8 (J01)
def obj(props, **kw):
    return {"type": "object", "properties": props, **kw}


J01 = {  # the audit's cases as (existing payload, new payload, existing returns, new returns, compatible)
    "a": (obj({}), obj({"x": {"type": "string"}}), None, None, False),
    "b": ({"type": "array"}, {"type": "array", "items": {"type": "integer"}}, None, None, False),
    "c": (None, None, {"type": "array", "items": {"type": "integer"}}, {"type": "array"}, False),
    "d": (obj({}, additionalProperties={"type": "number"}), obj({}, additionalProperties={"type": "integer"}), None, None,
          False),
    "e": (obj({"x": {"type": "string"}}, additionalProperties={"type": "integer"}),
          obj({}, additionalProperties={"type": "integer"}), None, None, False),
    "p1": (obj({"x": {"enum": ["a"]}}), obj({"x": {"enum": ["a", "b"]}}), None, None, True)}


@pytest.mark.parametrize("case", sorted(J01))
def test_an_interface_change_is_compatible_only_when_proven(case, monkeypatch):            # AT-FR-AC-12 (FA-J01)
    """The running compiler against an interface the project already has (the design controller's implementation
    record): a change it cannot prove COMPATIBLE is refused or waits for a REVIEW of exactly this design; never silent."""
    old_in, new_in, old_out, new_out, ok = J01[case]

    def op(payload, returns, version="1.0"):
        i = api("IF-APPROVE", "POST /approve", [c], version=version)
        sig = dict(i["signature"], **({"payload_schema": payload} if payload is not None else {}),
                   **({"returns": returns} if returns is not None else {}))
        return dict(i, signature=sig, binding={"language": "OTHER", "encoding": "JSON"})     # the built-in comparator
    p, c = designing()
    rid = PD._stable(PD.IMPLEMENTATION, p.prj)
    p.eng.put_record(PD.IMPLEMENTATION, rid, {"design": "", "design_digest": "", "interfaces": {}, "nodes": {},
                                              "definitions": {"IF-APPROVE": op(old_in, old_out)}},
                     project_id=p.prj, actor=PD.CONTROLLER, idempotency_key="impl")
    commit(p, submission(p, [op(old_in, old_out)]))                                        # control: no change
    assert not thaw(current(p).data)["compiled"]["pending_reviews"]
    held = ""
    try:
        commit(p, submission(p, [op(new_in, new_out)]))
        held = str(thaw(current(p).data)["compiled"]["pending_reviews"])
        refused = False
    except ValidationError as e:
        refused = True
        assert "SR-08" in str(e) or "breaking" in str(e), e
    if ok:
        assert not refused and held == "[]"
        return
    assert refused or held != "[]", "an unproven change was accepted without review"
    commit(p, submission(p, [op(new_in, new_out, "2.0")]))                                 # p2: a new version is allowed
    assert current(p) is not None
