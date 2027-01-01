"""Run 41 (49893759862) / CR-0021 condition 8, A's side: nine drafts covered the request, the evaluation operator
approved two, and the project left ELICITATION (P03/P04 fired on ONE approved requirement), so DESIGN, PLANNING and the
build ran on a specification that dropped HTTP 400, /health, $PORT and build.sh. The project gate, P07 and the design
committer now read C's approved-set request coverage (asmh.req.api.approved_request_coverage_findings): nothing
leaves ELICITATION, closes DESIGN or accepts a compilation while the APPROVED set alone does not cover the request."""
from types import SimpleNamespace


from asmh.sched.project import ProjectLifecycle
from tests.dev.test_integration_flow import store  # noqa: F401 (fixture)
from tests.dev.test_request_coverage import _spec_world, reqs


def _ctx(view, pid):
    return SimpleNamespace(view=view, entity=SimpleNamespace(entity_id=pid, data={}))


def _approved(states):
    view, pid = _spec_world(states)
    for r in view.by_type["requirement"]:                # approved_requirement_refs needs an integer version
        r.data = {**r.data, "version": 1}
    return view, pid


def test_p03_p04_refuse_a_subset_of_the_request_although_one_requirement_is_approved():
    view, pid = _approved({"req_A": "APPROVED", "req_D": "APPROVED", "req_B": "DRAFT", "req_C": "PROPOSED"})
    ok, why = ProjectLifecycle.requirement_approved(_ctx(view, pid))
    assert not ok and "request coverage of the APPROVED specification is incomplete (CR-0021)" in why
    assert "req_B" in why and "req_C" in why                  # the finding names the drafts that still carry parts


def test_p03_p04_fire_once_the_approved_set_covers_the_request():
    view, pid = _approved({r["id"]: "APPROVED" for r in reqs()})
    assert ProjectLifecycle.requirement_approved(_ctx(view, pid))[0]


def test_p03_p04_still_need_an_approved_requirement():
    view, pid = _approved({})
    ok, why = ProjectLifecycle.requirement_approved(_ctx(view, pid))
    assert not ok and why == "no APPROVED requirement"


def test_without_an_accepted_request_the_gate_fails_closed():
    from tests.dev.test_request_coverage import View, proj
    view = View(project=[proj("prj_X", "REQUIREMENTS", {"project_id": "prj_X"})],
                requirement=[proj("req_A", "APPROVED", {"project_id": "prj_X", "version": 1})])
    ok, why = ProjectLifecycle.requirement_approved(_ctx(view, "prj_X"))
    assert not ok and "UNRESOLVED" in why


def test_p07_and_the_design_committer_read_the_same_approved_set_check():
    """Structural: the guard and the committer call the approved-set check, so a design of a subset is refused in run
    and P07 never closes DESIGN on it (the scripted trial exercises both with coverage on)."""
    import inspect

    from asmh.sched import design_stage, proposals
    assert "approved_request_coverage_findings" in inspect.getsource(design_stage.DesignStagePredicates.design_coverage_complete)
    assert "approved_request_coverage_findings" in inspect.getsource(proposals)


class _Reviews:
    """C's requirements port whose attached review is the given one (the set review re-attached to an unchanged draft)."""

    def __init__(self, real, review):
        self.real, self.review = real, review

    def attached_review(self, req_id):
        return None if self.real.attached_review(req_id) is None else self.review

    def __getattr__(self, name):
        return getattr(self.real, name)


def test_the_operator_decides_a_draft_again_when_its_attached_review_changes(store, monkeypatch):
    """Run 41, the second cause: the operator decided each draft once per content binding, so drafts left open on an
    early FAIL review (the set was still incomplete) were never decided again after the set review PASSed. The key is
    now content binding AND attached review: the same review is never decided twice, a new one always is."""
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import EvaluationOperator, RuleCheck
    from asmh.core.api import thaw
    from tests.dev.test_integration_flow import (OPERATOR_DIRECTORY, Platform, _eval_protocol, crit,
                                                 to_requirements)
    proto, review = _eval_protocol(None)
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    elic = to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    op = EvaluationOperator(store, rc, operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    monkeypatch.setattr(EvaluationOperator, "_whole_set", staticmethod(lambda *a: True))     # only the re-decision is under test: the task here never runs
    verdicts = iter([{"requirement_review_all_pass": "review not PASS: ['completeness']"}])
    real_checks = EvaluationOperator._spec_checks
    monkeypatch.setattr(EvaluationOperator, "_spec_checks",
                        staticmethod(lambda d: next(verdicts, None) or real_checks(d)))
    early = _Reviews(p.cp.requirements, {"completeness": "FAIL", "n": 1})
    assert op.submit_specs(p.prj, early) == [f"left {rid} for a human: ['requirement_review_all_pass']"]
    assert op.submit_specs(p.prj, early) == []                          # the same review: decided once
    assert p.state("requirement", rid) == "DRAFT"
    later = _Reviews(p.cp.requirements, {"completeness": "PASS", "n": 2})
    assert op.submit_specs(p.prj, later) == [f"submitted SPEC of {rid}"]   # a new review: decided again
    assert p.state("requirement", rid) == "PROPOSED"


def test_the_operator_never_decides_a_draft_on_a_state_older_than_its_attached_review(store, monkeypatch):
    """Checkpoint 20 (CP19-01 Pi drill): submitting one draft re-attaches the set review to the others, so a draft read
    at the start of a round can be stale by the time its turn comes. The operator once checked that stale copy (an old
    FAIL review) and logged LEFT_OPEN under the key of the NEW attached review, so the draft was never decided again
    and the trial stalled in ELICITATION. The draft is now re-read for its turn, and a draft that changes while its
    review is read is decided next round, on one state."""
    from asmh.core.api import thaw
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import EvaluationOperator, RuleCheck
    from tests.dev.test_integration_flow import (OPERATOR_DIRECTORY, Platform, _eval_protocol, crit,
                                                 to_requirements)
    proto, review = _eval_protocol(None)
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    elic = to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    op = EvaluationOperator(store, rc, operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    monkeypatch.setattr(EvaluationOperator, "_whole_set", staticmethod(lambda *a: True))     # only the re-decision is under test: the task here never runs

    def current():
        with store.read() as u:
            return thaw(u.projections.get("requirement", rid).data)
    real_checks = EvaluationOperator._spec_checks
    monkeypatch.setattr(EvaluationOperator, "_spec_checks", staticmethod(
        lambda d: {"requirement_review_all_pass": "stale copy"} if d != current() else real_checks(d)))

    class Reattaching(_Reviews):
        """The set review is re-attached to the draft while the operator reads it (another draft was submitted)."""
        calls = 0

        def attached_review(self, req_id):
            Reattaching.calls += 1
            if Reattaching.calls == 1:                          # a second draft joins: the set review changes
                p.req.draft(task, {"title": "Reject expense", "statement": "A manager can reject a pending expense.",
                                   "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                                   "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                                   "assumption_ids": []}, idempotency_key="d2")
                p.req.attach_review(p.prj)
            return self.real.attached_review(req_id)
    port = Reattaching(p.cp.requirements, None)
    stale = current()
    out = op.submit_specs(p.prj, port)
    assert current() != stale                                   # the draft changed while its review was read
    assert not [x for x in out if rid in x], out                # ... so it was not decided on either state
    assert p.state("requirement", rid) == "DRAFT"
    assert f"submitted SPEC of {rid}" in op.submit_specs(p.prj, port)   # next round: decided on the current state
    assert p.state("requirement", rid) == "PROPOSED"
