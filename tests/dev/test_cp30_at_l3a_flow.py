"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-SM-05 and AT-FR-SM-06 on the COMPOSED control plane.

AT-FR-SM-05: "Cancel tests with a non-responsive adapter show authority revoked at the timeout, the task CANCELLED,
and dependants BLOCKED." AT-FR-SM-06: "Tests for each cause produce FAILED_TERMINAL, an escalation record and BLOCKED
dependants." (FR-SM-06: "only a recorded human decision may reopen it".)

Both run on the production ControlPlane (the integration Platform of tests/dev/test_integration_flow.py) with a real
build task of a real project and a dependant that waits on it; the older tests/dev/test_cancellation.py and
tests/dev/test_task_run_machines.py cases run on a bare engine (component)."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, PolicyDenied, PreconditionFailed, thaw
from asmh.core.interfaces import new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import Command
from tests.dev.k5_fixtures import k5_entity
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C1, OWNER, RUN_KEYS, RUNTIME, SVC, VERIFIER, FailureFacts, Platform,
                                             Sandboxes, _request_cancel, evidence, run_task,  # noqa: F401
                                             to_implementation, verify)


def _dependant(p, task_id):
    """A PENDING task of the project that depends on `task_id` (fixture write: creation events only)."""
    eng, tid = p.cp.engine, new_id("tsk")
    eng.create("task", tid, project_id=p.prj, actor=SVC, idempotency_key="seed",
               data=k5_entity("task", {"project_id": p.prj, "depends_on": [task_id]}))
    return tid


def _escalations(p, task_id, state=None):
    return [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
            and thaw(a.data.get("subject") or {}).get("id") == task_id and (state is None or a.state == state)]


# ------------------------------------------------------------------------------------------------ AT-FR-SM-05

def test_at_fr_sm_05_a_silent_adapter_is_cancelled_by_revocation_at_the_timeout_and_dependants_block():
    """The owner cancels a RUNNING build task whose adapter never confirms. Until the K1 cancel deadline the run is
    CANCELLING, the task is not CANCELLED and the run's authority (its K1 run token) still verifies; at the timeout
    the plane's cancellation controller revokes the lease (the token stops verifying and no new one can be issued),
    destroys the sandbox, then cancels (R11 cancel.timeout couples T19): the task CANCELLED and its dependant BLOCKED."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    p = Platform(InMemoryStateStore())
    _, impl = to_implementation(p)
    dep = _dependant(p, impl)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    sandboxes = Sandboxes()
    cc = p.cp.cancellation(p.prj, sandbox=sandboxes)
    _request_cancel(p, impl)
    assert cc.tick()["R09"] == [impl] and p.state("execution_run", run) == "CANCELLING"
    p.clock.advance(seconds=CANCEL_TIMEOUT_S - 1)
    assert cc.tick()["waiting"] == [impl]
    assert p.state("task", impl) == "RUNNING" and ids.verify(bearer).run_id == run  # AT-FR-SM-05: NEGATIVE not-cancelled-before-termination-or-revocation
    p.clock.advance(seconds=2)
    assert cc.tick()["forced"] == [impl]
    with pytest.raises(Conflict):  # AT-FR-SM-05: NEGATIVE authority-revoked-at-the-timeout
        ids.verify(bearer)
    with pytest.raises(PolicyDenied):
        ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok, audience="control_plane_run_api")
    assert (p.state("execution_run", run), p.state("task", impl)) == ("CANCELLED", "CANCELLED")  # AT-FR-SM-05: POSITIVE task-cancelled-after-revocation
    assert p.state("task", dep) == "BLOCKED" and sandboxes.destroyed == [(run, "cancel.timeout")]  # AT-FR-SM-05: POSITIVE dependants-blocked-after-cancel


# ------------------------------------------------------------------------------------------------ AT-FR-SM-06

def _running_with_dependant(p):
    _, impl = to_implementation(p)
    dep = _dependant(p, impl)
    p.tick()
    tok = run_task(p, impl)
    return impl, dep, tok


@pytest.mark.parametrize("cause", ["POLICY_DENIAL", "UNRECOVERABLE", "INFRA_LIMIT"])
def test_at_fr_sm_06_a_terminal_run_failure_fails_terminal_escalates_and_blocks_dependants(cause):
    """Policy denial and unrecoverable errors (each terminal K5 failure class the run reports): T10 on the composed
    plane from RUNNING commits FAILED_TERMINAL with an ESCALATION approval for the owner, the lease revoked and the
    dependant BLOCKED; a retryable class (TIMEOUT) is not a terminal cause and T10 is refused."""
    p = Platform(InMemoryStateStore())
    impl, dep, tok = _running_with_dependant(p)
    with pytest.raises(PreconditionFailed):  # AT-FR-SM-06: NEGATIVE a-retryable-class-is-not-a-terminal-cause
        p.fire("task", impl, "T10", RUNTIME, guard_inputs={"failure_class": "TIMEOUT"})
    assert p.state("task", impl) == "RUNNING" and _escalations(p, impl) == []
    p.fire("task", impl, "T10", RUNTIME, guard_inputs={"failure_class": cause})
    t = p.proj("task", impl)
    assert t.state == "FAILED_TERMINAL" and len(_escalations(p, impl, "REQUESTED")) == 1 and p.state("task", dep) == "BLOCKED"  # AT-FR-SM-06: POSITIVE terminal-cause-fails-terminal-escalates-and-blocks
    assert t.data.get("lease_id") is None


def test_at_fr_sm_06_the_retry_limit_fails_terminal_escalates_blocks_and_only_the_owners_decision_reopens(evidence):
    """Retry limit: a build task whose retries are all used (fixture: attempt = max_attempts) fails verification
    again and takes T15 (attempts
    exhausted) on the composed plane: FAILED_TERMINAL, an ESCALATION approval, the dependant BLOCKED. Only a recorded
    human decision reopens it: T17 is refused while the escalation is not GRANTED, and the owner's grant of exactly that escalation reopens it (READY, attempts reset)."""
    p = Platform(InMemoryStateStore(), evidence=evidence)
    _, impl = to_implementation(p)
    dep = _dependant(p, impl)
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, {"attempt": int(t.data["max_attempts"])}, expected_version=t.version,
                      project_id=p.prj, actor=SVC, note="its earlier retries (T14) all used")
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL", candidate=C1)
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    attempt = int(p.proj("task", impl).data.get("attempt", 0)) + 1
    p.controller_record(impl, last_failure={"attempt": attempt, "candidate": C1, "observed": ["TEST_FAILED"]})
    p.book.record(FailureFacts(impl, attempt, C1, ("TEST_FAILED",)))
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T14", SVC)                    # no retry left
    p.fire("task", impl, "T15", SVC)
    (esc,) = _escalations(p, impl, "REQUESTED")
    assert p.state("task", impl) == "FAILED_TERMINAL" and p.state("task", dep) == "BLOCKED"  # AT-FR-SM-06: POSITIVE retry-limit-fails-terminal-escalates-and-blocks
    with pytest.raises(PreconditionFailed):  # AT-FR-SM-06: NEGATIVE reopen-without-a-recorded-human-decision-refused
        p.fire("task", impl, "T17", OWNER)
    assert p.state("task", impl) == "FAILED_TERMINAL"
    p.grant(esc.entity_id, OWNER)
    p.fire("task", impl, "T17", OWNER)
    assert p.state("task", impl) == "READY" and p.proj("task", impl).data["attempt"] == 0  # AT-FR-SM-06: POSITIVE the-owners-recorded-decision-reopens


# ------------------------------------------------------------------------------------------------ AT-FR-TG-08

def test_at_fr_tg_08_register_entries_change_only_on_evidence_events_on_the_composed_plane(evidence):
    """The composed plane's capability register (C's ProjectCapabilities on the plane): a planner's capability list
    that declares a status (VERIFIED) is refused, and neither a re-definition nor planning cycles move a status; only
    the evidence events do: T12 on B's current signed evidence (VERIFIED), then the versions in force moving on
    (on_evidence: REGRESSED)."""
    from asmh.core.api import PolicyDenied as Denied
    p = Platform(InMemoryStateStore(), evidence=evidence)
    rid, impl = to_implementation(p)
    caps = p.cp.capabilities
    ref = [{"id": rid, "version": 1}]
    with pytest.raises(Denied, match="derived from evidence"):  # AT-FR-TG-08: NEGATIVE a-declared-status-is-refused
        caps.define(p.prj, [{"id": "CAP-1", "name": "approve expense", "requirement_refs": ref, "status": "VERIFIED"}],
                    actor=SVC, idempotency_key="tg08-forged")
    caps.define(p.prj, [{"id": "CAP-1", "name": "approve expense", "requirement_refs": ref, "importance": 5}],
                actor=SVC, idempotency_key="tg08-redefine")
    from tests.dev.test_sr24_planning import sig
    caps.plan_cycle(p.prj, [{"objective": "o2", "class": "GROWTH", "capability": "CAP-1", "signals": sig(gain=0.4)}],
                    actor=SVC, idempotency_key="tg08-plan")
    assert [c["status"] for c in caps.register(p.prj)["capabilities"]] == ["NOT_STARTED"]  # AT-FR-TG-08: NEGATIVE no-status-change-without-an-evidence-event
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=C1)
    p.fire("task", impl, "T12", VERIFIER)
    assert caps.register(p.prj)["capabilities"][0]["status"] == "VERIFIED"  # AT-FR-TG-08: POSITIVE verified-on-a-signed-evidence-event
    evidence.current[p.prj]["commit"] = "c2" * 20                 # the evidence about C1 is STALE now
    reg = caps.on_evidence(p.prj, idempotency_key="tg08-stale")
    assert reg["capabilities"][0]["status"] == "REGRESSED"  # AT-FR-TG-08: POSITIVE regressed-on-a-stale-evidence-event


# ------------------------------------------------------------------------------------------------ AT-FR-TG-10

def _planner_before_any_cycle(p):
    """The integration flow's road to a LEASED PLANNING task (tests/dev/test_integration_flow.py to_planning), stopped
    BEFORE its planning cycle: requirements approved, design reviewed, the capability defined, no cycle derived."""
    from tests.dev.test_integration_flow import (approved_requirement, fire_project, accepted_design, to_design,
                                                 to_requirements)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    p.tick()
    accepted_design(p)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    p.tick()
    planner = p.task_of("PLANNING")
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "approve expense",
                                      "requirement_refs": [{"id": rid, "version": 1}]}], actor=SVC,
                             idempotency_key="caps-0")
    return rid, planner


def test_at_fr_tg_10_rx3_05_no_build_task_before_a_planning_cycle_and_sr24_selects_at_most_three_affordable():
    """On the composed plane: RX3-05, an IMPLEMENTATION (or REPAIR) task the planner submits before the controller
    derived a planning cycle is rejected and nothing is added; after the cycle (SR-24 over the planner's signals:
    at most three priorities, a candidate with budget fit 0 never selected) the build task for a selected priority
    is admitted."""
    from asmh.sched.admission import Rejected
    from asmh.sched.api import PlannerAdmission
    from tests.dev.test_integration_flow import build_item
    from tests.dev.test_sr24_planning import sig
    p = Platform(InMemoryStateStore())
    rid, planner = _planner_before_any_cycle(p)
    adm = PlannerAdmission(p.eng, p.leases)
    before = {t.entity_id for t in p.tasks()}
    for kind in ("IMPLEMENTATION", "REPAIR"):
        with pytest.raises(Rejected, match="only after the controller derived a planning cycle"):  # AT-FR-TG-10: NEGATIVE rx3-05-build-task-before-a-planning-cycle-rejected
            adm.submit(planner.entity_id, planner.data["lease_token"],
                       {"objectives": ["o1"], "add_tasks": [dict(build_item(rid), kind=kind)], "remove_task_ids": []},
                       idempotency_key=f"early-{kind}")
    assert {t.entity_id for t in p.tasks()} == before
    cands = [{"objective": f"g{i}", "class": "GROWTH", "capability": "CAP-1", "signals": sig(gain=i / 10)}
             for i in range(1, 6)]
    cands.append({"objective": "unaffordable", "class": "GROWTH", "capability": "CAP-1", "signals": sig(1, 0, 1, fit=0)})
    sel = p.cp.capabilities.plan_cycle(p.prj, cands, actor=SVC, idempotency_key="plan-1")
    assert len(sel) == 3 and "unaffordable" not in sel and sel == ["g5", "g4", "g3"]  # AT-FR-TG-10: POSITIVE sr24-at-most-three-affordable-priorities-in-order
    (impl,) = adm.submit(planner.entity_id, planner.data["lease_token"],
                         {"objectives": [sel[0]], "add_tasks": [dict(build_item(rid), objective=sel[0])],
                          "remove_task_ids": []}, idempotency_key="g1")
    assert p.proj("task", impl).data["kind"] == "IMPLEMENTATION"  # AT-FR-TG-10: POSITIVE build-task-admitted-after-the-planning-cycle


# ------------------------------------------------------------------------------------------------ AT-FR-SM-14

def test_at_fr_sm_14_phase_1_fallback_paths_finish_with_their_approval_and_are_refused_without_it():
    """The early-phase fallbacks on the composed plane (C's capability_available and A's design-stage predicates on
    the production engine): research level 2 before phase 5 (EXPERT_REVIEW_ROUTE) and the design compiler before
    phase 2 (MANUAL_DESIGN_RECORD with a REVIEW approval). Each path is refused while its review is only requested,
    and completes once the reviewer GRANTS the review bound to exactly that plan / record."""
    import json as _json
    from tests.dev.methods_signed import sign_methods
    from tests.dev.test_integration_flow import (DESIGNER, REVIEWER, ROOT, DS, approved_requirement, compilation,
                                                 design_record_digest, fire_project, manual_design, to_requirements)
    p = Platform(InMemoryStateStore(), deployed_phase=1)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")          # a new product: level 2 research
    plan = _json.loads((ROOT / "asmh/schemas/examples/artifacts/research-plan/valid-min.json").read_text())
    plan.update(project_id=p.prj, question="Which storage keeps the approval audit trail tamper-evident?")
    rec = DS.put_artifact(p.eng, DS.RESEARCH_PLAN, plan, project_id=p.prj, actor=DESIGNER, idempotency_key="rp-1")
    review = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                                 "target": f"artifact/{rec.entity_id}"},
                                 binds={"artifact_digests": [DS.content_digest(rec.data)]},
                                 subject=("artifact", rec.entity_id), requested_by=SVC, required_role="reviewer")
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-SM-14: NEGATIVE expert-review-route-refused-without-its-granted-review
        fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05-early")
    assert "research_resolved" in str(exc.value.extensions["failed"]) and p.state("project", p.prj) == "RESEARCH"
    p.grant(review, REVIEWER)
    fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05")
    assert p.state("project", p.prj) == "DESIGN"  # AT-FR-SM-14: POSITIVE expert-review-route-completes-with-its-review
    p.tick()
    content = compilation(p, ("IF-APPROVE",))
    did = manual_design(p, content, review=False)                   # the human's record, its review not granted
    drec = p.proj("record:design_compilation", did)
    pending = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                                  "target": f"artifact/{did}"},
                                  binds={"artifact_digests": [design_record_digest(drec.data)]},
                                  subject=("artifact", did), requested_by=SVC, required_role="reviewer")
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-SM-14: NEGATIVE manual-design-record-refused-without-its-granted-review
        fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07-early")
    assert "capability_available" in str(exc.value.extensions["failed"]) and p.state("project", p.prj) == "DESIGN"
    p.grant(pending, REVIEWER)
    sign_methods(p.store, p.approvals, p.prj)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    assert p.state("project", p.prj) == "IMPLEMENTATION"  # AT-FR-SM-14: POSITIVE manual-design-record-completes-with-its-review


def test_at_fr_sm_14_structural_only_and_single_version_fallbacks_refuse_the_work_on_the_composed_plane():
    """The two phase 1 fallbacks that are a refusal, not a route (capability register: TRACE_DISCOVERY ->
    STRUCTURAL_ONLY, N-version -> SINGLE_VERSION): on the composed plane a TRACE_DISCOVERY job and an N-version build
    task are never READY (T01 refused on capability_available, never a silent pass), while the same job kind with an
    assurance type available in phase 1 passes that guard."""
    from tests.dev.k5_fixtures import k5_task
    p = Platform(InMemoryStateStore(), deployed_phase=1)
    to_implementation(p)

    def t01_failures(**data):
        t = new_id("tsk")
        p.eng.create("task", t, project_id=p.prj, actor=SVC, idempotency_key=f"c-{t}",
                     data=k5_task(**{"project_id": p.prj, **data}))
        cur = p.proj("task", t)
        return t, p.eng.check(Command("task", t, "T01", cur.version, SVC, f"t01-{t}", p.prj))

    trace, f_trace = t01_failures(kind="VERIFICATION_JOB", assurance_type="TRACE_DISCOVERY")
    nv, f_nv = t01_failures(kind="IMPLEMENTATION", nversion_group={"group_id": "NV-1", "candidate_no": 1, "n": 2})
    ok, f_ok = t01_failures(kind="VERIFICATION_JOB", assurance_type="TEST_AUTHORING")
    for t in (trace, nv):                                     # the real transition, not only the dry run, refuses
        cur = p.proj("task", t)
        with pytest.raises(PreconditionFailed) as exc:  # AT-FR-SM-14: NEGATIVE structural-only-and-single-version-work-refused
            p.eng.transition(Command("task", t, "T01", cur.version, SVC, f"t01-real-{t}", p.prj))
        assert "capability_available" in str(exc.value.extensions["failed"]), exc.value.extensions
    assert any("capability_available" in x for x in f_trace) and any("capability_available" in x for x in f_nv) \
        and p.state("task", trace) == p.state("task", nv) == "PENDING"  # AT-FR-SM-14: NEGATIVE refused-work-stays-pending
    assert not any("capability_available" in x for x in f_ok), f_ok  # AT-FR-SM-14: POSITIVE phase-1-available-assurance-passes-the-capability-guard
