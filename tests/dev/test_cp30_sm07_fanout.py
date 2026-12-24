"""Checkpoint 30 D7 task A (FR-SM-07 / AT-FR-SM-07, a production defect found by evidence worker L2a): on the composed
ControlPlane a new version of each K-defined dependency type that is NOT a K2 machine (architecture decision, code
baseline, test suite; the policy bundle was already announced) is announced through the replanner's one fan-out, in
the transaction (or, for the out-of-store protected suite, right after the store call) where the plane learns of it:

* DECISION: a new version of a record:architecture_decision (design_stage.submit_adr with expected_version > 0), from
  the plane engine's record observer, in the ADR write's own transaction;
* COMMIT: a new record:verified_baseline (sequence >= 1, integration controller record_baseline), the change named as
  the previous baseline's commit (what tasks built on), from the same observer, in the baseline write's transaction;
* TEST: a new protected suite digest (D's ProtectedTestStore.admit), announced by ControlPlane.announce_test_suite after
  every protected_test.submit commit and by the plane's `test_suite_version` maintenance job.

Each announcement writes record:dependency_version and runs Replanner._fan_out: linked tasks (and their dependants)
INVALIDATED by T20 (whose own effect opens the PLANNING task), approvals and waivers offered A04/W05 (B's guard decides),
gates bound to the changed node STALE (D's stale_mark). Unlinked tasks, approvals and gates are untouched.

Side effect L2a warned about: the fan-out used to open a PLANNING task whenever no task was invalidated. FR-SM-07 obliges
replanning for what DEPENDS on the changed item (the frozen clause: "that a task or evidence depends on"; K2 T20's effect
opens PLANNING for an invalidated task); an announcement of a version nothing depends on (an ordinary merge, an ADR edit
nobody cites, a new protected test nothing names) now writes its record and opens no PLANNING task. When anything did
depend (a task, an approval, a gate, a trace-graph link), the plan is still opened (fail closed). The requirement path
(K2 Q04/Q05/P06, whose effect is invalidation.fan_out) is unchanged."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, SqliteStateStore, new_id, thaw
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.sched import design_stage as DS
from asmh.sched.integration.controller import BaselineSources, IntegrationController, MergeRequest
from asmh.sched.integration.githost import GitHost
from asmh.thread.api import CurrentVersions
from asmh.verify.integration import Reconciliation
from asmh.verify.protected_store import CONTROLLER as PROTECTED_CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import k5_task
from tests.dev.test_design_stage import example
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence
from tests.dev.test_intake_baseline import checks, discovery_approval, git, greenfield_repo
from tests.dev.test_verify_protected_store import BODY, CRIT, CRIT2, obligation, ptest

SVC = {"id": "asmh-scheduler", "kind": "service"}
EXPERT = {"id": "expert", "kind": "agent_role"}
SUITE = "protected"                                  # D's protected suite id (asmh.verify.build_jobs.SUITE_ID)


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


@pytest.fixture(params=["memory", "sqlite"])
def plane(request, tmp_path, evidence, monkeypatch):
    st = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    orig = IF.discovery_report

    def greenfield_report(pid):                   # a greenfield project (baseline 0: the empty initial commit)
        r = orig(pid)
        r["report"].pop("brownfield_baseline", None)
        return r
    monkeypatch.setattr(IF, "discovery_report", greenfield_report)
    p = IF.Platform(st, evidence=evidence)
    IF.to_requirements(p)                         # DISCOVERY approval GRANTED by the owner, P02 fired
    yield p
    st.close()


# ------------------------------------------------------------------------------------------------ helpers
def task(p, **extra) -> str:
    t = new_id("tsk")
    p.eng.create("task", t, project_id=p.prj, actor=SVC, idempotency_key="c", data=k5_task(project_id=p.prj, **extra))
    return t


def states(p, *ids) -> list[str]:
    return [p.state("task", t) for t in ids]


def evidence_marked(p, t) -> bool:
    """T20's evidence.mark_stale (C18.thread) ran on the task in the fan-out: its recorded evidence no longer counts."""
    return bool((p.proj("task", t).data.get("evidence_stale") or {}).get("by_event"))


def planning(p) -> list[str]:
    with p.store.read() as u:
        return sorted(t.entity_id for t in u.projections.list("task")
                      if t.data.get("project_id") == p.prj and t.data.get("kind") == "PLANNING")


def announcements(p, typ) -> list[dict]:
    with p.store.read() as u:
        return [dict(thaw(r.data), id=r.entity_id) for r in u.projections.list("record:dependency_version")
                if r.data.get("project_id") == p.prj and r.data.get("type") == typ]


def approval_states(p) -> dict[str, str]:
    with p.store.read() as u:
        return {a.entity_id: a.state for a in u.projections.list("approval") if a.data.get("project_id") == p.prj}


def adr(p, **over) -> dict:
    a = copy.deepcopy(example("entities", "architecture-decision", "valid-full"))
    a.update(id=new_id("adr"), project_id=p.prj, status="PROPOSED", evidence_refs=[], unresolved_limitations=[], **over)
    a.pop("risk_acceptance_approval", None)
    return a


def review_of(p, artifact_id) -> str:
    """A live REVIEW approval of a design artifact, recorded by B with that artifact's current binds."""
    with p.store.read() as u:
        binds = DS.artifact_binds(ReadView(u), artifact_id)
    return p.approvals.request(project_id=p.prj, kind="REVIEW",
                               scope={"action": "approve.REVIEW", "target": f"artifact/{artifact_id}"},
                               binds=binds, subject=("artifact", artifact_id), requested_by=EXPERT,
                               idempotency_key=f"review:{artifact_id}")


def gates(p, evidence, node) -> tuple:
    """Two subjects' ARCHITECTURE gates evaluated PASS on D's composed gate service: one bound to `node`, one to an
    unrelated requirement."""
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    bound, other = new_id("rel"), new_id("rel")
    inputs = {bound: GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                                required_artifacts=GART, binds=(node,)),
              other: GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                                required_artifacts=GART, binds=({"type": "REQUIREMENT", "id": new_id("req")},))}
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs[sid], evidence_store=evidence.store(p.prj))
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        evidence.store(p.prj).append_evidence(evidence.producer.produce(gate_evidence(p.prj, item)))
    assert [svc.record(s, "ARCHITECTURE")[0].state for s in (bound, other)] == ["PASS", "PASS"]
    return svc, bound, other


def gate_state(svc, subject) -> str:
    return svc.status(subject)["gates"]["ARCHITECTURE"]["state"]


def integration(p, tmp_path):
    repo = greenfield_repo(tmp_path)
    ctl = IntegrationController(GitHost(repo), checks(), engine=p.eng, project_id=p.prj, open_incident=lambda i: None,
                                baseline=BaselineSources(lambda pid: "sha256:" + "c" * 64, lambda pid: "sha256:" + "d" * 64,
                                                         lambda t, c: {}))
    b0 = p.cp.intake_baseline(ctl, discovery_approval(p))          # CR-0010 baseline 0 (the owner's intake)
    return repo, ctl, b0


def merge(ctl, repo, n: int) -> dict:
    """A reconciled merge onto main (the integration controller's own record_baseline): a new code baseline."""
    git(repo, "commit", "-q", "--allow-empty", "-m", f"merge {n}")
    head = git(repo, "rev-parse", "HEAD")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    mr = MergeRequest(new_id("art"), new_id("tsk"), head, f"task/{n}", "main", head, status="MERGED",
                      intent=new_id("int"), binding={"commit": head, "evidence": [new_id("evd")]},
                      reconciliation=Reconciliation("MATCH", tree, tree, head))
    return ctl.record_baseline(mr)


def admit_test(p, criterion=CRIT) -> str:
    """D's controller admits one protected test to the plane's protected store of the project (the only write path)."""
    return p.protected_store(p.prj).admit(PROTECTED_CONTROLLER, ptest(criterion=criterion, project_id=p.prj), BODY,
                                          obligation=obligation(), approved_criteria=(CRIT, CRIT2), critical=False)


# ------------------------------------------------------------------------------------------------ DECISION
def test_a_new_adr_version_invalidates_exactly_its_linked_tasks_stales_its_approval_and_gate_and_replans(plane,
                                                                                                       evidence):
    """AT-FR-SM-07, DECISION: a new version of an ADR (design_stage.submit_adr) invalidates the task whose dependency_refs
    name it and its dependant, stales the REVIEW approval bound to it and the gate bound to the DECISION node, replans
    once, all in the ADR write's transaction; an unlinked task, the other ADR's approval and an unrelated gate stay."""
    p = plane
    a, b = adr(p), adr(p)
    v1 = DS.submit_adr(p.eng, a, project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    DS.submit_adr(p.eng, b, project_id=p.prj, actor=EXPERT, idempotency_key="b1")
    linked = task(p, dependency_refs=[{"type": "DECISION", "id": a["id"]}])
    dependant = task(p, depends_on=[linked])
    unlinked = task(p, dependency_refs=[{"type": "DECISION", "id": b["id"]}])
    bound_apr, other_apr = review_of(p, a["id"]), review_of(p, b["id"])
    svc, bound_gate, other_gate = gates(p, evidence, {"type": "DECISION", "id": a["id"]})
    before_apr, before_plan = approval_states(p), planning(p)
    DS.submit_adr(p.eng, {**a, "context": "changed"}, project_id=p.prj, actor=EXPERT, idempotency_key="a2",
                  expected_version=v1.version)
    after_apr = approval_states(p)
    assert states(p, linked, dependant) == ["INVALIDATED", "INVALIDATED"] and after_apr[bound_apr] == "STALE" \
        and gate_state(svc, bound_gate) == "STALE"  # AT-FR-SM-07: POSITIVE decision-version-invalidates-linked-tasks-stales-bound-approval-and-gate
    assert states(p, unlinked) == ["PENDING"] and after_apr[other_apr] == before_apr[other_apr] == "REQUESTED" \
        and gate_state(svc, other_gate) == "PASS"  # AT-FR-SM-07: NEGATIVE unlinked-task-approval-gate-untouched-by-decision-version
    assert evidence_marked(p, linked) and evidence_marked(p, dependant) and not evidence_marked(p, unlinked)
    assert {k for k, v in after_apr.items() if v != before_apr[k]} == {bound_apr}
    assert len(planning(p)) == len(before_plan) + 1                     # replanned: one PLANNING task (deduplicated)
    (ann,) = announcements(p, "DECISION")
    assert (ann["version"], ann["previous_version"]) == ("2", "1")
    with p.store.read() as u:
        evs = list(u.events.since(0))
    adr_ev = [e for e in evs if e.subject_id == a["id"]][-1]
    t20 = [e for e in evs if e.transition_id == "T20" and e.subject_id in (linked, dependant)]
    rec = [e for e in evs if e.subject_id == ann["id"]]
    chain = {adr_ev.id} | {e.id for e in evs if e.envelope.get("causation_id") == adr_ev.id}
    assert rec and rec[0].envelope.get("causation_id") == adr_ev.id       # announced in the ADR write's transaction
    assert t20 and all(e.envelope.get("causation_id") in chain | {x.id for x in t20} for e in t20)


# ------------------------------------------------------------------------------------------------ COMMIT
def test_a_new_code_baseline_invalidates_the_tasks_built_on_the_previous_one_and_stales_its_gate(plane, evidence,
                                                                                                tmp_path):
    """AT-FR-SM-07, COMMIT: a new verified baseline (the integration controller's record_baseline after a reconciled
    merge) announces the previous baseline's commit as changed: the tasks built on it and their dependants are
    INVALIDATED, the gate bound to it goes STALE, unlinked tasks/gates and every approval stay."""
    p = plane
    repo, ctl, b0 = integration(p, tmp_path)
    linked = task(p, dependency_refs=[{"type": "COMMIT", "id": b0["commit"]}])
    dependant = task(p, depends_on=[linked])
    unlinked = task(p, dependency_refs=[{"type": "COMMIT", "id": "e" * 40}])
    svc, bound_gate, other_gate = gates(p, evidence, {"type": "COMMIT", "id": b0["commit"]})
    before_apr, before_plan = approval_states(p), planning(p)
    b1 = merge(ctl, repo, 1)
    assert b1["sequence"] == 1
    assert states(p, linked, dependant) == ["INVALIDATED", "INVALIDATED"] \
        and gate_state(svc, bound_gate) == "STALE"  # AT-FR-SM-07: POSITIVE code-baseline-version-invalidates-linked-tasks-and-stales-bound-gate
    assert states(p, unlinked) == ["PENDING"] and gate_state(svc, other_gate) == "PASS" \
        and approval_states(p) == before_apr  # AT-FR-SM-07: NEGATIVE unlinked-task-gate-approvals-untouched-by-code-baseline
    assert evidence_marked(p, linked) and evidence_marked(p, dependant) and not evidence_marked(p, unlinked)
    assert len(planning(p)) == len(before_plan) + 1
    (ann,) = announcements(p, "COMMIT")
    assert (ann["version"], ann["previous_version"]) == (b1["commit"], b0["commit"])


# ------------------------------------------------------------------------------------------------ TEST
def test_a_new_protected_suite_version_invalidates_its_linked_tasks_and_stales_its_gate(plane, evidence):
    """AT-FR-SM-07, TEST: a protected test admitted to D's store is a new suite version; the plane's test_suite_version
    job announces it: tasks with a TEST dependency on the suite (and their dependants) INVALIDATED, the gate bound to it
    STALE, unlinked tasks/gates and approvals unchanged."""
    p = plane
    linked = task(p, dependency_refs=[{"type": "TEST", "id": SUITE}])
    dependant = task(p, depends_on=[linked])
    unlinked = task(p, dependency_refs=[{"type": "TEST", "id": "another-suite"}])
    svc, bound_gate, other_gate = gates(p, evidence, {"type": "TEST", "id": SUITE})
    before_apr, before_plan = approval_states(p), planning(p)
    admit_test(p)                                                          # a new protected test: a new suite version
    p.cp.maintenance(p.prj).run_due()                                      # the plane's test_suite_version job
    assert states(p, linked, dependant) == ["INVALIDATED", "INVALIDATED"] \
        and gate_state(svc, bound_gate) == "STALE"  # AT-FR-SM-07: POSITIVE test-suite-version-invalidates-linked-tasks-and-stales-bound-gate
    assert states(p, unlinked) == ["PENDING"] and gate_state(svc, other_gate) == "PASS" \
        and {k: v for k, v in approval_states(p).items() if k in before_apr} == before_apr  # AT-FR-SM-07: NEGATIVE unlinked-task-gate-approvals-untouched-by-test-suite-version
    assert evidence_marked(p, linked) and evidence_marked(p, dependant) and not evidence_marked(p, unlinked)
    assert len(planning(p)) == len(before_plan) + 1
    (ann,) = announcements(p, "TEST")
    assert (ann["id"], ann["version"]) != (None, None) and ann["version"] == p.protected_store(p.prj).suite_digest()


def test_each_protected_suite_version_is_announced_once_naming_the_previous_one(plane):
    p = plane
    admit_test(p)
    p.cp.announce_test_suite(p.prj)
    v1 = p.protected_store(p.prj).suite_digest()
    assert p.cp.announce_test_suite(p.prj) == {}                           # idempotent: the same version, nothing new
    admit_test(p, CRIT2)
    p.cp.announce_test_suite(p.prj)
    v2 = p.protected_store(p.prj).suite_digest()
    anns = {a["version"]: a for a in announcements(p, "TEST")}
    assert v1 != v2 and set(anns) == {v1, v2} and anns[v2]["previous_version"] == v1 \
        and anns[v1]["previous_version"] is None


# ------------------------------------------------------------------------------------------------ no spurious plan
def test_an_ordinary_merge_adr_edit_or_new_test_that_nothing_depends_on_opens_no_planning_task(plane, tmp_path):
    """AT-FR-SM-07 (replan only what depends on the change): two merges, an ADR edit and a new protected test that nothing
    depends on are announced but invalidate nothing and open no PLANNING task."""
    p = plane
    repo, ctl, b0 = integration(p, tmp_path)
    bystander = task(p)                                                    # depends on none of the changed items
    before_plan, before_apr = planning(p), approval_states(p)
    merge(ctl, repo, 1)
    merge(ctl, repo, 2)
    a = adr(p)
    v1 = DS.submit_adr(p.eng, a, project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    DS.submit_adr(p.eng, {**a, "context": "edited"}, project_id=p.prj, actor=EXPERT, idempotency_key="a2",
                  expected_version=v1.version)
    admit_test(p)
    p.cp.maintenance(p.prj).run_due()
    # every new version is announced (the record is written, fail closed) ...
    assert len(announcements(p, "COMMIT")) == 2 and len(announcements(p, "DECISION")) == 1 \
        and len(announcements(p, "TEST")) == 1
    # ... and with nothing depending on it nothing is invalidated and no PLANNING task is opened on each merge
    assert planning(p) == before_plan and states(p, bystander) == ["PENDING"] \
        and approval_states(p) == before_apr  # AT-FR-SM-07: NEGATIVE ordinary-merge-without-dependents-opens-no-planning-task


def test_a_dependent_approval_alone_still_replans(plane):
    """Fail closed: an announcement that moved an approval (no task) still opens the PLANNING task."""
    p = plane
    a = adr(p)
    v1 = DS.submit_adr(p.eng, a, project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    apr = review_of(p, a["id"])
    before_plan = planning(p)
    DS.submit_adr(p.eng, {**a, "context": "changed"}, project_id=p.prj, actor=EXPERT, idempotency_key="a2",
                  expected_version=v1.version)
    assert approval_states(p)[apr] == "STALE" and len(planning(p)) == len(before_plan) + 1


def test_the_first_baseline_and_a_first_adr_version_announce_nothing(plane, tmp_path):
    """Only a NEW version of something that existed is a dependency change: baseline 0 (no previous baseline) and an ADR's
    first version write no announcement."""
    p = plane
    integration(p, tmp_path)
    DS.submit_adr(p.eng, adr(p), project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    assert announcements(p, "COMMIT") == [] and announcements(p, "DECISION") == []


def test_the_l2a_probe_now_invalidates_and_announces(tmp_path):
    """The evidence worker's own probe (l2a-probe-sm07-decision-version.py) as a test: a task whose dependency_refs name an
    ADR is INVALIDATED by the ADR's new version and a record:dependency_version is written."""
    p = IF.Platform(InMemoryStateStore())
    IF.to_requirements(p)
    a = adr(p)
    v1 = DS.submit_adr(p.eng, a, project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    t = task(p, dependency_refs=[{"type": "DECISION", "id": a["id"]}])
    DS.submit_adr(p.eng, {**a, "context": "changed"}, project_id=p.prj, actor=EXPERT, idempotency_key="a2",
                  expected_version=v1.version)
    assert p.state("task", t) == "INVALIDATED" and announcements(p, "DECISION")



# ------------------------------------------------------------------------------------------------ trust anchor probes
# What the announcements trust: the plane's own committed records (record:architecture_decision versions, record:
# verified_baseline records, written through TransitionEngine.put_record by any in-process caller) and D's protected
# store digest; an announcement record counts as "already announced" only when the plane wrote it
# (replanner.announced_by_plane: one intact event by the replanner or control plane service). A record can only cause
# MORE invalidation (an extra or forged version is announced), never suppress one.
INTEGRATION = {"id": "asmh-integration-controller", "kind": "service"}


def test_probe_absent_and_empty_baselines_announce_nothing_and_never_fail(plane, tmp_path):
    p = plane
    integration(p, tmp_path)
    t = task(p)
    before = planning(p)
    # EMPTY: a "baseline" with no commit and no sequence (another writer) is no code baseline version
    p.eng.put_record("verified_baseline", new_id("art"), {"evidence": []}, project_id=p.prj, actor=INTEGRATION,
                     idempotency_key="empty")
    # ABSENT: baseline 0 has no previous baseline -> no code baseline change; no protected store composed -> nothing
    assert announcements(p, "COMMIT") == [] and states(p, t) == ["PENDING"] and planning(p) == before
    p.cp.protected_store_of, keep = None, p.cp.protected_store_of
    assert p.cp.announce_test_suite(p.prj) == {} and announcements(p, "TEST") == []
    p.cp.protected_store_of = keep


def test_probe_a_forged_announcement_never_suppresses_the_fan_out(plane):
    p = plane
    a = adr(p)
    v1 = DS.submit_adr(p.eng, a, project_id=p.prj, actor=EXPERT, idempotency_key="a1")
    linked = task(p, dependency_refs=[{"type": "DECISION", "id": a["id"]}])
    from asmh.sched.replanner import stable_id
    # ALTERED TOGETHER WITH ITS METADATA: the announcement of version 2 written ahead by another caller, self-consistent
    rid = stable_id("art", f"{p.prj}:DECISION:{a['id']}:2")
    p.eng.put_record("dependency_version", rid, {"type": "DECISION", "id": a["id"], "version": "2",
                                                 "previous_version": "1"}, project_id=p.prj, actor=EXPERT,
                     idempotency_key="forged")
    DS.submit_adr(p.eng, {**a, "context": "changed"}, project_id=p.prj, actor=EXPERT, idempotency_key="a2",
                  expected_version=v1.version)
    assert states(p, linked) == ["INVALIDATED"]


def test_probe_a_forged_or_replayed_suite_announcement_never_suppresses_it(plane):
    p = plane
    linked = task(p, dependency_refs=[{"type": "TEST", "id": SUITE}])
    admit_test(p)
    digest = p.protected_store(p.prj).suite_digest()
    from asmh.sched.replanner import stable_id
    # the exact record and idempotency key the plane would write, written first by another caller (a replay would
    # return it and skip the fan-out): the plane does not trust it and announces under a fresh id
    p.eng.put_record("dependency_version", stable_id("art", f"{p.prj}:TEST:{SUITE}:{digest}"),
                     {"type": "TEST", "id": SUITE, "version": digest, "previous_version": None}, project_id=p.prj,
                     actor={"id": "asmh-control-plane", "kind": "agent_role"}, idempotency_key=f"test-suite-version:{digest}")
    p.cp.announce_test_suite(p.prj)
    assert states(p, linked) == ["INVALIDATED"]
    trusted = [x for x in announcements(p, "TEST") if x["version"] == digest]
    assert len(trusted) == 2                                    # the forged one and the plane's own
    assert p.cp.announce_test_suite(p.prj) == {}                # now announced by the plane: idempotent


def test_probe_older_copy_and_alternate_writer_baselines_only_invalidate_more(plane, tmp_path):
    p = plane
    repo, ctl, b0 = integration(p, tmp_path)
    b1 = merge(ctl, repo, 1)
    on_b1 = task(p, dependency_refs=[{"type": "COMMIT", "id": b1["commit"]}])
    on_b0 = task(p, dependency_refs=[{"type": "COMMIT", "id": b0["commit"]}])
    # OLDER COPY: baseline 1 rewritten in place back to baseline 0's commit (a rollback by another writer): the code it
    # named changed, so what was built on baseline 1 is invalidated
    with p.store.read() as u:
        cur = u.projections.get("record:verified_baseline", b1_id(p, b1))
    p.eng.put_record("verified_baseline", cur.entity_id, {**thaw(cur.data), "commit": b0["commit"]}, project_id=p.prj,
                     actor=INTEGRATION, idempotency_key="rollback", expected_version=cur.version)
    assert states(p, on_b1) == ["INVALIDATED"]
    # ALTERNATE PATH/ROOT: a self-consistent baseline 2 by another writer naming a foreign commit: announced as a new
    # code baseline (tasks on the previous one invalidated); it can never keep a task valid
    p.eng.put_record("verified_baseline", new_id("art"), {"commit": "f" * 40, "sequence": 2, "evidence": [new_id("evd")]},
                     project_id=p.prj, actor=EXPERT, idempotency_key="alt")
    assert states(p, on_b0) == ["INVALIDATED"]


def b1_id(p, b) -> str:
    with p.store.read() as u:
        return next(r.entity_id for r in u.projections.list("record:verified_baseline")
                    if r.data.get("project_id") == p.prj and r.data.get("sequence") == b["sequence"])
