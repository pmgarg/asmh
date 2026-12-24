"""Checkpoint 30, E03 / CP26-02 / CR-0029: the K2 rewrite scope while the governance phase profile is unusable, and the
B2 proposals route's current data admission (checkpoint 29 re-review, section 3 "K2 rewrite scope judgment").

The findings:
(1) `data_admission.rewrite_allowed` admitted EVERY same-class rewrite of a task, execution_run, approval or project
    (BOOKKEEPING_ENTITIES, not field constrained), and `transition_scope(machine)` let a write of ANY record of the
    machine's type rewrite it with any content (not bound to the transitioned entity). Reviewer probe: "Data rewrite
    task True" (a same-class task CONTENT change accepted) and "Data rewrite requirement inside any transition: True".
    A rewrite that dropped the record's class was not checked at all (the rule only looked at the new data's classes).
(2) The B2 proposals route (asmh/adapters/runflow.py EngineRunSink._proposal) handed every proposal to the pipeline
    without the run's CURRENT data admission: with the owner's key revoked (or the admission record altered, or the
    project's repository changed since the signed admission) a run's product proposal was ACCEPTED and committed.

Required now, while the profile is unusable: only fail-closed stop and lifecycle bookkeeping commits: a K2 transition's
own write of EXACTLY the transitioned entity (type and id) with the fields its machinery writes (data patch, T07
suspension fields, escalation generation, state recorders; its in-transaction effects' patches); a stop transition's
own writes; outside transitions only the stop / lifecycle bookkeeping fields of a task, run, approval or project
(data_admission.BOOKKEEPING_FIELDS). Content changes (a task's objective, any other field) and class removal are
refused. The proposals route asks the run's current data admission (ControlPlane.run_data_admission, the same check as
the permission route, a runtime start and every model call) before any committer runs.

TRUST ANCHOR. (1) The rewrite rule trusts the code: the K2 engine (asmh/core/transitions.py) sets the transition scope
around exactly its own write of the transitioned entity with the fields its machinery computed; BOOKKEEPING_FIELDS is a
reviewed constant in asmh/core/data_admission.py. Nothing a caller passes widens either: the scope is a context
variable set only by the engine for the duration of that write. (2) The proposals route trusts
ControlPlane.run_data_admission (the owner's governance phase profile at its pinned digest, the reviewer register's
ACTIVE owner key, the write-once admission record equal to its own committed event and to the committed project).
Probes: ABSENT (profile absent), EMPTY (profile empty), OLDER COPY (older profile copy; the project's repository changed
after the signed admission), ALTERED TOGETHER WITH ITS OWN METADATA (profile with a recomputed sha256 field; admission
record rewritten with its binding digest recomputed), ALTERNATE PATH / ROOT (profile at another path / root; a
transition scope of another entity or another machine).
"""
from __future__ import annotations

import pytest

from asmh.core import data_admission as DA
from asmh.core.api import RUNTIME_PHASE, PolicyDenied, new_id, thaw
from asmh.core.eventlog import EventDraft
from asmh.core.transitions import CREATED_TYPE
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_cp26_pol08_suspension import escalations, settle
from tests.dev.test_cp27_run_admission import Run
from tests.dev.test_cp28_profile_fail_closed import NEGATIVE_CASES, _use_profile
from tests.dev.test_cp29_reply_cache_admission import INVALIDATIONS, _invalidate
from tests.dev.test_integration_flow import OWNER, AllowAll, ProposalDecider, _b2_call
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)

SVC = {"id": "asmh-cp", "kind": "service"}
UNUSABLE = ["absent", "empty", "altered-with-metadata", "older-copy"]


# ------------------------------------------------------------------------------------------------------- helpers
def _direct(st, prj, entity_type, entity_id, state, data, version):
    """A writer of the state store itself (no engine): the record's next version."""
    after = {"entity_type": entity_type, "entity_id": entity_id, "state": state, "version": version, "data": data}
    with st.transaction() as u:
        u.events.append(EventDraft(prj, CREATED_TYPE, entity_type, entity_id, SVC, {"projection": after},
                                   subject_version=version, idempotency_key=f"direct:{entity_id}:{version}"))


class ContentCommitter:
    """A test-only proposal owner (ControlPlane.proposal_pipeline `owners`) for artifact.register, a kind no phase-1
    owner offers: it commits an UNCLASSIFIED product record and a same-class CONTENT update of the proposing task,
    exactly the two writes the review asks to see refused."""

    def __init__(self, engine):
        self.engine, self.calls = engine, []

    def __call__(self, ctx):
        self.calls.append(ctx.proposal["proposal_id"])
        rid = new_id("art")
        rec = self.engine.put_record("note", rid, {"text": f"product content {ctx.body['path']}"},
                                     project_id=ctx.run.project_id, actor=SVC, idempotency_key=f"note:{rid}")
        with self.engine.store.read() as u:
            t = u.projections.get("task", ctx.run.task_id)
        self.engine.record_data("task", t.entity_id, {"objective": f"rewritten by {ctx.body['path']}"},
                                expected_version=t.version, project_id=ctx.run.project_id, actor=SVC,
                                note="task content update")
        return {"entity": "record:note", "id": rid, "version": rec.version}


def _b2(w, committer=None):
    owners = {"T": {"artifact.register": committer}} if committer is not None else None
    return w.p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=w.ids,
                                pipeline=w.p.cp.proposal_pipeline(decide=ProposalDecider(), owners=owners))


def _post(w, b2, kind, body, entity):
    return _b2_call(w.p, b2, "proposals", w.run, w.bearer, {"task_id": w.impl, "proposal_id": new_id("prp"),
                                                            "kind": kind, "target": {"entity": entity},
                                                            "body": body})


def _memory(w, text, data_class="SPEC"):
    return {"data_class": data_class, "entry_kind": "DECISION", "origin_run": w.run, "text": text}


def _artifact(i):
    return {"kind": "DOCUMENT", "path": f"docs/r{i}.md", "digest": "sha256:" + f"{i % 10}" * 64,
            "media_type": "text/markdown", "bytes": 3}


def _records(store, entity_type):
    with store.read() as u:
        return [p.entity_id for p in u.projections.list(entity_type)]


# ============================================================ (1) the reviewer's exact-method probe lines, flipped
def test_reviewer_probe_a_requirement_rewrite_inside_another_transition_scope_is_refused(tmp_path, monkeypatch):
    """Reviewer probe line "Data rewrite requirement inside any transition: True": a requirement's content rewritten
    inside a scope that names only the machine (no entity, no fields). Pre-fix: None (accepted)."""
    _use_profile("absent", tmp_path, monkeypatch)
    b = {"data_class": "SPEC", "content": "original"}
    a = {**b, "content": "changed"}
    with DA.transition_scope("requirement"):
        why = DA.data_refusal("requirement", a, "APPROVED", 1, previous=b)
    assert why and "phase profile" in why  # AT-NFR-PR-06: NEGATIVE profile-problem-unbound-transition-scope-refused


def test_reviewer_probe_a_same_class_task_content_change_is_refused(tmp_path, monkeypatch):
    """Reviewer probe line "Data rewrite task True": a task's content changed, its class kept, outside any transition.
    Pre-fix: None (accepted: every same-class task rewrite was bookkeeping)."""
    _use_profile("empty", tmp_path, monkeypatch)
    b = {"data_class": "SPEC", "content": "original"}
    why = DA.data_refusal("task", {**b, "content": "changed"}, "RUNNING", 1, previous=b)
    assert why and "phase profile" in why  # AT-NFR-PR-06: NEGATIVE profile-problem-same-class-task-content-refused


def test_the_transition_scope_is_bound_to_the_exact_entity_and_its_fields(tmp_path, monkeypatch):
    """The scope the engine sets admits exactly the transitioned entity (type AND id) and only the fields its
    machinery wrote; another record of the same machine, another machine, or another field is refused (ALTERNATE
    PATH). With the pinned profile nothing of this applies (the ordinary class checks decide)."""
    _use_profile("altered-with-metadata", tmp_path, monkeypatch)
    b = {"data_class": "SPEC", "statement": "original", "approver": None}
    with DA.transition_scope("requirement", "req_A", {"approver"}):
        assert DA.data_refusal("requirement", {**b, "approver": {"id": "olivia"}}, "DRAFT", 1, previous=b,
                               entity_id="req_A") is None  # AT-NFR-PR-06: POSITIVE profile-problem-bound-transition-field-commits
        assert DA.data_refusal("requirement", {**b, "statement": "new"}, "DRAFT", 1, previous=b,
                               entity_id="req_A")  # AT-NFR-PR-06: NEGATIVE profile-problem-transition-content-field-refused
        assert DA.data_refusal("requirement", {**b, "approver": {"id": "olivia"}}, "DRAFT", 1, previous=b,
                               entity_id="req_B")  # AT-NFR-PR-06: NEGATIVE profile-problem-other-entity-in-scope-refused
        assert DA.data_refusal("waiver", {**b, "approver": {"id": "olivia"}}, "REQUESTED", 1, previous=b,
                               entity_id="req_A")
        assert DA.data_refusal("requirement", {**b, "approver": {"id": "olivia"}}, "DRAFT", 1, previous=b)
    assert DA.data_refusal("requirement", {**b, "approver": {"id": "olivia"}}, "DRAFT", 1, previous=b,
                           entity_id="req_A")                               # the scope ended with the write
    with pytest.raises(ValueError):
        with DA.transition_scope("record:note", "art_1", {"text"}):
            pass


# ====================================================== (2) the real write rule on the composed plane (engine, store)
@pytest.mark.parametrize("case", UNUSABLE)
def test_same_class_content_rewrites_of_lifecycle_records_are_refused(tmp_path, base_registry, monkeypatch, case):
    """With the profile unusable, a same-class CONTENT change of the run's task (its objective), its execution run,
    and its project, through the engine and directly in the state store, is refused, by the service and by the run's
    own agent identity. Pre-fix: every one committed (BOOKKEEPING_ENTITIES admitted any same-class rewrite)."""
    w = Run(tmp_path, base_registry)
    eng, st, prj = w.p.cp.engine, w.p.store, w.p.prj
    agent = {"id": w.impl, "kind": "agent_role"}
    _use_profile(case, tmp_path, monkeypatch)
    for actor in (SVC, agent):
        t = w.p.proj("task", w.impl)
        with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-task-content-rewrite-refused
            eng.record_data("task", w.impl, {"objective": "arbitrary new content"}, expected_version=t.version,
                            project_id=prj, actor=actor, note="content change")
    run = w.p.proj("execution_run", w.run)
    with pytest.raises(PolicyDenied, match="phase profile"):
        eng.record_data("execution_run", w.run, {"model": {"id": "other-model"}}, expected_version=run.version,
                        project_id=prj, actor=SVC, note="content change")
    proj = w.p.proj("project", prj)
    with pytest.raises(PolicyDenied, match="phase profile"):
        eng.record_data("project", prj, {"repository": "https://example.invalid/other.git"},
                        expected_version=proj.version, project_id=prj, actor=SVC, note="content change")
    t = w.p.proj("task", w.impl)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-direct-store-task-content-refused
        _direct(st, prj, "task", w.impl, t.state, {**thaw(t.data), "objective": "direct"}, t.version + 1)
    assert w.p.proj("task", w.impl).data["objective"] == t.data["objective"]
    assert w.p.proj("project", prj).data.get("repository") == proj.data.get("repository")


@pytest.mark.parametrize("case", UNUSABLE)
def test_class_removal_is_refused(tmp_path, base_registry, monkeypatch, case):
    """A rewrite that DROPS the record's class while the profile is unusable: a product record rewritten without its
    class (engine, direct store) and a task whose class list or class is removed. Pre-fix: the rule read only the new
    data's classes, so a record that named none was not checked and committed."""
    w = Run(tmp_path, base_registry)
    eng, st, prj = w.p.cp.engine, w.p.store, w.p.prj
    nid = new_id("art")
    eng.put_record("note", nid, {"data_class": "SPEC", "text": "v1"}, project_id=prj, actor=SVC, idempotency_key="n1")
    _use_profile(case, tmp_path, monkeypatch)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-class-removal-refused
        eng.put_record("note", nid, {"text": "arbitrary unclassified content"}, project_id=prj, actor=SVC,
                       idempotency_key="n2", expected_version=1)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-direct-store-class-removal-refused
        _direct(st, prj, "record:note", nid, "RECORDED", {"text": "direct unclassified", "project_id": prj}, 2)
    assert w.p.proj("record:note", nid).data["text"] == "v1"
    t = w.p.proj("task", w.impl)
    for patch in ({"data_class": None}, {"data_classes": None, "objective": "unclassified content"}):
        with pytest.raises(PolicyDenied, match="phase profile"):
            eng.record_data("task", w.impl, patch, expected_version=t.version, project_id=prj, actor=SVC,
                            note="class removed")
    assert w.p.proj("task", w.impl).version == t.version


# ========================================== (3) what stop and lifecycle bookkeeping needs still commits (positive)
@pytest.mark.parametrize("case", ["absent", "altered-with-metadata"])
def test_stop_and_lifecycle_bookkeeping_still_commits(tmp_path, base_registry, monkeypatch, case):
    """With the profile unusable: the lease manager's lease write still commits (the store's write rule admits the
    lease bookkeeping fields; checkpoint 30: the B2 heartbeat route itself no longer renews, the run's current data
    admission does not hold, so it answers REVOKED), the controller records a failure on the task and holds the
    project, and at the rejection limit the run's task is suspended (T07 with its checkpoint and escalation audit
    record), all through the real control plane."""
    w = Run(tmp_path, base_registry)
    eng, prj = w.p.cp.engine, w.p.prj
    _use_profile(case, tmp_path, monkeypatch)
    exp0 = w.p.proj("task", w.impl).data["lease_expires"]
    w.clock.advance(seconds=30)
    r = _b2_call(w.p, w.b2, "heartbeat", w.run, w.bearer, {"ts": w.p.clock.iso()})
    assert r.status == 200 and r.body["status"] == "REVOKED", r.body
    assert w.p.proj("task", w.impl).data["lease_expires"] == exp0
    w.p.cp.leases.renew(w.impl, w.p.proj("task", w.impl).data["lease_token"])
    assert w.p.proj("task", w.impl).data["lease_expires"] > exp0  # AT-NFR-PR-06: POSITIVE profile-problem-lease-renewal-commits
    t = w.p.proj("task", w.impl)
    eng.record_data("task", w.impl, {"last_failure": {"source": "test", "run_id": w.run}},
                    expected_version=t.version, project_id=prj, actor=SVC, note="failure recorded")
    assert w.p.proj("task", w.impl).data["last_failure"]["run_id"] == w.run
    w.p.cp._hold(prj, "HUMAN: owner review")
    assert w.p.proj("project", prj).data["on_hold"] is True  # AT-NFR-PR-06: POSITIVE profile-problem-project-hold-commits
    out = w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED", [r.body.get("reasons") for r in out]  # AT-NFR-PR-06: POSITIVE profile-problem-limit-suspension-commits
    assert w.p.proj("task", w.impl).data["objective"] == t.data["objective"]
    # the owner resolves the stop's escalation: A02 with its attribution (the transition's data patch) commits on the
    # escalation record itself (the transition scope of exactly that approval and the fields A02 writes)
    (esc,) = escalations(w.p.store, w.impl)
    w.p.cp.approvals.deny(esc.entity_id, OWNER)
    got = w.p.proj("approval", esc.entity_id)
    assert got.state == "DENIED" and thaw(got.data["approver"]) == OWNER  # AT-NFR-PR-06: POSITIVE profile-problem-escalation-decision-commits


# ========================================================= (4) the B2 proposals route asks the CURRENT admission
def test_positive_control_an_admitted_run_commits_its_proposals(tmp_path, base_registry):
    """Pinned profile and a valid owner-signed admission: a classified product proposal (memory.propose) and the
    test-only unclassified owner both commit through the composed proposals route."""
    w = Run(tmp_path, base_registry)
    owner = ContentCommitter(w.p.cp.engine)
    b2 = _b2(w, owner)
    r = _post(w, b2, "memory.propose", _memory(w, "decision"), "memory")
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body  # AT-NFR-PR-06: POSITIVE admitted-run-proposal-commits
    r = _post(w, b2, "artifact.register", _artifact(1), "artifact")
    assert r.body["status"] == "ACCEPTED" and len(owner.calls) == 1, r.body
    assert w.p.proj("task", w.impl).data["objective"] == "rewritten by docs/r1.md"


@pytest.mark.parametrize("case", INVALIDATIONS)
def test_b2_proposals_are_refused_when_the_runs_current_data_admission_is_invalid(tmp_path, base_registry,
                                                                                 monkeypatch, case):
    """After the run's admission is invalidated (profile absent / empty / altered with its own metadata / older copy /
    alternate path / alternate root; owner key revoked; admission record altered with its digest recomputed; the
    project's repository changed since the signed admission) every proposal is REJECTED at the route, before any
    committer runs: a classified product proposal, an UNCLASSIFIED product record and a same-class task content
    update. Nothing is committed; the refusal names the data admission and is recorded as the proposal's ack.
    Pre-fix: with the attestation invalid the proposals were ACCEPTED and committed; with the profile unusable the
    unclassified record and the task content update committed."""
    w = Run(tmp_path, base_registry)
    owner = ContentCommitter(w.p.cp.engine)
    b2 = _b2(w, owner)
    objective = w.p.proj("task", w.impl).data["objective"]
    _invalidate(w, case, tmp_path, monkeypatch)
    assert w.p.cp._run_admission_problem(w.run)
    mem = set(_records(w.p.store, "record:memory_entry"))
    notes = set(_records(w.p.store, "record:note"))
    r = _post(w, b2, "artifact.register", _artifact(2), "artifact")
    assert r.body["status"] == "REJECTED" and owner.calls == [], r.body  # AT-NFR-PR-06: NEGATIVE invalid-admission-unclassified-proposal-refused
    r = _post(w, b2, "memory.propose", _memory(w, "after invalidation"), "memory")
    assert r.body["status"] == "REJECTED", r.body  # AT-NFR-PR-06: NEGATIVE invalid-admission-b2-proposal-refused
    assert "data admission" in r.body["errors"][0]["message"], r.body
    assert set(_records(w.p.store, "record:memory_entry")) == mem
    assert set(_records(w.p.store, "record:note")) == notes
    assert w.p.proj("task", w.impl).data["objective"] == objective
    with w.p.store.read() as u:
        acks = [p for p in u.projections.list("record:proposal_ack") if p.data.get("run_id") == w.run]
    assert acks and all(a.data["status"] == "REJECTED" for a in acks)


def test_a_retried_proposal_accepted_before_the_invalidation_commits_nothing_new(tmp_path, base_registry):
    """A proposal ACCEPTED while the run was admitted, retried with the same idempotency key after the owner's key was
    revoked, gets its stored ack (the receipt of what was committed then) and commits nothing new; a NEW proposal is
    refused."""
    w = Run(tmp_path, base_registry)
    b2 = _b2(w)
    t = w.p.proj("task", w.impl)
    body = {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": "k-mem-retry-000000000001", "task_id": w.impl, "proposal_id": new_id("prp"), "kind": "memory.propose",
            "target": {"entity": "memory"}, "body": _memory(w, "decision")}
    first = b2.handle("proposals", w.run, token=w.bearer, idempotency_key="k-mem-retry-000000000001", body=dict(body))
    assert first.body["status"] == "ACCEPTED", first.body
    _invalidate(w, "owner-key-revoked", None, None)
    mem = set(_records(w.p.store, "record:memory_entry"))
    again = b2.handle("proposals", w.run, token=w.bearer, idempotency_key="k-mem-retry-000000000001", body=dict(body))
    assert again.body == first.body and set(_records(w.p.store, "record:memory_entry")) == mem
    r = _post(w, b2, "memory.propose", _memory(w, "new"), "memory")
    assert r.body["status"] == "REJECTED" and set(_records(w.p.store, "record:memory_entry")) == mem, r.body


def test_restricted_data_is_refused_on_the_proposals_route_and_by_the_stores(tmp_path, base_registry):
    """CUSTOMER_DATA (phase 1 code floor, refused whatever the profile says) on an ADMITTED run: refused on the B2
    proposals route, by the engine, directly by the state store and by the artifact and protected stores."""
    from asmh.security.privacy import Kms, ProtectedStore
    from asmh.thread.api import ArtifactStore
    w = Run(tmp_path, base_registry)
    b2 = _b2(w)
    mem = set(_records(w.p.store, "record:memory_entry"))
    r = _post(w, b2, "memory.propose", _memory(w, "customer row (synthetic)", "CUSTOMER_DATA"), "memory")
    assert r.body["status"] == "REJECTED" and set(_records(w.p.store, "record:memory_entry")) == mem, r.body  # AT-NFR-PR-06: NEGATIVE restricted-class-b2-proposal-refused
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        w.p.cp.engine.put_record("note", new_id("art"), {"data_class": "CUSTOMER_DATA", "text": "row"},
                                 project_id=w.p.prj, actor=SVC, idempotency_key="cust")
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        _direct(w.p.store, w.p.prj, "record:note", new_id("art"), "RECORDED",
                {"data_class": "CUSTOMER_DATA", "text": "row", "project_id": w.p.prj}, 1)
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        ArtifactStore(tmp_path / "arts").put(b"customer row (synthetic)", data_class="CUSTOMER_DATA")
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        ProtectedStore(tmp_path / "data.sqlite", Kms(tmp_path / "kms.sqlite")).write(w.p.prj, "CUSTOMER_DATA",
                                                                                   b"customer row (synthetic)")


def test_a_sink_with_a_pipeline_but_no_admission_port_rejects_every_proposal(tmp_path, base_registry):
    """Fail closed: C's run sink composed with a proposal pipeline but no data-admission port commits nothing."""
    from asmh.adapters.runflow import EngineRunDirectory, EngineRunSink, RunView
    w = Run(tmp_path, base_registry)
    owner = ContentCommitter(w.p.cp.engine)
    sink = EngineRunSink(w.p.cp.engine, pipeline=w.p.cp.proposal_pipeline(decide=ProposalDecider(),
                                                                          owners={"T": {"artifact.register": owner}}))
    view = EngineRunDirectory(w.p.store, authenticate=lambda b: None, policy_bundle=lambda r: POLICY_BUNDLE,
                              clock=w.clock.dt).view(w.run)
    assert isinstance(view, RunView) and not view.revoked
    t = w.p.proj("task", w.impl)
    ack = sink.prepare("proposals", view, {"run_id": w.run, "lease_id": t.data["lease_id"],
                                           "fencing_token": t.data["lease_token"], "idempotency_key": "k-sink-no-admission-0001",
                                           "task_id": w.impl, "proposal_id": new_id("prp"),
                                           "kind": "artifact.register", "target": {"entity": "artifact"},
                                           "body": _artifact(3)})
    assert ack["status"] == "REJECTED" and owner.calls == [], ack


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_the_admission_check_of_the_proposals_route_is_the_runs_data_admission(tmp_path, base_registry, monkeypatch,
                                                                               case):
    """The route's refusal is ControlPlane.run_data_admission's (the same check as the permission route): its reason is
    the profile problem of every probe, and the pinned profile admits again (no state is kept by the route)."""
    w = Run(tmp_path, base_registry)
    b2 = _b2(w)
    _use_profile(case, tmp_path, monkeypatch)
    r = _post(w, b2, "memory.propose", _memory(w, "x"), "memory")
    assert r.body["status"] == "REJECTED" and "phase profile" in r.body["errors"][0]["message"], r.body
    assert "data admission" in r.body["errors"][0]["message"], r.body
    monkeypatch.undo()
    r = _post(w, b2, "memory.propose", _memory(w, "y"), "memory")
    assert r.body["status"] == "ACCEPTED", r.body
