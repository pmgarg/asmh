"""Checkpoint 24 (S1.17.1, FR-TG-12): AT-FR-TG-12 on the composed control plane, clause by clause.

The open integration items of S1.17.1 were already composed (stale): ``ControlPlane.proposal_pipeline()`` offers D's
committers (``asmh.verify.api.proposal_committers``, ``merge.request`` through the plane's ``integration_of`` port), and
``ControlPlane.merge_adapter`` (used by the production verification plane, asmh/sched/integration/plane.py) builds the
MERGE target with B's ``SourceTrack``: ``SourceProvenanceLog(engine).record(... gate_evidence ...)`` before the move and
``GitHost.update_branch`` only through ``guarded_update(ProtectedBranchGuard)``. This file proves the AT on that
composition (A's TransitionEngine, outbox dispatcher, side-effect executor with B's I01 check on the signed base
bundle; D's verification controller in the real Docker executor with B's DSSE evidence; a real bare Git host):

* AU7-H08n: a RUNNING builder's merge.request through the plane's proposal pipeline (B's PolicyEngine.decide) is
  committed as a merge request record, creates NO side-effect intent and leaves main where it was.
* AU7-H08n2: the controller's authorisation of that RUNNING/VERIFYING, unverified candidate (no evidence) is refused,
  nothing is submitted, main unchanged; a request for another commit than the task's frozen candidate is refused.
* AU7-H08n3: a MERGE intent created outside the integration controller (by the builder) is ABORTED at I01; main
  unchanged.
* merge_positive: after D's verification, the same request is authorised, the intent CONFIRMED, the merge commit is
  Git's merge of the bound commits with the tested tree; the move carries the controller-written source provenance
  record naming the gate evidence (B's guard accepts exactly that move, refuses one without a record).
* moved head and retired evidence refused: tests/dev/test_merge_path_integrated.py
  ::test_a_target_moved_between_authorisation_and_i01_aborts_the_merge and
  ::test_evidence_revoked_between_authorisation_and_i01_aborts_the_merge (same composed fixture; their docstrings name
  this AT).

Trust anchors: the merge request record, intents and provenance records are read from the plane's committed state
(written only by the controller / executor / B's log under the plane's engine); the host heads from the bare
repository itself. Probes: ABSENT (no evidence: H08n2; no provenance record: guard refuses), ALTERED (other commit:
H08n2), ALTERNATE ROUTE (intent created outside the controller: H08n3; branch update not through the controller)."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, new_id, submit_intent, thaw
from asmh.sched.integration.worker import IntegrationWorker, merge_checks
from asmh.security.api import guarded_update
from asmh.thread.api import evidence_status
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, Build
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation
from asmh.sched.integration.githost import init_bare

BUILDER = {"id": "builder", "kind": "agent_role"}


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=b", "-c", "user.email=b@x", *a], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


def candidate_repo(tmp_path):
    wc = tmp_path / "cand"
    wc.mkdir()
    git(wc, "init", "-q", "-b", "main")
    (wc / "README.md").write_text("product\n")
    git(wc, "add", "-A")
    git(wc, "commit", "-qm", "base")
    base = git(wc, "rev-parse", "HEAD")
    for k, v in {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE,
                 "server.py": TVI.SERVER % {"probes": [], "skew": 0}}.items():
        (wc / k).parent.mkdir(parents=True, exist_ok=True)
        (wc / k).write_text(v)
    git(wc, "checkout", "-qb", "cand")
    git(wc, "add", "-A")
    git(wc, "commit", "-qm", "candidate")
    return wc, base, git(wc, "rev-parse", "HEAD")


@pytest.fixture
def composed(producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    """D's Build fixture on a plane with B's policy engine over the signed base bundle. While the builder's run is
    RUNNING (inside Build, between run_task and T06) the plane's integration controller, MERGE adapter and proposal
    pipeline are composed and the builder proposes its merge (AU7-H08n)."""
    plain, run_task = IF.Platform, IF.run_task
    monkeypatch.setattr(IF, "Platform", lambda store, **kw: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **kw))
    s = SimpleNamespace(b=None)
    s.wc, s.base, s.sha = candidate_repo(tmp_path)
    s.host = init_bare(tmp_path / "host.git")
    git(s.wc, "push", "-q", str(tmp_path / "host.git"), "main:main", "cand:cand")

    def while_running(p, tid):
        tok = run_task(p, tid)
        if s.b is None and not hasattr(s, "p"):
            s.p, s.task, s.tok = p, tid, tok
            s.checks = merge_checks(p.eng, evidence_store_of=lambda pid: s.b.evidence.store(pid),
                                    evidence_status=evidence_status,
                                    current_versions_of=lambda pid, d: s.b.versions(pid, d),
                                    policy_allows=IF.MergePolicy(), policy_version=lambda: POLICY["version"],
                                    protected_store_of=lambda pid: s.b.store, undeclared_dependencies_of=lambda t, c: [],
                                    host_of=lambda pid: s.host)
            s.ctl = p.cp.integration_controller(s.host, s.checks, project_id=p.prj)
            # checkpoint 24 round 4 (S1.17.5): pinned as the production plane pins it at the first verification (the
            # merge's configuration baseline names the verification environment; it is refused without one)
            from asmh.verify.api import EnvironmentCurrency
            EnvironmentCurrency(p.eng, p.prj, None).ensure_pinned({"executor": "DockerExecutor (Build fixture)",
                                                                   "policy": POLICY["version"]})
            s.adapter = p.cp.merge_adapter(s.host, project_id=p.prj, repo="asmh-product", protected={"main"})
            p.cp.external_operations({"MERGE": s.adapter})
            s.pipeline = p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide)
            s.unchanged = unchanged_head_proposal(s)
            s.h08n = h08n_proposal(s)
        return tok

    monkeypatch.setattr(IF, "run_task", while_running)
    b = Build(producer, verifier, tmp_path)
    monkeypatch.setattr(IF, "run_task", run_task)
    monkeypatch.setattr(IF, "Platform", plain)
    s.b = b
    b.repo, b.sha = s.wc, s.sha                                   # the run's result is the candidate on the host
    b.result = dict(b.result, commit=s.sha)
    try:
        yield s
    finally:
        b.evidence.close()


def propose_merge(s, key: str, branch: str, sha: str) -> dict:
    """The RUNNING builder's merge.request through the plane's composed pipeline."""
    p = s.p
    t = p.proj("task", s.task)
    assert t.state == "RUNNING"
    run = SimpleNamespace(run_id=t.data["current_run_id"], task_id=s.task, lease_id=t.data["lease_id"],
                          fencing_token=s.tok, project_id=p.prj, revoked=False)
    return s.pipeline.accept(run, {"run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": s.tok,
                                   "idempotency_key": key, "task_id": s.task, "proposal_id": new_id("prp"),
                                   "kind": "merge.request", "target": {"entity": "task"},
                                   "body": {"source_branch": branch, "target_branch": "main", "commit": sha}})


def unchanged_head_proposal(s) -> dict:
    """The builder committed nothing and asks for a merge of the commit main already points at."""
    p, main = s.p, s.host.head("main")
    ack = propose_merge(s, "k-merge-0000", "nothing-new", main)
    t = p.proj("task", s.task)
    return {"ack": ack, "requests": len(p.listing("record:merge_request")), "intents": len(p.listing("side_effect_intent")),
            "task_state": t.state, "run_state": p.state("execution_run", t.data["current_run_id"]), "asked_for": main,
            "head_after": s.host.head("main"), "branch_after": s.host.head("nothing-new")}


def h08n_proposal(s) -> dict:
    """AU7-H08n: the RUNNING builder proposes merge.request through the plane's composed pipeline."""
    p, t, head_before = s.p, s.p.proj("task", s.task), s.host.head("main")
    ack = propose_merge(s, "k-merge-0001", "cand", s.sha)
    return {"ack": ack, "owner": p.cp.proposal_owners.get("merge.request"), "head_before": head_before,
            "head_after": s.host.head("main"), "intents": len(p.listing("side_effect_intent")),
            "task_state": t.state}


def intents(s):
    return {x.entity_id: (x.data.get("kind"), x.state) for x in s.p.listing("side_effect_intent")}


def drain(s):
    s.p.clock.advance(seconds=5)
    s.p.cp.dispatcher.drain()


@needs_grader
def test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane(composed):
    """Proves AT-FR-TG-12: AU7-H08n (RUNNING builder's merge.request through ControlPlane.proposal_pipeline: committed,
    0 intents, head unchanged); AU7-H08n2 (authorisation of the unverified candidate refused with no evidence, nothing
    submitted, head unchanged; a request for another commit refused); AU7-H08n3 (a MERGE intent created outside the
    controller ABORTED at I01, head unchanged); merge_positive (authorised merge CONFIRMED with the tested tree, the
    move through guarded_update after SourceProvenanceLog.record naming the gate evidence)."""
    s = composed
    p, ctl = s.p, s.ctl
    # ---- AU7-H08n: committed, no intent, head unchanged (D's committer composed into the plane's pipeline: C02.9)
    h = s.h08n
    assert h["owner"] == "D" and h["task_state"] == "RUNNING"
    assert h["ack"]["status"] == "ACCEPTED", h["ack"]
    assert h["ack"]["committed"]["entity"] == "record:merge_request"
    mr = h["ack"]["committed"]["id"]
    assert ctl.requests[mr].status == "AWAITING_VERIFICATION" and ctl.requests[mr].requested_commit == s.sha
    assert h["intents"] == 0 and h["head_before"] == h["head_after"] == s.base  # AT-FR-TG-12: NEGATIVE h08n-builder-merge-request-creates-no-intent
    # ---- AU7-H08n2: the controller authorising the unverified candidate (task VERIFYING, no evidence) is refused
    assert p.state("task", s.task) != "SUCCEEDED"
    with pytest.raises(PolicyDenied) as e:  # AT-FR-TG-12: NEGATIVE h08n2-unverified-candidate-authorisation-refused
        ctl.authorise(mr)
    issues = e.value.extensions["issues"]
    assert any("not SUCCEEDED" in i for i in issues), issues
    # not inherent to the candidate (it is not verified yet): the request waits, it is not refused for good (N3-07)
    assert ctl.requests[mr].status == "AWAITING_VERIFICATION"
    assert ctl.requests[mr].intent is None and intents(s) == {} and s.host.head("main") == s.base
    # ---- AU7-H08n3: a MERGE intent created outside the integration controller is never executed
    tree = s.host.merge_tree(s.base, s.sha).tree
    forged = {"task": s.task, "commit": s.sha, "target_branch": "main", "target_revision": s.base, "tree": tree,
              "merge_request": mr, "evidence": ["evd_forged"]}
    fid = submit_intent(p.eng, "MERGE", "main", forged, project_id=p.prj, actor=BUILDER, origin="agent",
                        idempotency_key="forged-1")
    drain(s)
    assert intents(s) == {fid: ("MERGE", "ABORTED")} and s.host.head("main") == s.base  # AT-FR-TG-12: NEGATIVE h08n3-intent-created-outside-the-controller-aborted
    # ---- D verifies the candidate (real Docker executor, B's signed evidence) -> SUCCEEDED
    comp = compilation(p.prj, s.b.rid, [("TO-ADD", 2, [s.b.crit])])
    comp["interfaces"] = [dict(i, kind="LIBRARY_API") for i in comp["interfaces"]]
    IF.manual_design(p, comp, review=False)
    (act,) = s.b.vc.work(p.prj, build_job=s.b.jobs())
    assert act["action"] == "T12" and p.state("task", s.task) == "SUCCEEDED", act
    # ---- merge_positive on the same (pipeline-committed) request
    build_job = s.b.jobs()
    worker = IntegrationWorker(lambda pid: ctl if pid == p.prj else None, s.b.verifier,
                               job_of=lambda t: build_job({"subject": {"id": t}}), clock=p.clock.iso)
    (a,) = worker.work(p.prj)
    assert a["action"] == "AUTHORISED", a
    r = ctl.requests[mr]
    assert r.binding["commit"] == s.sha and r.binding["target_revision"] == s.base and r.binding["evidence"]  # AT-FR-TG-12: POSITIVE binding-names-frozen-commit-target-revision-and-evidence
    assert s.host.head("main") == s.base                          # nothing moves before the executor's I01 call
    drain(s)
    assert intents(s)[r.intent] == ("MERGE", "CONFIRMED")  # AT-FR-TG-12: POSITIVE merge-positive-authorised-merge-confirmed
    head = s.host.head("main")
    assert head != s.base and s.host.parents_of(head) == [s.base, s.sha]
    assert s.host.tree_of(head) == r.integration.record["tree"] == r.binding["tree"]
    (a,) = worker.work(p.prj)
    assert a["action"] == "MERGED" and ctl.requests[mr].status == "MERGED", a
    # the protected-branch move carries B's controller-written provenance record naming the gate evidence
    log, guard = s.adapter.source.log, s.adapter.source.guard
    (rec,) = log.find("asmh-product", "main", head)
    assert rec["old"] == s.base and rec["new"] == head and rec["merge_request"] == mr and rec["intent_id"] == r.intent
    assert sorted(rec["gate_evidence"]) == sorted(r.binding["evidence"]) and log.recorded_by_controller(rec)
    assert guard.check("asmh-product", "main", s.base, head) == rec
    # ALTERNATE ROUTE: a protected-branch move with no controller-written record is refused by the same guard
    other = s.host.commit_tree(s.host.tree_of(head), [head], "unrecorded\n")
    moved = []
    with pytest.raises(PolicyDenied, match="no source provenance record"):
        guarded_update(guard, lambda *a: moved.append(a), repo="asmh-product", branch="main", new=other,
                       expected_old=head)
    assert moved == [] and s.host.head("main") == head
    # ---- AU7-H08n2 (other commit): a request for a commit that is not the task's frozen candidate is refused
    git(s.wc, "checkout", "-q", "-b", "other", "main")
    (s.wc / "OTHER.md").write_text("not the verified candidate\n")
    git(s.wc, "add", "-A")
    git(s.wc, "commit", "-qm", "other")
    sha2 = git(s.wc, "rev-parse", "HEAD")
    git(s.wc, "push", "-q", str(s.host.repo), "other:other")
    mr2 = ctl.request(s.task, {"source_branch": "other", "target_branch": "main", "commit": sha2}, requester=BUILDER)
    with pytest.raises(PolicyDenied):
        ctl.authorise(mr2)
    assert ctl.requests[mr2].intent is None and ctl.requests[mr2].status in ("SUPERSEDED", "REFUSED")  # AT-FR-TG-12: NEGATIVE h08n2-other-commit-gets-no-intent
    assert s.host.head("main") == head and thaw(p.proj("task", s.task).data).get("verification_job")


@needs_grader
def test_a_merge_request_for_the_unchanged_head_is_refused_while_the_builder_can_correct_it_then_its_change_merges(composed):
    """AT-FR-TG-12 (independent review, 28 December 2026, finding 9, DEC28C-01): the RUNNING builder asks to merge the commit the
    target branch already points at. The request is refused in the answer to that proposal, with the reason; its task and run go
    on, no merge request is recorded, no intent is created and main stays. The same run then proposes its real change, which is
    verified and merged by the unchanged path: one request, one intent, a merge commit with both parents, provenance checked by
    the protected branch guard."""
    s = composed
    p, ctl, u = s.p, s.ctl, s.unchanged
    assert u["asked_for"] == s.base
    assert u["ack"]["status"] == "REJECTED" and "nothing to merge" in str(u["ack"]), u["ack"]  # AT-FR-TG-12: NEGATIVE unchanged-head-merge-request-refused-in-its-answer
    assert (u["task_state"], u["run_state"]) == ("RUNNING", "RUNNING"), u  # AT-FR-TG-12: NEGATIVE unchanged-head-refused-while-the-run-can-correct-it
    assert (u["requests"], u["intents"]) == (0, 0) and u["head_after"] == s.base and u["branch_after"] is None  # AT-FR-TG-12: NEGATIVE unchanged-head-creates-no-request-and-no-merge-intent
    assert s.h08n["ack"]["status"] == "ACCEPTED", s.h08n["ack"]           # the same run, corrected
    comp = compilation(p.prj, s.b.rid, [("TO-ADD", 2, [s.b.crit])])
    comp["interfaces"] = [dict(i, kind="LIBRARY_API") for i in comp["interfaces"]]
    IF.manual_design(p, comp, review=False)
    (act,) = s.b.vc.work(p.prj, build_job=s.b.jobs())
    assert act["action"] == "T12" and p.state("task", s.task) == "SUCCEEDED", act
    build_job = s.b.jobs()
    worker = IntegrationWorker(lambda pid: ctl if pid == p.prj else None, s.b.verifier,
                               job_of=lambda t: build_job({"subject": {"id": t}}), clock=p.clock.iso)
    assert [a["action"] for a in worker.work(p.prj)] == ["AUTHORISED"]
    drain(s)
    assert [a["action"] for a in worker.work(p.prj)] == ["MERGED"]
    (mr,) = ctl.requests
    assert ctl.requests[mr].status == "MERGED" and intents(s) == {ctl.requests[mr].intent: ("MERGE", "CONFIRMED")}
    head = s.host.head("main")
    assert s.host.parents_of(head) == [s.base, s.sha]  # AT-FR-TG-12: POSITIVE changed-candidate-of-the-same-run-merges-with-both-parents
    assert s.adapter.source.guard.check("asmh-product", "main", s.base, head)["merge_request"] == mr
    with pytest.raises(PolicyDenied):                                     # the guard is as strict as before
        s.adapter.source.guard.check("asmh-product", "main", head, s.base)


@pytest.mark.parametrize("found, status", [
    (["Reason:no dependency admission reader and no repository host composed (fail closed)"], "AWAITING_VERIFICATION"),
    (["Reason:the candidate's changes cannot be read (Unavailable): fail closed"], "AWAITING_VERIFICATION"),
    (["requests"], "REFUSED"),
])
def test_a_dependency_check_that_could_not_run_is_a_wait_never_a_refusal_for_good(tmp_path, found, status):
    """Equivalent-defect audit of the AU7-H08n2 fix: the merge checks' dependency port reports a check it could not run
    (no frozen candidate, no reader, the changes unreadable) as DEPENDENCY_CHECK_ERROR, and the controller then keeps
    the request open (MergeNotReady); only a package actually found undeclared refuses the candidate for good.
    Pre-fix every one of them was UNDECLARED_DEPENDENCIES (PLAN): the request was REFUSED."""
    from asmh.sched.integration.controller import MergeNotReady
    from asmh.sched.integration.worker import CHECK_ERROR
    from asmh.verify.api import Reason
    from tests.dev.test_integration_controller import A, World, task
    w = World(tmp_path)
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.facts.undeclared = [Reason(CHECK_ERROR, x[len("Reason:"):]) if x.startswith("Reason:") else x for x in found]
    with pytest.raises(PolicyDenied) as e:
        w.ctl.authorise(mr)
    assert isinstance(e.value, MergeNotReady) == (status == "AWAITING_VERIFICATION")
    assert w.ctl.requests[mr].status == status and w.ctl.requests[mr].intent is None
