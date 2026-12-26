"""Checkpoint 30 (independent re-review CP26-05 / FR-VR-09 "Seeded regression triggers checkpoint restore and blocks
dependants", exit gates E03/E05; CR-0026 + addendum, CR-0030 verified integration baseline, CR-0035 baseline 0 of an
evaluation project): the multi-task DAG regression on the production trial and integration path, $0 (scripted model
only, no provider, no network; synthetic development keys from tests/dev/test_evidence.py).

The composed trial (last test): tests/dev/test_integration_flow.py `trial(pi=True, merges=True, persistent=True)`, the
phase 1 evaluation project driven by EXIT's Conductor with every agent task in a REAL Pi container through C's PiTrial
(B's sandbox manager, K6 decisions on the signed base bundle, the budgeted gateway with C's ScriptedAgent behind it),
D's verification plane composed by production code (asmh.sched.integration.plane.verification_plane: the verification
controller with the Docker verifier, the integration controller, merge adapter and integration worker on a real bare
Git host, product validation), B's signed evidence stores, D's persistent protected store, A's scheduler with C02 in
its lease step, all on ONE SQLite store. Baseline 0 is recorded by the integration controller from the evaluation
operator's DISCOVERY decision (CR-0035, the plane's composed delegate). The planner proposes P (the whole first
product, CR-0019), A(P) and B(P) independent of each other, C(A, B), D(C). Process 1: each build runs in its own
checkout inc/<task> of the latest verified baseline; the integration of P, A, B gives baselines 1..3; C starts on the
baseline holding both; C's scripted build breaks the protected add test (JSON `sum`), which passed in the signed
integration verification of baseline 3: the controller observes PASS_TO_PASS_FAILED from that history (REGRESSION,
INTEGRATION baseline), C02 records the start checkpoint, D stays BLOCKED, and the process dies before the repair is
launched. Process 2: a fresh plane on the same files (C02.7 recovery through ControlPlane.start) re-composes the same
regression state (start checkpoint, checkout record, baseline, D blocked); the repair RESTARTs from C02's exact start
checkpoint and the Pi adapter restores it into C's checkout before the container boots (the repair's candidate is the
baseline-3 tree plus C's module, without the regressing run's stray file); D is leased only on baseline 4 (C's repair
merged). What is still a stand-in: the model (ScriptedAgent), the human QA / source / requirement reviewers of a
scripted trial (TrialSourceReviewer, TrialRequirementReviewer, dev_qa_register: labelled DEVELOPMENT), the agent
sandboxes and verification run in containers (CONTAINER_NOT_MICROVM, not microVM: KVM runner only), the clock is the
trial's synthetic clock; the human QA decision closing a defect ticket that only records the merge tree's pending
source review (scripted_qa_closes_pending_review_tickets, through ProductValidationService.close_ticket).

Production defects found on this path and fixed at the root (failing first on unchanged source):
1. A dependant was leased before its dependency's merge was reconciled into a verified baseline (asmh.sched.scheduler
   no_unreconciled_dependent_intent read only LIVE MERGE intents): while the merge request waited for its merge-tree
   verification (no intent yet) or once its intent was CONFIRMED but not reconciled, the dependant's checkout was the
   PREVIOUS baseline, without the dependency's work (observed: A and B both started on baseline 0, without P).
2. The container / Pi adapter ignored the K1 RESTART checkpoint (AdapterBase._launch "restart from
   request['checkpoint']"): a confirmed regression's repair booted on the regressed work tree; the earlier trial tests
   restored a copy into a scratch directory only.
3. ControlPlane.integrates read only this process's composition: a plane started again on the same store before (or
   without) composing the project's integration controller handed a new build task of an integrated project the
   shared development clone (PiTrial._task_workspace's fallback, ~592, meant only for a project that never integrated).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.adapters.api import PiTrial
from asmh.adapters.pi.model_channel import unix_transport
from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from asmh.security.api import RunRequirements
from asmh.security.model_routes import ScriptedTransport
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_cp27_cr0030_integration_baseline import BUILDER
from tests.dev.test_cp29_trial_task_checkout import PROFILE_DOC, assert_checkout_of, tdag  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import store  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
from tests.dev.test_runflow import AllowAll, pinned_routing
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------ helpers on the cp29 trial plane (tdag)
def request_merge(pl, tid):
    sha = pl.results[pl.data(tid)["current_run_id"]]["commit"]
    return pl.ctl.request(tid, {"source_branch": f"task/{tid}", "target_branch": "main", "commit": sha},
                          requester=BUILDER)


def mr_status(pl, mr):
    with pl.p.store.read() as u:
        return thaw(u.projections.get("record:merge_request", mr).data)["status"]


def intent_state(pl, mr):
    with pl.p.store.read() as u:
        iid = thaw(u.projections.get("record:merge_request", mr).data)["intent"]
        return u.projections.get("side_effect_intent", iid).state


def refusal_of(pl, tid):
    """Why the scheduler would not make the task ready (T01) or lease it (T03) now: the engine's dry run of the
    transition's own guards (empty: enabled)."""
    from asmh.core.api import Command
    from asmh.sched.scheduler import SCHEDULER
    t = pl.p.proj("task", tid)
    cmd = Command(machine="task", subject_id=tid, transition_id="T03" if t.state == "READY" else "T01",
                  expected_version=t.version, actor=SCHEDULER, idempotency_key=f"probe-{tid}-{t.version}",
                  project_id=pl.p.prj)
    return "; ".join(pl.p.eng.check(cmd))


def held_back(pl, tid, ticks=2):
    for _ in range(ticks):
        pl.sched.tick()
        if pl.state(tid) not in ("PENDING", "BLOCKED", "READY"):
            return False
    return pl.start_tree(tid) is None


# ------------------------------------------------------------------ the dependency merge gate (FR-CP-06, S1.17.8)
@needs_grader
@pytest.mark.parametrize("window", ["requested", "merged-not-reconciled"])
def test_a_dependant_is_not_leased_before_its_dependencys_merge_is_reconciled_into_a_verified_baseline(tdag, window):
    """B depends on A. A is verified (SUCCEEDED) and its merge requested; until the integration controller has
    reconciled that merge into a verified baseline B is never leased (else its checkout is the PREVIOUS baseline,
    without A's work: observed on the real Pi DAG trial, where both dependants of the first build started on baseline
    0). Windows: the request is open (no MERGE intent yet), and the MERGE intent is CONFIRMED but not reconciled.
    Then B is leased on the baseline that holds A."""
    pl = tdag
    pl.verified(pl.a, files={"a_feature.py": "A = 1\n"}, note="A adds a module")
    mr = request_merge(pl, pl.a)
    wk = pl.worker()
    if window == "merged-not-reconciled":
        (a,) = [x for x in wk.work(pl.p.prj) if x.get("merge_request") == mr]
        assert a["action"] == "AUTHORISED", a
        pl.p.clock.advance(seconds=5)
        pl.p.cp.dispatcher.drain()
        assert intent_state(pl, mr) == "CONFIRMED" and mr_status(pl, mr) == "AUTHORISED"
    assert held_back(pl, pl.b)  # AT-FR-VR-09: NEGATIVE dag-dependant-not-leased-before-dependency-merge-reconciled
    assert "not reconciled into a verified baseline" in refusal_of(pl, pl.b), refusal_of(pl, pl.b)
    for _ in range(2):
        (a,) = [x for x in wk.work(pl.p.prj) if x.get("merge_request") == mr]
        if a["action"] == "MERGED":
            break
        pl.p.clock.advance(seconds=5)
        pl.p.cp.dispatcher.drain()
    assert a["action"] == "MERGED", a
    (b1,) = pl.baselines()
    pl.lease(pl.b)
    st = assert_checkout_of(pl, pl.b, b1)
    assert (pl.ws(pl.b) / "a_feature.py").read_text() == "A = 1\n" and st["verified_baseline"]["id"] == b1["id"]  # AT-FR-VR-09: POSITIVE dag-dependant-starts-on-baseline-holding-its-dependency


@needs_grader
def test_the_dependency_merge_gate_trusts_only_a_reconciled_merge_with_the_controllers_baseline(tdag):
    """Trust anchor of the gate: the dependency's record:merge_request projections in ITS project (written by D's
    integration controller; any request of the dependency that is neither SUPERSEDED nor MERGED-with-its-baseline holds
    the dependant: fail closed) and, for a MERGED request, the record:verified_baseline of that project naming it,
    written ONCE by the integration controller (its event-log provenance). A dependency with no merge request at all is
    not gated (CR-0026 single-dependency start on the dependency's verified tree, a plane without merges).
    Probes, each after A's merge was reconciled into b1 (the control: B leasable): EMPTY (an extra request record of A
    with no status), ABSENT (an extra request of A MERGED by the controller identity, no baseline names it: a crash
    between reconcile and the baseline record), OLDER COPY (A's request re-put as AUTHORISED), ALTERNATE ROOT (that
    rollback plus a MERGED request and controller baseline of ANOTHER project naming A), ALTERED with its own metadata
    (b1 re-put unchanged by another writer): B is held in every case."""
    pl = tdag
    pl.verified(pl.a, files={"a_feature.py": "A = 1\n"}, note="A adds a module")
    mr = request_merge(pl, pl.a)
    eng, prj = pl.p.eng, pl.p.prj
    svc = {"id": "asmh-control-plane", "kind": "service"}
    cand = pl.data(pl.a)["verification_job"]["candidate"]
    wk = pl.worker()
    for _ in range(3):
        acts = [x for x in wk.work(prj) if x.get("merge_request") == mr]
        if acts and acts[0]["action"] == "MERGED":
            break
        pl.p.clock.advance(seconds=5)
        pl.p.cp.dispatcher.drain()
    assert mr_status(pl, mr) == "MERGED"
    (b1,) = [b for b in pl.baselines() if b.get("merge_request") == mr]
    assert refusal_of(pl, pl.b) == ""                                   # control: reconciled, b1 by the controller

    def put(kind, rid, data, *, project=prj, actor=svc, key):
        with pl.p.store.read() as u:
            p = u.projections.get(f"record:{kind}", rid)
        eng.put_record(kind, rid, data, project_id=project, actor=actor, idempotency_key=key,
                       expected_version=p.version if p is not None else 0)
    held = {}
    put("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC01", {"task": pl.a}, key="empty")
    held["empty"] = held_back(pl, pl.b)
    put("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC01", {"task": pl.a, "status": "SUPERSEDED"}, key="empty-x")
    put("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC02", {"task": pl.a, "status": "MERGED",
                                                             "requested_commit": cand},
        actor=INTEGRATION_CONTROLLER, key="absent")
    held["absent"] = held_back(pl, pl.b)
    put("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC02", {"task": pl.a, "status": "SUPERSEDED"}, key="absent-x")
    with pl.p.store.read() as u:
        good = thaw(u.projections.get("record:merge_request", mr).data)
    good.pop("project_id", None)
    put("merge_request", mr, dict(good, status="AUTHORISED"), actor=INTEGRATION_CONTROLLER, key="older")
    held["older-copy"] = held_back(pl, pl.b)
    other = "prj_01MAGF3SFED2JNDM37MP1JND02"
    put("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC03", {"task": pl.a, "status": "MERGED",
                                                             "requested_commit": cand},
        project=other, actor=INTEGRATION_CONTROLLER, key="other")
    put("verified_baseline", "art_01MAGF3SFETVCHQ0ERFXDPMC04",
        {"commit": cand, "tree": b1["tree"], "merge_request": "art_01MAGF3SFETVCHQ0ERFXDPMC03", "sequence": 1,
         "evidence": list(b1["evidence"])}, project=other, actor=INTEGRATION_CONTROLLER, key="other-b")
    held["alternate-root"] = held_back(pl, pl.b)
    put("merge_request", mr, good, actor=INTEGRATION_CONTROLLER, key="restore")
    assert refusal_of(pl, pl.b) == ""                                   # put back: the control holds again
    with pl.p.store.read() as u:
        b1data = thaw(u.projections.get("record:verified_baseline", b1["id"]).data)
    b1data.pop("project_id", None)
    put("verified_baseline", b1["id"], b1data, actor=svc, key="altered")
    held["altered"] = held_back(pl, pl.b)
    assert held == dict.fromkeys(("empty", "absent", "older-copy", "alternate-root", "altered"), True), held  # AT-FR-VR-09: NEGATIVE dag-merge-gate-untrusted-settlement-holds-dependant
    assert "not reconciled into a verified baseline" in refusal_of(pl, pl.b)


# ------------------------------------------------------------------ no integrated project downgrades (trial.py ~592)
def _bind(cp, tmp, repo):
    """A FRESH process's PiTrial bound on a fresh plane over the same store, exactly as the cp29 trial plane binds it
    (no workspace=), but WITHOUT the plane composing the project's integration controller (a restarted driver whose
    verification plane is not composed yet, or another driver)."""
    (tmp / "model2").mkdir(parents=True)
    trial = PiTrial(root=tmp / "trial", model_profiles=[PROFILE], clock=lambda: cp.clock.dt(), probe=False,
                    require_qualification=False)
    cp.run_work_tree_of = None
    trial.bind(cp, model_gateway_for=cp.model_gateway_for(
                   ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                   transports={ROUTE.name: ScriptedTransport(unix_transport(tmp / "model2" / "m.sock"))},
                   requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"}))),
               run_identity=cp.run_identity(IF.RUN_KEYS, "k1"), policy=AllowAll(),
               policy_bundle=lambda r: POLICY_BUNDLE,
               routing=pinned_routing(served=lambda prov, mid: mid in ROUTE.gateway.prices),
               profile_document=PROFILE_DOC, gateway_allows=lambda dc: True, state_dirs=(str(tmp / "state2"),),
               repo_of=lambda pid: repo, qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])
    cp.checkpoints.workspace_of = cp._run_tree_of_run
    return trial


class _P:
    """A committed projection as ReadView returns it (entity id, data, version, last event seq)."""
    def __init__(self, eid, data, version=1, last_seq=1):
        self.entity_id, self.data, self.version, self.last_seq = eid, data, version, last_seq


class _Ev:
    def __init__(self, seq, actor):
        self.seq, self.envelope = seq, {"actor": actor}


class _View:
    """The three ReadView reads unreconciled_merge makes, over fixed projections and event provenance."""
    def __init__(self, mrs, baselines, provenance):
        self._p = {"record:merge_request": mrs, "record:verified_baseline": baselines}
        self._prov = provenance

    def projection(self, kind, eid):
        return _P(eid, {"project_id": "prj_x"}) if kind == "task" else None

    def projections(self, kind):
        return list(self._p.get(kind, ()))

    def record_provenance(self, kind, eid):
        return self._prov[eid]


MERGE_HISTORIES = {          # earlier request status(es) of the dependency, then whether the dependant is released
    "refused-then-merged": (["REFUSED", "MERGED"], True),
    "superseded-then-merged": (["SUPERSEDED", "MERGED"], True),
    "refused-only": (["REFUSED"], False),
    "superseded-only": (["SUPERSEDED"], False),
    "mismatch-and-merged": (["MISMATCH", "MERGED"], False),
    "awaiting-and-merged": (["AWAITING_VERIFICATION", "MERGED"], False),
    "unknown-status": (["SOMETHING_NEW", "MERGED"], False),
}


@pytest.mark.parametrize("history", sorted(MERGE_HISTORIES))
def test_the_dependency_merge_gate_settles_only_on_a_merged_request_and_no_open_one(history):
    """A dependency's requests that ended without merging (SUPERSEDED, REFUSED, EVIDENCE_NOT_CURRENT, INTENT_ABORTED)
    neither hold nor release the dependant; a MERGED request with the controller's once-written baseline releases it,
    unless another request is still open (AWAITING_VERIFICATION / AUTHORISED), MISMATCH, or in a status the gate does
    not know (fail closed); only closed requests: held (the dependency's work is in no verified baseline)."""
    from asmh.sched.scheduler import unreconciled_merge
    statuses, released = MERGE_HISTORIES[history]
    mrs = [_P(f"art_mr{i}", {"project_id": "prj_x", "task": "tsk_dep", "status": st}) for i, st in enumerate(statuses)]
    merged = [m.entity_id for m in mrs if m.data["status"] == "MERGED"]
    bls = [_P(f"art_b{i}", {"project_id": "prj_x", "merge_request": mid}, last_seq=10 + i) for i, mid in enumerate(merged)]
    view = _View(mrs, bls, {b.entity_id: [_Ev(b.last_seq, INTEGRATION_CONTROLLER)] for b in bls})
    why = unreconciled_merge(view, "tsk_dep")
    if released:
        assert why is None, why  # AT-FR-VR-09: POSITIVE dag-merge-gate-merged-request-releases-despite-closed-ones
        return
    assert why, history  # AT-FR-VR-09: NEGATIVE dag-merge-gate-open-or-unmerged-request-holds


@needs_grader
def test_an_integrated_project_never_downgrades_to_the_shared_workspace_on_a_plane_without_its_controller(tdag,
                                                                                                         tmp_path):
    """The dev fallback (PiTrial._task_workspace: the shared projects/<project> clone) is for a project that never
    integrated. A merged it through D's controller (baseline 0 and 1 recorded); a fresh plane on the same store whose
    composition has not (yet) composed that controller binds the trial runtime and leases B: B gets its OWN checkout of
    the latest verified baseline (b1, A's work in it), never the shared clone of the repository's main (pre-fix:
    `projects/<project>`, C02 start tree on it, no verified baseline named, so a regression of B unconfirmed)."""
    pl = tdag
    pl.verified(pl.a, files={"a_feature.py": "A = 1\n"}, note="A adds a module")
    b1 = pl.merge(pl.a)
    p2 = IF.Platform(pl.p.store, clock=pl.p.clock, evidence=pl.evidence)
    p2.prj = pl.p.prj
    assert p2.cp._integration == {}                                    # no controller composed in this process
    trial = _bind(p2.cp, tmp_path / "second", pl.host.repo)
    try:
        p2.cp.scheduler(p2.prj).tick()
        assert pl.state(pl.b) == "LEASED"
        run = pl.data(pl.b)["current_run_id"]
        got = trial.workspace_of(run)
        assert got == {"ref": f"inc/{pl.b}", "mode": "rw"}, got  # AT-FR-VR-09: NEGATIVE dag-integrated-project-never-uses-shared-workspace
        assert not (trial.workspace_path(p2.prj) / ".git").exists()
        ws = trial.run_workspace_path(run)
        assert (ws / "a_feature.py").read_text() == "A = 1\n"
        with pl.p.store.read() as u:
            st = thaw(u.projections.get("record:start_tree", pl.b).data)
        assert st["verified_baseline"]["id"] == b1["id"] and st["workspace"] == str(ws.resolve())
    finally:
        trial.close()


@pytest.mark.parametrize("probe", ["absent", "alternate-root", "empty", "altered", "older-copy", "controller"])
def test_the_integrated_decision_reads_durable_records_of_the_project_only(store, probe):
    """Trust anchor of ``ControlPlane.integrates`` (the decision PiTrial._task_workspace takes between a build task's
    own verified-baseline checkout and the development shared clone): the plane's composed controller, else ANY
    record:verified_baseline or record:merge_request of THIS project in the event log (raw, any writer: a record can
    only make more starts go through the verified checkout, which refuses an untrusted baseline, never fewer).
    ABSENT (no record: a development project that never integrated keeps the shared clone), ALTERNATE ROOT (records of
    another project only), EMPTY (one empty merge_request record of this project), ALTERED (a baseline record of this
    project by another writer), controller (the composed controller, no record yet: baseline 0 not recorded)."""
    p = IF.Platform(store)
    eng, svc = p.cp.engine, {"id": "asmh-control-plane", "kind": "service"}
    mine, other = "prj_01MAGF3SFED2JNDM37MP1JND01", "prj_01MAGF3SFED2JNDM37MP1JND02"
    if probe == "alternate-root":
        eng.put_record("verified_baseline", "art_01MAGF3SFETVCHQ0ERFXDPMC04", {"sequence": 1}, project_id=other,
                       actor=INTEGRATION_CONTROLLER, idempotency_key="o")
        eng.put_record("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC03", {"task": "tsk_x"}, project_id=other,
                       actor=INTEGRATION_CONTROLLER, idempotency_key="om")
    if probe == "empty":
        eng.put_record("merge_request", "art_01MAGF3SFETVCHQ0ERFXDPMC01", {}, project_id=mine, actor=svc,
                       idempotency_key="e")
    if probe == "altered":
        eng.put_record("verified_baseline", "art_01MAGF3SFETVCHQ0ERFXDPMC05", {"sequence": 5}, project_id=mine,
                       actor=svc, idempotency_key="a")
    if probe == "older-copy":                           # a baseline record rolled back (re-put): still recorded
        eng.put_record("verified_baseline", "art_01MAGF3SFETVCHQ0ERFXDPMC05", {"sequence": 2}, project_id=mine,
                       actor=INTEGRATION_CONTROLLER, idempotency_key="v1")
        eng.put_record("verified_baseline", "art_01MAGF3SFETVCHQ0ERFXDPMC05", {"sequence": 1}, project_id=mine,
                       actor=INTEGRATION_CONTROLLER, idempotency_key="v2", expected_version=1)
    if probe == "controller":
        p.cp._integration[mine] = object()               # the composed controller (ControlPlane.integration_controller)
    want = probe in ("empty", "altered", "older-copy", "controller")
    assert p.cp.integrates(mine) is want  # AT-FR-VR-09: NEGATIVE dag-integrated-decision-durable-project-records
    assert p.cp.integrates(other) is (probe == "alternate-root")


# ------------------------------------------------------------------ the K1 RESTART restores its checkpoint (K1 s4)
def _git(ws, *a):
    import subprocess
    return subprocess.run(["git", "-C", str(ws), *a], check=True, capture_output=True, text=True).stdout.strip()


def _restart_world(tmp_path, cls):
    """A builder's increment work tree inc/<task> as C02 leaves it after a confirmed regression: the verified start
    tree (server.py GOOD) recorded as a RUN checkpoint snapshot (asmh.core.checkpoints.snapshot, the commit C02's
    tag_start records), then the regressing run's commit (server.py BAD) and an untracked leftover on top."""
    from asmh.core.checkpoints import snapshot
    from tests.dev.test_agent_run_launch import Recorder, _adapter
    from asmh.adapters.workspaces import run_profile
    rt = Recorder()
    a = _adapter(cls, tmp_path, rt, run_profile({"kind": "IMPLEMENTATION", "role": "builder"}))
    task = "tsk_01QPRBQPRBQPRBQPRBQPRBQPRB"
    ws = tmp_path / "ws" / "inc" / task
    ws.mkdir(parents=True)
    _git(ws, "init", "-q")
    (ws / "server.py").write_text("GOOD = 1\n")
    (ws / "lib.py").write_text("LIB = 1\n")
    _git(ws, "add", "-A")
    _git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "verified baseline")
    snap = snapshot(ws, f"refs/asmh/start/{task}", None, "start checkpoint")
    (ws / "server.py").write_text("BAD = 1\n")
    (ws / "lib.py").unlink()
    _git(ws, "add", "-A")
    _git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "regressing run")
    (ws / "leftover.py").write_text("UNVERIFIED = 1\n")
    head = _git(ws, "rev-parse", "HEAD")
    req = {"run_id": "run_01QPRBQPRBQPRBQPRBQPRBQPR2", "task_id": task, "role": "builder", "task_kind": "IMPLEMENTATION",
           "mode": "RESTART", "workspace": {"ref": f"inc/{task}", "mode": "rw"},
           "checkpoint": {"seq": 3, "workspace_commit": snap, "context_bundle_digest": "sha256:" + "0" * 64}}
    return a, rt, ws, snap, head, req


@pytest.mark.parametrize("cls", ["container", "pi"])
def test_a_restart_runs_on_its_restored_checkpoint_never_on_the_regressed_work_tree(tmp_path, cls):
    """K1 s4 / FR-VR-09 "restore the last checkpoint whose evidence was all PASS": the runtime adapter's _launch of a
    RESTART (AdapterBase contract: "Start (or restart from request['checkpoint'])") restores the checkpoint's tree into
    the run's work tree before the sandbox boots. Pre-fix the container and Pi adapters ignored the checkpoint: the
    repair run of a confirmed regression booted on the regressed work tree (BAD server, leftover file), so nothing was
    restored on the real runtime path (the trial tests restored a copy into a scratch directory only)."""
    from asmh.adapters.container.adapter import ContainerAdapter
    from asmh.adapters.pi.adapter import PiAdapter
    from asmh.core.checkpoints import tree_digest
    a, rt, ws, snap, head, req = _restart_world(tmp_path, {"container": ContainerAdapter, "pi": PiAdapter}[cls])
    a._launch(req, b"{}")
    assert len(rt.started) == 1
    assert (ws / "server.py").read_text() == "GOOD = 1\n" and (ws / "lib.py").exists() and not (ws / "leftover.py").exists()  # AT-FR-VR-09: POSITIVE dag-restart-work-tree-is-the-restored-checkpoint
    assert _git(ws, "write-tree") == _git(ws, "rev-parse", f"{snap}^{{tree}}")         # index = the checkpoint tree
    assert _git(ws, "diff", "--name-only") == "" and _git(ws, "ls-files", "--others", "--exclude-standard") == ""
    assert _git(ws, "rev-parse", "HEAD") == head            # the branch is kept: the repair commits on top
    with __import__("tempfile").TemporaryDirectory() as d:
        import shutil
        shutil.copytree(ws, f"{d}/c", symlinks=True)
        _git(f"{d}/c", "add", "-A")
        _git(f"{d}/c", "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "repair")
        assert tree_digest(Path(f"{d}/c"), "HEAD") == tree_digest(ws, snap)


@pytest.mark.parametrize("probe", ["absent", "empty", "not-a-commit", "altered"])
def test_a_restart_whose_checkpoint_cannot_be_restored_never_boots(tmp_path, probe):
    """Fail closed. Trust anchor of the restore: the K1 start request's checkpoint (built by C's RequestBuilder from
    the RUN checkpoint record C02 wrote, chosen by A's run.create_restart against the start tree) and the work tree's
    own Git object store (content-addressed; the agent can write the tree but not forge an object under a hash).
    ABSENT / ALTERNATE ROOT (a commit this work tree does not hold: pruned, or another repository's), EMPTY (a checkpoint
    without a work-tree commit), not a commit (a tree id), ALTERED (the snapshot's blob object corrupted in the work
    tree's store): refused before anything boots; the ABSENT, EMPTY and not-a-commit cases leave the tree untouched."""
    from asmh.adapters.container.adapter import ContainerAdapter
    from asmh.adapters.sdk import LaunchRefused
    a, rt, ws, snap, head, req = _restart_world(tmp_path, ContainerAdapter)
    cp = req["checkpoint"]
    if probe == "absent":
        cp["workspace_commit"] = "1" * 40
    elif probe == "empty":
        cp["workspace_commit"] = ""
    elif probe == "not-a-commit":
        cp["workspace_commit"] = _git(ws, "rev-parse", "HEAD^{tree}")
    else:
        blob = _git(ws, "rev-parse", f"{snap}:lib.py")
        obj = ws / ".git" / "objects" / blob[:2] / blob[2:]
        obj.chmod(0o644)
        obj.write_bytes(b"corrupted")
    with pytest.raises(LaunchRefused):
        a._launch(req, b"{}")
    assert rt.started == []  # AT-FR-VR-09: NEGATIVE dag-unrestorable-restart-never-boots
    if probe != "altered":
        assert (ws / "server.py").read_text() == "BAD = 1\n" and _git(ws, "rev-parse", "HEAD") == head


# ================================================================== the real Pi DAG trial (E03/E05, CP26-05)
class ProcessLost(BaseException):
    """The trial process died here (nothing after it ran); everything committed stays on disk."""


DAG = (("impl-p", ()), ("impl-a", ("impl-p",)), ("impl-b", ("impl-p",)), ("impl-c", ("impl-a", "impl-b")),
       ("impl-d", ("impl-c",)))
REGRESSED_SERVER = IF.TRIAL_SERVER.replace('{"sum": n, "result": n}', '{"sum": n + 1, "result": n}')


def _dag_planning(p, t):
    """The planner's task graph: P carries the whole first product (CR-0019: every other build depends on it before
    the first merge); A and B extend it independently; C depends on both; D depends on C."""
    refs = thaw(p.task_of("DESIGN").data["requirement_refs"])
    items = [dict(IF.build_item(refs[0]["id"], getattr(p, "task_budget", IF.BUDGET)), client_ref=ref,
                  depends_on=list(deps), requirement_refs=refs, acceptance_criteria_refs=sorted(p.criteria()),
                  completion_check=f"{ref}: the add service's protected tests pass") for ref, deps in DAG]
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    return [("task_graph.update", "task", {
        "objectives": ["o1"], "add_tasks": items, "remove_task_ids": [],
        "capabilities": [{"id": "CAP-1", "name": "approve expense", "requirement_refs": refs}],
        "planning_cycle": {"candidates": [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1",
                                           "signals": sig}]}})]


SCRIPT = {**IF.TRIAL_SCRIPT, "PLANNING": _dag_planning}


def build_tasks(p):
    return {t.data["client_ref"]: t for t in p.tasks("IMPLEMENTATION")}


def start_checkpoints_of(p, tid):
    with p.store.read() as u:
        return [dict(thaw(c.data), id=c.entity_id) for c in u.projections.list("record:checkpoint")
                if c.data.get("task_id") == tid and c.data.get("start_of")]


def dag_build(p, t):
    """The scripted builder of one DAG task (the model double's tool calls): the whole product, the task's own module,
    commit, merge.request. C's FIRST build (before its regression is recorded) breaks the add endpoint's JSON `sum`
    (the protected tests' Then) and adds a stray module; its repair (after the start checkpoint is recorded) writes the
    good product and its module only, so a repair that was not restored would still carry the stray module."""
    from tests.dev import test_verify_service as TVS
    ref = t.data["client_ref"]
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **IF.TRIAL_FILES}
    if ref != "impl-p":
        files[f"{ref[5:]}_feature.py"] = f"FEATURE = {ref!r}\n"
    if ref == "impl-c" and not start_checkpoints_of(p, t.entity_id):
        files["server.py"] = REGRESSED_SERVER
        files["regressed_extra.py"] = "STRAY = 1\n"
    acts = [("write", k, v) for k, v in files.items()] + [("commit", f"build {ref} {t.entity_id}")]
    acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                         "commit": "{{commit}}"}))
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return acts + [("claim", crit, "a manager can approve a pending expense"), ("text", f"Built {ref}.")]


PENDING_REVIEW = "NOT_RUN (UNVERIFIABLE) no judge qualified for rubric family 'code-review': awaiting a human review"
SCRIPTED_QA = {"kind": "human", "id": "rita"}          # DIRECTORY: a human with the reviewer role (TrialSourceReviewer)
CLOSED_BY_SCRIPTED_QA: list = []


def scripted_qa_closes_pending_review_tickets(p):
    """DEVELOPMENT stand-in for the human QA decision FR-VR-38 asks for (like TrialSourceReviewer for the source
    review): when the integration target moves after a candidate's own tree was reviewed, the new merge tree's first
    session is UNVERIFIABLE only because ITS human source review is still pending, and D's comparison with the
    candidate alone (PASS) opens a REGRESSION_AFTER_INTEGRATION ticket that only a person closes (out of this
    checkpoint's scope: reported). The synthetic reviewer closes exactly such a ticket (its only reproduction is the
    pending review), through ProductValidationService.close_ticket, which itself requires a later PASS session of the
    same stage and subject in which the defect did not recur; any other ticket stays open."""
    pv = getattr(getattr(p, "plane", None), "product", None)
    if pv is None:
        return
    svc = pv.service(p.prj)
    for tid in svc.open_mandatory_defects():
        rec = svc.tickets[tid].record
        repro = (rec.get("reproduction") or {}).get("candidate") or []
        if rec.get("class") != "REGRESSION_AFTER_INTEGRATION" or not repro \
                or not all(str(r).startswith(f"check dev-prohibition-review: {PENDING_REVIEW}") for r in repro):
            continue
        try:
            svc.close_ticket(tid, dict(SCRIPTED_QA), "the merge tree's own human source review was pending; "
                                                     "re-checked PASS on the same tree (scripted trial reviewer)")
        except (ValidationError, PolicyDenied):
            continue                                    # no later PASS session yet: stays open
        CLOSED_BY_SCRIPTED_QA.append(tid)


class DagRuntime(IF.PiRuntime):
    """The trial's PiRuntime (real Pi containers, ScriptedAgent the only double) with DAG build plans. A build plan is
    fixed when its run is launched (a repair run of the same task gets a fresh plan from committed state). `stop`
    (rt -> reason | None) is the process dying at the top of a launcher turn; `first` sees the plane of a fresh process
    once, before its first launch."""
    stop = None
    first = None

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.planned: dict = {}
        self._seen = False

    def launch_all(self, pid):
        if not self._seen and DagRuntime.first is not None:
            self._seen = True
            DagRuntime.first(self)
        why = DagRuntime.stop(self) if DagRuntime.stop is not None else None
        if why:
            raise ProcessLost(why)
        scripted_qa_closes_pending_review_tickets(self.p)
        for t in self.p.tasks():
            run = t.data.get("current_run_id")
            if t.state == "LEASED" and run and self.planned.get(t.entity_id) not in (None, run):
                self.plans.pop(t.entity_id, None)              # a new run of the task: plan it afresh
                if self.agent is not None:
                    for k in [k for k in self.agent._plans if k[1] == t.entity_id]:
                        self.agent._plans.pop(k)
        return super().launch_all(pid)

    def plan(self, t):
        if t.data.get("kind") == "IMPLEMENTATION":
            self.planned[t.entity_id] = t.data.get("current_run_id")
            return dag_build(self.p, t)
        return super().plan(t)


def baselines_of(p):
    with p.store.read() as u:
        return sorted((dict(thaw(b.data), id=b.entity_id, seq=b.last_seq) for b in
                       u.projections.list("record:verified_baseline") if b.data.get("project_id") == p.prj),
                      key=lambda b: b["sequence"])


def record(p, kind, eid):
    with p.store.read() as u:
        x = u.projections.get(kind, eid)
    return None if x is None else {k: v for k, v in thaw(x.data).items() if k != "project_id"}


def latest_before(bls, seq):
    """The project's latest verified baseline committed before event `seq` (what a checkout at that point gets)."""
    return max((b for b in bls if b["seq"] < seq), key=lambda b: b["sequence"])


def files_of(repo, commit):
    from tests.dev.test_cp26_at_fr_vr_09_regression import git
    return set(git(repo, "ls-tree", "-r", "--name-only", commit).split())


@needs_grader
def test_a_real_pi_dag_regression_is_restored_holds_its_dependant_and_is_recomposed_after_a_restart(  # noqa: F811
        base_registry, tmp_path, producer, verifier, pi_image, monkeypatch):
    """See the module docstring (the composed trial). Two processes on one SQLite store, B's evidence stores and D's
    persistent protected store: process 1 runs the DAG until C's regression is routed and dies before the repair is
    launched; process 2 composes a fresh plane on the same files (C02.7 recovery first) and drives the same project on
    until D is leased."""
    from asmh.core.api import SqliteStateStore
    from asmh.core.checkpoints import tree_digest
    from asmh.verify.attempts import attempts_of
    monkeypatch.setattr(IF, "PiRuntime", DagRuntime)
    db, work, evd = tmp_path / "trial.db", tmp_path / "w", tmp_path / "ev"
    evd.mkdir()
    kw = dict(script=SCRIPT, rounds=900, work=work, merges=True, policy_registry=base_registry, pi=True,
              persistent=True, conductor_opts={"wall_limit_s": 3600.0})   # six Pi tasks, retries under host load

    def c_routed(rt):
        c = build_tasks(rt.p).get("impl-c")
        return "C's regression routed" if c is not None and start_checkpoints_of(rt.p, c.entity_id) else None
    # ---------------------------------------------------------------- process 1
    DagRuntime.stop, DagRuntime.first = c_routed, None
    CLOSED_BY_SCRIPTED_QA.clear()
    sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
    try:
        try:
            _, rec1, _, _ = IF.trial(sstore, evidence=ev, **kw)
        except ProcessLost as lost:
            p, _ = lost.trial_plane
        else:
            pytest.fail(f"process 1 ended before C's regression was routed: {rec1.outcome} {rec1.blockers}")
        prj, host = p.prj, p.product_repo
        T = {r: t.entity_id for r, t in build_tasks(p).items()}
        assert set(T) == {"impl-p", "impl-a", "impl-b", "impl-c", "impl-d"}
        bls = baselines_of(p)
        assert [b["sequence"] for b in bls] == [0, 1, 2, 3], bls
        # CR-0035: baseline 0 from the evaluation operator's GRANTED DISCOVERY decision, accepted as the plane's
        # composed delegate on this evaluation project only
        b0 = bls[0]
        apr = record(p, "approval", b0["basis"]["approval_id"])
        assert b0["basis"]["kind"] == "OWNER_ACCEPTED_INTAKE" and apr["kind"] == "DISCOVERY" and p.cp.operator_allowed(prj)
        assert apr["approver"]["kind"] == "service" and b0["intake"] == "GREENFIELD_EMPTY_INITIAL_COMMIT", apr["approver"]
        by_mr = {b["sequence"]: record(p, "record:merge_request", b["merge_request"])["task"] for b in bls[1:]}
        assert by_mr[1] == T["impl-p"] and {by_mr[2], by_mr[3]} == {T["impl-a"], T["impl-b"]}, by_mr
        b3 = bls[3]
        assert {"a_feature.py", "b_feature.py"} <= files_of(host, b3["commit"])  # AT-FR-VR-09: POSITIVE dag-integration-of-a-then-b-holds-both
        # every build ran in its OWN checkout inc/<task> of the latest verified baseline at its lease
        for ref in ("impl-p", "impl-a", "impl-b", "impl-c"):
            tid = T[ref]
            inc, st = record(p, "record:increment_workspace", tid), record(p, "record:start_tree", tid)
            b = latest_before(bls, p.proj("record:start_tree", tid).last_seq)       # the baseline at its checkout
            assert inc["ref"] == f"inc/{tid}" and inc["workspace_commit"] == b["commit"] == st["head"], (ref, inc, st)
            assert st["workspace"] == str((work / "pi" / "inc" / tid).resolve())
            if b["sequence"] >= 1:     # leased only once that baseline existed (P: baseline 0 is recorded at its checkout)
                assert st["verified_baseline"]["id"] == b["id"] and b["seq"] < st["lease_seq"], (ref, st, b)
            else:
                assert ref == "impl-p" and b["id"] == bls[0]["id"], (ref, b)
        assert record(p, "record:start_tree", T["impl-a"])["verified_baseline"]["id"] == bls[1]["id"]
        stc = record(p, "record:start_tree", T["impl-c"])
        assert stc["verified_baseline"]["id"] == b3["id"] and stc["head"] == b3["commit"]  # AT-FR-VR-09: POSITIVE dag-dependant-builds-on-baseline-holding-both
        # the confirmed PASS_TO_PASS regression, observed from the signed history of b3's integration verification
        c = thaw(p.proj("task", T["impl-c"]).data)
        lf = c["last_failure"]
        base = lf["regression_baseline"]
        assert "PASS_TO_PASS_FAILED" in lf["observed"] and (base["kind"], base["verified_baseline"], base["commit"]) \
            == ("INTEGRATION", b3["id"], b3["commit"]), lf  # AT-FR-VR-09: POSITIVE dag-real-regression-confirmed-from-verified-history
        (att,) = [a for a in attempts_of(p.eng, prj) if a["id"] == b3["integration"]["attempt_id"]]
        assert att["status"] == "EXECUTED" and not att["problems"] and att["data"]["subject"]["id"] == b3["merge_request"]
        regressed = set(lf["pass_to_pass"])
        assert regressed and all(x["outcome"] == "PASS" for o in regressed for x in att["data"]["tests"][o]), att
        assert att["data"]["evidence_ids"], att
        for eid in sorted(att["data"]["evidence_ids"].values()):   # signed by the controller's synthetic dev key
            v = verifier.verify_evidence(ev.store(prj).envelope(eid))
            assert v.signer_identity == "asmh-verification-controller" and v.record["result"]["outcome"] == "PASS"  # AT-FR-VR-09: POSITIVE dag-verified-history-is-signed
        (rec,) = start_checkpoints_of(p, T["impl-c"])
        assert rec["start_of"]["verified_baseline"] == b3["id"] and base["restore"]["seq"] == rec["seq"]
        assert rec["workspace_snapshot_digest"] == tree_digest(host, b3["commit"])
        assert p.state("task", T["impl-d"]) == "BLOCKED"  # AT-FR-VR-09: NEGATIVE dag-real-dependant-blocked-on-regression
        before = {"rec": rec, "inc": record(p, "record:increment_workspace", T["impl-c"]), "start_tree": stc,
                  "run": c["current_run_id"], "baseline": base}
        carry = {"project": prj, "clock": p.clock,
                 "agents": {"repos": dict(p.repos), "done": set(), "outputs": {}, "results": {}}}
    finally:
        ev.close()
        sstore.close()
    del p
    # ---------------------------------------------------------------- process 2: a fresh plane on the same files
    seen = {}

    def recomposed(rt):
        p2, ctid = rt.p, T["impl-c"]
        seen["integrates"] = p2.cp.integrates(prj) and prj in p2.cp._integration
        seen["rec"] = start_checkpoints_of(p2, ctid)
        seen["inc"] = record(p2, "record:increment_workspace", ctid)
        seen["start_tree"] = record(p2, "record:start_tree", ctid)
        seen["baseline"] = thaw(p2.proj("task", ctid).data)["last_failure"]["regression_baseline"]
        seen["path"] = rt.trial.task_workspace_path(ctid)
        seen["d"] = p2.state("task", T["impl-d"])

    def d_leased(rt):
        d = rt.p.proj("task", T["impl-d"])
        return "D leased" if d.state == "LEASED" else None
    DagRuntime.stop, DagRuntime.first = d_leased, recomposed
    sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
    try:
        try:
            _, rec2, _, _ = IF.trial(sstore, evidence=ev, resume=carry, **kw)
        except ProcessLost as lost:
            p, _ = lost.trial_plane
        else:
            pytest.fail(f"process 2 ended before D was leased: {rec2.outcome} {rec2.blockers}")
        assert p.recovery.chain_ok and not p.recovery.read_only
        assert seen == {"integrates": True, "rec": [before["rec"]], "inc": before["inc"],
                        "start_tree": before["start_tree"], "baseline": before["baseline"],
                        "path": (work / "pi" / "inc" / T["impl-c"]), "d": "BLOCKED"}, seen  # AT-FR-VR-09: POSITIVE dag-restart-recomposes-the-same-regression-state
        # the repair RESTARTed from C02's exact start checkpoint, on the real runtime, in C's own checkout
        c = thaw(p.proj("task", T["impl-c"]).data)
        assert p.state("task", T["impl-c"]) == "SUCCEEDED"
        with p.store.read() as u:     # the run as T03 created it (its checkpoint_seq later counts its own checkpoints)
            created = u.events.of_subject("execution_run", c["current_run_id"])[0]
        repair = thaw(created.envelope["payload"]["projection"]["data"])
        assert (repair["mode"], repair["restart_of"], repair["checkpoint_seq"]) == \
            ("RESTART", before["run"], before["rec"]["seq"]), repair  # AT-FR-VR-09: POSITIVE dag-real-repair-restarts-from-start-checkpoint
        box = record(p, "record:sandbox", c["current_run_id"])
        assert box["workspace"] == {"ref": f"inc/{T['impl-c']}", "mode": "rw"}
        cand = c["verification_job"]["candidate"]
        ws = work / "pi" / "inc" / T["impl-c"]
        assert files_of(ws, cand) == files_of(host, b3["commit"]) | {"c_feature.py"}  # AT-FR-VR-09: POSITIVE dag-real-repair-ran-on-the-restored-tree
        assert "regressed_extra.py" not in files_of(ws, cand)
        # D is leased only once C's repaired work is in a verified baseline, on that baseline
        bls = baselines_of(p)
        b4 = bls[-1]
        assert b4["sequence"] == 4 and record(p, "record:merge_request", b4["merge_request"])["task"] == T["impl-c"]
        std = record(p, "record:start_tree", T["impl-d"])
        assert std["verified_baseline"]["id"] == b4["id"] and std["lease_seq"] > b4["seq"]  # AT-FR-VR-09: POSITIVE dag-real-dependant-released-on-repaired-baseline
        assert "c_feature.py" in files_of(host, b4["commit"]) and "regressed_extra.py" not in files_of(host, b4["commit"])
        print(f"scripted QA closed pending-review tickets: {CLOSED_BY_SCRIPTED_QA}")
    finally:
        ev.close()
        sstore.close()
