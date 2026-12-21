"""CR-0026 (owner decision on the cp25 CR draft FR-VR-09, Option A; overlay governance/change-requests/CR-0026.regression-observation.md)
and its addendum (the start baseline: the verified tree a task STARTED from): AT-FR-VR-09 "Seeded regression triggers
checkpoint restore and blocks dependants" on the COMPOSED plane, on the production K2 lifecycle (no fixture write of task
state), with the diagnosis coming from controller observations only.

A's composed control plane (scheduler, task/run effects, C02.checkpoints over a real Git work tree), B's signed evidence
store, D's verification controller with the real verifier (Docker black-box protected test) and its failure route.
Three IMPLEMENTATION tasks on one requirement criterion and one shared work tree: A, B depends on A, C depends on B.

* positive: A is verified on candidate GOOD (T12; last-good tagged by the outbox). The scheduler releases B (T01, T03) on
  A's verified tree; B's work breaks A's protected test (the same test bound to the same criterion). The controller
  observes PASS_TO_PASS_FAILED from A's verified history (no human label), diagnoses REGRESSION, C02 records B's start
  checkpoint on A's tree, T13; the next lease RESTARTs from that start checkpoint, whose restored work tree has A's
  verified digest; C is never leased while B is repaired and is leased once B's repair succeeds.
* concurrent ordinary failure: a protected test with no history fails beside the regressed one: still REGRESSION.
* negatives: a first failure without a dependency (LOCAL_DEFECT, no restore); a sibling task's history (another branch,
  not a dependency: no regression); the trust-anchor probes (ABSENT, EMPTY, OLDER COPY, ALTERED with own metadata,
  ALTERNATE ROOT); no start-checkpoint port (checkpoint 27, CP26-05: the confirmed regression is held by T10, never
  repaired as an ordinary failure); a tampered start checkpoint (the scheduler refuses the restart rather than
  repairing the regressed work).
"""
from __future__ import annotations

import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import InMemoryStateStore, LAST_GOOD, checkpoint_id, record_digest, thaw
from asmh.core.checkpoints import tree_digest
from asmh.sched.api import PlannerAdmission
from asmh.verify.api import EvidencePublisher, ProtectedTestStore, build_jobs, verification_versions
from asmh.verify.protected_store import CONTROLLER as PCONTROLLER
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, PRODUCT
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

GOOD_SERVER = TVI.SERVER % {"probes": [], "skew": 0}
BAD_SERVER = TVI.SERVER % {"probes": [], "skew": 1}           # every sum off by one: the protected test fails
CTX = "sha256:" + "c" * 64
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
BB_TEST_NEW = (b"import json, os, urllib.request\n\n\n"
               b"def _add(a, b):\n"
               b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=%d&b=%d' % (a, b), timeout=10) as r:\n"
               b"        return json.load(r)['result']\n\n\n"
               b"def test_add_large_over_http():\n    assert _add(1000, 2000) == 3000\n")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


class NowClock(IF.Clock):
    """The plane clock one hour behind the wall clock (outbox rows are stamped with wall time; one advance passes it)."""

    def __init__(self):
        self.at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)


CHAIN = (("impl-1", ()), ("impl-2", ("impl-1",)), ("impl-3", ("impl-2",)))
FORK = (("impl-1", ()), ("impl-2", ("impl-1",)), ("impl-3", ("impl-1",)))     # CR-0019: every task extends impl-1


class Plane:
    """A's composed plane with IMPLEMENTATION tasks (``graph``: client ref -> its dependencies) over one Git work tree,
    D's protected store with the black-box test of obligation TO-ADD, the real verifier and B's signed evidence store."""

    def __init__(self, producer, verifier, tmp_path, graph=CHAIN):  # noqa: F811
        self.tmp = tmp_path
        self.repo, _ = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": GOOD_SERVER})
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, task_data: self.versions(pid, task_data)
        self.p = IF.Platform(InMemoryStateStore(), clock=NowClock(), evidence=self.evidence,
                             workspace_of=lambda run: self.repo)
        self.rid, planner = IF.to_planning(self.p)
        items = [dict(IF.build_item(self.rid), client_ref=ref, depends_on=list(deps)) for ref, deps in graph]
        self.ids = PlannerAdmission(self.p.eng, self.p.leases).submit(
            planner.entity_id, planner.data["lease_token"],
            {"objectives": ["o1"], "add_tasks": items, "remove_task_ids": []}, idempotency_key="g1")
        self.a, self.b = self.ids[0], self.ids[1]
        self.c = self.ids[2] if len(self.ids) > 2 else None
        self.crit = f"{self.rid}.AC1"
        self.p.tick()
        assert self.state(self.a) == "LEASED"
        self.store = ProtectedTestStore(self.p.prj, lambda: "2026-12-13T10:00:00Z")
        self.admit(TVI.BB_TEST)
        (tmp_path / "work").mkdir(exist_ok=True)
        self.verifier = VerifierService(DockerExecutor(), self.store, tmp_path / "work")
        self.pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY,
                                     "0.1.0")
        self.vc = self.p.cp.verification(self.verifier, self.pub)
        self.versions = verification_versions(self.p.eng, lambda pid: self.store if pid == self.p.prj else None,
                                              policy_digest_of=lambda pid: POLICY["digest"],
                                              environment_digest_of=lambda: record_digest(
                                                  self.verifier.executor.identity()))
        self.sched = self.p.cp.scheduler(self.p.prj)
        self.result = None
        self._designed = False

    # ---------------------------------------------------------------- setup helpers (as test_verify_build_jobs.Build)
    def admit(self, body, oid="TO-ADD"):
        rec = TVS.ptest(self.crit, body, oid)
        rec.update(project_id=self.p.prj, requirement={"id": self.rid, "version": 1}, mode="BLACK_BOX")
        return self.store.admit(PCONTROLLER, rec, body, critical=False, approved_criteria=[self.crit],
                                obligation={"id": oid, "criteria": [self.crit], "contract": {"polarity": "POSITIVE"}})

    def design(self):
        from asmh.core.api import ReadView
        from asmh.sched import design_stage as DS
        from tests.dev.test_verify_build_jobs import Build
        Build.approve_criteria(self, {self.crit})
        c = compilation(self.p.prj, self.rid, [("TO-ADD", 2, [self.crit])])
        with self.p.store.read() as u:
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), self.p.prj).items())]
        IF.manual_design(self.p, c, review=False)

    def jobs(self):
        return build_jobs(self.p.eng, repo_of=lambda d: self.repo, product_of=lambda pid: PRODUCT,
                          protected_store_of=lambda pid: self.store if pid == self.p.prj else None,
                          run_result_of=lambda view, d, run_id: self.result if run_id == d.get("current_run_id")
                          else None)

    def state(self, tid):
        return self.p.state("task", tid)

    def data(self, tid):
        return thaw(self.p.proj("task", tid).data)

    # ---------------------------------------------------------------- the flow (production transitions only)
    def run(self, tid, server, note):
        """LEASED -> RUNNING; the builder writes `server` and commits it (the run's candidate); a run checkpoint of the
        work tree; T06 -> VERIFYING; the verification request is queued (outbox)."""
        tok = IF.run_task(self.p, tid)
        run_id = self.data(tid)["current_run_id"]
        (self.repo / "server.py").write_text(server)
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "--allow-empty", "-m", note)
        sha = git(self.repo, "rev-parse", "HEAD")
        self.p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=CTX)
        self.result = {"commit": sha, "claims": [f"{self.crit}: a manager can approve a pending expense"]}
        self.p.fire("task", tid, "T06", IF.RUNTIME, token=tok)
        if not self._designed:
            self.design()
            self._designed = True
            self.p.clock.advance(hours=2)                   # past the wall-time stamps of the outbox rows
        self.p.cp.dispatcher.drain()                        # verification.enqueue -> the controller's request
        return run_id, sha

    def work(self):
        out = self.vc.work(self.p.prj, build_job=self.jobs())
        self.p.cp.dispatcher.drain()                        # T12: checkpoint.tag_last_good; T13: defect delivery
        return out

    def verified(self, tid, server=GOOD_SERVER, note="good"):
        run_id, sha = self.run(tid, server, note)
        (act,) = self.work()
        assert act["action"] == "T12" and self.state(tid) == "SUCCEEDED", act
        return run_id, sha

    def lease(self, tid):
        moved = self.sched.tick()
        assert self.state(tid) == "LEASED", moved

    def retry(self, tid, dependants=()):
        """The scheduler's T14 after the backoff, then T03; the dependants stay unleased on every tick."""
        self.sched.tick()                                   # records the backoff
        for d in dependants:
            assert self.state(d) in ("BLOCKED", "PENDING")
        wait = thaw(self.data(tid).get("retry_backoff") or {})
        self.p.clock.advance(seconds=float(wait.get("delay_s", 0)) + 1)
        moved = self.sched.tick()
        assert tid in moved["T14"] and tid in moved["T03"], moved
        for d in dependants:
            assert self.state(d) in ("BLOCKED", "PENDING")
        return thaw(self.p.proj("execution_run", self.data(tid)["current_run_id"]).data)

    def regressed(self, extra_test=False):
        """A verified on GOOD (last-good tagged); B leased by the scheduler on A's verified tree and its work breaks
        A's protected test (BAD); the controller's obligation set of BAD recorded (verify_task, not routed yet).
        Returns (A's run, GOOD, B's run, BAD)."""
        ra, good = self.verified(self.a)
        self.lease(self.b)
        if extra_test:
            self.admit(BB_TEST_NEW)                          # a new protected test: no history on GOOD
        rb, bad = self.run(self.b, BAD_SERVER, "regress")
        (req,) = self.vc.pending(self.p.prj)
        self.vc.verify_task(self.b, **self.jobs()(req))
        assert self.state(self.b) == "VERIFYING"
        return ra, good, rb, bad

    def last_good(self, tid):
        return self.p.cp.checkpoints.last_good(tid)

    def observe(self, tid, store="mine"):
        from asmh.verify.regression import observe_pass_to_pass
        return observe_pass_to_pass(self.p.eng, tid, self.data(tid)["obligation_set"],
                                    evidence_store=self.pub.store if store == "mine" else store)


@pytest.fixture
def pl(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@pytest.fixture
def fork(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path, graph=FORK)
    yield x
    x.evidence.close()


def labels_of(d):
    return [(l["label"], l["source"]) for l in d["current_diagnosis"]["labels"]]


def start_checkpoint_of(pl, run_id, seq):
    with pl.p.store.read() as u:
        (rec,) = [thaw(p.data) for p in u.projections.list("record:checkpoint")
                  if p.data.get("key") == run_id and p.data.get("seq") == seq]
    return rec


# ------------------------------------------------------------------ positive: seeded regression, composed, production lifecycle
@needs_grader
def test_a_dependant_that_breaks_its_predecessors_verified_test_restarts_from_its_start_tree_and_blocks_its_dependants(pl):
    a, b, c = pl.a, pl.b, pl.c
    ra, good = pl.verified(a)                              # A verified and on the shared tree (T12, last-good tagged)
    lga = pl.last_good(a)
    assert (lga["run_id"], lga["candidate"]) == (ra, good) and lga["workspace_snapshot_digest"] == tree_digest(pl.repo, good)
    assert pl.last_good(b) is None and (pl.state(b), pl.state(c)) == ("BLOCKED", "BLOCKED")
    pl.lease(b)                                            # the scheduler's T01 + T03 on A's verified tree: no fixture
    assert pl.state(c) == "BLOCKED"
    rb, bad = pl.run(b, BAD_SERVER, "B breaks A's protected test")
    (act,) = pl.work()
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    d = pl.data(b)
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"]  # AT-FR-VR-09: POSITIVE controller-observes-pass-to-pass-failed
    base = d["last_failure"]["regression_baseline"]
    assert (base["kind"], base["task_id"], base["run_id"], base["candidate"]) == ("START", a, ra, good)  # AT-FR-VR-09: POSITIVE baseline-is-the-verified-start-tree
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["failure_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE regression-diagnosed-from-controller-observations
    assert labels_of(d) == [("PASS_TO_PASS_BROKEN", "RULE")]  # AT-FR-VR-09: POSITIVE no-human-label
    assert pl.state(b) == "FAILED_RETRYABLE" and pl.state(c) == "BLOCKED"

    new = pl.retry(b, dependants=[c])
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == ("RESTART", rb, base["restore"]["seq"])  # AT-FR-VR-09: POSITIVE repair-restarts-from-start-checkpoint
    # the K1 start request of the repair run names the start checkpoint (C's RequestBuilder rule); restoring it gives
    # exactly A's verified tree, never B's regressed work
    from asmh.adapters.runflow import RequestBuilder
    rbld = RequestBuilder(pl.p.store, context=lambda run, task: {"ref": "x", "digest": CTX}, credentials=lambda r: "h",
                          policy_bundle=lambda r: {}, model=lambda t: ({}, "p"),
                          workspace=lambda t: {"ref": "w", "mode": "rw"})
    start_cp = rbld._restart_checkpoint(new)
    rec = start_checkpoint_of(pl, rb, base["restore"]["seq"])
    assert start_cp["workspace_commit"] == rec["workspace_commit"] == lga["workspace_commit"]
    assert rec["task_id"] == b and rec["start_of"]["task_id"] == a and start_cp["context_bundle_digest"] == CTX
    into = pl.tmp / "restored"
    got = pl.p.cp.checkpoints.restore(rec, into)
    assert got == lga["workspace_snapshot_digest"] == tree_digest(pl.repo, good)  # AT-FR-VR-09: POSITIVE restored-tree-digest-equals-start-tree
    assert (into / "server.py").read_text() == GOOD_SERVER != (pl.repo / "server.py").read_text() == BAD_SERVER

    # B's repair (from its start tree) succeeds; only then is C leased
    (pl.repo / "server.py").write_text(GOOD_SERVER)
    rb3, fixed = pl.run(b, GOOD_SERVER, "repair")
    for _ in range(3):
        pl.sched.tick()
        assert pl.state(c) in ("BLOCKED", "PENDING")      # AT-FR-VR-09: NEGATIVE dependant-unleased-while-regressed-task-repairs
    (act,) = pl.work()
    assert act["action"] == "T12" and pl.state(b) == "SUCCEEDED", act
    pl.sched.tick()
    assert pl.state(c) == "LEASED"                         # AT-FR-VR-09: POSITIVE dependant-released-after-repair


# ------------------------------------------------------------------ cannot be masked by a concurrent ordinary failure
@needs_grader
def test_a_confirmed_regression_is_not_masked_by_a_concurrent_ordinary_test_failure(pl):
    ra, good, rb, bad = pl.regressed(extra_test=True)
    (act,) = pl.work()
    d = pl.data(pl.b)
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED", "TEST_FAILED"]  # AT-FR-VR-09: POSITIVE concurrent-ordinary-failure-observed
    assert set(labels_of(d)) == {("PASS_TO_PASS_BROKEN", "RULE"), ("TEST_ASSERTION", "RULE")}
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["action"] == "T13"  # AT-FR-VR-09: POSITIVE regression-not-masked-by-concurrent-test-failure
    new = pl.retry(pl.b, dependants=[pl.c])
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == (
        "RESTART", rb, d["last_failure"]["regression_baseline"]["restore"]["seq"])


# ------------------------------------------------------------------ negatives
@needs_grader
def test_an_ordinary_new_failure_without_history_is_a_local_defect_and_restores_nothing(pl):
    from asmh.verify.regression import start_history
    ra, bad = pl.run(pl.a, BAD_SERVER, "first attempt fails")
    ref, passed, why = start_history(pl.p.eng, pl.p.prj, pl.a, pl.pub.store)
    assert ref is None and why.startswith("ABSENT: the task has no dependency")  # ABSENT: no start tree of a task
    (act,) = pl.work()
    d = pl.data(pl.a)
    assert pl.last_good(pl.a) is None
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"  # AT-FR-VR-09: NEGATIVE ordinary-failure-without-history-is-local-defect
    new = pl.retry(pl.a, dependants=[pl.b, pl.c])
    assert new["mode"] == "START" and new.get("restart_of") is None  # AT-FR-VR-09: NEGATIVE no-restore-without-regression


@needs_grader
def test_a_sibling_tasks_history_never_makes_a_regression(fork):
    """ALTERNATE ROOT (another branch): B and C both extend A. C is verified first; B's baseline is the tree B started
    from (A's), never its sibling C's history, and a last-good pointer of B naming C's verified run gives no history
    (a task WITH a last-good record never falls back to a start baseline)."""
    pl = fork
    pl.verified(pl.a)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    assert pl.state(first) == "LEASED"
    r1, good2 = pl.verified(first, note="sibling verified")
    pl.lease(other)
    r2, bad = pl.run(other, BAD_SERVER, "the other branch fails")
    (req,) = pl.vc.pending(pl.p.prj)
    pl.vc.verify_task(other, **pl.jobs()(req))
    seen = pl.observe(other)
    assert seen.baseline == "START" and seen.last_good["task_id"] == pl.a != first, seen  # the dependency, not the sibling
    lg = pl.last_good(first)
    pl.p.eng.put_record(LAST_GOOD, checkpoint_id(other, 0), dict(lg, task_id=other), project_id=pl.p.prj,
                        actor={"id": "asmh-checkpoints", "kind": "service"}, idempotency_key="forged-lg",
                        expected_version=0)
    seen = pl.observe(other)
    assert seen.tests == {} and seen.baseline == "LAST_GOOD" and seen.reason.startswith("ABSENT: no T12"), seen
    (act,) = pl.work()
    d = pl.data(other)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"]  # AT-FR-VR-09: NEGATIVE other-tasks-history-is-no-regression
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"


# ------------------------------------------------------------------ trust-anchor probes (each on its own plane)
def _initial_commit(pl):
    return git(pl.repo, "rev-list", "--max-parents=0", "HEAD")


def _rollback_dependency_last_good(pl):              # OLDER COPY: A's last-good re-put naming an older tree
    lg = pl.last_good(pl.a)
    with pl.p.store.read() as u:
        v = u.projections.get(f"record:{LAST_GOOD}", checkpoint_id(pl.a, 0)).version
    init = _initial_commit(pl)
    pl.p.eng.put_record(LAST_GOOD, checkpoint_id(pl.a, 0), dict(lg, workspace_commit=init,
                                                                 workspace_snapshot_digest=tree_digest(pl.repo, init)),
                        project_id=pl.p.prj, actor={"id": "asmh-checkpoints", "kind": "service"},
                        idempotency_key="rollback-lg", expected_version=v)


def _revoke_dependency_evidence(pl):                 # OLDER COPY: the verified tree's evidence is revoked since
    from asmh.verify.attempts import attempts_of
    aid = _accepted_attempt(pl)
    (a,) = [a for a in attempts_of(pl.p.eng, pl.p.prj) if a["id"] == aid]
    eid = a["data"]["evidence_ids"]["TO-ADD"]
    pl.pub.store.append_revocation(pl.evidence.producer.revoke(eid, "VERIFIER_DEFECT", IF.VERIFIER))


def _rewrite_dependency_last_good(pl):               # ALTERED with its own metadata: another writer re-puts the record
    lg = pl.last_good(pl.a)
    with pl.p.store.read() as u:
        v = u.projections.get(f"record:{LAST_GOOD}", checkpoint_id(pl.a, 0)).version
    pl.p.eng.put_record(LAST_GOOD, checkpoint_id(pl.a, 0), dict(lg), project_id=pl.p.prj,
                        actor={"id": "asmh-control-plane", "kind": "service"}, idempotency_key="rewrite-lg",
                        expected_version=v)


def _rewrite_accepted_attempt(pl):                    # ALTERED: the accepted attempt gets a third, self-consistent version
    from asmh.verify.attempts import ETYPE, RECORD
    aid = _accepted_attempt(pl)
    with pl.p.store.read() as u:
        cur = u.projections.get(ETYPE, aid)
    data = {k: v for k, v in thaw(cur.data).items() if k != "project_id"}
    pl.p.eng.put_record(RECORD, aid, data, project_id=pl.p.prj, actor=CONTROLLER, idempotency_key="rewrite-attempt",
                        expected_version=cur.version)


def _accepted_attempt(pl):
    """The attempt A's T12 accepted for its last-good run (A's SUCCEEDED version in the event log)."""
    from asmh.verify.regression import accepted_attempt_id
    lg = pl.last_good(pl.a)
    return accepted_attempt_id(pl.p.eng, pl.p.prj, pl.a, lg["run_id"], lg["candidate"])


PROBES = {"control": (None, "VERIFIED"),
          "older-copy-rolled-back": (_rollback_dependency_last_good, "OLDER COPY: the dependency's last-good"),
          "older-copy-revoked": (_revoke_dependency_evidence, "EMPTY: no signed PASS"),
          "altered-last-good-writer": (_rewrite_dependency_last_good, "ALTERED: the dependency's last-good"),
          "altered-accepted-attempt": (_rewrite_accepted_attempt, "ALTERED: attempt")}


@needs_grader
@pytest.mark.parametrize("probe", sorted(PROBES))
def test_pass_to_pass_trusts_only_the_controllers_verified_start_history(pl, probe):
    pl.regressed()
    mutate, reason = PROBES[probe]
    if mutate is not None:
        mutate(pl)
    seen = pl.observe(pl.b)
    assert seen.reason.startswith(reason) and seen.baseline == "START", seen
    (act,) = pl.work()
    d = pl.data(pl.b)
    if probe == "control":
        assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"]  # AT-FR-VR-09: POSITIVE probe-control-verified-history
        assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    else:
        assert d["last_failure"]["observed"] == ["TEST_FAILED"], probe  # AT-FR-VR-09: NEGATIVE untrusted-history-is-no-regression
        assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"
        new = pl.retry(pl.b, dependants=[pl.c])
        assert new["mode"] == "START" and new.get("restart_of") is None


@needs_grader
def test_a_foreign_evidence_store_or_another_test_digest_gives_no_history(pl, producer, verifier, tmp_path):  # noqa: F811
    from asmh.verify.attempts import attempts_of
    from asmh.verify.regression import pass_to_pass_tests, start_history
    pl.regressed()
    mine = pl.observe(pl.b)
    assert sorted(mine.tests) == ["TO-ADD"] and mine.reason == "VERIFIED" and mine.baseline == "START"
    other = IF.Evidence(producer, verifier, tmp_path / "other")
    (tmp_path / "other").mkdir()
    try:
        foreign = other.store("prj_01J0000000000000000000ZZZZ")
        assert pl.observe(pl.b, store=foreign).tests == {}  # AT-FR-VR-09: NEGATIVE foreign-evidence-store-no-history
        assert pl.observe(pl.b, store=None).tests == {}
    finally:
        other.close()
    # EMPTY: the dependency's accepted attempt records no executed protected test (an attempt from before CP20-04)
    atts = {a["id"]: a for a in attempts_of(pl.p.eng, pl.p.prj)}
    aid = mine.last_good["attempt_id"]
    atts[aid] = dict(atts[aid], data=dict(atts[aid]["data"], tests={}))
    ref, passed, why = start_history(pl.p.eng, pl.p.prj, pl.b, pl.pub.store, atts)
    assert passed == frozenset() and why.startswith("EMPTY")  # AT-FR-VR-09: NEGATIVE empty-history-no-regression
    # ALTERNATE ROOT: another project's task id never reads this project's history
    assert start_history(pl.p.eng, "prj_01J0000000000000000000ZZZZ", pl.b, pl.pub.store)[0] is None
    (h, dg), = mine.tests["TO-ADD"]
    passed = frozenset({("TO-ADD", h, "sha256:" + "0" * 64)})        # same handle, another test body
    now = {"TO-ADD": [{"handle": h, "test_digest": dg, "outcome": "FAIL"}]}
    assert pass_to_pass_tests(passed, now) == {}           # AT-FR-VR-09: NEGATIVE same-name-other-digest-no-regression
    assert pass_to_pass_tests(frozenset({("TO-ADD", h, dg)}), now) == {"TO-ADD": ((h, dg),)}
    assert pass_to_pass_tests(frozenset({("TO-OTHER", h, dg)}), now) == {}


@needs_grader
def test_without_a_start_checkpoint_port_the_confirmed_regression_is_held_not_repaired(pl):
    """Checkpoint 27 (CP26-05; was: LOCAL_DEFECT with nothing to restore). The history verifies, so the regression is
    confirmed and stays so; with no restore target the ordinary repair from the regressed work is refused: T10 holds
    the task (escalated, dependants blocked) until a verified restore is possible
    (tests/dev/test_cp27_fr_vr_09_restore_and_start_tree.py follows it through the owner's reopen)."""
    pl.vc.start_checkpoint = None                          # a plane that composes no C02 start checkpoint
    ra, good, rb, bad = pl.regressed()
    assert pl.observe(pl.b).tests                          # the history itself verifies
    (act,) = pl.work()
    d = pl.data(pl.b)
    base = d["last_failure"]["regression_baseline"]
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"] and base["restore"] is None and base["unrestorable"]
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["action"] == "T10"  # AT-FR-VR-09: NEGATIVE unrestorable-start-baseline-held-not-repaired
    assert pl.state(pl.b) == "FAILED_TERMINAL" and pl.state(pl.c) == "BLOCKED"
    with pl.p.store.read() as u:
        assert not [p for p in u.projections.list("record:checkpoint") if p.data.get("start_of")]


@needs_grader
def test_a_tampered_start_checkpoint_is_never_restarted_from(pl):
    """The scheduler restores the start checkpoint only while it still names the dependency's last-good tree: a
    start checkpoint rewritten to name another tree refuses the lease (fail closed) instead of repairing from it."""
    from asmh.core.api import Conflict
    ra, good, rb, bad = pl.regressed()
    (act,) = pl.work()
    base = pl.data(pl.b)["last_failure"]["regression_baseline"]
    rec = start_checkpoint_of(pl, rb, base["restore"]["seq"])
    cid = checkpoint_id(rb, rec["seq"])
    with pl.p.store.read() as u:
        v = u.projections.get("record:checkpoint", cid).version
    pl.p.eng.put_record("checkpoint", cid, dict(rec, workspace_commit=bad), project_id=pl.p.prj,
                        actor={"id": "asmh-checkpoints", "kind": "service"}, idempotency_key="tamper-start",
                        expected_version=v)
    pl.sched.tick()
    wait = thaw(pl.data(pl.b).get("retry_backoff") or {})
    pl.p.clock.advance(seconds=float(wait.get("delay_s", 0)) + 1)
    try:
        moved = pl.sched.tick()
    except Conflict:
        moved = {"T03": []}
    assert pl.data(pl.b)["current_run_id"] == rb and pl.b not in moved["T03"]
    assert pl.state(pl.b) == "READY"                       # AT-FR-VR-09: NEGATIVE tampered-start-checkpoint-not-restored
    assert pl.state(pl.c) == "BLOCKED"
    # control: the same record put back as C02 recorded it is restored by the very next lease
    with pl.p.store.read() as u:
        v = u.projections.get("record:checkpoint", cid).version
    pl.p.eng.put_record("checkpoint", cid, rec, project_id=pl.p.prj, actor={"id": "asmh-checkpoints", "kind": "service"},
                        idempotency_key="untamper-start", expected_version=v)
    moved = pl.sched.tick()
    new = thaw(pl.p.proj("execution_run", pl.data(pl.b)["current_run_id"]).data)
    assert pl.b in moved["T03"] and (new["restart_of"], new["checkpoint_seq"]) == (rb, rec["seq"])


# ------------------------------------------------------------------ the mapping (C13.10 with the CR-0026 precedence)
def test_a_confirmed_regression_takes_precedence_and_the_table_order_is_unchanged_otherwise():
    from asmh.verify.api import DiagnosisBook, FailureFacts, map_diagnosis, rule_label
    rule = lambda n, e: dict(rule_label(n, [e]))                                           # noqa: E731
    confirmed = rule("PASS_TO_PASS_BROKEN", "controller:PASS_TO_PASS_FAILED")
    m = map_diagnosis([rule("TEST_ASSERTION", "controller:TEST_FAILED"), confirmed,
                       rule("COMPILE_ERROR", "controller:BUILD_ERROR")])
    assert (m["recovery_class"], m["recovery_action"]) == ("REGRESSION", "REPAIR")  # AT-FR-VR-09: POSITIVE confirmed-regression-precedes-row-0
    # not a controller observation: the frozen table order (row 0 LOCAL_DEFECT first) is unchanged
    for other in (dict(confirmed, evidence=["log:1"]), dict(confirmed, source="HUMAN", evidence=["qa:1"])):
        assert map_diagnosis([rule("TEST_ASSERTION", "controller:TEST_FAILED"), other])["recovery_class"] == "LOCAL_DEFECT"  # AT-FR-VR-09: NEGATIVE unconfirmed-pass-to-pass-keeps-table-order
    book = DiagnosisBook(project_id="prj_01J00000000000000000000001", clock=lambda: "2026-12-20T00:00:00Z")
    d = book.record(FailureFacts("tsk_01J00000000000000000000001", 1, "c" * 40,
                                 ("BUILD_ERROR", "PASS_TO_PASS_FAILED", "TEST_FAILED")))
    assert (d.recovery_class, d.action) == ("REGRESSION", "REPAIR") and d.record["recovery_class"] == "REGRESSION"
    assert d.result["mapping_rule"] == "CONFIRMED_REGRESSION"


@needs_grader
def test_a_regressed_test_is_never_disputed_away_when_it_fails_on_distinct_candidates(pl):
    """Equivalent-defect search (run 35 disputes): the controller disputes a protected test that failed (assertions only)
    on DISPUTE_AFTER distinct candidates as possibly unsatisfiable. A test the start tree PASSED is satisfiable: a second
    regressing candidate is still a REGRESSION, never TESTS_DISPUTED (the regression would be masked)."""
    from asmh.verify.failure_route import DISPUTE_RECORD
    ra, good, rb, bad = pl.regressed()
    (act,) = pl.work()
    assert act["route"]["failure_class"] == "REGRESSION", act
    pl.retry(pl.b, dependants=[pl.c])
    r3, bad2 = pl.run(pl.b, BAD_SERVER + "\n# another regressing candidate\n", "regress again")
    (act,) = pl.work()
    with pl.p.store.read() as u:
        disputes = list(u.projections.list(f"record:{DISPUTE_RECORD}"))
    assert act["route"]["action"] == "T13" and act["route"]["failure_class"] == "REGRESSION" and disputes == [], act  # AT-FR-VR-09: NEGATIVE regressed-test-not-disputed-away
    assert pl.data(pl.b)["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"] and pl.state(pl.c) == "BLOCKED"
