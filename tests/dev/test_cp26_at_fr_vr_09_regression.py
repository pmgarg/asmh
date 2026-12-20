"""CR-0026 (owner decision on the cp25 CR draft FR-VR-09, Option A; overlay design/overlays/CR-0026.regression-observation.md):
AT-FR-VR-09 "Seeded regression triggers checkpoint restore and blocks dependants" on the COMPOSED plane, with the
diagnosis coming from controller observations only.

A's composed control plane (scheduler, task/run effects, C02.checkpoints over a real Git work tree), B's signed evidence
store, D's verification controller with the real verifier (Docker black-box protected test) and its failure route:

* positive: a task verified on candidate GOOD (T12, last-good tagged by the outbox) is repaired into candidate BAD that
  breaks the protected test that passed on GOOD. The controller observes PASS_TO_PASS_FAILED from its own verified
  history (no human label), diagnoses REGRESSION, T13; the next lease RESTARTs from the last-good checkpoint, whose
  restored work tree has the verified digest; the dependant is never leased while the task is repaired and is leased
  once the repair succeeds.
* concurrent ordinary failure: a protected test with no history fails beside the regressed one: still REGRESSION.
* negatives: an ordinary new failure without history (LOCAL_DEFECT, no restore); another task's history (no
  regression); the trust-anchor probes (revoked last-good evidence, a last-good record rewritten by another writer, the
  accepted attempt rewritten, a foreign evidence store, same handle with another test digest).

Fixture step (named): K2 has no transition out of SUCCEEDED except T20, so a repair run of the SAME task after its
last-good is reached by putting the verified task back to READY (projection write, as tests/dev/test_cp25_at_fr_vr_09.py
does with its state writes). Everything after that is the production path: scheduler T03, run, T06, verifier, T12
refused, failure route, T13, scheduler T14/T03, checkpoints.
"""
from __future__ import annotations

import subprocess
from dataclasses import replace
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


class Plane:
    """A's composed plane with two IMPLEMENTATION tasks (dep depends on task) over one Git work tree, D's protected
    store with the black-box test of obligation TO-ADD, the real verifier and B's signed evidence store."""

    def __init__(self, producer, verifier, tmp_path):  # noqa: F811
        self.tmp = tmp_path
        self.repo, _ = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": GOOD_SERVER})
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, task_data: self.versions(pid, task_data)
        self.p = IF.Platform(InMemoryStateStore(), clock=NowClock(), evidence=self.evidence,
                             workspace_of=lambda run: self.repo)
        self.rid, planner = IF.to_planning(self.p)
        dep_item = dict(IF.build_item(self.rid), client_ref="impl-2", depends_on=["impl-1"])
        self.task, self.dep = PlannerAdmission(self.p.eng, self.p.leases).submit(
            planner.entity_id, planner.data["lease_token"],
            {"objectives": ["o1"], "add_tasks": [IF.build_item(self.rid), dep_item], "remove_task_ids": []},
            idempotency_key="g1")
        self.crit = f"{self.rid}.AC1"
        self.p.tick()
        assert (self.state(self.task), self.state(self.dep)) == ("LEASED", "BLOCKED")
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

    # ---------------------------------------------------------------- the flow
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

    def reopen(self, tid):
        """FIXTURE: the verified task goes back to READY (no K2 transition does: see the module docstring)."""
        with self.p.store.transaction() as u:
            pr = u.projections.get("task", tid)
            u.projections.put(replace(pr, state="READY"))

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
        """task verified on GOOD (last-good tagged), repaired into BAD; the controller's obligation set of BAD recorded
        (verify_task, no T12 yet). Returns (good run, good sha, bad run, bad sha)."""
        r1, good = self.verified(self.task)
        self.reopen(self.task)
        self.lease(self.task)
        if extra_test:
            self.admit(BB_TEST_NEW)                          # a new protected test: no history on GOOD
        r2, bad = self.run(self.task, BAD_SERVER, "regress")
        (req,) = self.vc.pending(self.p.prj)
        self.vc.verify_task(self.task, **self.jobs()(req))
        assert self.state(self.task) == "VERIFYING"
        return r1, good, r2, bad

    def last_good(self, tid):
        return self.p.cp.checkpoints.last_good(tid)


@pytest.fixture
def pl(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def labels_of(d):
    return [(l["label"], l["source"]) for l in d["current_diagnosis"]["labels"]]


# ------------------------------------------------------------------ positive: seeded regression, composed
@needs_grader
def test_seeded_regression_is_observed_restores_last_good_and_blocks_dependants_until_repaired(pl):
    t, dep = pl.task, pl.dep
    r1, good = pl.verified(t)
    lg = pl.last_good(t)
    assert (lg["run_id"], lg["candidate"]) == (r1, good) and pl.state(dep) == "BLOCKED"
    pl.reopen(t)
    pl.lease(t)
    assert pl.state(dep) == "BLOCKED"
    r2, bad = pl.run(t, BAD_SERVER, "regress")             # the repair breaks the test that passed on GOOD
    (act,) = pl.work()
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    d = pl.data(t)
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"]  # AT-FR-VR-09: POSITIVE controller-observes-pass-to-pass-failed
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["failure_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE regression-diagnosed-from-controller-observations
    assert labels_of(d) == [("PASS_TO_PASS_BROKEN", "RULE")]  # AT-FR-VR-09: POSITIVE no-human-label
    assert pl.state(t) == "FAILED_RETRYABLE" and pl.state(dep) == "BLOCKED"

    new = pl.retry(t, dependants=[dep])
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == ("RESTART", r1, lg["seq"])  # AT-FR-VR-09: POSITIVE repair-restarts-from-last-good
    # the K1 start request of the repair run names the last-good commit (C's RequestBuilder rule); restoring it gives
    # exactly the verified tree
    from asmh.adapters.runflow import RequestBuilder
    b = RequestBuilder(pl.p.store, context=lambda run, task: {"ref": "x", "digest": CTX}, credentials=lambda r: "h",
                       policy_bundle=lambda r: {}, model=lambda t: ({}, "p"), workspace=lambda t: {"ref": "w", "mode": "rw"})
    start_cp = b._restart_checkpoint(new)
    assert start_cp["workspace_commit"] == lg["workspace_commit"]
    with pl.p.store.read() as u:
        (rec,) = [thaw(p.data) for p in u.projections.list("record:checkpoint")
                  if p.data.get("key") == r1 and p.data.get("seq") == lg["seq"]]
    into = pl.tmp / "restored"
    got = pl.p.cp.checkpoints.restore(rec, into)
    assert got == lg["workspace_snapshot_digest"] == tree_digest(pl.repo, good)  # AT-FR-VR-09: POSITIVE restored-tree-digest-equals-last-good
    assert (into / "server.py").read_text() == GOOD_SERVER != (pl.repo / "server.py").read_text() == BAD_SERVER

    # the repair (from last-good) succeeds; only then is the dependant leased
    r3, fixed = pl.run(t, GOOD_SERVER, "repair")
    for _ in range(3):
        pl.sched.tick()
        assert pl.state(dep) in ("BLOCKED", "PENDING")    # AT-FR-VR-09: NEGATIVE dependant-unleased-while-regressed-task-repairs
    (act,) = pl.work()
    assert act["action"] == "T12" and pl.state(t) == "SUCCEEDED", act
    pl.sched.tick()
    assert pl.state(dep) == "LEASED"                       # AT-FR-VR-09: POSITIVE dependant-released-after-repair


# ------------------------------------------------------------------ cannot be masked by a concurrent ordinary failure
@needs_grader
def test_a_confirmed_regression_is_not_masked_by_a_concurrent_ordinary_test_failure(pl):
    r1, good, r2, bad = pl.regressed(extra_test=True)
    (act,) = pl.work()
    d = pl.data(pl.task)
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED", "TEST_FAILED"]  # AT-FR-VR-09: POSITIVE concurrent-ordinary-failure-observed
    assert set(labels_of(d)) == {("PASS_TO_PASS_BROKEN", "RULE"), ("TEST_ASSERTION", "RULE")}
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["action"] == "T13"  # AT-FR-VR-09: POSITIVE regression-not-masked-by-concurrent-test-failure
    new = pl.retry(pl.task, dependants=[pl.dep])
    assert (new["mode"], new["restart_of"]) == ("RESTART", r1)


# ------------------------------------------------------------------ negatives
@needs_grader
def test_an_ordinary_new_failure_without_history_is_a_local_defect_and_restores_nothing(pl):
    r1, bad = pl.run(pl.task, BAD_SERVER, "first attempt fails")
    (act,) = pl.work()
    d = pl.data(pl.task)
    assert pl.last_good(pl.task) is None
    assert d["last_failure"]["observed"] == ["TEST_FAILED"]
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"  # AT-FR-VR-09: NEGATIVE ordinary-failure-without-history-is-local-defect
    new = pl.retry(pl.task, dependants=[pl.dep])
    assert new["mode"] == "START" and new.get("restart_of") is None  # AT-FR-VR-09: NEGATIVE no-restore-without-regression


@needs_grader
def test_another_tasks_history_never_makes_a_regression(pl):
    from asmh.verify.regression import observe_pass_to_pass
    r1, good = pl.verified(pl.task)                         # the SAME protected test passed on the other task's GOOD
    pl.lease(pl.dep)
    r2, bad = pl.run(pl.dep, BAD_SERVER, "dependant fails")
    (req,) = pl.vc.pending(pl.p.prj)
    pl.vc.verify_task(pl.dep, **pl.jobs()(req))
    obs = pl.data(pl.dep)["obligation_set"]
    assert observe_pass_to_pass(pl.p.eng, pl.dep, obs, evidence_store=pl.pub.store).reason.startswith("ABSENT")
    # ALTERNATE PATH: a last-good pointer of the dependant naming the OTHER task's verified run and candidate (even
    # written under the checkpoints identity) finds no T12 of the dependant on that run
    lg = pl.last_good(pl.task)
    pl.p.eng.put_record(LAST_GOOD, checkpoint_id(pl.dep, 0), dict(lg, task_id=pl.dep), project_id=pl.p.prj,
                        actor={"id": "asmh-checkpoints", "kind": "service"}, idempotency_key="forged-lg",
                        expected_version=0)
    assert observe_pass_to_pass(pl.p.eng, pl.dep, obs, evidence_store=pl.pub.store).tests == {}
    (act,) = pl.work()
    d = pl.data(pl.dep)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"]  # AT-FR-VR-09: NEGATIVE other-tasks-history-is-no-regression
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"


# ------------------------------------------------------------------ trust-anchor probes (each on its own plane)
def _revoke_last_good_evidence(pl):                  # OLDER COPY: the last-good's evidence is revoked (stale copy)
    from asmh.verify.attempts import attempts_of
    aid = _accepted_attempt(pl)
    (a,) = [a for a in attempts_of(pl.p.eng, pl.p.prj) if a["id"] == aid]
    eid = a["data"]["evidence_ids"]["TO-ADD"]
    pl.pub.store.append_revocation(pl.evidence.producer.revoke(eid, "VERIFIER_DEFECT", IF.VERIFIER))


def _rewrite_last_good(pl):                           # ALTERED with its own metadata: another writer re-puts the record
    lg = pl.last_good(pl.task)
    with pl.p.store.read() as u:
        v = u.projections.get(f"record:{LAST_GOOD}", checkpoint_id(pl.task, 0)).version
    pl.p.eng.put_record(LAST_GOOD, checkpoint_id(pl.task, 0), dict(lg), project_id=pl.p.prj,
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
    """The attempt T12 accepted for the last-good run (the task's SUCCEEDED version in the event log)."""
    from asmh.verify.regression import accepted_attempt_id
    lg = pl.last_good(pl.task)
    return accepted_attempt_id(pl.p.eng, pl.p.prj, pl.task, lg["run_id"], lg["candidate"])


PROBES = {"control": (None, "VERIFIED"), "older-copy-revoked": (_revoke_last_good_evidence, "EMPTY: no signed PASS"),
          "altered-last-good-writer": (_rewrite_last_good, "ALTERED: the last-good record"),
          "altered-accepted-attempt": (_rewrite_accepted_attempt, "ALTERED: attempt")}


@needs_grader
@pytest.mark.parametrize("probe", sorted(PROBES))
def test_pass_to_pass_trusts_only_the_controllers_verified_history(pl, probe):
    from asmh.verify.regression import observe_pass_to_pass
    pl.regressed()
    mutate, reason = PROBES[probe]
    if mutate is not None:
        mutate(pl)
    seen = observe_pass_to_pass(pl.p.eng, pl.task, pl.data(pl.task)["obligation_set"], evidence_store=pl.pub.store)
    assert seen.reason.startswith(reason), seen
    (act,) = pl.work()
    d = pl.data(pl.task)
    if probe == "control":
        assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"]  # AT-FR-VR-09: POSITIVE probe-control-verified-history
        assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    else:
        assert d["last_failure"]["observed"] == ["TEST_FAILED"], probe  # AT-FR-VR-09: NEGATIVE untrusted-history-is-no-regression
        assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"


@needs_grader
def test_a_foreign_evidence_store_or_another_test_digest_gives_no_history(pl, producer, verifier, tmp_path):  # noqa: F811
    from asmh.verify.regression import observe_pass_to_pass, pass_to_pass_tests
    pl.regressed()
    obs = pl.data(pl.task)["obligation_set"]
    mine = observe_pass_to_pass(pl.p.eng, pl.task, obs, evidence_store=pl.pub.store)
    assert sorted(mine.tests) == ["TO-ADD"] and mine.reason == "VERIFIED"
    other = IF.Evidence(producer, verifier, tmp_path / "other")
    (tmp_path / "other").mkdir()
    try:
        foreign = other.store("prj_01J0000000000000000000ZZZZ")
        assert observe_pass_to_pass(pl.p.eng, pl.task, obs, evidence_store=foreign).tests == {}  # AT-FR-VR-09: NEGATIVE foreign-evidence-store-no-history
        assert observe_pass_to_pass(pl.p.eng, pl.task, obs, evidence_store=None).tests == {}
    finally:
        other.close()
    # EMPTY: the accepted attempt records no executed protected test (an attempt from before CP20-04)
    from asmh.verify.attempts import attempts_of
    from asmh.verify.regression import last_good_history
    atts = {a["id"]: a for a in attempts_of(pl.p.eng, pl.p.prj)}
    aid = mine.last_good["attempt_id"]
    atts[aid] = dict(atts[aid], data=dict(atts[aid]["data"], tests={}))
    ref, passed, why = last_good_history(pl.p.eng, pl.p.prj, pl.task, pl.pub.store, atts)
    assert passed == frozenset() and why.startswith("EMPTY")  # AT-FR-VR-09: NEGATIVE empty-history-no-regression
    (h, dg), = mine.tests["TO-ADD"]
    passed = frozenset({("TO-ADD", h, "sha256:" + "0" * 64)})        # same handle, another test body
    now = {"TO-ADD": [{"handle": h, "test_digest": dg, "outcome": "FAIL"}]}
    assert pass_to_pass_tests(passed, now) == {}           # AT-FR-VR-09: NEGATIVE same-name-other-digest-no-regression
    assert pass_to_pass_tests(frozenset({("TO-ADD", h, dg)}), now) == {"TO-ADD": ((h, dg),)}
    assert pass_to_pass_tests(frozenset({("TO-OTHER", h, dg)}), now) == {}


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
    on DISPUTE_AFTER distinct candidates as possibly unsatisfiable. A test the last-good candidate PASSED is satisfiable:
    a second regressing candidate is still a REGRESSION, never TESTS_DISPUTED (the regression would be masked)."""
    from asmh.verify.failure_route import DISPUTE_RECORD
    r1, good, r2, bad = pl.regressed()
    (act,) = pl.work()
    assert act["route"]["failure_class"] == "REGRESSION", act
    pl.retry(pl.task, dependants=[pl.dep])
    r3, bad2 = pl.run(pl.task, BAD_SERVER + "\n# another regressing candidate\n", "regress again")
    (act,) = pl.work()
    with pl.p.store.read() as u:
        disputes = list(u.projections.list(f"record:{DISPUTE_RECORD}"))
    assert act["route"]["action"] == "T13" and act["route"]["failure_class"] == "REGRESSION" and disputes == [], act  # AT-FR-VR-09: NEGATIVE regressed-test-not-disputed-away
    assert pl.data(pl.task)["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"] and pl.state(pl.dep) == "BLOCKED"
