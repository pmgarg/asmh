"""CR-0030 (owner decision 2026-12-21 11:07:45 UTC, "Verified integration baseline"; overlay
governance/change-requests/CR-0030.integration-baseline.md, amending the CR-0026 regression-observation overlay):
AT-FR-VR-09 "Seeded regression triggers checkpoint restore and blocks dependants" for a task with SEVERAL dependencies
and for a task leased after an intervening sibling merge, on the COMPOSED plane.

The plane of tests/dev/test_cp26_at_fr_vr_09_regression.py (A's scheduler with C02.checkpoints in its lease step,
task/run effects, B's signed evidence store, D's verification controller with the real Docker verifier and its failure
route) plus D's merge path (tests/dev/test_merge_path_integrated.py: a real bare Git host, the plane's integration
controller, merge adapter and B's I01 MERGE check, the integration worker verifying the exact merge tree in Docker).
Each task works in its own increment work tree: the first task on a clone of the product, every later one on a fresh
checkout of the project's latest record:verified_baseline merge commit (C's checkout_baseline, as the increment
workspace port does), located in the scheduler's lease step.

Rule under test (CR-0030): a task with no own last-good whose record:start_tree names the verified baseline it was
checked out from has that merge tree as its regression baseline; a protected test (obligation, handle, body digest)
passed there only with the integration verification's signed, unrevoked PASS evidence bound to that merge (the
integration attempt, written by the verification controller like a task attempt, CP20-04). PASS_TO_PASS_FAILED ->
REGRESSION; the restore target is a RUN checkpoint C02 records from the start tree; dependants stay blocked.

Trust anchor probes (the verified baseline a start tree names): ABSENT (the integration verification recorded no
per-test evidence), EMPTY (the start tree names an empty baseline), OLDER COPY (the baseline record rewritten),
ALTERED with its own metadata (a self-consistent baseline written by another writer), ALTERNATE ROOT (another
verified baseline of the project than the tree the task was leased on). Evidence: revoked, foreign store, rewritten
integration attempt, evidence of another attempt. A start tree that is no verified baseline (an unverified merge
tree): no confirmed regression.
"""
from __future__ import annotations

import subprocess

import pytest

from asmh.context.warmstart import checkout_baseline
from asmh.core.api import thaw
from asmh.core.checkpoints import tree_digest
from asmh.sched.api import Scheduler
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER, latest_verified_baseline
from asmh.sched.integration.githost import init_bare
from asmh.sched.integration.worker import IntegrationWorker, merge_checks
from asmh.thread.api import evidence_status
from asmh.verify.api import build_jobs
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp26_at_fr_vr_09_regression import BAD_SERVER, CTX, GOOD_SERVER, Plane, git, labels_of
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, PRODUCT
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

BUILDER = {"id": "builder", "kind": "agent_role"}
CHECKPOINTS = {"id": "asmh-checkpoints", "kind": "service"}
# A; B extends A; C extends A AND B (two dependencies); D extends C (C's dependant)
DAG = (("impl-1", ()), ("impl-2", ("impl-1",)), ("impl-3", ("impl-1", "impl-2")), ("impl-4", ("impl-3",)))
# A; B and C both extend A (siblings); D extends both siblings
SIBLINGS = (("impl-1", ()), ("impl-2", ("impl-1",)), ("impl-3", ("impl-1",)), ("impl-4", ("impl-2", "impl-3")))


class IPlane(Plane):
    """The cp26 plane with D's merge path and one increment work tree per task (see the module docstring)."""

    def __init__(self, producer, verifier, tmp_path, graph=DAG, *, attest=True):  # noqa: F811
        super().__init__(producer, verifier, tmp_path, graph=graph)
        self.d = self.ids[3]
        self.results: dict = {}
        self.host = init_bare(tmp_path / "host.git")
        git(self.repo, "push", "-q", str(self.host.repo), "HEAD:refs/heads/main")
        self.p.cp.checkpoints.workspace_of = lambda run: self.ws(run["task_id"])
        from asmh.verify.api import EnvironmentCurrency
        EnvironmentCurrency(self.p.eng, self.p.prj, None).ensure_pinned({"executor": "DockerExecutor (cr0030)",
                                                                        "policy": POLICY["version"]})
        self.checks = merge_checks(self.p.eng, evidence_store_of=self.evidence.store, evidence_status=evidence_status,
                                   current_versions_of=lambda pid, d: self.versions(pid, d),
                                   policy_allows=IF.MergePolicy(), policy_version=lambda: POLICY["version"],
                                   protected_store_of=lambda pid: self.store, undeclared_dependencies_of=lambda t, c: [],
                                   host_of=lambda pid: self.host)
        self.ctl = self.p.cp.integration_controller(self.host, self.checks, project_id=self.p.prj)
        self.p.cp.external_operations({"MERGE": self.p.cp.merge_adapter(self.host, project_id=self.p.prj,
                                                                        repo="asmh-product", protected={"main"})})
        self.attest = attest

    # ---------------------------------------------------------------- increment work trees
    def ws(self, tid):
        """The task's work tree: created on first use (the scheduler's lease step locates it) as a checkout of the
        project's latest verified merge commit, or of the product's main before any merge."""
        path = self.tmp / "ws" / tid
        if not (path / ".git").is_dir():
            base = latest_verified_baseline(self.p.eng, self.p.prj)
            if base is not None:
                checkout_baseline(self.host.repo, base["commit"], path, tree=base["tree"])
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(["git", "clone", "-q", str(self.host.repo), str(path)], check=True,
                               capture_output=True)
        return path

    def task_of_run(self, run_id):
        return thaw(self.p.proj("execution_run", run_id).data)["task_id"]

    def jobs(self):
        return build_jobs(self.p.eng, repo_of=lambda d: self.ws(self.task_of_run(d["current_run_id"])),
                          product_of=lambda pid: PRODUCT,
                          protected_store_of=lambda pid: self.store if pid == self.p.prj else None,
                          run_result_of=lambda view, d, run_id: self.results.get(run_id))

    def design(self):
        from asmh.core.api import ReadView
        from asmh.sched import design_stage as DS
        from tests.dev.test_verify_build_jobs import Build
        Build.approve_criteria(self, {self.crit})
        c = compilation(self.p.prj, self.rid, [("TO-ADD", 2, [self.crit])])
        c["interfaces"] = [dict(i, kind="LIBRARY_API") for i in c["interfaces"]]    # no product validation session
        with self.p.store.read() as u:
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), self.p.prj).items())]
        IF.manual_design(self.p, c, review=False)

    def run(self, tid, server, note, files=None):
        tok = IF.run_task(self.p, tid)
        run_id = self.data(tid)["current_run_id"]
        ws = self.ws(tid)
        (ws / "server.py").write_text(server)
        for k, v in (files or {}).items():
            (ws / k).write_text(v)
        git(ws, "add", "-A")
        git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "--allow-empty", "-m", note)
        sha = git(ws, "rev-parse", "HEAD")
        self.p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=CTX)
        self.results[run_id] = self.result = {"commit": sha,
                                              "claims": [f"{self.crit}: a manager can approve a pending expense"]}
        self.p.fire("task", tid, "T06", IF.RUNTIME, token=tok)
        if not self._designed:
            self.design()
            self._designed = True
            self.p.clock.advance(hours=2)
        self.p.cp.dispatcher.drain()
        return run_id, sha

    def verified(self, tid, server=GOOD_SERVER, note="good", files=None):
        run_id, sha = self.run(tid, server, note, files)
        (act,) = self.work()
        assert act["action"] == "T12" and self.state(tid) == "SUCCEEDED", act
        return run_id, sha

    # ---------------------------------------------------------------- D's merge path
    def worker(self):
        job = self.jobs()
        kw = {"publisher": self.pub} if self.attest else {}
        return IntegrationWorker(lambda pid: self.ctl if pid == self.p.prj else None, self.verifier,
                                 job_of=lambda t: job({"subject": {"id": t}}), clock=self.p.clock.iso,
                                 candidate_source_of=self.ws, **kw)

    def merge(self, tid):
        """The builder requests the merge of its verified candidate; the integration worker verifies the exact merge
        tree (Docker), authorises; A's executor merges under I01; the worker reconciles: a verified baseline."""
        sha = self.results[self.data(tid)["current_run_id"]]["commit"]
        mr = self.ctl.request(tid, {"source_branch": f"task/{tid}", "target_branch": "main", "commit": sha},
                              requester=BUILDER)
        wk = self.worker()
        (a,) = [x for x in wk.work(self.p.prj) if x.get("merge_request") == mr]
        assert a["action"] == "AUTHORISED", a
        self.p.clock.advance(seconds=5)
        self.p.cp.dispatcher.drain()
        (a,) = [x for x in wk.work(self.p.prj) if x.get("merge_request") == mr]
        assert a["action"] == "MERGED", a
        (b,) = [x for x in self.baselines() if x["merge_request"] == mr]
        return b

    def baselines(self):
        with self.p.store.read() as u:
            return [dict(thaw(p.data), id=p.entity_id) for p in u.projections.list("record:verified_baseline")]

    def start_tree(self, tid):
        with self.p.store.read() as u:
            p = u.projections.get("record:start_tree", tid)
        return None if p is None else {k: v for k, v in thaw(p.data).items() if k != "project_id"}

    def regress(self, tid):
        rc, bad = self.run(tid, BAD_SERVER, "breaks the merged tree's protected test")
        (req,) = self.vc.pending(self.p.prj)
        self.vc.verify_task(tid, **self.jobs()(req))
        assert self.state(tid) == "VERIFYING"
        return rc, bad

    def two_dependencies(self, *, attest_b=True, before_lease_c=None, lease_c=None):
        """A verified and merged (baseline 1); B leased on it, verified, merged (baseline 2, the integration of A and
        B); C (dependencies A and B) leased on baseline 2's merge tree; C breaks the protected test. Returns
        (baseline 1, baseline 2, C's run, C's candidate)."""
        self.verified(self.a)
        b1 = self.merge(self.a)
        self.lease(self.b)
        self.verified(self.b, files={"b_feature.py": "B = 2\n"}, note="B adds a module")
        self.attest = attest_b
        b2 = self.merge(self.b)
        self.attest = True
        if before_lease_c is not None:
            before_lease_c(self, b1, b2)
        if lease_c is None:
            self.lease(self.c)
        else:
            lease_c(self, b1, b2)
        rc, bad = self.regress(self.c)
        return b1, b2, rc, bad


@pytest.fixture
def ipl(producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    plain = IF.Platform
    monkeypatch.setattr(IF, "Platform", lambda store, **kw: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **kw))
    x = IPlane(producer, verifier, tmp_path)
    monkeypatch.setattr(IF, "Platform", plain)
    yield x
    x.evidence.close()


@pytest.fixture
def sib(producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    plain = IF.Platform
    monkeypatch.setattr(IF, "Platform", lambda store, **kw: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **kw))
    x = IPlane(producer, verifier, tmp_path, graph=SIBLINGS)
    monkeypatch.setattr(IF, "Platform", plain)
    yield x
    x.evidence.close()


def start_checkpoints(pl, task_id):
    with pl.p.store.read() as u:
        return [thaw(p.data) for p in u.projections.list("record:checkpoint")
                if p.data.get("task_id") == task_id and p.data.get("start_of")]


def integration_attempt(pl, b):
    from asmh.verify.attempts import attempts_of
    (a,) = [a for a in attempts_of(pl.p.eng, pl.p.prj) if a["id"] == b["integration"]["attempt_id"]]
    return a


def escalations(pl, task_id):
    return [a for a in pl.p.listing("approval") if a.data.get("kind") == "ESCALATION"
            and a.data.get("subject", {}).get("id") == task_id]


def assert_confirmed_and_restored(pl, tid, b, rc, dependants):
    """REGRESSION against the verified merge tree ``b``: restored from C02's start checkpoint of that tree, the
    dependants blocked on every tick; the repair restarts from it."""
    (act,) = pl.work()
    d = pl.data(tid)
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"], d["last_failure"]
    base = d["last_failure"]["regression_baseline"]
    assert (base["kind"], base["verified_baseline"], base["commit"]) == ("INTEGRATION", b["id"], b["commit"]), base
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    assert labels_of(d) == [("PASS_TO_PASS_BROKEN", "RULE")]
    assert pl.state(tid) == "FAILED_RETRYABLE" and all(pl.state(x) == "BLOCKED" for x in dependants)
    (rec,) = start_checkpoints(pl, tid)
    assert rec["start_of"]["verified_baseline"] == b["id"] and base["restore"]["seq"] == rec["seq"]
    new = pl.retry(tid, dependants=dependants)
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == ("RESTART", rc, rec["seq"])
    got = pl.p.cp.checkpoints.restore(rec, pl.tmp / f"restored-{tid}")
    assert got == tree_digest(pl.host.repo, b["commit"])
    assert (pl.tmp / f"restored-{tid}" / "server.py").read_text() == GOOD_SERVER
    return d, base, rec, new


# ------------------------------------------------------------------ positive: two dependencies, composed
@needs_grader
def test_a_two_dependency_task_regresses_against_the_verified_merge_tree_is_restored_and_blocks_its_dependants(ipl):
    pl = ipl
    b1, b2, rc, bad = pl.two_dependencies()
    # the integration verification of B's merge recorded per-test identities like a task attempt (CP20-04)
    att = integration_attempt(pl, b2)
    assert att["data"]["subject"] == {"kind": "merge_request", "id": b2["merge_request"]} and not att["problems"]
    (t,) = att["data"]["tests"]["TO-ADD"]
    assert t["outcome"] == "PASS" and t["test_digest"].startswith("sha256:")  # AT-FR-VR-09: POSITIVE integration-verification-records-per-test-evidence
    assert att["data"]["level_selection"]["levels"] and "security_relevant" in att["data"]["level_selection"]        # V-IC-02
    assert att["data"]["candidate"] == b2["integration"]["commit"] != b2["commit"]
    assert pl.host.tree_of(att["data"]["candidate"]) == pl.host.tree_of(b2["commit"]) == b2["tree"]
    st = pl.start_tree(pl.c)
    assert st["verified_baseline"]["id"] == b2["id"] and st["head"] == b2["commit"]  # AT-FR-VR-09: POSITIVE start-tree-names-the-verified-baseline
    assert st["workspace_snapshot_digest"] == tree_digest(pl.host.repo, b2["commit"])
    seen = pl.observe(pl.c)
    assert seen.reason == "VERIFIED" and seen.baseline == "INTEGRATION" and sorted(seen.tests) == ["TO-ADD"], seen
    d, base, rec, new = assert_confirmed_and_restored(pl, pl.c, b2, rc, [pl.d])
    assert base["kind"] == "INTEGRATION" and d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE two-dependency-regression-confirmed
    assert new["mode"] == "RESTART" and rec["workspace_snapshot_digest"] == tree_digest(pl.host.repo, b2["commit"])  # AT-FR-VR-09: POSITIVE two-dependency-restored-to-verified-merge-tree
    # C's repair (from the verified merge tree) succeeds; only then is D leased
    pl.run(pl.c, GOOD_SERVER, "repair")
    for _ in range(3):
        pl.sched.tick()
        assert pl.state(pl.d) in ("BLOCKED", "PENDING")  # AT-FR-VR-09: NEGATIVE two-dependency-dependant-blocked-while-repaired
    (act,) = pl.work()
    assert act["action"] == "T12" and pl.state(pl.c) == "SUCCEEDED", act
    pl.sched.tick()
    assert pl.state(pl.d) == "LEASED"


@needs_grader
def test_a_task_leased_after_an_intervening_sibling_merge_regresses_against_that_merge_tree(sib):
    """B and C both extend A. B is verified and MERGED before C is leased: C starts on the verified merge tree A+B (not
    on A's verified tree: before CR-0030 a DIVERGENT START, never a confirmed regression)."""
    pl = sib
    pl.verified(pl.a)
    pl.merge(pl.a)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    assert pl.state(first) == "LEASED" and pl.state(other) == "READY"
    pl.verified(first, files={"sibling.py": "SIBLING = 1\n"}, note="sibling verified")
    b2 = pl.merge(first)
    pl.lease(other)
    st = pl.start_tree(other)
    assert st["verified_baseline"]["id"] == b2["id"]
    assert st["workspace_snapshot_digest"] != pl.last_good(pl.a)["workspace_snapshot_digest"]   # not A's tree
    rc, bad = pl.regress(other)
    d, base, rec, new = assert_confirmed_and_restored(pl, other, b2, rc, [pl.d])
    assert base["verified_baseline"] == b2["id"] and "regression_unconfirmed" not in d["last_failure"]  # AT-FR-VR-09: POSITIVE intervening-sibling-merge-regression-confirmed


# ------------------------------------------------------------------ a start that is no verified baseline
@needs_grader
def test_an_unverified_merge_tree_is_no_baseline(sib):
    """B's merge is reconciled but no verified baseline is recorded for it (the controller composes no baseline
    sources), and C works on that merge commit (main's head): C02 names no verified baseline, so no regression is
    confirmed and nothing is restored; the refusal is recorded on the failure. Checkpoint 30: on the SIBLINGS graph
    (B and C extend A only, whichever the scheduler leases first plays B): a dependant of B is never leased before
    B's merge is reconciled into a verified baseline (the scheduler's INV-11 gate; on DAG C would be held before this
    start), so D, B's dependant, is held for that reason."""
    pl = sib
    pl.verified(pl.a)
    b1 = pl.merge(pl.a)
    pl.sched.tick()
    b_ = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    c_ = pl.c if b_ == pl.b else pl.b
    assert pl.state(b_) == "LEASED" and pl.state(c_) == "READY"
    pl.verified(b_, files={"b_feature.py": "B = 2\n"})
    sources, pl.ctl.baseline = pl.ctl.baseline, None
    sha = pl.results[pl.data(b_)["current_run_id"]]["commit"]
    mr = pl.ctl.request(b_, {"source_branch": f"task/{b_}", "target_branch": "main", "commit": sha},
                        requester=BUILDER)
    wk = pl.worker()
    wk.work(pl.p.prj)
    pl.p.clock.advance(seconds=5)
    pl.p.cp.dispatcher.drain()
    (a,) = [x for x in wk.work(pl.p.prj) if x.get("merge_request") == mr]
    assert a["action"] == "MERGED" and [b["id"] for b in pl.baselines()] == [b1["id"]], a
    pl.ctl.baseline = sources
    head = pl.host.head("main")
    checkout_baseline(pl.host.repo, head, pl.tmp / "ws" / c_)     # C's tree: the unverified merge commit
    pl.lease(c_)
    assert "verified_baseline" not in pl.start_tree(c_)
    pl.regress(c_)
    seen = pl.observe(c_)
    assert seen.tests == {} and seen.reason.startswith("DIVERGENT START"), seen
    (act,) = pl.work()
    d = pl.data(c_)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE unverified-merge-tree-no-baseline
    assert d["last_failure"]["regression_unconfirmed"].startswith("DIVERGENT START")
    assert start_checkpoints(pl, c_) == [] and pl.state(pl.d) == "BLOCKED"
    from tests.dev.test_cp30_dag_regression import refusal_of
    held = refusal_of(pl, pl.d)
    assert f"dependency {b_}'s merge is not reconciled into a verified baseline" in held, held


# ------------------------------------------------------------------ trust anchor probes: the verified baseline named
def _raw_lease(pl, tid):
    """A lease by a scheduler composed WITHOUT C02's lease step (no start tree is recorded)."""
    Scheduler(pl.p.eng, pl.p.prj, clock=pl.p.cp.clock.ts).tick()
    assert pl.state(tid) == "LEASED"


def _forged_start(pl, tid, b, **over):
    """A start tree record as C02 would write it at the lease, naming ``b`` (written once, by C02's identity)."""
    from asmh.verify.regression import first_lease_seq
    data = dict({"task_id": tid, "run_id": pl.data(tid)["current_run_id"],
                 "lease_seq": first_lease_seq(pl.p.eng, pl.p.prj, tid), "workspace_commit": b["commit"],
                 "workspace_snapshot_digest": tree_digest(pl.host.repo, b["commit"]), "head": b["commit"],
                 "tree": b["tree"], "workspace": str(pl.ws(tid)),
                 "verified_baseline": {"id": b["id"], "commit": b["commit"], "tree": b["tree"],
                                       "sequence": b["sequence"]}}, **over)
    pl.p.eng.put_record("start_tree", tid, data, project_id=pl.p.prj, actor=CHECKPOINTS,
                        idempotency_key=f"forged-start-{tid}")


def _absent(pl):                       # ABSENT: B's merge verified by a worker that records no per-test evidence
    return {"attest_b": False}


def _empty(pl):                        # EMPTY: the start tree names an empty verified baseline
    def lease(pl, b1, b2):
        _raw_lease(pl, pl.c)
        _forged_start(pl, pl.c, b2, verified_baseline={})
    return {"lease_c": lease}


def _older_copy(pl):                   # OLDER COPY: the verified baseline rewritten after the task was leased on it
    def lease(pl, b1, b2):
        pl.lease(pl.c)
        assert pl.start_tree(pl.c)["verified_baseline"]["id"] == b2["id"]
        with pl.p.store.read() as u:
            p = u.projections.get("record:verified_baseline", b2["id"])
        data = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
        pl.p.eng.put_record("verified_baseline", b2["id"], data, project_id=pl.p.prj, actor=INTEGRATION_CONTROLLER,
                            idempotency_key="rewrite-baseline", expected_version=p.version)
    return {"lease_c": lease}


def _altered(pl):                      # ALTERED with its own metadata: a self-consistent baseline by another writer
    def lease(pl, b1, b2):
        data = {k: v for k, v in b2.items() if k != "id"}
        data["sequence"] = b2["sequence"] + 1
        pl.p.eng.put_record("verified_baseline", "art_01J0000000000000000000FAKE", data, project_id=pl.p.prj,
                            actor={"id": "asmh-control-plane", "kind": "service"}, idempotency_key="forged-baseline")
        _raw_lease(pl, pl.c)
        _forged_start(pl, pl.c, dict(b2, id="art_01J0000000000000000000FAKE", sequence=data["sequence"]))
    return {"lease_c": lease}


def _alternate_root(pl):               # ALTERNATE ROOT: another verified baseline of the project (A's merge)
    def lease(pl, b1, b2):
        _raw_lease(pl, pl.c)
        _forged_start(pl, pl.c, b2, verified_baseline={"id": b1["id"], "commit": b1["commit"], "tree": b1["tree"],
                                                       "sequence": b1["sequence"]})
    return {"lease_c": lease}


# probe -> (setup, reason prefix, held: the failing test passed on the start tree's merge per the integration
# verification, but the baseline is not proven -> T10 hold; not held: nothing proves the test passed -> ordinary)
BASELINE_PROBES = {"control": (lambda pl: {}, "VERIFIED", None),
                   "absent": (_absent, "ABSENT", False),
                   "empty": (_empty, "EMPTY", True),
                   "older-copy": (_older_copy, "OLDER COPY", True),
                   "altered": (_altered, "ALTERED", True),
                   "alternate-root": (_alternate_root, "ALTERNATE ROOT", True)}


@needs_grader
@pytest.mark.parametrize("probe", sorted(BASELINE_PROBES))
def test_the_integration_baseline_trusts_only_the_verified_baseline_the_task_was_leased_on(ipl, probe):
    pl = ipl
    setup, reason, held = BASELINE_PROBES[probe]
    b1, b2, rc, bad = pl.two_dependencies(**setup(pl))
    seen = pl.observe(pl.c)
    assert seen.reason.startswith(reason) and seen.baseline == "INTEGRATION", seen
    if held is None:
        assert sorted(seen.tests) == ["TO-ADD"]  # AT-FR-VR-09: POSITIVE integration-probe-control-verified
        (act,) = pl.work()
        assert act["route"]["failure_class"] == "REGRESSION"
        return
    assert seen.tests == {}
    (act,) = pl.work()
    d = pl.data(pl.c)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE untrusted-integration-baseline-no-regression
    assert d["last_failure"]["regression_unconfirmed"].startswith(reason), d["last_failure"]
    assert start_checkpoints(pl, pl.c) == []               # never a restore of an unproven tree
    if held:
        # the integration verification shows the test passed on that merge tree, but the baseline is not proven:
        # neither a confirmed regression nor an ordinary repair from possibly regressed work (T10, escalated)
        assert act["route"]["action"] == "T10" and pl.state(pl.c) == "FAILED_TERMINAL", act
        assert "START_TREE_UNPROVEN" in d["verification_refusal"]["reason"] and escalations(pl, pl.c)
        assert d["last_failure"]["start_tree_unproven"] and seen.unproven  # AT-FR-VR-09: NEGATIVE unproven-integration-baseline-held
    else:
        assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT" and act["route"]["action"] == "T13"
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.d) == "BLOCKED"


# ------------------------------------------------------------------ evidence: revoked, foreign, altered
@needs_grader
def test_revoked_foreign_or_altered_integration_evidence_confirms_no_regression(ipl, producer, verifier, tmp_path):  # noqa: F811
    from asmh.verify.attempts import ETYPE, RECORD, attempts_of
    from asmh.verify.regression import integration_history
    pl = ipl
    b1, b2, rc, bad = pl.two_dependencies()
    att = integration_attempt(pl, b2)
    mine = pl.observe(pl.c)
    assert mine.reason == "VERIFIED" and mine.last_good["attempt_id"] == att["id"]
    # FOREIGN: another project's evidence store, or none
    other = IF.Evidence(producer, verifier, tmp_path / "other")
    (tmp_path / "other").mkdir()
    try:
        foreign = other.store("prj_01J0000000000000000000ZZZZ")
        assert pl.observe(pl.c, store=foreign).tests == {}  # AT-FR-VR-09: NEGATIVE foreign-integration-evidence-no-history
        assert pl.observe(pl.c, store=None).tests == {}
    finally:
        other.close()
    # REVOKED gate evidence of the verified baseline itself (re-verified at use)
    store = pl.pub.store

    class Revoking:
        project_id = store.project_id
        get = staticmethod(store.get)

        @staticmethod
        def revoked_ids():
            return set(store.revoked_ids()) | {b2["evidence"][0]}
    ref, passed, why = integration_history(pl.p.eng, pl.p.prj, pl.c, Revoking())
    assert ref is None and why.startswith("UNCONFIRMED: the verified baseline's evidence"), why  # AT-FR-VR-09: NEGATIVE revoked-baseline-gate-evidence-no-history
    # ALTERED: the attempt lists another attempt's evidence (C's own failing verification) for the obligation
    atts = {a["id"]: a for a in attempts_of(pl.p.eng, pl.p.prj)}
    cur = pl.data(pl.c)["obligation_set"]["attempt_id"]
    atts[att["id"]] = dict(att, data=dict(att["data"], evidence_ids=dict(atts[cur]["data"]["evidence_ids"])))
    ref, passed, why = integration_history(pl.p.eng, pl.p.prj, pl.c, pl.pub.store, atts)
    assert passed == frozenset() and why.startswith("EMPTY"), why  # AT-FR-VR-09: NEGATIVE evidence-of-another-attempt-no-history
    # ALTERED: the integration attempt gets a third, self-consistent version (hash-chained history disqualifies it)
    with pl.p.store.read() as u:
        p = u.projections.get(ETYPE, att["id"])
    pl.p.eng.put_record(RECORD, att["id"], {k: v for k, v in thaw(p.data).items() if k != "project_id"},
                        project_id=pl.p.prj, actor={"id": "asmh-verification-controller", "kind": "service"},
                        idempotency_key="rewrite-integration-attempt", expected_version=p.version)
    seen = pl.observe(pl.c)
    assert seen.tests == {} and seen.reason.startswith("ALTERED: attempt"), seen  # AT-FR-VR-09: NEGATIVE altered-integration-attempt-no-history
    # REVOKED (on a fresh reading of the unaltered record set): the merge tree's PASS evidence is revoked
    eid = att["data"]["evidence_ids"]["TO-ADD"]
    pl.pub.store.append_revocation(pl.evidence.producer.revoke(eid, "VERIFIER_DEFECT", IF.VERIFIER))
    atts = {a["id"]: a for a in attempts_of(pl.p.eng, pl.p.prj)}
    atts[att["id"]] = att
    ref, passed, why = integration_history(pl.p.eng, pl.p.prj, pl.c, pl.pub.store, atts)
    assert passed == frozenset() and why.startswith("EMPTY: no signed PASS"), why  # AT-FR-VR-09: NEGATIVE revoked-integration-evidence-no-history
    (act,) = pl.work()
    d = pl.data(pl.c)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT" and start_checkpoints(pl, pl.c) == []
    assert pl.state(pl.d) == "BLOCKED"


# ------------------------------------------------------------------ the change record
def test_the_cr_record_is_approved_and_names_its_overlay_which_amends_the_cr0026_overlay():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "governance/change-requests"
    text = (root / "CR-0030.md").read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("# CR-0030 ") and "(APPROVED)" in text.splitlines()[0]
    assert "CR-0030.integration-baseline.md" in text and "2026-12-21 11:07:45 UTC" in text
    assert '"Verified integration baseline"' in text
    overlay = (root / "CR-0030.integration-baseline.md").read_text(encoding="utf-8")
    assert "CR-0026.regression-observation.md" in overlay and "> Integration baseline." in overlay
    assert (root / "CR-0026.regression-observation.md").is_file()
