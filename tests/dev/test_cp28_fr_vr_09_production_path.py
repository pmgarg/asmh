"""Checkpoint 28 (independent review CP26-05 PARTIAL, exit plan E03; CR-0030 "Verified integration baseline"):
AT-FR-VR-09 "Seeded regression triggers checkpoint restore and blocks dependants" for a task with two dependencies
and for a task leased after an intervening sibling merge, through the NORMAL production start path, with no direct
checkout of the baseline anywhere in the test.

The composed plane of tests/dev/test_cp27_cr0030_integration_baseline.py (A's scheduler with C02 in its lease step,
B's signed evidence store, D's verification controller with the real Docker verifier, D's integration controller,
merge adapter and integration worker on a real bare Git host), but every task's work tree comes from the production
increment path only:

* RequestBuilder's workspace port is ``ControlPlane.increment_workspaces`` (C's IncrementWorkspaces over
  ``ControlPlane.increment_workspace``: the project's latest record:verified_baseline, written once by the
  integration controller, its evidence re-verified against B's store, the merge commit checked out fresh);
* the plane locates a run's work tree exactly as the trial runtime does (``PiTrial.run_workspace_path`` over
  ``k1_workspace_of`` with that port): so the scheduler's lease step (``ControlPlane._record_start_tree`` ->
  C02 ``record_start_tree``) is the FIRST caller of the increment port, and the start tree C02 records is the tree
  the production port checked out;
* the first task starts on baseline 0 (CR-0010: the owner-accepted intake commit, recorded by the integration
  controller from the project's DISCOVERY approval).

Root cause fixed (checkpoint 28): ``ControlPlane.start_increment`` judged the baseline's signed evidence against the
NEW task's verification currency (its verification job's candidate: none for a fresh task), so every evidence record
of a verified baseline was STALE and the production start of any task after the first merge was refused. The
baseline's evidence is now judged against the baseline's own verification currency: the candidate the merge verified
(``verified_commit``) and the build artifacts the integration controller recorded with the baseline, with the
requirement, suite, environment and policy versions in force now (K3 currency is unchanged otherwise).
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from asmh.adapters.api import PiTrial, RequestBuilder
from asmh.core.api import PreconditionFailed, thaw
from asmh.core.checkpoints import tree_digest
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from asmh.thread.api import evidence_status, stale_reasons
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_cp26_at_fr_vr_09_regression import BAD_SERVER, CTX, GOOD_SERVER, git
from tests.dev.test_cp27_cr0030_integration_baseline import (DAG, SIBLINGS, IPlane, assert_confirmed_and_restored,
                                                             escalations, start_checkpoints)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_isolation import BB_TEST
from tests.dev.test_verify_service import needs_grader

MODEL = {"provider": "scripted", "model_id": "scripted-1"}


class PPlane(IPlane):
    """The CR-0030 plane whose work trees come only from the production increment path (module docstring)."""

    def __init__(self, producer, verifier, tmp_path, graph=DAG, *, intake=True):  # noqa: F811
        super().__init__(producer, verifier, tmp_path, graph=graph)
        cp = self.p.cp
        self.root = tmp_path / "trial"
        # C's RequestBuilder workspace port on the composed plane (S1.17.8)
        self.incr = cp.increment_workspaces(repo=self.host.repo, root=self.root)
        # the trial runtime's work-tree locator (PiTrial.run_workspace_path over k1_workspace_of), bound to that port
        rt = SimpleNamespace(cp=cp, _workspace=self.incr, root=self.root)
        rt._task_of_run = lambda run_id: PiTrial._task_of_run(rt, run_id)
        rt.profile_of_task = PiTrial.profile_of_task
        rt.workspace_of = lambda run_id: PiTrial.workspace_of(rt, run_id)
        cp.run_work_tree_of = lambda run_id: PiTrial.run_workspace_path(rt, run_id)
        cp.checkpoints.workspace_of = cp._run_tree_of_run      # the plane's default: C02 locates through the runtime
        self.builder = RequestBuilder(self.p.store, context=lambda r, t: {"ref": "bundle/1", "digest": CTX},
                                      credentials=lambda r: "cred-handle", policy_bundle=lambda r: POLICY_BUNDLE,
                                      model=lambda t: (MODEL, "profile-1"), workspace=self.incr,
                                      checkpoint_context=lambda digest: "bundle/1" if digest == CTX else None)
        self.starts: dict = {}
        self.b0 = None
        if intake:
            (apr,) = [a.entity_id for a in self.p.listing("approval") if a.data.get("kind") == "DISCOVERY"]
            self.b0 = cp.intake_baseline(self.ctl, apr)

    def ws(self, tid):
        """The task's increment work tree: created ONLY by the production port (never here)."""
        return self.root / "inc" / tid

    def start(self, tid):
        """The K1 start request RequestBuilder builds for the task's current run (the runtime's R03 input)."""
        run_id = self.data(tid)["current_run_id"]
        s = self.builder(run_id, "start", f"start:{run_id}")
        self.starts[run_id] = s
        return s

    def run(self, tid, server, note, files=None):
        s = self.start(tid)
        assert s["workspace"] == {"ref": f"inc/{tid}", "mode": "rw"}, s["workspace"]
        return super().run(tid, server, note, files)

    def baselines(self):
        """The merge baselines (sequence >= 1); baseline 0 is the owner-accepted intake (self.b0)."""
        return [b for b in super().baselines() if b.get("sequence", 0) >= 1]

    def increment(self, tid):
        with self.p.store.read() as u:
            p = u.projections.get("record:increment_workspace", tid)
        return None if p is None else thaw(p.data)


def _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, graph, **kw):  # noqa: F811
    orig = IF.discovery_report

    def brownfield(pid):                 # the owner-accepted intake is the product repository's commit (CR-0010)
        r = orig(pid)
        head = subprocess.run(["git", "-C", str(tmp_path / "repo"), "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
        r["report"]["brownfield_baseline"]["repo_commit"] = head
        return r
    plain = IF.Platform
    monkeypatch.setattr(IF, "discovery_report", brownfield)
    monkeypatch.setattr(IF, "Platform", lambda store, **k: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **k))
    x = PPlane(producer, verifier, tmp_path, graph=graph, **kw)
    monkeypatch.setattr(IF, "Platform", plain)
    request.addfinalizer(x.evidence.close)
    return x


@pytest.fixture
def ppl(request, producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    return _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, DAG)


@pytest.fixture
def psib(request, producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    return _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, SIBLINGS)


@pytest.fixture
def pnone(request, producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    return _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, DAG, intake=False)


def assert_started_on(pl, tid, b):
    """The task's work tree is the production port's checkout of verified baseline ``b`` and C02's start tree, recorded
    in the scheduler's lease step from that work tree, names ``b``."""
    inc = pl.increment(tid)
    assert inc is not None and inc["workspace_commit"] == b["commit"] and inc["ref"] == f"inc/{tid}", inc
    assert inc["evidence"] == sorted(b["evidence"])
    st = pl.start_tree(tid)
    assert st is not None and st["verified_baseline"]["id"] == b["id"], st
    assert st["head"] == b["commit"] and st["tree"] == b["tree"] and st["workspace"] == str(pl.ws(tid).resolve())
    assert st["workspace_snapshot_digest"] == tree_digest(pl.host.repo, b["commit"])
    return st


def merged_a(pl):
    """A (no dependency) starts on baseline 0 through the production port, is verified and merged: baseline 1."""
    pl.verified(pl.a)
    assert pl.increment(pl.a)["workspace_commit"] == pl.b0["commit"]        # baseline 0: the owner's intake commit
    return pl.merge(pl.a)


def two_dependencies(pl):
    """A merged (b1); B leased by the scheduler (start tree from the port, on b1), verified, merged (b2); C (A and B)
    leased on b2's merge tree; C breaks the protected test."""
    b1 = merged_a(pl)
    pl.lease(pl.b)
    assert_started_on(pl, pl.b, b1)
    pl.verified(pl.b, files={"b_feature.py": "B = 2\n"}, note="B adds a module")
    b2 = pl.merge(pl.b)
    pl.lease(pl.c)
    return b1, b2


# ------------------------------------------------------------------ positive: two dependencies, production start
@needs_grader
def test_a_two_dependency_task_starts_on_the_verified_merge_tree_through_the_production_port_and_its_regression_is_restored(ppl):
    pl = ppl
    b1, b2 = two_dependencies(pl)
    st = assert_started_on(pl, pl.c, b2)
    assert st["verified_baseline"]["id"] == b2["id"] and st["head"] == b2["commit"]  # AT-FR-VR-09: POSITIVE production-start-tree-is-the-verified-merge-tree
    assert git(pl.ws(pl.c), "rev-parse", "HEAD") == b2["commit"] and git(pl.ws(pl.c), "status", "--porcelain") == ""
    rc, bad = pl.regress(pl.c)
    assert pl.starts[rc]["workspace"] == {"ref": f"inc/{pl.c}", "mode": "rw"}    # the K1 start of C's run
    d, base, rec, new = assert_confirmed_and_restored(pl, pl.c, b2, rc, [pl.d])
    assert base["kind"] == "INTEGRATION" and d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE production-two-dependency-regression-confirmed
    assert rec["start_of"]["start_tree"] == st["workspace_commit"] and rec["workspace"] == st["workspace"]
    # the repair's K1 RESTART start names exactly C02's start checkpoint (the verified merge tree), in the same work tree
    rs = pl.start(pl.c)
    assert rs["mode"] == "RESTART" and rs["workspace"] == {"ref": f"inc/{pl.c}", "mode": "rw"}
    assert (rs["checkpoint"]["seq"], rs["checkpoint"]["workspace_commit"]) == (rec["seq"], st["workspace_commit"])  # AT-FR-VR-09: POSITIVE production-restart-names-the-exact-c02-start-checkpoint
    assert new["checkpoint_seq"] == rec["seq"] and rec["workspace_snapshot_digest"] == tree_digest(pl.host.repo, b2["commit"])
    pl.run(pl.c, GOOD_SERVER, "repair")
    for _ in range(3):
        pl.sched.tick()
        assert pl.state(pl.d) in ("BLOCKED", "PENDING")  # AT-FR-VR-09: NEGATIVE production-dependant-blocked-while-repaired
    (act,) = pl.work()
    assert act["action"] == "T12" and pl.state(pl.c) == "SUCCEEDED", act
    pl.sched.tick()
    assert pl.state(pl.d) == "LEASED"


@needs_grader
def test_a_task_leased_after_an_intervening_sibling_merge_starts_on_that_merge_tree_through_the_production_port(psib):
    pl = psib
    b1 = merged_a(pl)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    assert pl.state(first) == "LEASED" and pl.state(other) == "READY"
    assert_started_on(pl, first, b1)
    pl.verified(first, files={"sibling.py": "SIBLING = 1\n"}, note="sibling verified")
    b2 = pl.merge(first)
    pl.lease(other)
    st = assert_started_on(pl, other, b2)
    assert st["workspace_snapshot_digest"] != pl.last_good(pl.a)["workspace_snapshot_digest"]       # not A's tree
    assert (pl.ws(other) / "sibling.py").read_text() == "SIBLING = 1\n"      # the sibling's merged work is there
    rc, bad = pl.regress(other)
    d, base, rec, new = assert_confirmed_and_restored(pl, other, b2, rc, [pl.d])
    assert base["verified_baseline"] == b2["id"] and "regression_unconfirmed" not in d["last_failure"]  # AT-FR-VR-09: POSITIVE production-intervening-sibling-merge-regression-confirmed
    rs = pl.start(other)
    assert rs["mode"] == "RESTART" and rs["checkpoint"]["seq"] == rec["seq"]


# ------------------------------------------------------------------ restore failure on the production path: held
@needs_grader
def test_a_regression_whose_start_checkpoint_cannot_be_restored_is_held_and_blocks_dependants(ppl):
    """The start tree C02 recorded at C's lease is pruned from C's work-tree repository before the controller routes
    the failure: the regression stays confirmed but nothing can be restored, so C is held (T10, escalated), never
    repaired from the regressed work, and D stays blocked."""
    pl = ppl
    b1, b2 = two_dependencies(pl)
    st = assert_started_on(pl, pl.c, b2)
    rc, bad = pl.regress(pl.c)
    ws = pl.ws(pl.c)
    git(ws, "update-ref", "-d", f"refs/asmh/start/{pl.c}")
    git(ws, "reflog", "expire", "--expire=now", "--all")
    git(ws, "gc", "-q", "--prune=now")
    with pytest.raises(Exception):
        git(ws, "cat-file", "-e", f"{st['workspace_commit']}^{{commit}}")
    (act,) = pl.work()
    d = pl.data(pl.c)
    assert act["route"]["action"] == "T10" and pl.state(pl.c) == "FAILED_TERMINAL", act  # AT-FR-VR-09: NEGATIVE production-unrestorable-regression-held
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    base = d["last_failure"]["regression_baseline"]
    assert base["kind"] == "INTEGRATION" and not base.get("restore") and base["unrestorable"], base
    assert start_checkpoints(pl, pl.c) == [] and escalations(pl, pl.c)
    assert not (d.get("defect_reports") or {}).get("reports")               # no ordinary repair
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.d) == "BLOCKED" and pl.state(pl.c) == "FAILED_TERMINAL"


# ------------------------------------------------------------------ no verified baseline: nothing starts
def test_without_a_verified_baseline_the_production_start_is_refused_and_nothing_is_checked_out(pnone):
    pl = pnone
    assert pl.state(pl.a) == "LEASED"
    with pytest.raises(PreconditionFailed, match="no verified baseline"):  # AT-FR-VR-09: NEGATIVE production-no-verified-baseline-no-start
        pl.start(pl.a)
    assert not pl.ws(pl.a).exists() and pl.increment(pl.a) is None and not list(pl.root.glob("inc/.staging-*"))


# ------------------------------------------------------------------ trust anchor probes of the baseline's currency
def _rewrite(pl, b, **over):
    with pl.p.store.read() as u:
        p = u.projections.get("record:verified_baseline", b["id"])
    data = dict({k: v for k, v in thaw(p.data).items() if k != "project_id"}, **over)
    pl.p.eng.put_record("verified_baseline", b["id"], data, project_id=pl.p.prj, actor=INTEGRATION_CONTROLLER,
                        idempotency_key="rewrite-baseline", expected_version=p.version)


def _later(pl, b, actor=INTEGRATION_CONTROLLER, **over):
    """A later baseline of the project (sequence + 1), a self-consistent copy of ``b`` with ``over``."""
    data = dict({k: v for k, v in b.items() if k not in ("id", "project_id")}, sequence=b["sequence"] + 1, **over)
    pl.p.eng.put_record("verified_baseline", "art_01J0000000000000000000NEXT", data, project_id=pl.p.prj,
                        actor=actor, idempotency_key="later-baseline")


def _foreign_evidence(pl, b, producer, verifier, tmp_path):  # noqa: F811
    other = IF.Evidence(producer, verifier, tmp_path / "other")
    (tmp_path / "other").mkdir()
    try:
        pid = "prj_01J0000000000000000000ZZZZ"
        rec = pl.pub.store.get(b["evidence"][0])
        eid = other.append(pid, rec["subject"]["requirement"]["id"], b["verified_commit"], "PASS",
                           IF.CONTROLLER_OBSERVED)
    finally:
        other.close()
    return eid


# probe -> (setup(pl, b1, ...), the refusal it must give, or None: the control, which starts on b1)
PROBES = {
    "control": None,
    # OLDER COPY: the verified baseline rewritten after the controller recorded it (a rollback to the intake commit)
    "older-copy": (lambda pl, b1, *a: _rewrite(pl, b1, commit=pl.b0["commit"], tree=pl.b0["tree"]),
                   "was not written once by the integration controller"),
    # ALTERED with its own metadata: a later, self-consistent baseline written by another writer
    "altered": (lambda pl, b1, *a: _later(pl, b1, actor={"id": "asmh-control-plane", "kind": "service"}),
                "was not written once by the integration controller"),
    # EMPTY: a later baseline by the controller's identity that names no evidence
    "empty": (lambda pl, b1, *a: _later(pl, b1, evidence=[]), "baseline has no evidence"),
    # ABSENT: the baseline names no build artifacts, so its evidence's candidate archive is not in force for it
    "absent-artifacts": (lambda pl, b1, *a: _later(pl, b1, build_artifacts={}), "evidence is STALE (artifact_digests)"),
    # ALTERNATE ROOT: a later baseline whose evidence lives in another project's store
    "foreign": (lambda pl, b1, producer, verifier, tmp: _later(pl, b1, evidence=[_foreign_evidence(
        pl, b1, producer, verifier, tmp)]), "NotFound"),
    # ALTERNATE ROOT: a later baseline whose merge verified another candidate than its evidence binds
    "other-candidate": (lambda pl, b1, *a: _later(pl, b1, verified_commit=pl.b0["commit"]),
                        "not the verified candidate"),
    # K3 currency NOT weakened: the protected suite changed after the merge, so the baseline's evidence is STALE
    "stale-suite": (lambda pl, b1, *a: pl.admit(BB_TEST, "TO-OTHER"), "evidence is STALE (test_suite)"),
    # ALTERNATE PATH: a directory planted at the task's increment workspace path (not recorded by the port)
    "planted-workspace": (lambda pl, b1, *a: (pl.ws(pl.b) / ".git").mkdir(parents=True),
                          "no increment workspace was recorded"),
}


@needs_grader
@pytest.mark.parametrize("probe", sorted(PROBES))
def test_the_production_start_trusts_only_a_current_verified_baseline(ppl, probe, producer, verifier, tmp_path):  # noqa: F811
    pl = ppl
    b1 = merged_a(pl)
    if PROBES[probe] is None:
        pl.lease(pl.b)
        st = assert_started_on(pl, pl.b, b1)
        assert st["verified_baseline"]["id"] == b1["id"]  # AT-FR-VR-09: POSITIVE production-start-probe-control
        return
    setup, why = PROBES[probe]
    setup(pl, b1, producer, verifier, tmp_path)
    if probe == "older-copy":
        # Checkpoint 30 (CP26-05): B depends on A, so the scheduler now holds B before any lease (A's merge is not
        # reconciled into a baseline the integration controller wrote once); the production start port's own refusal
        # of the same rewritten record (ControlPlane.increment_workspace) is still checked directly.
        from tests.dev.test_cp30_dag_regression import refusal_of
        for _ in range(2):
            pl.sched.tick()
            assert pl.state(pl.b) in ("BLOCKED", "PENDING") and pl.start_tree(pl.b) is None
        held = refusal_of(pl, pl.b)
        assert "is MERGED but no verified baseline written once by the integration controller" in held, held  # AT-FR-VR-09: NEGATIVE production-start-older-copy-dependant-held-before-lease
        with pytest.raises(PreconditionFailed) as e:
            pl.p.cp.increment_workspace(pl.b, repo=pl.host.repo, workspace=pl.ws(pl.b))
        assert why in str(e.value), e.value  # AT-FR-VR-09: NEGATIVE production-start-older-copy-start-port-refused
        assert pl.increment(pl.b) is None and not pl.ws(pl.b).exists()
        for _ in range(2):
            pl.sched.tick()
            assert pl.state(pl.c) in ("BLOCKED", "PENDING") and pl.state(pl.d) in ("BLOCKED", "PENDING")
        return
    pl.lease(pl.b)
    assert pl.start_tree(pl.b) is None                       # the lease step recorded no start tree
    with pytest.raises(PreconditionFailed) as e:
        pl.start(pl.b)
    text = f"{e.value} {e.value.extensions.get('failed')}"
    assert why in text, text  # AT-FR-VR-09: NEGATIVE production-start-untrusted-baseline-refused
    assert pl.increment(pl.b) is None and (probe == "planted-workspace" or not pl.ws(pl.b).exists())
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.c) in ("BLOCKED", "PENDING") and pl.state(pl.d) in ("BLOCKED", "PENDING")


@needs_grader
def test_task_evidence_is_still_judged_against_the_tasks_own_currency(ppl):
    """K3 for TASK evidence is unchanged (a guard, not a correction: it holds before and after the fix): the merged
    task's gate evidence (the baseline's evidence) is CURRENT judged against the merged task's own verification
    currency, and STALE judged against another task's (a fresh task leased on the baseline: no candidate of its own)."""
    pl = ppl
    b1 = merged_a(pl)
    pl.lease(pl.b)
    rec = pl.pub.store.get(b1["evidence"][0])
    revoked = pl.pub.store.revoked_ids()
    fresh = pl.versions(pl.p.prj, pl.data(pl.b))                      # B leased, no verification job yet
    assert evidence_status(rec, fresh, revoked) == "STALE"  # AT-FR-VR-09: NEGATIVE task-currency-not-weakened-fresh-task
    assert set(stale_reasons(rec, fresh)) == {"source_commit", "artifact_digests"}
    assert evidence_status(rec, pl.versions(pl.p.prj, pl.data(pl.a)), revoked) == "CURRENT"
