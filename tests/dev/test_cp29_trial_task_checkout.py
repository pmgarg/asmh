"""Checkpoint 29 (independent re-review CP26-05 remainder, exit plan E03; CR-0030 "Verified integration baseline",
CR-0026 and its addendum, CR-0010 baseline 0): the Pi TRIAL path gives every build task an independent checkout of the
project's verified integration baseline, on an actual task DAG, with no checkout made by the test.

The composed plane of tests/dev/test_cp27_cr0030_integration_baseline.py (A's scheduler with C02 in its lease step, B's
signed evidence store, D's verification controller with the real Docker verifier, D's integration controller, merge
adapter and integration worker on a real bare Git host) with C's ``PiTrial`` BOUND on it exactly as a trial driver binds
it (``PiTrial.bind(cp, ..., repo_of=<the project repository>)``, no ``workspace=``): every work tree a task gets is the
one the trial's own workspace port gives (``PiTrial.workspace_of`` / ``run_workspace_path``, the paths the Pi adapter
mounts and the plane's lease step locates through ``run_work_tree_of``, which bind composes), and every run's K1 start
request (START and the repair's RESTART) is the one the bound trial's RequestBuilder builds. The agent's edits are
written into exactly that tree (the scripted model's role; no paid model). The last DAG-free test runs the whole trial
on C's real Pi runtime (real containers, scripted model) and reads which tree the build's sandbox mounted.

Root cause (checkpoint 28 review, ``asmh/adapters/trial.py`` PiTrial.bind ~341): without ``workspace=`` the trial's
workspace port was ``_project_workspace``: ONE clone of the project repository under ``<root>/projects/<project>`` for
every task of the project. A build task leased after its dependencies merged was handed that shared tree (another
task's candidate commit and uncommitted files, never the verified merge tree), so C02 recorded no verified start tree,
a seeded regression was not confirmed and nothing was restored; a sibling's unverified work was visible to the next
task.

Trust anchor of the trial's checkout (what it trusts, who can write it):
* the project's latest ``record:verified_baseline`` (written once by D's integration controller; baseline 0 from the
  owner's GRANTED, current DISCOVERY approval, CR-0010, which on an evaluation project the CR-0012 operator decides as
  owner: accepted only as the delegate the plane composes where its CR-0012 check holds), its evidence re-verified
  against B's signed store at use;
* ``record:increment_workspace`` of the task (written once by the adapter manager when the checkout is made) and the
  directory ``<root>/inc/<task>``, which must still be a self-contained repository descending from the recorded commit;
* the port choice itself (evaluation trial, or a project whose merges go through the plane's integration controller):
  composition, never task or agent data.
Probes: ABSENT (the latest baseline's evidence is in no store: refused, never the shared tree), EMPTY (an empty
directory planted at the task's path), OLDER COPY (the baseline record rolled back to the commit before its merge),
ALTERED with its own metadata (the task's tree swapped for a self-consistent repository and its record rewritten to name
it), ALTERNATE PATH (the task's path a link to a sibling's tree). Writers: the integration controller identity and the
adapter manager identity through the plane's engine (no agent writes either record: agents reach the plane only
through proposals); a forgery under those identities is the class residual of the event-log trust anchor (E02).
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from asmh.adapters.api import PiTrial
from asmh.adapters.pi.model_channel import unix_transport
from asmh.core.api import PreconditionFailed, thaw
from asmh.core.checkpoints import tree_digest
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from asmh.security.api import RunRequirements
from asmh.security.model_routes import ScriptedTransport
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_cp26_at_fr_vr_09_regression import BAD_SERVER, BB_TEST_NEW, GOOD_SERVER, git, labels_of
from tests.dev.test_cp27_cr0030_integration_baseline import DAG, SIBLINGS, IPlane, escalations, start_checkpoints
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_intake_baseline import world  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
from tests.dev.test_runflow import MODEL, AllowAll, pinned_routing
from tests.dev.test_verify_service import needs_grader

PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}


class TPlane(IPlane):
    """The CR-0030 plane with C's PiTrial bound on it; every task's work tree is the trial's (module docstring)."""

    def __init__(self, producer, verifier, tmp_path, graph=DAG):  # noqa: F811
        super().__init__(producer, verifier, tmp_path, graph=graph)
        cp = self.p.cp
        (tmp_path / "model").mkdir()
        self.trial = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], clock=lambda: self.p.clock.at,
                             probe=False, require_qualification=False)
        cp.run_work_tree_of = None                 # the plane's locator is the one the trial's bind composes
        self.trial.bind(cp, model_gateway_for=cp.model_gateway_for(
                            ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                            transports={ROUTE.name: ScriptedTransport(unix_transport(tmp_path / "model" / "m.sock"))},
                            requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"}))),
                        run_identity=cp.run_identity(IF.RUN_KEYS, "k1"), policy=AllowAll(),
                        policy_bundle=lambda r: POLICY_BUNDLE,
                        routing=pinned_routing(served=lambda prov, mid: mid in ROUTE.gateway.prices),
                        profile_document=PROFILE_DOC, gateway_allows=lambda dc: True,
                        state_dirs=(str(tmp_path / "state"),),
                        repo_of=lambda pid: self.host.repo,         # the project repository; NO workspace=
                        qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])
        assert cp.run_work_tree_of == self.trial.run_workspace_path
        cp.checkpoints.workspace_of = cp._run_tree_of_run       # C02 locates a run's tree through the runtime
        self.starts: dict = {}

    def run_of(self, tid):
        return self.data(tid)["current_run_id"]

    def run(self, tid, server, note, files=None):
        """IPlane.run, but the run's K1 start request is the one the BOUND trial's RequestBuilder builds (its context
        bundle, workspace and, for a RESTART, the checkpoint it restores), and the run's checkpoints carry that bundle."""
        run_id = self.run_of(tid)
        s = self.trial.request_builder(run_id, "start", f"start:{run_id}")
        self.starts[run_id] = s
        tok = IF.run_task(self.p, tid)
        ws = self.ws(tid)
        (ws / "server.py").write_text(server)
        for k, v in (files or {}).items():
            (ws / k).write_text(v)
        git(ws, "add", "-A")
        git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "--allow-empty", "-m", note)
        sha = git(ws, "rev-parse", "HEAD")
        self.p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=s["context_bundle"]["digest"])
        self.results[run_id] = self.result = {"commit": sha,
                                              "claims": [f"{self.crit}: a manager can approve a pending expense"]}
        self.p.fire("task", tid, "T06", IF.RUNTIME, token=tok)
        if not self._designed:
            self.design()
            self._designed = True
            self.p.clock.advance(hours=2)
        self.p.cp.dispatcher.drain()
        return run_id, sha

    def ws(self, tid):
        """The task's work tree: the one the BOUND trial gives its current run (never made here)."""
        path = self.trial.run_workspace_path(self.run_of(tid))
        assert path is not None, f"the trial gives {tid} no work tree"
        return path

    def start_ref(self, tid):
        """The K1 workspace of the task's current run: what the sandbox manager checks and the adapter mounts."""
        return self.trial.workspace_of(self.run_of(tid))

    def increment(self, tid):
        with self.p.store.read() as u:
            p = u.projections.get("record:increment_workspace", tid)
        return None if p is None else thaw(p.data)

    def baselines(self):
        return [b for b in super().baselines() if b.get("sequence", 0) >= 1]

    def baseline0(self):
        return [b for b in super().baselines() if b.get("sequence") == 0]


def _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, graph):  # noqa: F811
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
    x = TPlane(producer, verifier, tmp_path, graph=graph)
    monkeypatch.setattr(IF, "Platform", plain)
    request.addfinalizer(x.evidence.close)
    request.addfinalizer(x.trial.close)
    return x


@pytest.fixture
def tdag(request, producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    return _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, DAG)


@pytest.fixture
def tsib(request, producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    return _plane(request, producer, verifier, tmp_path, base_registry, monkeypatch, SIBLINGS)


def assert_checkout_of(pl, tid, b):
    """The task's work tree, as the trial hands it, is a clean, independent checkout of verified baseline ``b``, and
    C02's start tree (recorded in the scheduler's lease step from that tree) names ``b``."""
    ws = pl.ws(tid)
    assert git(ws, "rev-parse", "HEAD") == b["commit"] and git(ws, "status", "--porcelain") == ""
    assert git(ws, "rev-parse", "HEAD^{tree}") == b["tree"]
    assert pl.start_ref(tid) == {"ref": f"inc/{tid}", "mode": "rw"}
    built = pl.starts.get(pl.run_of(tid))
    assert built is None or built["workspace"] == {"ref": f"inc/{tid}", "mode": "rw"}, built
    inc = pl.increment(tid)
    assert inc is not None and inc["workspace_commit"] == b["commit"], inc
    st = pl.start_tree(tid)
    assert st is not None and st["verified_baseline"]["id"] == b["id"] and st["workspace"] == str(ws.resolve()), st
    assert st["workspace_snapshot_digest"] == tree_digest(pl.host.repo, b["commit"])
    return st


def merged_a(pl):
    """A (no dependency) starts on baseline 0 through the trial's port, is verified and merged: baseline 1."""
    pl.verified(pl.a, files={"a_feature.py": "A = 1\n"}, note="A adds a module")
    return pl.merge(pl.a)


# ------------------------------------------------------------------ siblings: independent checkouts
@needs_grader
def test_a_sibling_leased_before_the_other_merges_never_sees_its_unmerged_candidate_or_uncommitted_work(tsib):
    """B and C both extend A. A's scheduler gives one builder the project's write lease at a time, so B (leased first
    on baseline 1) is verified and SUCCEEDED but not merged yet (its candidate is not part of any verified baseline),
    with uncommitted work left in its tree, when C is leased: C's work tree is an independent checkout of baseline 1."""
    pl = tsib
    b1 = merged_a(pl)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    wf = pl.ws(first)
    pl.verified(first, files={"sibling.py": "SIBLING = 1\n"}, note="sibling verified, merge not requested yet")
    (wf / "wip.py").write_text("UNVERIFIED = 'not committed'\n")             # uncommitted work left in its tree
    pl.lease(other)
    wo = pl.ws(other)
    assert not (wo / "wip.py").exists() and not (wo / "sibling.py").exists()  # AT-FR-VR-09: NEGATIVE trial-sibling-uncommitted-or-unmerged-work-not-visible
    assert wo.resolve() != wf.resolve() and (wo / "a_feature.py").read_text() == "A = 1\n"
    st = assert_checkout_of(pl, other, b1)
    assert st["verified_baseline"]["id"] == b1["id"]  # AT-FR-VR-09: POSITIVE trial-sibling-starts-on-verified-baseline
    assert (wf / "wip.py").exists() and (wf / "sibling.py").exists()        # the first sibling's tree is untouched
    assert pl.start_tree(first)["verified_baseline"]["id"] == b1["id"] and pl.start_ref(first)["ref"] == f"inc/{first}"


@needs_grader
def test_a_task_leased_after_a_sibling_merge_gets_the_merged_tree_without_the_siblings_unverified_leftovers(tsib):
    pl = tsib
    b1 = merged_a(pl)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    pl.verified(first, files={"sibling.py": "SIBLING = 1\n"}, note="sibling verified")
    b2 = pl.merge(first)
    wf = pl.ws(first)
    (wf / "leftover.py").write_text("LEFTOVER = 'never verified'\n")         # after its merge: unverified
    pl.lease(other)
    wo = pl.ws(other)
    assert (wo / "sibling.py").read_text() == "SIBLING = 1\n" and (wo / "a_feature.py").exists()
    assert not (wo / "leftover.py").exists()  # AT-FR-VR-09: NEGATIVE trial-sibling-leftover-not-visible
    st = assert_checkout_of(pl, other, b2)
    assert st["head"] == b2["commit"] != b1["commit"]  # AT-FR-VR-09: POSITIVE trial-start-after-sibling-merge-is-merge-tree


# ------------------------------------------------------------------ two dependencies: the real DAG on the trial path
def confirmed_and_restored(pl, tid, b, rc, dependants):
    """As test_cp27's assert_confirmed_and_restored, with a concurrent ordinary failure beside the regression: REGRESSION
    against the verified merge tree ``b``, restored from C02's start checkpoint of that tree, dependants blocked."""
    (act,) = pl.work()
    d = pl.data(tid)
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    base = d["last_failure"]["regression_baseline"]
    assert (base["kind"], base["verified_baseline"], base["commit"]) == ("INTEGRATION", b["id"], b["commit"]), base
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    assert pl.state(tid) == "FAILED_RETRYABLE" and all(pl.state(x) == "BLOCKED" for x in dependants)
    (rec,) = start_checkpoints(pl, tid)
    assert rec["start_of"]["verified_baseline"] == b["id"] and base["restore"]["seq"] == rec["seq"]
    new = pl.retry(tid, dependants=dependants)
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == ("RESTART", rc, rec["seq"])
    got = pl.p.cp.checkpoints.restore(rec, pl.tmp / f"restored-{tid}")
    assert got == tree_digest(pl.host.repo, b["commit"])
    return d, base, rec, new


def two_dependencies(pl):
    b1 = merged_a(pl)
    pl.lease(pl.b)
    pl.verified(pl.b, files={"b_feature.py": "B = 2\n"}, note="B adds a module")
    b2 = pl.merge(pl.b)
    pl.lease(pl.c)
    return b1, b2


@needs_grader
def test_a_two_dependency_task_on_the_trial_path_starts_on_the_merge_of_both_and_its_seeded_regression_is_restored(tdag):
    pl = tdag
    b1, b2 = two_dependencies(pl)
    wc = pl.ws(pl.c)
    assert (wc / "a_feature.py").read_text() == "A = 1\n" and (wc / "b_feature.py").read_text() == "B = 2\n"  # AT-FR-VR-09: POSITIVE trial-two-dependency-start-contains-both
    handed = (git(wc, "rev-parse", "HEAD"), git(wc, "status", "--porcelain"), pl.start_ref(pl.c), pl.increment(pl.c))
    pl.admit(BB_TEST_NEW)                            # a concurrent ordinary failure: a new test with no history
    rc, bad = pl.regress(pl.c)
    d, base, rec, new = confirmed_and_restored(pl, pl.c, b2, rc, [pl.d])
    assert handed[:3] == (b2["commit"], "", {"ref": f"inc/{pl.c}", "mode": "rw"}) and handed[3]["workspace_commit"] == b2["commit"]
    st = pl.start_tree(pl.c)
    assert st["verified_baseline"]["id"] == b2["id"] and st["head"] == b2["commit"] and st["workspace"] == str(wc.resolve())
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED", "TEST_FAILED"]  # AT-FR-VR-09: POSITIVE trial-regression-not-masked-by-concurrent-failure
    assert set(labels_of(d)) == {("PASS_TO_PASS_BROKEN", "RULE"), ("TEST_ASSERTION", "RULE")}
    assert base["kind"] == "INTEGRATION" and d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE trial-two-dependency-regression-confirmed
    assert rec["start_of"]["start_tree"] == st["workspace_commit"] and rec["workspace"] == st["workspace"]
    assert (new["checkpoint_seq"], rec["workspace_snapshot_digest"]) == (rec["seq"], tree_digest(pl.host.repo, b2["commit"]))  # AT-FR-VR-09: POSITIVE trial-restore-is-the-exact-c02-start-checkpoint
    assert pl.ws(pl.c) == wc and pl.start_ref(pl.c) == {"ref": f"inc/{pl.c}", "mode": "rw"}   # same work tree
    # the K1 RESTART start request the BOUND trial's RequestBuilder builds for the repair run: C02's exact start
    # checkpoint (the verified merge tree), in the task's own checkout
    rr, _ = pl.run(pl.c, GOOD_SERVER, "repair")
    rs = pl.starts[rr]
    assert rs["mode"] == "RESTART" and rs["workspace"] == {"ref": f"inc/{pl.c}", "mode": "rw"}, rs
    assert (rs["checkpoint"]["seq"], rs["checkpoint"]["workspace_commit"]) == (rec["seq"], st["workspace_commit"])  # AT-FR-VR-09: POSITIVE trial-restart-request-names-the-exact-c02-start-checkpoint
    for _ in range(3):
        pl.sched.tick()
        assert pl.state(pl.d) in ("BLOCKED", "PENDING")  # AT-FR-VR-09: NEGATIVE trial-dependant-held-while-repaired


@needs_grader
def test_on_the_trial_path_an_unrestorable_regression_is_held_and_its_dependant_stays_blocked(tdag):
    pl = tdag
    b1, b2 = two_dependencies(pl)
    st = pl.start_tree(pl.c)
    rc, bad = pl.regress(pl.c)
    ws = pl.ws(pl.c)
    git(ws, "update-ref", "-d", f"refs/asmh/start/{pl.c}")
    git(ws, "reflog", "expire", "--expire=now", "--all")
    git(ws, "gc", "-q", "--prune=now")
    with pytest.raises(Exception):
        git(ws, "cat-file", "-e", f"{st['workspace_commit']}^{{commit}}")
    (act,) = pl.work()
    d = pl.data(pl.c)
    assert act["route"]["action"] == "T10" and pl.state(pl.c) == "FAILED_TERMINAL", act  # AT-FR-VR-09: NEGATIVE trial-unrestorable-regression-held
    base = d["last_failure"]["regression_baseline"]
    assert base["kind"] == "INTEGRATION" and not base.get("restore") and base["unrestorable"], base
    assert st["verified_baseline"]["id"] == b2["id"] and st["workspace"] == str(ws.resolve())
    assert start_checkpoints(pl, pl.c) == [] and escalations(pl, pl.c)
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.d) == "BLOCKED"


# ------------------------------------------------------------------ trust anchor probes of the trial's checkout
def _rollback(pl, b1):
    """OLDER COPY: the verified baseline record re-put naming the commit and tree before its merge (a rollback to
    baseline 0's intake commit, the merge commit's first parent)."""
    older = git(pl.host.repo, "rev-parse", f"{b1['commit']}^1")
    with pl.p.store.read() as u:
        p = u.projections.get("record:verified_baseline", b1["id"])
    data = dict({k: v for k, v in thaw(p.data).items() if k != "project_id"}, commit=older,
                tree=git(pl.host.repo, "rev-parse", f"{older}^{{tree}}"))
    pl.p.eng.put_record("verified_baseline", b1["id"], data, project_id=pl.p.prj, actor=INTEGRATION_CONTROLLER,
                        idempotency_key="rollback", expected_version=p.version)


def _absent(pl, b1):
    """ABSENT: the project's latest baseline names evidence no store holds (no current verified baseline)."""
    data = dict({k: v for k, v in b1.items() if k not in ("id", "project_id")}, sequence=b1["sequence"] + 1,
                evidence=["evd_01J00000000000000000000000"])
    pl.p.eng.put_record("verified_baseline", "art_01J0000000000000000000NEXT", data, project_id=pl.p.prj,
                        actor=INTEGRATION_CONTROLLER, idempotency_key="absent")


def _empty(pl, b1):
    """EMPTY: an empty directory planted at the task's increment path before its checkout."""
    (pl.trial.root / "inc" / pl.b).mkdir(parents=True)


def _alternate(pl, b1):
    """ALTERNATE PATH: the task's increment path is a link to a sibling's (A's) work tree."""
    (pl.trial.root / "inc").mkdir(parents=True, exist_ok=True)
    os.symlink(pl.trial.root / "inc" / pl.a, pl.trial.root / "inc" / pl.b)


PROBES = {
    "control": None,
    "absent": (_absent, "NotFound"),
    "empty": (_empty, "no increment workspace was recorded"),
    "older-copy": (_rollback, "was not written once by the integration controller"),
    "alternate-path": (_alternate, "no increment workspace was recorded"),
}


@needs_grader
@pytest.mark.parametrize("probe", sorted(PROBES))
def test_the_trial_checkout_trusts_only_a_current_verified_baseline(tdag, probe):
    pl = tdag
    b1 = merged_a(pl)
    shared = pl.trial.workspace_path(pl.p.prj)
    if PROBES[probe] is None:
        pl.lease(pl.b)
        st = assert_checkout_of(pl, pl.b, b1)
        assert st["verified_baseline"]["id"] == b1["id"]  # AT-FR-VR-09: POSITIVE trial-checkout-probe-control
        return
    setup, why = PROBES[probe]
    setup(pl, b1)
    if probe == "older-copy":
        # Checkpoint 30 (CP26-05): B depends on A, so the scheduler now holds B before any lease (A's merge is not
        # reconciled into a baseline the integration controller wrote once); the trial's own refusal of the same
        # rewritten record (ControlPlane.increment_workspace, C's checkout port) is still checked directly.
        from asmh.core.api import Command
        from asmh.sched.scheduler import SCHEDULER
        for _ in range(2):
            pl.sched.tick()
            assert pl.state(pl.b) in ("BLOCKED", "PENDING") and pl.start_tree(pl.b) is None
        t = pl.p.proj("task", pl.b)
        held = "; ".join(pl.p.eng.check(Command(                # the engine's dry run of B's own T01 guards
            machine="task", subject_id=pl.b, transition_id="T01", expected_version=t.version, actor=SCHEDULER,
            idempotency_key="probe-older-copy", project_id=pl.p.prj)))
        assert "is MERGED but no verified baseline written once by the integration controller" in held, held  # AT-FR-VR-09: NEGATIVE trial-checkout-older-copy-dependant-held-before-lease
        with pytest.raises(PreconditionFailed) as e:
            pl.p.cp.increment_workspace(pl.b, repo=pl.host.repo, workspace=pl.trial.root / "inc" / "probe-older")
        assert why in str(e.value), e.value  # AT-FR-VR-09: NEGATIVE trial-checkout-older-copy-start-port-refused
        assert pl.increment(pl.b) is None and not (shared / ".git").exists()      # never the shared tree instead
        assert not (pl.trial.root / "inc" / "probe-older").exists()
        for _ in range(2):
            pl.sched.tick()
            assert pl.state(pl.c) in ("BLOCKED", "PENDING") and pl.state(pl.d) in ("BLOCKED", "PENDING")
        return
    pl.lease(pl.b)
    assert pl.start_tree(pl.b) is None                       # the lease step recorded no start tree
    with pytest.raises(PreconditionFailed) as e:
        pl.trial.workspace_of(pl.run_of(pl.b))
    text = f"{e.value} {e.value.extensions.get('failed')}"
    assert why in text, text  # AT-FR-VR-09: NEGATIVE trial-checkout-untrusted-baseline-refused
    assert pl.increment(pl.b) is None and not (shared / ".git").exists()      # never the shared tree instead
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.c) in ("BLOCKED", "PENDING") and pl.state(pl.d) in ("BLOCKED", "PENDING")


@needs_grader
def test_a_swapped_task_tree_with_a_rewritten_record_is_never_handed_out_again(tdag):
    """ALTERED together with its own metadata: after B's checkout its tree is replaced by a self-consistent repository
    (its own history) and record:increment_workspace is re-put naming that repository's commit. The trial refuses the
    tree (the record is not the one the adapter manager wrote once), and nothing is checked out in its place."""
    pl = tdag
    b1 = merged_a(pl)
    pl.lease(pl.b)
    assert_checkout_of(pl, pl.b, b1)
    ws = pl.ws(pl.b)
    shutil.rmtree(ws)
    subprocess.run(["git", "init", "-q", str(ws)], check=True)
    (ws / "server.py").write_text(BAD_SERVER)
    git(ws, "add", "-A")
    git(ws, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "-m", "forged")
    forged = git(ws, "rev-parse", "HEAD")
    with pl.p.store.read() as u:
        p = u.projections.get("record:increment_workspace", pl.b)
    pl.p.eng.put_record("increment_workspace", pl.b, dict(thaw(p.data), workspace_commit=forged),
                        project_id=pl.p.prj, actor={"id": "asmh-control-plane", "kind": "service"},
                        idempotency_key="forge", expected_version=p.version)
    with pytest.raises(PreconditionFailed) as e:
        pl.trial.workspace_of(pl.run_of(pl.b))
    assert "not written once" in str(e.value), e.value  # AT-FR-VR-09: NEGATIVE trial-checkout-altered-record-refused


# ------------------------------------------------------------------ the whole Pi trial: the build ran in its checkout
@needs_grader
def test_the_pi_trial_build_runs_in_its_own_checkout_of_the_verified_baseline(evidence, base_registry, tmp_path,  # noqa: F811
                                                                               pi_image):  # noqa: F811
    """The phase 1 trial on C's real runtime (tests/dev/test_trial_runtime.py: every agent task in a real Pi container,
    the scripted model the only double, D's merges composed). The IMPLEMENTATION run's sandbox mounted its own checkout
    ``inc/<task>`` of baseline 0 (the empty intake commit, recorded by D's integration controller from the CR-0012
    operator's DISCOVERY decision on this evaluation project), never the project's shared clone, and its merged
    candidate descends from that checkout. Pre-fix: the sandbox's workspace was ``projects/<project>``."""
    from asmh.core.api import InMemoryStateStore
    p, rec, op, rt = IF.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=tmp_path / "w", merges=True,
                              policy_registry=base_registry, pi=True, plane_kw={"deployed_phase": 1})
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.blockers)
    (impl,) = [t for t in p.tasks() if t.data.get("kind") == "IMPLEMENTATION"]
    run = impl.data["current_run_id"]
    with p.store.read() as u:
        box = thaw(u.projections.get("record:sandbox", run).data)
    assert box["workspace"] == {"ref": f"inc/{impl.entity_id}", "mode": "rw"}, box  # AT-FR-VR-09: POSITIVE trial-pi-build-sandbox-mounts-its-own-checkout
    with p.store.read() as u:
        st = thaw(u.projections.get("record:start_tree", impl.entity_id).data)
        inc = thaw(u.projections.get("record:increment_workspace", impl.entity_id).data)
    (b0,) = [b for b in p.listing("record:verified_baseline") if b.data.get("sequence") == 0]
    assert b0.data["intake"] == "GREENFIELD_EMPTY_INITIAL_COMMIT" and inc["workspace_commit"] == b0.data["commit"]
    assert st["head"] == b0.data["commit"] and st["workspace"] == str((rt.trial.root / "inc" / impl.entity_id).resolve())
    ws = rt.trial.task_workspace_path(impl.entity_id)
    assert ws == (rt.trial.root / "inc" / impl.entity_id) and ws != rt.trial.workspace_path(p.prj)
    (mr,) = p.listing("record:merge_request")
    assert mr.data["status"] == "MERGED"
    git(ws, "merge-base", "--is-ancestor", b0.data["commit"], mr.data["requested_commit"])
    assert not (rt.trial.workspace_path(p.prj) / "calc").exists()      # nothing was built in the shared clone


# ------------------------------------------------------------------ baseline 0 from the CR-0012 operator's DISCOVERY
OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}


@pytest.mark.parametrize("approver,delegate,ok", [
    pytest.param(OPERATOR, None, False, id="operator-no-delegate"),     # no delegation composed: a human decision only
    pytest.param(OPERATOR, OPERATOR, True, id="operator-delegate"),     # the composed CR-0012 delegate of this project
    pytest.param({"id": "bot", "kind": "service"}, OPERATOR, False, id="other-service"),   # never the owner
])
def test_baseline_0_accepts_the_operators_discovery_decision_only_as_the_composed_delegate(world, approver, delegate,
                                                                                            ok):
    from tests.dev.test_intake_baseline import Approvals, discovery_approval
    from asmh.core.api import PolicyDenied
    from asmh.sched.integration.controller import latest_verified_baseline
    p, ctl, _ = world
    apr = discovery_approval(p)
    kw = dict(approvals=Approvals(p.approvals, approver=approver), approval_problems=lambda rec: [], delegate=delegate)
    if ok:
        assert ctl.record_intake_baseline(apr, **kw)["sequence"] == 0  # AT-FR-VR-09: POSITIVE trial-baseline-0-from-composed-delegate
        return
    with pytest.raises(PolicyDenied) as e:
        ctl.record_intake_baseline(apr, **kw)
    assert "not decided by a human" in str(e.value.extensions["issues"])  # AT-FR-VR-09: NEGATIVE trial-baseline-0-only-from-owner-or-composed-delegate
    assert latest_verified_baseline(p.eng, p.prj) is None


def test_on_a_production_project_the_plane_never_takes_the_operators_discovery_decision_for_baseline_0(world,
                                                                                                      monkeypatch):
    """ControlPlane.intake_baseline passes the delegate only where the plane's CR-0012 check (operator_allowed) holds:
    never on a project that is not an evaluation project of the owner-approved protocol."""
    from tests.dev.test_intake_baseline import Approvals, discovery_approval
    from asmh.core.api import PolicyDenied
    p, ctl, _ = world
    assert p.cp.operator_allowed(p.prj) is False
    monkeypatch.setattr(p.cp, "approvals", Approvals(p.cp.approvals, approver=OPERATOR))
    monkeypatch.setattr(p.cp, "approval_problems", lambda rec: [])
    with pytest.raises(PolicyDenied) as e:
        p.cp.intake_baseline(ctl, discovery_approval(p))
    assert "not decided by a human" in str(e.value.extensions["issues"])


def test_baseline_0_is_never_read_as_a_merged_or_delivered_increment(world):
    """Equivalent-defect audit: trials now record baseline 0 before their first build, so every reader that took ANY
    record:verified_baseline for a merged increment must leave the intake record (sequence 0) out: the planner's
    first-increment rule (CR-0019) still applies and the eval-suite audit (AT-FR-DT-02) delivers no intake commit."""
    from types import SimpleNamespace
    from tests.dev.test_intake_baseline import discovery_approval
    from asmh.context.api import TaskContext
    from asmh.core.api import ReadView
    from asmh.evals.suite_audit import thread_section
    p, ctl, _ = world
    ctl.record_intake_baseline(discovery_approval(p), approvals=p.approvals, approval_problems=lambda rec: [])
    with p.store.read() as u:
        item = TaskContext(p.store, bundles=None, model_of=None, gateway_allows=None,
                           proposal_kinds_of=None)._parameters(u, p.prj, {}, {})[0]
        audit = thread_section(ReadView(u), p.prj, SimpleNamespace(requirements_for=lambda *a, **k: set(),
                                                                    links=lambda *a, **k: []))
    assert '"first_increment":true' in item.text
    assert audit["reached"] == {} and "no delivered (verified baseline) commit" in audit["problems"]
