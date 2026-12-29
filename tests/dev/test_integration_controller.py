"""S1.17.1 + S1.17.12: integration controller against a real Git repository host and the isolated executor.
AU7-H08n/n2/n3 and merge_positive (AT-FR-TG-12); FA-J03-a to f and FA-J03-p (AT-FR-TG-15). The MERGE intent goes
through workstream A's real TransitionEngine, outbox dispatcher, side-effect executor (I01 claim) and reconciler."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.intents import INTENT_GUARDS, IntentOwner, Reconciler, SideEffectExecutor, submit_intent
from asmh.core.interfaces import PolicyDenied, ValidationError, new_id
from asmh.core.outbox import OutboxDispatcher
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER, IntegrationController, MergeChecks
from asmh.sched.integration.githost import TRAILER, GitHost, MergeAdapter, SourceTrack, init_bare
from asmh.verify.integration import verify_merge_tree
from asmh.verify.protected_store import ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerificationPlan, VerifierService

from tests.dev.test_verify_service import needs_grader

K2 = k2()
PRJ = "prj_01J00000000000000000000001"
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
BUILDER = {"id": "builder", "kind": "agent_role"}
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "b",
       "GIT_AUTHOR_EMAIL": "b@x", "GIT_COMMITTER_NAME": "b", "GIT_COMMITTER_EMAIL": "b@x"}
BASE = {"calc/__init__.py": "from calc.config import SCALE\n\n\ndef add(a, b):\n    return a + b\n",
        "calc/config.py": "SCALE = 1\n",
        "tests/test_add.py": "from calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n"}
A = {"calc/__init__.py": BASE["calc/__init__.py"] + "\n\ndef double(x):\n    return x * 2 * SCALE\n",
     "tests/test_double.py": "from calc import double\n\n\ndef test_double():\n    assert double(2) == 4\n"}
B = {"calc/config.py": "SCALE = 2\n",
     "tests/test_scale.py": "from calc.config import SCALE\n\n\ndef test_scale():\n    assert SCALE == 2\n"}
CONFLICT = {"calc/config.py": "SCALE = 3\n"}


def sh(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True, env=ENV).stdout.strip()


class Repo:
    def __init__(self, tmp: Path):
        self.host = init_bare(tmp / "host.git")
        self.wc = tmp / "wc"
        subprocess.run(["git", "clone", "-q", str(self.host.repo), str(self.wc)], check=True, env=ENV,
                       capture_output=True)
        sh(self.wc, "checkout", "-q", "-b", "main")
        self.main = self.commit("main", BASE, new=False, first=True)

    def commit(self, branch, files, *, frm="main", new=True, first=False):
        if not first:
            sh(self.wc, "fetch", "-q", "origin")
            sh(self.wc, "checkout", "-q", "-B", branch, f"origin/{frm if new else branch}")
        for k, v in files.items():
            (self.wc / k).parent.mkdir(parents=True, exist_ok=True)
            (self.wc / k).write_text(v)
        sh(self.wc, "add", "-A")
        sh(self.wc, "commit", "-q", "-m", f"{branch} change")
        sh(self.wc, "push", "-q", "-f", "origin", f"{branch}:{branch}")
        return sh(self.wc, "rev-parse", "HEAD")


def guards(controller_guard):
    g = {p: (lambda ctx: True) for p in PREDICATES}
    g.update(INTENT_GUARDS)
    g["intent_authorization_current"] = controller_guard
    return g


class Facts:
    """Stand-ins for the owners of each fact (scheduler, evidence store, monitor, admission, policy)."""

    def __init__(self):
        self.tasks, self.evidence, self.open_v, self.undeclared, self.deny = {}, {}, [], [], False
        self.pv = (True, "not runnable", None)
        self.version = "policy-1"

    def ok(self, task, cand):
        self.tasks[task] = {"state": "SUCCEEDED", "candidate": cand}
        self.evidence[task] = [{"id": f"evd_{task[-4:]}1", "obligation_id": "TO-1", "outcome": "PASS", "current": True,
                                "candidate": cand}]

    def checks(self):
        return MergeChecks(
            task=lambda t: self.tasks.get(t, {}),
            obligations=lambda t: SimpleNamespace(outcome="PASS" if self.evidence.get(t) and all(
                e["outcome"] == "PASS" and e["current"] for e in self.evidence[t]) else "FAIL", reasons=["evidence"]),
            evidence=lambda t: self.evidence.get(t, []), trajectory_open=lambda t: list(self.open_v),
            undeclared_dependencies=lambda t: list(self.undeclared), constraint_graph=lambda t, tree, commit, target: None,
            product_validation=lambda t, tree: self.pv, policy_allows=lambda k, b: not self.deny,
            policy_version=lambda: self.version)


class World:
    def __init__(self, tmp: Path):
        self.repo = Repo(tmp)
        self.facts = Facts()
        self.store = InMemoryStateStore()
        self.incidents = []
        holder = {}
        self.engine = TransitionEngine(self.store, guards=guards(lambda ctx: holder["g"](ctx)),
                                       effects={**{n: (lambda ctx: None) for n in IN_TXN},
                                                "intent.create": IntentOwner().effect})
        self.ctl = IntegrationController(self.repo.host, self.facts.checks(), engine=self.engine, project_id=PRJ,
                                         open_incident=self.incidents.append)
        holder["g"] = self.ctl.intent_authorization_guard()
        self.d = OutboxDispatcher(self.store, clock=lambda: 1e12)
        self.source = SourceTrack.for_host(self.repo.host, self.engine, project_id=PRJ, repo="asmh-product",
                                           protected={"main"}, clock=lambda: "2026-12-12T10:00:00Z")
        adapter = MergeAdapter(self.repo.host, source=self.source)
        self.d.register("intent.execute", "C02.side_effect_executor", SideEffectExecutor(self.engine, {"MERGE": adapter}).handle)
        self.d.register("reconciler.enqueue", "C02.reconciler", Reconciler(self.engine, {"MERGE": adapter}).handle)
        (tmp / "vwork").mkdir()
        self.svc = VerifierService(DockerExecutor(), ProtectedTestStore(PRJ, lambda: "2026-12-12T10:00:00Z"),
                                   tmp / "vwork")

    def request(self, task, cand, branch):
        return self.ctl.request(task, {"source_branch": branch, "target_branch": "main", "commit": cand},
                                requester=BUILDER)

    def integrate(self, mr):
        r = self.ctl.requests[mr]
        plan = VerificationPlan(task_id=r.task, task_kind="IMPLEMENTATION", risk_class="MEDIUM", criteria=(),
                                build_command=("python", "-m", "compileall", "-q", "."), timeout_s=60)
        iv = verify_merge_tree(self.repo.host, self.svc, project_id=PRJ, version=1, created_at="2026-12-12T10:00:00Z",
                               merge_request=mr, task_id=r.task, candidate=r.requested_commit, target_branch="main",
                               plan=plan, builder=BUILDER, candidate_run="run_b", verifying_run=new_id("run"))
        self.ctl.record_integration(mr, iv)
        return iv

    def intent_state(self, iid):
        with self.store.read() as u:
            return u.projections.get("side_effect_intent", iid).state


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def task():
    return new_id("tsk")


# ------------------------------------------------------------------ AT-FR-TG-12
@needs_grader
def test_merge_positive_and_j03_p(w):
    """Proves AT-FR-TG-12: merge_positive (authorised MERGE CONFIRMED, reconciled MATCH)."""
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    assert w.integrate(mr).outcome == "PASS"
    iid = w.ctl.authorise(mr)
    w.d.drain()
    assert w.intent_state(iid) == "CONFIRMED"  # AT-FR-TG-12: POSITIVE authorised-merge-confirmed
    head = w.repo.host.head("main")
    assert w.repo.host.trailer(head) == iid and w.repo.host.tree_of(head) == w.ctl.requests[mr].binding["tree"]
    assert w.ctl.reconcile(mr).status == "MATCH" and w.ctl.requests[mr].status == "MERGED" and not w.incidents
    # S1.17.10 (B): the move of the protected branch carries a controller-written source provenance record
    recs = w.source.log.find("asmh-product", "main", head)
    assert len(recs) == 1 and recs[0]["old"] == w.repo.main and recs[0]["merge_request"] == mr
    assert recs[0]["gate_evidence"] == w.ctl.requests[mr].binding["evidence"] and recs[0]["intent_id"] == iid
    assert w.source.log.recorded_by_controller(recs[0]) and w.source.guard.check("asmh-product", "main", w.repo.main,
                                                                               head) == recs[0]


@needs_grader
@pytest.mark.parametrize("state", ["RUNNING", "VERIFYING", "FAILED_RETRYABLE"])
def test_h08n_unverified_candidate_is_never_authorised(w, state):
    """Proves AT-FR-TG-12: AU7-H08n (a RUNNING/unverified candidate)."""
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.facts.tasks[t]["state"] = state
    w.integrate(mr)
    with pytest.raises(PolicyDenied) as e:  # AT-FR-TG-12: NEGATIVE unverified-candidate-authorisation-refused
        w.ctl.authorise(mr)
    assert any("not SUCCEEDED" in i for i in e.value.extensions["issues"])
    assert w.repo.host.head("main") == w.repo.main


def test_h08n2_failing_or_missing_evidence_and_other_commit_refused(tmp_path):
    """Proves AT-FR-TG-12: AU7-H08n2 (no evidence, other commit)."""
    w = World.__new__(World)
    w.repo = Repo(tmp_path)
    w.facts = Facts()
    w.ctl = IntegrationController(w.repo.host, w.facts.checks(), engine=None, project_id=PRJ, open_incident=list().append)
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.ctl.request(t, {"source_branch": "a", "target_branch": "main", "commit": ca}, requester=BUILDER)
    w.facts.tasks[t] = {"state": "SUCCEEDED", "candidate": "f" * 40}
    E, _ = w.ctl.merge_decision(mr)
    assert any("not the frozen" in x for x in E) and any("evidence" in x for x in E) and any("J03" in x for x in E)
    with pytest.raises(PolicyDenied):  # AT-FR-TG-12: NEGATIVE other-commit-without-evidence-authorisation-refused
        w.ctl.authorise(mr)
    # cold review 4 N4-03: a request whose commit is not the task's current candidate is SUPERSEDED (closed, never a
    # refusal of the task's candidate: nothing goes back to planning)
    assert w.ctl.requests[mr].status == "SUPERSEDED"


@needs_grader
def test_h08n3_intent_created_outside_the_controller_is_never_executed(w):
    """Proves AT-FR-TG-12: AU7-H08n3 (forged intent ABORTED)."""
    t = task()
    ca = w.repo.commit("a", A)
    w.facts.ok(t, ca)
    tree = w.repo.host.merge_tree(w.repo.main, ca).tree
    forged = {"task": t, "commit": ca, "target_branch": "main", "target_revision": w.repo.main, "tree": tree,
              "merge_request": "art_forged"}
    iid = submit_intent(w.engine, "MERGE", "main", forged, project_id=PRJ, actor=BUILDER, origin="agent",
                        idempotency_key="x")
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == w.repo.main  # AT-FR-TG-12: NEGATIVE forged-intent-aborted


@needs_grader
def test_evidence_retired_after_authorisation_is_refused_at_i01(w):
    """Proves AT-FR-TG-12: retired evidence refused at I01."""
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    w.facts.evidence[t][0]["current"] = False
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == w.repo.main  # AT-FR-TG-12: NEGATIVE retired-evidence-intent-aborted


@needs_grader
@pytest.mark.parametrize("late", ["policy", "dependency", "trajectory", "policy_version"])
def test_any_merge_check_failing_after_authorisation_stops_the_call(w, late):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    if late == "policy":
        w.facts.deny = True
    elif late == "dependency":
        w.facts.undeclared = ["requests"]
    elif late == "trajectory":
        w.facts.open_v = ["tv-1"]
    else:
        w.facts.version = "policy-2"
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == w.repo.main


def test_only_builders_request_and_checks_are_required(tmp_path):
    repo = Repo(tmp_path)
    f = Facts()
    ctl = IntegrationController(repo.host, f.checks(), engine=None, project_id=PRJ, open_incident=list().append)
    with pytest.raises(PolicyDenied):
        ctl.request(task(), {"source_branch": "a", "target_branch": "main", "commit": repo.main},
                    requester=INTEGRATION_CONTROLLER)
    with pytest.raises(ValidationError):
        ctl.request(task(), {"source_branch": "a", "target_branch": "nope", "commit": repo.main}, requester=BUILDER)
    with pytest.raises(ValidationError):
        ctl.request(task(), {"source_branch": "a", "target_branch": "main"}, requester=BUILDER)
    checks = f.checks()
    checks.product_validation = None
    with pytest.raises(ValidationError):
        IntegrationController(repo.host, checks, engine=None, project_id=PRJ, open_incident=list().append)


# ------------------------------------------------------------------ AT-FR-TG-15
@needs_grader
def test_j03_a_branch_verification_without_merge_tree_integration_is_refused(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    with pytest.raises(PolicyDenied) as e:
        w.ctl.authorise(mr)
    assert any("J03" in i for i in e.value.extensions["issues"])


@needs_grader
def test_j03_b_two_changes_that_pass_alone_fail_together(w):
    ta, tb = task(), task()
    ca, cb = w.repo.commit("a", A), w.repo.commit("b", B)
    mra, mrb = w.request(ta, ca, "a"), w.request(tb, cb, "b")
    w.facts.ok(ta, ca)
    w.facts.ok(tb, cb)
    assert w.integrate(mra).outcome == "PASS" and w.integrate(mrb).outcome == "PASS"     # each alone on main
    w.ctl.authorise(mra)
    w.d.drain()
    with pytest.raises(PolicyDenied) as e:                     # target moved: B's integration is stale
        w.ctl.authorise(mrb)
    assert any("moved" in i for i in e.value.extensions["issues"])
    mrb2 = w.request(tb, cb, "b")                              # re-request against the new head
    iv = w.integrate(mrb2)
    assert iv.outcome == "FAIL"                                # double(2) == 8 with SCALE 2
    with pytest.raises(PolicyDenied):
        w.ctl.authorise(mrb2)
    assert w.repo.host.head("main") != cb


@needs_grader
def test_j03_c_moved_target_invalidates_integration_evidence(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    w.repo.commit("main", {"README.md": "x\n"}, new=False)
    with pytest.raises(PolicyDenied) as e:
        w.ctl.authorise(mr)
    assert any("integration evidence is stale" in i or "moved" in i for i in e.value.extensions["issues"])


@needs_grader
def test_j03_d_target_moved_between_authorisation_and_execution(w):
    """Proves AT-FR-TG-12: moved head refused at I01 (ABORTED)."""
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    moved = w.repo.commit("main", {"README.md": "x\n"}, new=False)
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == moved  # AT-FR-TG-12: NEGATIVE moved-head-intent-aborted


@needs_grader
def test_j03_e_conflicting_candidate_is_never_authorised(w):
    ta, tc = task(), task()
    cb, cc = w.repo.commit("b", B), w.repo.commit("c", CONFLICT)
    mrb = w.request(ta, cb, "b")
    w.facts.ok(ta, cb)
    w.integrate(mrb)
    w.ctl.authorise(mrb)
    w.d.drain()
    mrc = w.request(tc, cc, "c")
    w.facts.ok(tc, cc)
    iv = w.integrate(mrc)
    assert iv.outcome == "CONFLICT" and iv.record["tree"] is None
    with pytest.raises(PolicyDenied):
        w.ctl.authorise(mrc)


@needs_grader
def test_j03_f_merged_result_differing_from_tested_tree_is_detected(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    # the host merges something else under the same intent (e.g. a merge queue rewrote it)
    h = w.repo.host
    other_tree = h.tree_of(w.repo.main)
    bogus = h.commit_tree(other_tree, [w.repo.main, ca], f"merge\n\n{TRAILER}: {iid}\n")
    h.update_branch("main", bogus, w.repo.main)
    rc = w.ctl.reconcile(mr)
    assert rc.status == "MISMATCH" and w.incidents and w.incidents[0]["kind"] == "MERGE_TREE_MISMATCH"
    assert "main" in w.ctl.blocked_promotion


# ------------------------------------------------------------------ S1.17.10 source track on every merge
def merge_params(w, ca, evidence=("evd_01J00000000000000000000001",)):
    tree = w.repo.host.merge_tree(w.repo.main, ca).tree
    return {"params": {"target_branch": "main", "target_revision": w.repo.main, "commit": ca, "tree": tree,
                       "merge_request": new_id("art"), "evidence": list(evidence)}}


def test_merge_adapter_needs_the_source_track(tmp_path):
    w = World(tmp_path)
    with pytest.raises(ValidationError):
        MergeAdapter(w.repo.host, source=None)


def test_merge_writes_provenance_then_moves_the_branch_and_a_retry_reuses_the_record(tmp_path):
    w = World(tmp_path)
    ca = w.repo.commit("a", A)
    adapter = MergeAdapter(w.repo.host, source=w.source)
    intent = merge_params(w, ca)
    out = adapter.perform(intent, idempotency_key="int_01J00000000000000000000001")
    mc = out["merge_commit"]
    assert w.repo.host.head("main") == mc and w.repo.host.parents_of(mc) == [w.repo.main, ca]
    rec, = w.source.log.find("asmh-product", "main", mc)
    assert rec["parents"] == [w.repo.main, ca] and rec["tree"] == intent["params"]["tree"]
    with w.store.read() as u:
        n = len(u.projections.list("record:source_provenance"))
    w.repo.host.update_branch("main", w.repo.main, mc)         # test-only rewind, to replay the call (crash retry)
    assert adapter.perform(intent, idempotency_key="int_01J00000000000000000000001")["merge_commit"] == mc
    with w.store.read() as u:
        assert len(u.projections.list("record:source_provenance")) == n


def test_merge_without_gate_evidence_never_moves_the_branch(tmp_path):
    w = World(tmp_path)
    ca = w.repo.commit("a", A)
    with pytest.raises(ValidationError):
        MergeAdapter(w.repo.host, source=w.source).perform(merge_params(w, ca, evidence=()),
                                                           idempotency_key="int_01J00000000000000000000002")
    assert w.repo.host.head("main") == w.repo.main


def test_protected_branch_update_without_controller_provenance_is_refused(tmp_path):
    w = World(tmp_path)
    ca = w.repo.commit("a", A)
    h = w.repo.host
    mc = h.commit_tree(h.merge_tree(w.repo.main, ca).tree, [w.repo.main, ca], "m\n")
    with pytest.raises(PolicyDenied):
        w.source.guard.check("asmh-product", "main", w.repo.main, mc)
    w.source.log.record(project_id=PRJ, repo="asmh-product", branch="main", old=w.repo.main, new=mc,
                        tree=h.tree_of(mc), parents=[w.repo.main, ca], merge_request=new_id("art"),
                        intent_id="int_x", gate_evidence=["evd_01J00000000000000000000001"],
                        actor=INTEGRATION_CONTROLLER, at="2026-12-12T10:00:00Z")
    assert w.source.guard.check("asmh-product", "main", w.repo.main, mc)["new"] == mc
    with pytest.raises(PolicyDenied):                    # a builder cannot write provenance
        w.source.log.record(project_id=PRJ, repo="asmh-product", branch="main", old=w.repo.main, new=mc,
                            tree=h.tree_of(mc), parents=[w.repo.main, ca], merge_request=new_id("art"),
                            intent_id="int_x", gate_evidence=["evd_01J00000000000000000000001"],
                            actor=BUILDER, at="2026-12-12T10:00:00Z")


def test_git_host_cas_and_merge_tree(tmp_path):
    repo = Repo(tmp_path)
    h: GitHost = repo.host
    ca = repo.commit("a", A)
    mt = h.merge_tree(repo.main, ca)
    assert mt.tree and not mt.conflicts
    mc = h.commit_tree(mt.tree, [repo.main, ca], "m\n")
    with pytest.raises(Exception):
        h.update_branch("main", mc, ca)                 # wrong expected old head
    h.update_branch("main", mc, repo.main)
    assert h.head("main") == mc and h.is_ancestor(ca, mc)
    assert os.path.isdir(h.repo)


@needs_grader
def test_merge_requests_and_integration_records_survive_a_restart(tmp_path):
    from asmh.core.store import SqliteStateStore
    w = World(tmp_path)
    w.store = SqliteStateStore(tmp_path / "state.db")
    holder = {}
    w.engine = TransitionEngine(w.store, guards=guards(lambda ctx: holder["g"](ctx)),
                                effects={**{n: (lambda ctx: None) for n in IN_TXN}, "intent.create": IntentOwner().effect})
    mk = lambda: IntegrationController(w.repo.host, w.facts.checks(), engine=w.engine, project_id=PRJ,  # noqa: E731
                                       open_incident=w.incidents.append)
    w.ctl = mk()
    holder["g"] = w.ctl.intent_authorization_guard()
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    w.ctl = mk()                                   # controller restart: nothing in memory
    holder["g"] = w.ctl.intent_authorization_guard()
    assert w.ctl.requests[mr].status == "AUTHORISED" and w.ctl.requests[mr].intent == iid
    d = OutboxDispatcher(w.store, clock=lambda: 1e12)
    adapter = MergeAdapter(w.repo.host, source=w.source)
    d.register("intent.execute", "C02.side_effect_executor", SideEffectExecutor(w.engine, {"MERGE": adapter}).handle)
    d.register("reconciler.enqueue", "C02.reconciler", Reconciler(w.engine, {"MERGE": adapter}).handle)
    d.drain()
    assert w.intent_state(iid) == "CONFIRMED"
    assert mk().reconcile(mr).status == "MATCH" and mk().requests[mr].status == "MERGED"
    with w.store.read() as u:
        ivs = u.projections.list("record:integration_verification")
    assert len(ivs) == 1 and ivs[0].data["record"]["outcome"] == "PASS"


# ------------------------------------------------------------------ verified baseline for C's warm start (S1.17.8)
CFG, CAPREG, BUILD = "sha256:" + "c" * 64, "sha256:" + "d" * 64, "sha256:" + "e" * 64


@needs_grader
def test_reconciled_merge_records_the_projects_verified_baseline_once(w):
    from asmh.sched.integration.controller import BaselineSources, latest_verified_baseline
    seen = []
    w.ctl.baseline = BaselineSources(config_digest=lambda pid: CFG, capability_register_digest=lambda pid: CAPREG,
                                     build_artifacts=lambda t, c: seen.append((t, c)) or {"wheel": BUILD})
    assert latest_verified_baseline(w.engine, PRJ) is None
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    w.d.drain()
    assert latest_verified_baseline(w.engine, PRJ) is None              # not before the merge is reconciled
    assert w.ctl.reconcile(mr).status == "MATCH"
    b = latest_verified_baseline(w.engine, PRJ)
    head = w.repo.host.head("main")
    assert b["commit"] == head and b["tree"] == w.repo.host.tree_of(head) == w.ctl.requests[mr].binding["tree"]
    assert b["verified_commit"] == ca and b["evidence"] == sorted(w.ctl.requests[mr].binding["evidence"]) and b["evidence"]
    assert (b["config_digest"], b["capability_register_digest"], b["build_artifacts"]) == (CFG, CAPREG, {"wheel": BUILD})
    assert b["sequence"] == 1 and b["intent"] == iid and b["merge_request"] == mr and seen == [(t, ca)]
    with w.store.read() as u:
        evs = [e for e in u.events.since(0) if e.envelope["subject"]["type"] == "record:verified_baseline"]
    assert len(evs) == 1 and dict(evs[0].envelope["actor"])["id"] == "asmh-integration-controller"
    w.ctl.reconcile(mr)                                                   # a repeated reconcile writes nothing new
    with w.store.read() as u:
        assert len([p for p in u.projections.list("record:verified_baseline")]) == 1
    assert latest_verified_baseline(w.engine, "prj_01J00000000000000000000009") is None
