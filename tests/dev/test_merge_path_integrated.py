"""Checkpoint 12 review D6 (S1.17.1, S1.17.12, FR-VR-21, J03): the merge path on the composed control plane with real
signed evidence. A task verified by the verification controller (B's DSSE evidence store, synthetic keys), a real bare
Git host, the plane's integration controller and merge adapter (B's source track and protected-branch guard), A's
side-effect executor with B's I01 MERGE check. Positive: integration verification of the exact merge tree, MERGE
under I01, reconciliation (tree AND parents of the merge commit, evidence re-read and re-authenticated), verified
baseline. Negatives: evidence revoked between authorisation and I01, target moved, evidence revoked after the merge
but before reconciliation, a merge commit with the tested tree but other parents."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import thaw
from asmh.sched.integration.githost import TRAILER, init_bare
from asmh.sched.integration.worker import IntegrationWorker, merge_checks
from asmh.thread.api import evidence_status, sign_revocation
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, Build
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

BUILDER = {"id": "builder", "kind": "agent_role"}
OWNER_SEC = {"id": "olivia", "kind": "human"}


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=b", "-c", "user.email=b@x", *a], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


class Merge:
    """Build (verified task, signed evidence) + a host whose main is the candidate's parent + the plane's merge path."""

    def __init__(self, b, tmp_path):
        self.b = b
        wc = tmp_path / "cand"
        wc.mkdir()
        git(wc, "init", "-q", "-b", "main")
        (wc / "README.md").write_text("product\n")
        git(wc, "add", "-A")
        git(wc, "commit", "-qm", "base")
        self.base = git(wc, "rev-parse", "HEAD")
        files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE,
                 "server.py": TVI.SERVER % {"probes": [], "skew": 0}}
        for k, v in files.items():
            (wc / k).parent.mkdir(parents=True, exist_ok=True)
            (wc / k).write_text(v)
        git(wc, "checkout", "-qb", "cand")
        git(wc, "add", "-A")
        git(wc, "commit", "-qm", "candidate")
        b.repo, b.sha = wc, git(wc, "rev-parse", "HEAD")
        b.result = dict(b.result, commit=b.sha)
        self.host = init_bare(tmp_path / "host.git")
        git(wc, "push", "-q", str(tmp_path / "host.git"), "main:main", "cand:cand")
        self.wc = wc
        # a library-only design (no runtime interface): product validation is not part of this path
        comp = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit])])
        comp["interfaces"] = [dict(i, kind="LIBRARY_API") for i in comp["interfaces"]]
        IF.manual_design(b.p, comp, review=False)
        (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
        assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act
        # checkpoint 24 round 4 (S1.17.5): the production plane (asmh.sched.integration.plane) pins the verification
        # environment at the first verification; this hand-composed merge path pins the Build fixture's verifier the
        # same way, so the configuration baseline of the merge can name its environment (it is refused without one)
        from asmh.verify.api import EnvironmentCurrency
        EnvironmentCurrency(b.p.eng, b.p.prj, None).ensure_pinned({"executor": "DockerExecutor (Build fixture)",
                                                                   "policy": POLICY["version"]})
        self.checks = merge_checks(b.p.eng, evidence_store_of=b.evidence.store, evidence_status=evidence_status,
                                   current_versions_of=b.versions, policy_allows=IF.MergePolicy(),
                                   policy_version=lambda: POLICY["version"], protected_store_of=lambda pid: b.store,
                                   undeclared_dependencies_of=lambda t, c: [], host_of=lambda pid: self.host)
        self.incidents = []
        self.ctl = b.p.cp.integration_controller(self.host, self.checks, project_id=b.p.prj)
        self.ctl.open_incident = self._incident(self.ctl.open_incident)
        b.p.cp.external_operations({"MERGE": b.p.cp.merge_adapter(self.host, project_id=b.p.prj, repo="asmh-product",
                                                                   protected={"main"})})
        build_job = b.jobs()
        self.worker = IntegrationWorker(lambda pid: self.ctl if pid == b.p.prj else None, b.verifier,
                                        job_of=lambda t: build_job({"subject": {"id": t}}), clock=b.p.clock.iso)
        self.mr = self.ctl.request(b.task, {"source_branch": "cand", "target_branch": "main", "commit": b.sha},
                                   requester=BUILDER)

    def _incident(self, inner):
        def f(inc):
            self.incidents.append(dict(inc))
            inner(inc)
        return f

    def round(self):
        return self.worker.work(self.b.p.prj)

    def drain(self):
        self.b.p.clock.advance(seconds=5)
        self.b.p.cp.dispatcher.drain()

    def revoke_all(self):
        store = self.b.evidence.store(self.b.p.prj)
        for eid in self.ctl.requests[self.mr].binding["evidence"]:
            store.append_revocation(sign_revocation(self.b.evidence.producer.signer, "asmh-verification-controller",
                                                    eid, "VERIFIER_DEFECT", dict(OWNER_SEC)))

    def intent_state(self):
        return self.b.p.state("side_effect_intent", self.ctl.requests[self.mr].intent)

    def baselines(self):
        return [thaw(p.data) for p in self.b.p.listing("record:verified_baseline")]


@pytest.fixture
def m(producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    # D's Build fixture on a plane that also has B's policy engine over the signed base bundle (I01 policy_allow_current)
    plain = IF.Platform
    monkeypatch.setattr(IF, "Platform", lambda store, **kw: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **kw))
    b = Build(producer, verifier, tmp_path)
    monkeypatch.setattr(IF, "Platform", plain)
    try:
        yield Merge(b, tmp_path)
    finally:
        b.evidence.close()


@needs_grader
def test_the_exact_merge_tree_is_verified_merged_under_i01_and_reconciled_on_current_signed_evidence(m):
    (a,) = m.round()
    assert a["action"] == "AUTHORISED", a
    r = m.ctl.requests[m.mr]
    tested = r.integration.record["tree"]
    assert r.integration.outcome == "PASS" and r.binding["tree"] == tested == m.host.merge_tree(m.base, m.b.sha).tree
    assert r.binding["target_revision"] == m.base and r.binding["commit"] == m.b.sha and r.binding["evidence"]
    m.drain()                                                    # A's executor: B's I01 recheck, then the merge
    (a,) = m.round()
    assert a["action"] == "MERGED", a
    head = m.host.head("main")
    assert a["merge_commit"] == head and m.host.tree_of(head) == tested
    assert m.host.parents_of(head) == [m.base, m.b.sha]
    r = m.ctl.requests[m.mr]
    assert r.status == "MERGED" and r.reconciliation.problems == () and not m.incidents  # AT-FR-TG-15: POSITIVE j03-p-merges-and-reconciles-match
    (bl,) = m.baselines()
    assert bl["commit"] == head and bl["verified_commit"] == m.b.sha and bl["tree"] == tested
    assert sorted(bl["evidence"]) == sorted(r.binding["evidence"])
    # review D7: the isolation class is carried, honestly, from the verification job to the binding and the baseline
    assert r.binding["isolation"] == bl["isolation"] == "CONTAINER_NOT_MICROVM"
    assert r.binding["unreconciled_intents"] == 0                 # B's merge policy input (P01)
    assert m.round() == []


@needs_grader
def test_evidence_revoked_between_authorisation_and_i01_aborts_the_merge(m):
    """Proves AT-FR-TG-12: retired evidence refused (evidence revoked after the authorisation: the MERGE intent is
    ABORTED at I01 on the composed plane, main unchanged, no baseline, never merged on the dead intent)."""
    assert m.round()[0]["action"] == "AUTHORISED"
    m.revoke_all()
    m.drain()
    assert m.intent_state() == "ABORTED"  # AT-FR-TG-12: NEGATIVE retired-evidence-merge-intent-aborted-at-i01
    (a,) = m.round()
    # cp22 Fverify-02: nothing merged; the request goes back to be authorised under a new intent, which waits while the
    # bound evidence stays revoked (never AUTHORISED on the dead intent, never merged)
    assert a["action"] == "REAUTHORISE" and m.host.head("main") == m.base and m.baselines() == [], a
    (a,) = m.round()
    assert a["action"] == "WAITING" and m.host.head("main") == m.base and m.baselines() == [], a


@needs_grader
def test_a_target_moved_between_authorisation_and_i01_aborts_the_merge(m):
    """Proves AT-FR-TG-12: moved head refused (main moved after the authorisation: the intent is ABORTED at I01 on
    the composed plane; only a new integration on the moved head is authorised, under a new intent)."""
    (a,) = m.round()
    assert a["action"] == "AUTHORISED"
    first = a["intent"]
    git(m.wc, "checkout", "-q", "main")
    (m.wc / "NOTES.md").write_text("someone else's merge\n")
    git(m.wc, "add", "-A")
    git(m.wc, "commit", "-qm", "other")
    git(m.wc, "push", "-q", str(m.host.repo), "main:main")
    m.drain()
    assert m.intent_state() == "ABORTED"  # AT-FR-TG-12: NEGATIVE moved-head-merge-intent-aborted-at-i01; AT-FR-TG-15: NEGATIVE j03-d-target-moved-after-authorisation-aborted-at-the-recheck
    (a,) = m.round()
    assert a["action"] == "REAUTHORISE" and m.baselines() == [], a                # cp22 Fverify-02
    moved = m.host.head("main")
    (a,) = m.round()                                    # integrated again on the moved head, under a new intent
    assert a["action"] == "AUTHORISED" and a["intent"] != first, a
    assert m.ctl.requests[m.mr].integration.record["target_revision"] == moved


@needs_grader
def test_evidence_revoked_after_the_merge_withholds_the_baseline_and_escalates(m):
    assert m.round()[0]["action"] == "AUTHORISED"
    m.drain()
    assert m.host.head("main") != m.base                          # merged under then-current evidence
    m.revoke_all()                                                # revoked before reconciliation
    (a,) = m.round()
    assert a["action"] == "EVIDENCE_NOT_CURRENT" and any("REVOKED" in x for x in a["reasons"]), a
    r = m.ctl.requests[m.mr]
    assert r.status == "EVIDENCE_NOT_CURRENT" and m.baselines() == []
    assert [i["kind"] for i in m.incidents] == ["MERGED_EVIDENCE_NOT_CURRENT"]
    assert m.b.p.proj("project", m.b.p.prj).data.get("on_hold") is True   # the plane holds the project
    assert m.round() == []                                       # settled, no baseline on a later round


@needs_grader
def test_a_merge_commit_with_the_tested_tree_but_other_parents_is_a_mismatch(m):
    assert m.round()[0]["action"] == "AUTHORISED"
    r = m.ctl.requests[m.mr]
    # a commit on main naming the intent, carrying the tested tree, but not the merge of the bound commits
    forged = m.host.commit_tree(r.binding["tree"], [m.base], f"squash\n\n{TRAILER}: {r.intent}\n")
    m.host.update_branch("main", forged, m.base)
    rc = m.ctl.reconcile(m.mr)
    assert rc.status == "MISMATCH" and any("parents" in p for p in rc.problems), rc  # AT-FR-TG-15: NEGATIVE j03-f-mismatched-merge-result-detected
    assert m.ctl.requests[m.mr].status == "MISMATCH" and m.baselines() == []  # AT-FR-TG-15: NEGATIVE j03-f-mismatch-blocks-promotion
    assert [i["kind"] for i in m.incidents] == ["MERGE_TREE_MISMATCH"]  # AT-FR-TG-15: NEGATIVE j03-f-mismatch-opens-an-incident
    stored = thaw(m.b.p.proj("record:merge_request", m.mr).data)
    assert stored["reconciliation"]["problems"] and stored["status"] == "MISMATCH"


def _owner_grants(m):
    p, pid = m.b.p, m.b.p.prj
    (ask,) = [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]
    assert m.round() == []                                       # nothing moves while the owner has not answered
    p.grant(ask.entity_id)
    prj = p.proj("project", pid)
    p.cp.lifecycle.release_hold(pid, actor=IF.SVC, expected_version=prj.version)


@needs_grader
def test_v_h2_02_the_grant_of_a_mismatch_integrates_verifies_and_merges_again_on_the_branch_as_it_is(m):
    m.worker.waits = m.b.p.cp.waits
    assert m.round()[0]["action"] == "AUTHORISED"
    r = m.ctl.requests[m.mr]
    forged = m.host.commit_tree(r.binding["tree"], [m.base], f"squash\n\n{TRAILER}: {r.intent}\n")
    m.host.update_branch("main", forged, m.base)
    assert m.ctl.reconcile(m.mr).status == "MISMATCH"
    _owner_grants(m)
    (a,) = m.round()
    assert a["action"] == "OPENED_AGAIN" and m.baselines() == [], a             # the grant alone merges nothing
    (a,) = m.round()
    assert a["action"] == "AUTHORISED", a
    r = m.ctl.requests[m.mr]
    assert r.integration.outcome == "PASS" and r.binding["target_revision"] == forged
    m.drain()
    (a,) = m.round()
    assert a["action"] == "MERGED" and [b["commit"] for b in m.baselines()] == [m.host.head("main")], a
    assert m.host.parents_of(m.host.head("main")) == [forged, m.b.sha] and m.round() == []


@needs_grader
def test_v_h2_02_the_grant_after_revoked_evidence_goes_back_to_planning_and_never_makes_a_baseline(m):
    m.worker.waits = m.b.p.cp.waits
    assert m.round()[0]["action"] == "AUTHORISED"
    m.drain()
    m.revoke_all()
    assert m.round()[0]["action"] == "EVIDENCE_NOT_CURRENT"
    _owner_grants(m)
    (a,) = m.round()
    assert a["action"] == "RETURNED_TO_PLANNING" and any("REVOKED" in x for x in a["reasons"]), a
    assert m.b.p.state("task", m.b.task) == "INVALIDATED" and m.baselines() == [] and m.round() == []


@needs_grader
def test_the_binding_carries_unreconciled_intents_and_an_open_intent_on_the_target_refuses(m):
    """B's merge policy (P01) reads action.params.unreconciled_intents: the controller binds it from committed state
    (this merge request's own intent excluded) and refuses while another intent on the target is not reconciled."""
    from asmh.core.api import submit_intent
    other = submit_intent(m.b.p.eng, "MERGE", "main", {"merge_request": "art_other"}, project_id=m.b.p.prj,
                          actor={"id": "asmh-integration-controller", "kind": "service"}, origin="merge-request:other",
                          idempotency_key="other")
    assert m.ctl.unreconciled_intents("main", m.mr) == 1
    (a,) = m.round()
    assert a["action"] == "WAITING" and "not reconciled" in a["reason"], a     # cp21: the worker waits
    from asmh.core.api import PolicyDenied
    with pytest.raises(PolicyDenied) as e:                                    # authorise itself still refuses
        m.ctl.authorise(m.mr)
    assert any("not reconciled" in x for x in e.value.extensions["issues"])
    assert other and m.host.head("main") == m.base
