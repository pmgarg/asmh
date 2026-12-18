"""Real-model run 32, part 2 (CR-0018): a criterion realised only by a CLI command the service does not expose (install,
build) has no protected test; the QA journey in the product sandbox verifies it. The capability register and the trace
maintainer read signed CRITERION evidence, so a PASSing MERGE_CANDIDATE session must leave one signed CONTROLLER_OBSERVED
record per such criterion:

* bound to the VERIFIED candidate (the task's verification job of its current run: commit and digest), not to the merge;
* suite asmh-product-validation at the ACTIVE manifest digest, in the product-validation environment it ran in; B's
  CurrentVersions.suite_environments makes it CURRENT only there (verification_versions(product_suite_of=)), so a changed
  manifest or product environment makes it STALE and the verifier's own environment never makes it current;
* only when the session PASSed on the merge tree AND on the candidate alone, and every mandatory cli-then-file journey
  naming the criterion PASSed; idempotent (a session read again publishes nothing new).

The session is a real one: the installer product runs in the Docker product sandbox (tests/dev/test_installer_state.py)."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.thread.api import evidence_status
from asmh.verify.api import PRODUCT_SUITE_ID, EvidencePublisher, ProductValidation, verification_versions
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_installer_state as IS
from tests.dev import test_integration_flow as IF
from tests.dev.test_cli_only_criteria import itf
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_test_jobs import compilation

POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
QA = IS.QA
ROLES = {"qa-1": {"qa"}}


class World:
    def __init__(self, producer, verifier, tmp_path, *, services=None):  # noqa: F811
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        self.rid, self.task = IF.to_implementation(self.p)
        self.crit = f"{self.rid}.AC1"
        self.p.tick()
        tok = IF.run_task(self.p, self.task)
        self.p.fire("task", self.task, "T06", IF.RUNTIME, token=tok)                  # the builder's run ended
        assert self.crit in self.p.proj("task", self.task).data["acceptance_criteria_refs"]
        comp = compilation(self.p.prj, self.rid, [("TO-PKG", 1, [self.crit])])
        comp["interfaces"] = [itf("configure", "CLI_COMMAND", [self.crit], {"argv": "setup.sh TARGET"}, "configure")]
        IF.manual_design(self.p, comp, review=False)
        self.services = dict(services or {})
        self.pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY, "0.1.0")
        self.pv = ProductValidation(self.p.eng, self.p.clock.iso, services_of=lambda pid: self.services,
                                    human_roles=lambda i: ROLES.get(i, ()), workdir=tmp_path, publisher=self.pub)
        self.tmp = tmp_path
        # (checkpoint 23 Fverify-03 setup: the verifier's live environment is a required port; no verifier runs here)
        self.versions = verification_versions(self.p.eng, lambda pid: None, policy_digest_of=lambda pid: POLICY["digest"],
                                              product_suite_of=self.pv.product_suite, environment_digest_of=None)

    def register(self, m=None):
        m = copy.deepcopy(m or IS.manifest())
        for j in m["journeys"]:
            j["criteria"] = [self.crit]
        reg = self.pv.registry(self.p.prj)
        reg.attest_obligations(m["journeys"] + m["checks"], QA)
        return reg.register(m, self.pv.requirements(self.p.prj), produced_by=IS.AGENT)

    def snapshot(self, setup="correct"):
        return IS.product(self.tmp / setup, setup)

    def verified(self, snap, digest_=None):
        """The verification controller's job of the task's current run (what verify_task records on the task)."""
        t = self.p.proj("task", self.task)
        job = {"by": CONTROLLER["id"], "run_id": t.data["current_run_id"], "candidate": snap.commit,
               "candidate_digest": digest_ or snap.digest, "environment_digest": "sha256:" + "7" * 64,
               "suite": "asmh-protected-tests"}
        obs = {"by": CONTROLLER["id"], "run_id": t.data["current_run_id"], "candidate": snap.commit, "expected": [],
               "observed": [], "gaps": []}
        self.p.eng.record_data("task", self.task, {"verification_job": job, "obligation_set": obs},
                               expected_version=t.version,
                               project_id=self.p.prj, actor=dict(CONTROLLER), note="test: the controller's job")

    def session(self, snap, alone=None):
        svc, req = self.pv.service(self.p.prj), self.pv.requirements(self.p.prj)
        return svc.validate(snap, "MERGE_CANDIDATE", req, environment=self.pv.environment(self.p.prj),
                            subject="tree-" + snap.commit[:12], candidate_alone=alone or snap)

    def records(self):
        return self.evidence.store(self.p.prj).by_subject({"scope": "CRITERION", "subject": {"requirement": {
            "id": self.rid, "version": int(self.p.proj("requirement", self.rid).data.get("version", 1)),
            "criterion_id": self.crit}}})

    def status(self, rec):
        d = thaw(self.p.proj("task", self.task).data)
        store = self.evidence.store(self.p.prj)
        return evidence_status(rec, self.versions(self.p.prj, d), store.revoked_ids())


@pytest.fixture
def w(producer, verifier, tmp_path):  # noqa: F811
    x = World(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@IS.needs_grader
def test_a_passing_merge_session_signs_the_cli_only_criterion_bound_to_the_verified_candidate(w):
    w.register()
    snap = w.snapshot()
    w.verified(snap)
    s = w.session(snap)
    assert s.verdict == "PASS", s.record["reasons"]
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert why == [] and len(ids) == 1
    (rec,) = w.records()
    assert rec["id"] == ids[0] and rec["obligation_id"] == "TO-PKG" and rec["result"]["outcome"] == "PASS"
    assert rec["observation"]["channel"] == "CONTROLLER_OBSERVED" and rec["execution_profile"] == "candidate_blackbox"
    assert rec["subject"]["source_commit"] == snap.commit and rec["subject"]["artifact_digests"] == [snap.digest]
    suite, env = w.pv.product_suite(w.p.prj)
    assert rec["test_suite"] == {"tier": 2, "suite_id": PRODUCT_SUITE_ID, "digest": suite}
    assert rec["environment_digest"] == env == s.environment
    assert rec["result"]["logs_digest"] == s.record["evidence_digest"]
    assert w.status(rec) == "CURRENT"
    # idempotent: the same session read again publishes nothing new
    assert w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task) == (ids, [])
    assert len(w.records()) == 1


@IS.needs_grader
def test_the_record_is_current_only_in_its_own_suite_and_environment(w):
    w.register()
    snap = w.snapshot()
    w.verified(snap)
    s = w.session(snap)
    w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    (rec,) = w.records()
    d = thaw(w.p.proj("task", w.task).data)
    store = w.evidence.store(w.p.prj)
    plain = verification_versions(w.p.eng, lambda pid: None, policy_digest_of=lambda pid: POLICY["digest"],
                                  environment_digest_of=lambda: rec["environment_digest"])
    assert evidence_status(rec, plain(w.p.prj, d), store.revoked_ids()) == "STALE"    # no product suite composed
    w.services["db"] = "postgres:16"                                                    # the product environment changed
    assert w.status(rec) == "STALE"
    w.services.clear()
    assert w.status(rec) == "CURRENT"
    w.verified(snap, digest_="sha256:" + "9" * 64)                                      # another candidate digest in force
    assert w.status(rec) == "STALE"


@IS.needs_grader
@pytest.mark.parametrize("case", ["merge_fails", "alone_fails", "other_candidate", "no_job"])
def test_nothing_is_signed_unless_the_verified_candidate_passed_on_the_merge_tree_and_alone(w, case):
    w.register()
    good, bad = w.snapshot(), w.snapshot("writes_nothing")
    if case == "no_job":
        s = w.session(good)
    else:
        w.verified(good)
        s = {"merge_fails": lambda: w.session(bad, alone=good), "alone_fails": lambda: w.session(good, alone=bad),
             "other_candidate": lambda: w.session(good)}[case]()
    cand = bad.commit if case == "other_candidate" else good.commit
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=cand, task_id=w.task)
    assert ids == [] and why and w.records() == []


@IS.needs_grader
def test_a_cli_journey_the_session_did_not_pass_never_counts(w):
    """Defence in depth: the criterion's own journeys are checked in the session, not only its overall verdict."""
    w.register()
    snap = w.snapshot()
    w.verified(snap)
    s = w.session(snap)
    s.record["journeys"] = [dict(j, verdict="FAIL") for j in s.record["journeys"]]   # the session as if it had failed it
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert ids == [] and any("did not PASS" in x for x in why)


def test_without_a_publisher_or_an_active_manifest_nothing_is_published(producer, verifier, tmp_path):  # noqa: F811
    x = World(producer, verifier, tmp_path)
    try:
        assert x.pv.product_suite(x.p.prj) is None                  # no ACTIVE manifest: the product suite is not in force
        d = thaw(x.p.proj("task", x.task).data)
        assert PRODUCT_SUITE_ID not in x.versions(x.p.prj, d).suites
        x.pv.publisher = None
        assert x.pv.publish_cli_evidence(x.p.prj, object(), candidate="0" * 40, task_id=x.task) == ([], [])
        assert new_id("evd").startswith("evd_")
    finally:
        x.evidence.close()
