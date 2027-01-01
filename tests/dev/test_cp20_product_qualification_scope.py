"""Checkpoint 20 review CP20-02 (P0 before qualification; D + EXIT): qualification binds the complete product.

Before: EXIT's packet qualified the latest SUCCEEDED build task's candidate with that task's obligation set, one slice
of a multi-task product. asmh.verify.api.product_qualification(...)(view, project) gives the exact product candidate
(the latest verified baseline's merge commit), the complete obligation inventory of the current design for every
in-scope criterion, the current authenticated PASS evidence per obligation from the system verification of THAT
candidate (re-read from B's store), and a digest of all of it.

Multi-task product: two build tasks with separate obligation sets (TO-ADD from task 1, TO-LIST from task 2) are merged;
the inventory holds both whatever task succeeded last. Negative cases: no baseline, no system verification of the
baseline, a later repair (new baseline) before its system verification, revoked merge-tree evidence, a changed protected
suite, an obligation without evidence, and evidence of another candidate never qualify, and each change of the product,
its evidence or its suite changes the digest (an approval bound to the old digest stops qualifying)."""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.core.api import ReadView, new_id, record_digest
from asmh.thread.api import evidence_status
from asmh.verify.api import EvidencePublisher, SystemVerification, product_qualification, system_jobs
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import CheckResult, FrozenCandidate, RegressionSelection, VerificationRun
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, PRODUCT, Build
from tests.dev.test_verify_test_jobs import compilation
from tests.dev.test_cli_only_criteria import itf

INTEGRATION = {"id": "asmh-integration-controller", "kind": "service"}


FAKE_EXECUTOR = {"identity": "docker", "isolation": "CONTAINER_NOT_MICROVM"}   # what the fake verifier's runs record
FAKE_ENV = record_digest(FAKE_EXECUTOR)                                         # its live environment digest


class Verifier:
    """The isolated verifier's port: the run it returns for the integrated candidate (outcomes per obligation)."""

    def __init__(self):
        self.outcomes = {}

    def verify(self, *, repo, commit, plan, builder, candidate_run, verifying_run, release_scope=False):
        cand = FrozenCandidate(commit, "t" * 40, Path("/x"), {"a.py": "sha256:" + commit[0] * 64})
        res = [CheckResult(1, "build", "PASS", None)]
        res += [CheckResult(2, f"t_{ob}", o, None if o == "PASS" else "TEST_FAILED", obligation_id=ob,
                            criterion=crit, profile="candidate_blackbox") for (ob, crit), o in self.outcomes.items()]
        return VerificationRun(cand, (1, 2), RegressionSelection("FULL_SUITE", (), "x"), tuple(res), (),
                               dict(FAKE_EXECUTOR),
                               "PASS" if all(o == "PASS" for o in self.outcomes.values()) else "FAIL")


class Product(Build):
    def __init__(self, producer, verifier, tmp_path):  # noqa: F811
        super().__init__(producer, verifier, tmp_path)
        comp = compilation(self.p.prj, self.rid, [("TO-ADD", 2, [self.crit]), ("TO-LIST", 2, [self.crit])])
        comp["interfaces"] = [itf("add", "API_OPERATION", [self.crit], {"method": "GET", "path": "/add"}, "GET /add")]
        for o in comp["test_obligations"]:       # the fixture's UI/EVENT shape has no route (CP20-03): an HTTP call
            o["interfaces"] = [comp["interfaces"][0]["id"]]
            o["contract"]["trigger"] = {"kind": "CALL", "ref": comp["interfaces"][0]["id"]}
        IF.manual_design(self.p, comp, review=False)
        # task 2's protected test (task 1's TO-ADD test is admitted by Build)
        body = TVI.BB_TEST + b"\n# list\n"
        rec = TVS.ptest(self.crit, body, "TO-LIST")
        rec.update(project_id=self.p.prj, requirement={"id": self.rid, "version": 1}, mode="BLACK_BOX")
        self.store.admit(CONTROLLER, rec, body, critical=False, approved_criteria=[self.crit],
                         obligation={"id": "TO-LIST", "criteria": [self.crit], "contract": {"polarity": "POSITIVE"}})
        self.fake = Verifier()
        self.pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY,
                                     "0.1.0")
        self.sv = SystemVerification(self.p.eng, self.fake, self.pub, self.p.clock.iso)
        self.sjobs = system_jobs(self.p.eng, repo_of=lambda pid: self.repo, product_of=lambda pid: PRODUCT,
                                 protected_store_of=lambda pid: self.store)
        self.q = product_qualification(evidence_store_of=self.evidence.store, protected_store_of=lambda pid: self.store,
                                       confirmed_methods=self.p.eng.confirmed_methods, evidence_status=evidence_status, policy_digest_of=lambda pid: POLICY["digest"],
                                       # checkpoint 23 Fverify-03 setup: the live environment is a required port (the
                                       # fake verifier's executor identity; None would leave nothing current)
                                       environment_digest_of=lambda: FAKE_ENV)
        self.seq = 0
        # the latest SUCCEEDED-task view EXIT used: task 2's obligation set names TO-LIST only
        t = self.p.proj("task", self.task)
        self.p.eng.record_data("task", self.task, {"obligation_set": {
            "by": CONTROLLER["id"], "candidate": "b" * 40, "expected": [{"id": "TO-LIST"}], "observed": []}},
            expected_version=t.version, project_id=self.p.prj, actor=dict(CONTROLLER), note="test: task 2's set")

    def merge(self, commit):
        self.seq += 1
        self.p.eng.put_record("verified_baseline", new_id("art"),
                              {"commit": commit, "tree": "tree-" + commit[:8], "sequence": self.seq, "evidence": []},
                              project_id=self.p.prj, actor=INTEGRATION, idempotency_key=f"merge:{self.seq}")

    def system(self, outcomes=None):
        self.fake.outcomes = outcomes or {("TO-ADD", self.crit): "PASS", ("TO-LIST", self.crit): "PASS"}
        self.p.clock.advance(minutes=1)
        kw = self.sjobs({"request_id": new_id("art"), "subject": {"machine": "project", "id": self.p.prj}})
        assert kw is not None
        return self.sv.verify(self.p.prj, new_id("art"), **kw)

    def scope(self):
        with self.p.store.read() as u:
            return self.q(ReadView(u), self.p.prj)


@pytest.fixture
def q(producer, verifier, tmp_path):  # noqa: F811
    x = Product(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def test_the_scope_is_the_whole_merged_product_with_current_evidence_per_obligation(q):
    q.merge("a" * 40)
    rec = q.system()
    assert rec["outcome"] == "PASS", rec["problems"]
    s = q.scope()
    assert s["qualifying"], s["problems"]
    assert s["candidate"] == "a" * 40 and s["tree"] == "tree-aaaaaaaa" and s["system_verification"] == rec["id"]
    assert [o["id"] for o in s["obligations"]] == ["TO-ADD", "TO-LIST"]          # both tasks' obligations
    assert all(o["route"] == "BLACK_BOX_TEST" and o["criteria"] == [q.crit] for o in s["obligations"])
    assert set(s["evidence"]) == {"TO-ADD", "TO-LIST"} and all(len(v) == 1 for v in s["evidence"].values())
    assert s["protected_suite"] == q.store.suite_digest() and s["requirements"] == {q.rid: 1}
    assert s["design"]["content_digest"].startswith("sha256:") and s["digest"].startswith("sha256:")
    assert q.scope()["digest"] == s["digest"]                                    # deterministic


def test_no_baseline_or_no_system_verification_of_it_never_qualifies(q):
    s = q.scope()
    assert not s["qualifying"] and s["candidate"] is None and "no verified baseline" in s["problems"][0]
    q.merge("a" * 40)
    s = q.scope()
    assert not s["qualifying"] and any("no system verification of the product candidate" in p for p in s["problems"])


def test_a_later_repair_needs_its_own_system_verification_and_changes_the_digest(q):
    q.merge("a" * 40)
    q.system()
    first = q.scope()
    assert first["qualifying"]
    q.merge("c" * 40)                                         # a repair task merged: a new product candidate
    s = q.scope()
    assert not s["qualifying"] and s["candidate"] == "c" * 40 and s["digest"] != first["digest"]
    assert any("no system verification of the product candidate" in p for p in s["problems"])
    q.system()
    again = q.scope()
    assert again["qualifying"], again["problems"]
    assert again["digest"] not in (first["digest"], s["digest"])
    assert again["evidence"]["TO-ADD"] != first["evidence"]["TO-ADD"]


def test_revoked_merge_tree_evidence_drops_out_and_changes_the_digest(q):
    q.merge("a" * 40)
    q.system()
    first = q.scope()
    (bad,) = first["evidence"]["TO-LIST"]
    q.evidence.store(q.p.prj).append_revocation(q.evidence.producer.revoke(bad, "VERIFIER_DEFECT", dict(IF.VERIFIER)))
    s = q.scope()
    assert not s["qualifying"] and s["evidence"]["TO-LIST"] == [] and s["digest"] != first["digest"]  # AT-FR-VR-11: NEGATIVE revoked-evidence-leaves-the-system-scope
    assert any(f"evidence {bad} is REVOKED" in p for p in s["problems"])
    assert any("TO-LIST: no current authenticated PASS evidence" in p for p in s["problems"])


def test_a_changed_protected_suite_makes_the_evidence_stale(q):
    q.merge("a" * 40)
    q.system()
    first = q.scope()
    body = TVI.BB_TEST + b"\n# stronger\n"
    rec = TVS.ptest(q.crit, body, "TO-ADD")
    rec.update(project_id=q.p.prj, requirement={"id": q.rid, "version": 1}, mode="BLACK_BOX")
    q.store.admit(CONTROLLER, rec, body, critical=False, approved_criteria=[q.crit],
                  obligation={"id": "TO-ADD", "criteria": [q.crit], "contract": {"polarity": "POSITIVE"}})
    s = q.scope()
    assert not s["qualifying"] and s["digest"] != first["digest"]
    assert any("ran another protected suite" in p for p in s["problems"])
    assert any("is STALE" in p for p in s["problems"])


def test_a_failed_obligation_or_one_without_evidence_never_qualifies(q):
    q.merge("a" * 40)
    rec = q.system({("TO-ADD", q.crit): "PASS", ("TO-LIST", q.crit): "FAIL"})
    assert rec["outcome"] == "FAIL"
    s = q.scope()
    assert not s["qualifying"] and any("is FAIL" in p for p in s["problems"])
    q.merge("d" * 40)
    rec = q.system({("TO-ADD", q.crit): "PASS"})                 # TO-LIST never observed
    s = q.scope()
    assert not s["qualifying"] and s["evidence"]["TO-LIST"] == []
    assert any("TO-LIST: no current authenticated PASS evidence" in p for p in s["problems"])


def test_the_latest_task_slice_is_not_the_inventory(q):
    """EXIT's old source: the latest SUCCEEDED task's obligation set names TO-LIST only; the product inventory names
    every obligation of the current design for the in-scope criteria."""
    q.merge("a" * 40)
    q.system()
    t = q.p.proj("task", q.task).data["obligation_set"]
    assert [e["id"] for e in t["expected"]] == ["TO-LIST"]
    assert [o["id"] for o in q.scope()["obligations"]] == ["TO-ADD", "TO-LIST"]
