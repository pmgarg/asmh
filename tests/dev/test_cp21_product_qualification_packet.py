"""Checkpoint 20 review CP20-02 (P0 before qualification; EXIT side): the qualification test-review packet is for the
complete PRODUCT, as D's asmh.verify.api.product_qualification reads it, never for the latest build task's slice.

asmh.evals.test_review_packet.QualificationTestReview binds each packet generation (CP20-01's
record:qualification_review) to D's product digest: the latest verified baseline (merge commit and tree), the complete
applicable obligation inventory of the current design, and the current authenticated PASS evidence of every obligation
from the system verification of THAT baseline. Each test of the packet carries its obligation's product evidence,
re-checked against D's result and B's signed store when it is recorded with the test.

Multi-task product: two build tasks with separate obligation sets (task 1: TO-ADD, task 2: TO-LIST, the later one) are
merged into one product; ONE packet holds the critical protected tests of both obligations, each with its obligation's
evidence. A later repair (a new merge) or changed merge-tree evidence (a new system verification, a revocation) changes
the product digest: no packet while the product does not qualify, then a new generation, and the person's earlier grants
stop qualifying (B's reader needs the new evidence). A product that does not qualify (no baseline, no system
verification of it, a failed obligation) gets no packet and the gate names D's problems.

The system verification is D's SystemVerification over a stand-in isolated verifier (D's own harness,
tests/dev/test_cp20_product_qualification_scope.py); the protected tests are BLACK_BOX tests whose null-candidate
vacuity runs on the real isolated executor (Docker). Synthetic reviewer and signing keys only, made in the test's
temporary directory."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, new_id
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, ReviewerRegister, ReviewerTrust, _provision_ssh, load_credential
from asmh.evals.source_review import reviewer_principals
from asmh.evals.test_review_packet import (DECISION_FILE, PACKET_FILE, QUALIFICATION_SUBJECT, QualificationTestReview,
                                           confirmation_phrase, decision_body, product_evidence_check, sign_decision)
from asmh.policy.api import Directory
from asmh.sched.api import PlannerAdmission
from asmh.thread.api import evidence_status
from asmh.verify.api import EvidencePublisher, SystemVerification, product_qualification, system_jobs
from asmh.verify.build_jobs import verification_versions
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import DockerExecutor
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_cli_only_criteria import itf
from tests.dev.test_cp20_product_qualification_scope import FAKE_ENV, INTEGRATION, Verifier
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, PRODUCT
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

OBLIGATIONS = ("TO-ADD", "TO-LIST")


class MultiTaskProduct:
    """One project, one requirement, two build tasks with separate obligation sets (TO-ADD, TO-LIST) and one critical
    BLACK_BOX protected test per obligation in the plane's protected store; merges and system verifications are driven
    by the test (D's SystemVerification, the stand-in verifier's outcomes per obligation)."""

    def __init__(self, producer, verifier, tmp_path, trust):  # noqa: F811
        self.tmp = tmp_path
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, d: self.versions(pid, d)
        directory = Directory({**{k: dict(v) for k, v in IF.DIRECTORY.principals.items()},
                               **reviewer_principals(trust)})
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence, directory=directory)
        self.store_of = self.p.cp.protected_store_of
        self.versions = verification_versions(self.p.eng, self.store_of, policy_digest_of=lambda pid: POLICY["digest"],
                                              environment_digest_of=lambda: FAKE_ENV)   # Fverify-03 setup
        # two build tasks from one planning cycle
        self.rid, planner = IF.to_planning(self.p)
        self.crit = f"{self.rid}.AC1"
        items = [dict(IF.build_item(self.rid), client_ref=f"impl-{n}", completion_check=f"{ob} tests pass",
                      depends_on=[] if n == 1 else ["impl-1"])       # CR-0019: task 2 extends the merged product
                 for n, ob in enumerate(OBLIGATIONS, 1)]
        self.tasks = PlannerAdmission(self.p.eng, self.p.leases).submit(
            planner.entity_id, planner.data["lease_token"],
            {"objectives": ["o1"], "add_tasks": items, "remove_task_ids": []}, idempotency_key="g1")
        assert len(self.tasks) == 2
        # the product's design: one obligation per task, both routed to a controller-observed BLACK_BOX test
        comp = compilation(self.p.prj, self.rid, [(ob, 2, [self.crit]) for ob in OBLIGATIONS])
        comp["interfaces"] = [itf("add", "API_OPERATION", [self.crit], {"method": "GET", "path": "/add"}, "GET /add")]
        for o in comp["test_obligations"]:
            o["interfaces"] = [comp["interfaces"][0]["id"]]
            o["contract"]["trigger"] = {"kind": "CALL", "ref": comp["interfaces"][0]["id"]}
        self.handles = {}
        store = self.store_of(self.p.prj)
        for o in comp["test_obligations"]:          # admitted before the design record: manual_design adds none
            body = TVI.BB_TEST + f"\n# {o['id']}\n".encode()
            rec = TVS.ptest(self.crit, body, o["id"])
            rec.update(project_id=self.p.prj, requirement={"id": self.rid, "version": 1}, mode="BLACK_BOX")
            self.handles[o["id"]] = store.admit(CONTROLLER, rec, body, critical=True, approved_criteria=[self.crit],
                                                obligation=o)
        IF.manual_design(self.p, comp, review=False)
        # each task's own obligation set, as the controller records it for that task's candidate (task 2 is later)
        for t, ob, cand in zip(self.tasks, OBLIGATIONS, ("1" * 40, "2" * 40)):
            v = self.p.proj("task", t).version
            self.p.eng.record_data("task", t, {"obligation_set": {"by": CONTROLLER["id"], "candidate": cand,
                                                                  "expected": [{"id": ob}], "observed": []}},
                                   expected_version=v, project_id=self.p.prj, actor=dict(CONTROLLER),
                                   note=f"test: task obligation set {ob}")
        self.repo, _sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
        self.fake = Verifier()
        pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY,
                                "0.1.0")
        self.sv = SystemVerification(self.p.eng, self.fake, pub, self.p.clock.iso)
        self.sjobs = system_jobs(self.p.eng, repo_of=lambda pid: self.repo, product_of=lambda pid: PRODUCT,
                                 protected_store_of=self.store_of)
        # D's product reader over the same ports the verification plane composes for system_evidence
        self.product = product_qualification(evidence_store_of=self.evidence.store, protected_store_of=self.store_of,
                                             evidence_status=evidence_status,
                                             policy_digest_of=lambda pid: POLICY["digest"],
                                             confirmed_methods=self.p.eng.confirmed_methods,
                                             environment_digest_of=lambda: FAKE_ENV)    # Fverify-03 setup
        # cold review 3 N3-05: the project's own vacuity executor and test port, registered on the control plane as
        # its verification plane registers them; the review reads them from there (it has none of its own)
        self.p.cp.register_vacuity(self.p.prj, DockerExecutor(), lambda: PRODUCT["service_port"])
        self.port = self.review(trust)
        self.seq = 0

    def review(self, trust, product=True):
        """The qualification test review as a (new) process composes it."""
        return QualificationTestReview(self.p.cp, self.tmp / "reviews", trust, criterion_of=self.p.cp._criterion,
                                       product_qualification=self.product if product else None,
                                       log=lambda m: None)

    def merge(self, commit):
        self.seq += 1
        self.p.eng.put_record("verified_baseline", new_id("art"),
                              {"commit": commit, "tree": "tree-" + commit[:8], "sequence": self.seq, "evidence": []},
                              project_id=self.p.prj, actor=INTEGRATION, idempotency_key=f"merge:{self.seq}")

    def system(self, outcomes=None):
        self.fake.outcomes = outcomes or {(ob, self.crit): "PASS" for ob in OBLIGATIONS}
        self.p.clock.advance(minutes=1)
        kw = self.sjobs({"request_id": new_id("art"), "subject": {"machine": "project", "id": self.p.prj}})
        assert kw is not None
        return self.sv.verify(self.p.prj, new_id("art"), **kw)

    def scope(self):
        with self.p.store.read() as u:
            return self.product(ReadView(u), self.p.prj)

    def approvals(self, state=None):
        with self.p.store.read() as u:
            return [a for a in u.projections.list("approval")
                    if (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT
                    and (state is None or a.state == state)]

    def packet(self):
        gen = self.port.generation(self.p.prj)
        return gen, json.loads((self.port._gen_dir(self.p.prj, gen) / PACKET_FILE).read_text())

    def decide(self, cred, packet, gen):
        """The person signs the packet; the port applies it (the conductor's human port asks with any open one)."""
        body = decision_body(packet, {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                             role=cred.role, key_id=cred.key_id)
        signed = sign_decision(body, cred, lambda summary: confirmation_phrase(body))
        (self.port._gen_dir(self.p.prj, gen) / DECISION_FILE).write_text(json.dumps(signed))
        (a, *_rest) = self.approvals("REQUESTED")
        self.port.decide(dict(a.data, id=a.entity_id))


@pytest.fixture
def owner(tmp_path):
    cred = tmp_path / "keys" / "owner-test-verifier.json"
    cred.parent.mkdir(mode=0o700)
    entry = _provision_ssh(cred, "owner-test-verifier", INDEPENDENT_VERIFIER, now=None, passphrase="")
    return load_credential(cred), ReviewerTrust(ReviewerRegister([entry]))


@pytest.fixture
def mt(producer, verifier, tmp_path, owner):  # noqa: F811
    x = MultiTaskProduct(producer, verifier, tmp_path, owner[1])
    yield x
    x.evidence.close()


def _qualified(mt, cred):
    """Merge, system-verify, packet, decision: the product's qualification review is complete."""
    mt.merge("a" * 40)
    assert mt.system()["outcome"] == "PASS"
    assert mt.port.step(mt.p.prj)
    gen, packet = mt.packet()
    mt.decide(cred, packet, gen)
    assert mt.port.problems(mt.p.prj) == [], mt.port.problems(mt.p.prj)
    return gen, packet


@needs_grader
def test_one_packet_covers_every_obligation_of_the_multi_task_product_with_its_evidence(mt, owner):
    cred, _trust = owner
    # the later build task's own obligation set names TO-LIST only: the product inventory names both
    assert [e["id"] for e in mt.p.proj("task", mt.tasks[1]).data["obligation_set"]["expected"]] == ["TO-LIST"]
    mt.merge("a" * 40)
    rec = mt.system()
    assert rec["outcome"] == "PASS", rec["problems"]
    scope = mt.scope()
    assert scope["qualifying"], scope["problems"]
    made = mt.port.step(mt.p.prj)
    assert len(made) == 2 and len(mt.approvals("REQUESTED")) == 2
    gen, packet = mt.packet()
    # bound to the exact product candidate (merge commit and tree), D's digest and the protected suite
    assert packet["candidate"] == "a" * 40 == gen["candidate"] and gen["tree"] == "tree-aaaaaaaa"
    assert packet["product_digest"] == scope["digest"] == gen["basis"] == gen["product_digest"]
    assert packet["suite_digest"] == mt.store_of(mt.p.prj).suite_digest() == packet["product"]["protected_suite"]
    assert packet["product"]["system_verification"] == rec["id"] == gen["system_verification"]
    # both tasks' obligations, each with its own current evidence and its protected test
    obs = {o["id"]: o for o in packet["product"]["obligations"]}
    assert sorted(obs) == list(OBLIGATIONS)
    by_handle = {t["handle"]: t for t in packet["tests"]}
    assert set(by_handle) == set(mt.handles.values())
    for ob, h in mt.handles.items():
        assert obs[ob]["evidence_ids"] == scope["evidence"][ob] and len(scope["evidence"][ob]) == 1
        assert h in obs[ob]["tests"] and by_handle[h]["obligation_id"] == ob
        assert by_handle[h]["evidence_ids"] == scope["evidence"][ob]              # its obligation's evidence only
        assert mt.store_of(mt.p.prj).qualification_evidence(h) == scope["evidence"][ob]
        assert by_handle[h]["vacuity"]["status"] == "OK"
    assert not set(scope["evidence"]["TO-ADD"]) & set(scope["evidence"]["TO-LIST"])
    # the gate: no human review yet
    probs = mt.port.problems(mt.p.prj)
    assert len(probs) == 2 and all("no qualifying human TEST_REVIEW" in x for x in probs)
    # the signed decision binds the product digest; once applied the gate opens
    mt.decide(cred, packet, gen)
    assert len(mt.approvals("GRANTED")) == 2 and mt.port.problems(mt.p.prj) == []
    assert mt.port.decided and set(mt.port.decided[-1]["applied"]) == set(mt.handles.values())


@needs_grader
def test_a_later_repair_needs_a_new_generation_and_earlier_grants_stop_qualifying(mt, owner):
    cred, trust = owner
    gen1, packet1 = _qualified(mt, cred)
    granted1 = {a.entity_id for a in mt.approvals("GRANTED")}
    # a repair task is merged: a new product candidate, not yet system-verified -> not qualifying, no packet
    mt.merge("c" * 40)
    probs = mt.port.problems(mt.p.prj)
    assert probs and any("no system verification of the product candidate" in x for x in probs), probs
    assert mt.port.step(mt.p.prj) == [] and mt.port.generation(mt.p.prj)["generation"] == 1
    assert "not qualifying" in mt.port.packet_refusals[mt.p.prj]
    # a decision signed now for the earlier packet is refused as stale (moved aside, nothing granted)
    d1 = mt.port._gen_dir(mt.p.prj, gen1)
    body = decision_body(packet1, {t["handle"]: "APPROVE" for t in packet1["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id)
    (d1 / DECISION_FILE).write_text(json.dumps(sign_decision(body, cred, lambda s: confirmation_phrase(body))))
    a0 = mt.approvals("GRANTED")[0]
    mt.port.decide(dict(a0.data, id=a0.entity_id))
    assert "stale" in mt.port.refused[-1]["reason"] and not (d1 / DECISION_FILE).exists()
    # the repair is system-verified: the product qualifies again with a new digest and new evidence
    assert mt.system()["outcome"] == "PASS"
    scope = mt.scope()
    assert scope["qualifying"] and scope["candidate"] == "c" * 40 and scope["digest"] != gen1["basis"]
    probs = mt.port.problems(mt.p.prj)                   # no review generation for this product yet
    assert probs and "no qualification review generation for the current product" in probs[0]
    # a new process composes the port: generation 2 re-asks both tests with the repair's evidence
    mt.port = mt.review(trust)
    assert len(mt.port.step(mt.p.prj)) == 2
    gen2, packet2 = mt.packet()
    assert gen2["generation"] == 2 and packet2["candidate"] == "c" * 40 and packet2["product_digest"] == scope["digest"]
    for t in packet2["tests"]:
        assert t["evidence_ids"] == scope["evidence"][t["obligation_id"]]
        assert not set(t["evidence_ids"]) & set(gen1["evidence"][t["obligation_id"]])
    # the earlier grants were bound to the earlier evidence: recording the repair's evidence for their tests marked them
    # STALE in the same transaction (checkpoint 24 round 3, AT-FR-GT-05), so none of them qualifies
    assert mt.approvals("GRANTED") == [] and {a.entity_id for a in mt.approvals("STALE")} >= granted1
    probs = mt.port.problems(mt.p.prj)
    assert len(probs) == 2 and all("no qualifying human TEST_REVIEW" in x for x in probs), probs
    mt.decide(cred, packet2, gen2)
    assert mt.port.problems(mt.p.prj) == [] and len(mt.approvals("GRANTED")) == 2


@needs_grader
def test_changed_merge_tree_evidence_makes_a_new_generation_and_earlier_grants_stop_qualifying(mt, owner):
    cred, trust = owner
    gen1, packet1 = _qualified(mt, cred)
    old = dict(gen1["evidence"])
    # (1) a revoked merge-tree evidence record: D's product stops qualifying, the gate names it, no packet
    (bad,) = old["TO-LIST"]
    mt.evidence.store(mt.p.prj).append_revocation(mt.evidence.producer.revoke(bad, "VERIFIER_DEFECT",
                                                                               dict(IF.VERIFIER)))
    probs = mt.port.problems(mt.p.prj)
    assert any(f"evidence {bad} is REVOKED" in x for x in probs), probs
    assert any("TO-LIST: no current authenticated PASS evidence" in x for x in probs)
    assert mt.port.step(mt.p.prj) == [] and mt.port.generation(mt.p.prj)["generation"] == 1
    # (2) the same merge tree is system-verified again: new evidence for both obligations, a new product digest
    assert mt.system()["outcome"] == "PASS"
    scope = mt.scope()
    assert scope["qualifying"] and scope["candidate"] == "a" * 40 and scope["digest"] != gen1["basis"]
    # the earlier verification's evidence is still signed, unrevoked (TO-ADD) and of this candidate, but it is not the
    # product's current evidence: recording it with a test is refused
    check = product_evidence_check(mt.evidence.store(mt.p.prj), mt.scope, "TO-ADD")
    assert any("not current evidence of obligation TO-ADD" in x for x in check(old["TO-ADD"], "a" * 40))
    assert check(scope["evidence"]["TO-ADD"], "a" * 40) == []
    assert any("another obligation" in x for x in check(scope["evidence"]["TO-LIST"], "a" * 40))
    assert any("the product candidate is" in x for x in check(scope["evidence"]["TO-ADD"], "b" * 40))
    assert len(mt.port.step(mt.p.prj)) == 2
    gen2, packet2 = mt.packet()
    assert gen2["generation"] == 2 and gen2["basis"] == scope["digest"] and gen2["candidate"] == gen1["candidate"]
    assert mt.approvals("GRANTED") == []          # AT-FR-GT-05: STALE with the new evidence, in its transaction
    probs = mt.port.problems(mt.p.prj)
    assert len(probs) == 2 and all("no qualifying human TEST_REVIEW" in x for x in probs), probs
    mt.decide(cred, packet2, gen2)
    assert mt.port.problems(mt.p.prj) == []


@needs_grader
def test_a_product_that_does_not_qualify_gets_no_packet_and_the_gate_names_ds_problems(mt, owner):
    cred, trust = owner
    # no baseline: nothing merged
    probs = mt.port.problems(mt.p.prj)
    assert probs and probs[0].startswith("product: no verified baseline"), probs
    assert mt.port.step(mt.p.prj) == [] and mt.port.generation(mt.p.prj) is None
    # merged, but the product was never system-verified
    mt.merge("a" * 40)
    probs = mt.port.problems(mt.p.prj)
    assert any("no system verification of the product candidate " + "a" * 40 in x for x in probs), probs
    assert mt.port.step(mt.p.prj) == [] and mt.port.generation(mt.p.prj) is None and not mt.approvals()
    assert "no system verification of the product candidate" in mt.port.packet_refusals[mt.p.prj]
    # system-verified with one obligation failing: still no packet, the failure is named
    rec = mt.system({("TO-ADD", mt.crit): "PASS", ("TO-LIST", mt.crit): "FAIL"})
    assert rec["outcome"] == "FAIL"
    probs = mt.port.problems(mt.p.prj)
    assert any("is FAIL" in x for x in probs) and any("TO-LIST" in x for x in probs), probs
    assert mt.port.step(mt.p.prj) == [] and mt.port.generation(mt.p.prj) is None and not mt.approvals()
    # no product reader composed: fail closed (no packet, the gate refuses)
    bare = mt.review(trust, product=False)
    assert bare.step(mt.p.prj) == [] and bare.problems(mt.p.prj) == ["no product qualification composed (fail closed)"]
    assert not Path(mt.tmp / "reviews" / mt.p.prj).exists()
