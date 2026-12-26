"""Real-model run 32 (actions run 49748005936): the first increment merged, then the project stalled at P10 because the
capability register and B's trace maintainer read evidence PER CRITERION (a signed CRITERION record naming it), and
EvidencePublisher wrote one record per obligation, under the one criterion its protected test is filed under. The
obligation's other criteria (TO-HEALTH: health and port) never got evidence.

Now the verification job passes ``obligation_criteria`` (every criterion each expected obligation covers in the approved
design, except CLI-only ones (CR-0018: only the product-validation journey verifies those) and those of requirements with
no APPROVED version). Run 32 signed the result of the obligation's one test for each of them; since E2E-04 (review
2026-07) every one of them has a protected test of its own and the publisher signs one CRITERION record per criterion a
test exercised, with that criterion's own result. The criterion of the worst result (equal: the first) keeps the
obligation's derived id; each other record is keyed "<obligation>#<criterion>" in the attempt, and
evidence_attempt_problems accepts exactly those keys."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.core.interfaces.errors import Unavailable
from asmh.thread.api import evidence_status
from asmh.verify.attempts import attempts_of, evidence_attempt_problems, evidence_id_for
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run31_requirement_versions import admit_under, other_requirement
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_cli_only_criteria import itf


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def records_for(b, crit):
    rid = crit.rsplit(".", 1)[0]
    version = int(b.p.proj("requirement", rid).data.get("version", 1))
    return b.evidence.store(b.p.prj).by_subject({"scope": "CRITERION", "subject": {
        "requirement": {"id": rid, "version": version, "criterion_id": crit}}})


@needs_grader
def test_every_criterion_of_a_verified_obligation_gets_its_own_signed_record(b):
    rid2 = other_requirement(b, approve=True)
    other = f"{rid2}.AC1"
    b.design([("TO-HEALTH", 2, [b.crit, other])])
    admit_under(b, other, "TO-HEALTH", [b.crit, other], requirement={"id": rid2, "version": 1})
    with pytest.raises(Unavailable, match="protected tests not ready"):     # E2E-04: no test exercises b.crit yet
        b.jobs()(b.vc.pending(b.p.prj)[0])
    admit_under(b, b.crit, "TO-HEALTH", [b.crit, other], requirement={"id": b.rid, "version": 1})
    b.result = {"commit": b.sha, "claims": []}
    (req,) = b.vc.pending(b.p.prj)
    assert b.jobs()(req)["obligation_criteria"] == {"TO-HEALTH": [b.crit, other]}
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    d = thaw(b.p.proj("task", b.task).data)
    cur = b.versions(b.p.prj, d)
    store = b.evidence.store(b.p.prj)
    (att,) = [a for a in attempts_of(b.p.eng, b.p.prj) if a["data"].get("status") == "EXECUTED"]
    aid = att["id"]
    for crit in (b.crit, other):
        (rec,) = [r for r in records_for(b, crit) if r["obligation_id"] == "TO-HEALTH"]
        assert rec["obligation_id"] == "TO-HEALTH" and rec["result"]["outcome"] == "PASS"
        assert rec["observation"]["channel"] == "CONTROLLER_OBSERVED"
        assert evidence_status(rec, cur, store.revoked_ids()) == "CURRENT"
        assert rec["subject"]["source_commit"] == b.sha
        assert evidence_attempt_problems(rec, att) == []
    first, second = sorted((b.crit, other))                  # equal outcomes: the first criterion has the obligation's own id
    assert [r["id"] for r in records_for(b, first) if r["obligation_id"] == "TO-HEALTH"] == [evidence_id_for(aid, "TO-HEALTH")]
    assert [r["id"] for r in records_for(b, second) if r["obligation_id"] == "TO-HEALTH"] == [
        evidence_id_for(aid, f"TO-HEALTH#{second}")]
    assert {"TO-HEALTH", f"TO-HEALTH#{second}"} <= set(att["data"]["evidence_ids"])
    assert att["problems"] == []
    obs = d["obligation_set"]["observed"]
    assert sorted(o["obligation_id"] for o in obs) == sorted(set(o["obligation_id"] for o in obs))  # one per obligation


def test_a_record_cannot_be_moved_to_another_criterion_key(b):
    """A signed record under one key is not accepted as the attempt's record of another criterion."""
    aid = "art_01J00000000000000000000001"
    att = {"id": aid, "problems": [], "data": {"candidate": "a" * 40, "environment_digest": "sha256:" + "0" * 64,
                                                 "evidence_ids": {"TO-X": evidence_id_for(aid, "TO-X"),
                                                                  "TO-X#c2": evidence_id_for(aid, "TO-X#c2")}}}
    rec = {"id": evidence_id_for(aid, "TO-X#c2"), "obligation_id": "TO-X", "environment_digest": "sha256:" + "0" * 64,
           "subject": {"source_commit": "a" * 40, "requirement": {"criterion_id": "c3"}}}
    assert evidence_attempt_problems(rec, att)                            # names c3, carries c2's id
    rec["subject"]["requirement"]["criterion_id"] = "c2"
    assert evidence_attempt_problems(rec, att) == []


def test_cli_only_criteria_get_no_record_from_a_protected_test(b):
    pkg = f"{b.rid}.AC9"
    b.design([("TO-ADD", 2, [b.crit, pkg])])
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verify_test_jobs import compilation
    c = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit, pkg])])
    c["interfaces"] = [itf("submit", "API_OPERATION", [b.crit], {"method": "POST", "path": "/e"}),
                       itf("install", "CLI_COMMAND", [pkg])]
    # CP23 (CP22-05) setup: the obligation names an interface of this design (the template's was left dangling) and
    # the design pins the approved requirement version
    c["test_obligations"][0].update(interfaces=["IF-SUBMIT"])
    c["test_obligations"][0]["contract"]["trigger"] = {"kind": "CALL", "ref": "POST /e"}
    c["requirement_versions"] = [{"id": b.rid, "version": 1}]
    from asmh.core.api import new_id
    rec = b.p.eng.put_record("design_compilation", new_id("art"), {"project_id": b.p.prj, "content": c},
                             project_id=b.p.prj, actor=IF.DESIGNER, idempotency_key=new_id("evt"), expected_version=0)
    assert rec
    (req,) = b.vc.pending(b.p.prj)
    assert b.jobs()(req)["obligation_criteria"] == {"TO-ADD": [b.crit]}
