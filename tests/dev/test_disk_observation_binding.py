"""CR-0022 (B part): evidence currency includes the controller's disk check. A black-box test may declare a
structured `disk` expectation; the controller diffs the candidate's fresh working directory and records the diff as a
CONTROLLER_OBSERVED `disk_observation`. The observation and the signed CRITERION record bind
`disk_expectation_digest` and `disk_observation_digest`; an obligation that declares side effects is never current
(T12 guard, trace maintainer, gate) without such a record whose observation recomputes to the signed digest.

The producer and the store's re-read validate the record with the overlay (frozen K5 schema plus the optional digest
fields), so the signed path is exercised with the real producer and store."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError, record_digest
from asmh.thread.api import (DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD, EvidenceStore, disk_coverage_problem,
                             disk_observation_digest, evidence_current_signed, gate_use_problems,
                             obligation_disk_problem, side_effect_obligation)
from tests.dev.test_evidence import ART, COMMIT, CURRENT, PRJ, producer, record, signer, verifier  # noqa: F401
from tests.dev.test_launch_configuration_binding import Records, task

E1, E2 = "evd_01J00000000000000000000001", "evd_01J00000000000000000000002"
DISK = {"scope": "working_directory", "start": "empty", "created": ["out/*.json"], "changed": [], "removed": [],
        "allow_other": False}
EXP = record_digest(DISK)
DIFF = {"created": [{"path": "out/a.json", "type": "file", "size": 12, "sha256": "ab" * 32}], "changed": [],
        "removed": []}
GOT = disk_observation_digest(DIFF)
SIDE = {"id": "TO-WRITE", "kind": "CRITERION", "side_effects": ["writes out/a.json"]}
DESIGN_SIDE = {"id": "TO-WRITE", "contract": {"expected": {"side_effects": ["writes out/a.json"]}}}
PLAIN = {"id": "TO-WRITE", "kind": "CRITERION"}


def rec(eid=E1, exp=None, got=None):
    r = record(id=eid)
    if exp is not None:
        r[DISK_EXPECTATION_FIELD] = exp
    if got is not None:
        r[DISK_OBSERVATION_FIELD] = got
    return r


def obs(eid=E1, exp=None, got=None, diff=None):
    o = {"obligation_id": "TO-WRITE", "evidence_id": eid, "outcome": "PASS", "current": True,
         "channel": "CONTROLLER_OBSERVED", "candidate": COMMIT}
    if exp is not None:
        o[DISK_EXPECTATION_FIELD] = exp
    if got is not None:
        o[DISK_OBSERVATION_FIELD] = got
        o["disk_observation"] = DIFF if diff is None else diff
    return o


def test_the_digest_is_the_record_digest_of_the_observation_and_is_checked():
    assert GOT == record_digest(DIFF)
    for bad in (None, [], {"created": []}, {"created": [], "changed": [], "removed": "x"}):
        with pytest.raises(ValidationError):
            disk_observation_digest(bad)


def test_side_effect_obligations_from_the_design_contract_or_the_expected_entry():
    assert side_effect_obligation(SIDE) and side_effect_obligation(DESIGN_SIDE)
    assert not side_effect_obligation(PLAIN) and not side_effect_obligation(None)
    assert not side_effect_obligation({"contract": {"expected": {"side_effects": []}}})
    assert side_effect_obligation({"side_effects": "writes a file"})              # malformed: the stricter rule


def test_record_and_observation_must_agree_on_the_disk_check():
    assert obligation_disk_problem(rec(), obs()) is None                                    # no disk check
    assert obligation_disk_problem(rec(exp=EXP, got=GOT), obs(exp=EXP, got=GOT)) is None
    assert "observation names none" in obligation_disk_problem(rec(exp=EXP, got=GOT), obs())
    assert "observation names none" in obligation_disk_problem(rec(exp=EXP, got=GOT), None)
    assert "binds no" in obligation_disk_problem(rec(), obs(exp=EXP, got=GOT))
    other = disk_observation_digest({"created": [], "changed": [], "removed": []})
    assert "observation says" in obligation_disk_problem(rec(exp=EXP, got=other), obs(exp=EXP, got=GOT))
    assert "observation says" in obligation_disk_problem(rec(exp=record_digest({}), got=GOT), obs(exp=EXP, got=GOT))
    # an expectation without an observation (or the reverse) is never a disk check
    assert "without a disk observation" in obligation_disk_problem(rec(exp=EXP), obs(exp=EXP))
    assert "without a disk observation" in obligation_disk_problem(rec(got=GOT), obs(got=GOT))
    # the observation's diff must recompute to the digest both bind
    tampered = {**DIFF, "removed": [{"path": "secret", "type": "file", "size": 1, "sha256": "cd" * 32}]}
    assert "does not recompute" in obligation_disk_problem(rec(exp=EXP, got=GOT), obs(exp=EXP, got=GOT, diff=tampered))
    o = obs(exp=EXP, got=GOT)
    del o["disk_observation"]
    assert "unreadable" in obligation_disk_problem(rec(exp=EXP, got=GOT), o)


def test_a_side_effect_obligation_is_never_current_without_a_disk_record():
    plain_only = Records(rec(eid=E2))
    ok, why = evidence_current_signed(task([obs(eid=E2)], [SIDE]), plain_only, CURRENT)
    assert not ok and "declares side effects" in why
    assert evidence_current_signed(task([obs(exp=EXP, got=GOT)], [SIDE]), Records(rec(exp=EXP, got=GOT)), CURRENT)[0]
    # beside a disk record, records of other tests of the obligation count as additional evidence
    both = Records(rec(exp=EXP, got=GOT), rec(eid=E2))
    assert evidence_current_signed(task([obs(exp=EXP, got=GOT), obs(eid=E2)], [SIDE]), both, CURRENT)[0]
    # mismatches are refused per record
    ok, why = evidence_current_signed(task([obs(exp=EXP, got=GOT)], [SIDE]), Records(rec()), CURRENT)
    assert not ok and "binds no" in why
    ok, why = evidence_current_signed(task([obs()], [SIDE]), Records(rec(exp=EXP, got=GOT)), CURRENT)
    assert not ok and "observation names none" in why
    tampered = {"created": [], "changed": [], "removed": []}
    ok, why = evidence_current_signed(task([obs(exp=EXP, got=GOT, diff=tampered)], [SIDE]),
                                      Records(rec(exp=EXP, got=GOT)), CURRENT)
    assert not ok and "does not recompute" in why and "declares side effects" in why
    # an obligation without side effects is unaffected, and still refuses a mismatched record
    assert evidence_current_signed(task([obs(eid=E2)], [PLAIN]), plain_only, CURRENT)[0]
    assert evidence_current_signed(task([obs(exp=EXP, got=GOT)], [PLAIN]), Records(rec(exp=EXP, got=GOT)), CURRENT)[0]
    ok, why = evidence_current_signed(task([obs()], [PLAIN]), Records(rec(exp=EXP, got=GOT)), CURRENT)
    assert not ok and "observation names none" in why


def test_coverage_reads_the_design_contract_too():
    assert "declares side effects" in disk_coverage_problem(DESIGN_SIDE, [(rec(), obs())])
    assert disk_coverage_problem(DESIGN_SIDE, [(rec(exp=EXP, got=GOT), obs(exp=EXP, got=GOT))]) is None
    assert disk_coverage_problem(PLAIN, []) is None


def test_a_gate_that_names_a_disk_expectation_needs_it_and_an_observation():
    kw = {"project_id": PRJ, "required_artifacts": ART}
    assert gate_use_problems(rec(), CURRENT, (), **kw) == []
    assert gate_use_problems(rec(exp=EXP, got=GOT), CURRENT, (), disk_expectation=EXP, **kw) == []
    assert any("the gate names" in p for p in gate_use_problems(rec(), CURRENT, (), disk_expectation=EXP, **kw))
    assert any("no disk observation" in p for p in gate_use_problems(rec(exp=EXP), CURRENT, (), disk_expectation=EXP,
                                                                     **kw))


def test_signed_records_carry_the_digests_and_the_guard_reads_them_from_the_store(tmp_path, producer, verifier):  # noqa: F811
    store = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=PRJ)
    store.append_evidence(producer.produce(rec(exp=EXP, got=GOT)))
    store.append_evidence(producer.produce(rec(eid=E2)))
    got = store.get(E1)
    assert got[DISK_EXPECTATION_FIELD] == EXP and got[DISK_OBSERVATION_FIELD] == GOT
    assert evidence_current_signed(task([obs(exp=EXP, got=GOT)], [SIDE]), store, CURRENT)[0]
    ok, why = evidence_current_signed(task([obs(eid=E2)], [SIDE]), store, CURRENT)
    assert not ok and "declares side effects" in why
    store.close()


@pytest.mark.parametrize("field", [DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD])
@pytest.mark.parametrize("bad", ["sha256:XYZ", 7, None, "sha256:" + "a" * 63])
def test_a_malformed_digest_is_refused_at_signing(producer, field, bad):  # noqa: F811
    r = rec()
    r[field] = bad
    with pytest.raises(ValidationError):
        producer.produce(r)
    with pytest.raises(ValidationError):                    # the diff itself is not part of the signed record
        producer.produce({**rec(exp=EXP, got=GOT), "disk_observation": DIFF})
