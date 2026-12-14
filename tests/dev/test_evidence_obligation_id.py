"""CP17-02 (with A's EXIT resolver): each signed verification evidence record names the obligation it verified in the K5
field ``obligation_id``, inside the signed body, so an attempt's evidence ids tie to obligations from the evidence itself
(not from the caller's id map). Real B components (SigningService, EvidenceProducer, EvidenceStore; synthetic keys)."""
from __future__ import annotations

from asmh.schemas import k5
from asmh.verify.service import CheckResult
from tests.dev.test_signed_evidence import SUITE, pub, signing, synthetic_run  # noqa: F401 (fixtures)

REQ = "req_01J00000000000000000000001"
C1, C2 = f"{REQ}.AC1", f"{REQ}.AC2"


def run():
    return synthetic_run([CheckResult(2, "h1", "PASS", None, "ok", "TO-ADD", C1, "candidate_blackbox"),
                          CheckResult(2, "h2", "FAIL", "TEST_FAILED", "no", "TO-MUL", C2, "candidate_in_process")])


def test_every_record_carries_its_obligation_id_and_validates(pub):  # noqa: F811
    recs = pub.records(run(), requirement_versions={REQ: 1}, suite=SUITE)
    assert {r["obligation_id"]: r["subject"]["requirement"]["criterion_id"] for r in recs} == {"TO-ADD": C1, "TO-MUL": C2}
    for r in recs:
        k5().validate("entities/verification-evidence.schema.json", r)


def test_the_obligation_id_is_signed_and_matches_the_returned_map(pub):  # noqa: F811
    ids = pub.publish(run(), requirement_versions={REQ: 1}, suite=SUITE)
    assert set(ids) == {"TO-ADD", "TO-MUL"}
    for ob, evd in ids.items():
        rec = pub.store.get(evd)          # re-verified from the signed envelope by B's store
        assert rec["obligation_id"] == ob and rec["id"] == evd
