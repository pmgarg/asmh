"""Checkpoint 20 review CP20-04: exact positive replay authority (asmh.evals.run_archive).

A replay case is a positive (evidence_authority PASS, the only kind that can be a blocking REGRESSION) only when the
signed evidence record, re-verified by B's evidence store at archive time, binds exactly the archived test body (its
protected-suite digest composes from the archived (handle, body digest) pairs and contains this test), the test's
obligation, criterion and APPROVED requirement version, the verified candidate and the build task's attempt
(evidence_id_for / evidence_attempt_problems), and names the handle as a PASS check. Revoked or invalidated evidence is
EXCLUDED; missing authority (no signed record, an id the store did not hold, revocations not archived) is UNCONFIRMED;
an archive that misses a declared item is ARCHIVE_INCOMPLETE and blocks. Synthetic archives only, signed with B's
synthetic-key fixtures; the protected body never leaves protected-tests.json."""
from __future__ import annotations

import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

import asmh.verify.api as VAPI
from asmh.core.api import NotFound, bytes_digest, record_digest
from asmh.evals.run_archive import (INVALIDATIONS_FORMAT, archive_problems, load, public_summary, replay,
                                    replay_archive, write_archive)
from asmh.thread.api import EvidenceRejected, EvidenceStore, sign_revocation
from asmh.verify.api import CONTROLLER, evidence_id_for
from tests.dev.test_evidence import ENV, PRJ, REQ, producer, record, signer, verifier  # noqa: F401 (B's fixtures)

COMMIT = "c" * 40
OB = "OB-1"
CRIT = REQ + ".AC1"
AID = "art_01MA24Y0JE64BT6GRDCXQ2Y8N5"
EID = evidence_id_for(AID, OB)
H, H2 = "t_aaaaaaaaaaaa", "t_bbbbbbbbbbbb"
MARK = "PROTECTED-BODY-MARKER-q7"
BODY = f"def test_one():\n    assert '{MARK}'\n".encode()
BODY2 = b"def test_two():\n    assert 2\n"
VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}


# ------------------------------------------------------------------ synthetic run: engine store and protected store
class _Engine:
    def __init__(self, rows):
        self.rows = [SimpleNamespace(**r) for r in rows]

    @contextmanager
    def read(self):
        yield SimpleNamespace(projections=SimpleNamespace(list=lambda: list(self.rows)))


class _Protected:
    def __init__(self, tests):
        self.tests = tests                                   # handle -> (record, body)

    def inventory(self, principal, *, purpose):
        return [{"handle": h, "obligation_id": r["obligation_id"], "file_digest": bytes_digest(b)}
                for h, (r, b) in sorted(self.tests.items())]

    def review_facts(self, principal, handle, *, purpose):
        r, b = self.tests[handle]
        return {"handle": handle, "body_digest": bytes_digest(b),
                "analysis": {"ok": True, "checks": {"operation": {"ok": True, "detail": ""}}}}

    def record_of(self, principal, handle, *, purpose):
        return dict(self.tests[handle][0])

    def read_body(self, principal, handle, *, purpose):
        return self.tests[handle][1]


def _test_record(ob=OB, created="2026-12-12T00:00:00.000Z"):
    return {"obligation_id": ob, "criterion": CRIT, "requirement": {"id": REQ, "version": 2}, "created_at": created}


def _rows(*, observed=((OB, EID),), attempt_ids=None):
    att = attempt_ids if attempt_ids is not None else {ob: e for ob, e in observed}
    return [
        {"entity_type": "requirement", "entity_id": REQ, "state": "APPROVED", "version": 3, "last_seq": 1,
         "data": {"project_id": PRJ, "version": 2, "acceptance_criteria": [
             {"id": CRIT, "given": "a stored item", "when": "the client reads it", "then": "it is returned"}]}},
        {"entity_type": "record:design_compilation", "entity_id": "rec_design", "state": "RECORDED", "version": 1,
         "last_seq": 2, "data": {"project_id": PRJ, "content": {"test_obligations": [{"id": OB}, {"id": "OB-2"}]}}},
        {"entity_type": "record:verification_attempt", "entity_id": AID, "state": "RECORDED", "version": 2,
         "last_seq": 3, "data": {"project_id": PRJ, "status": "EXECUTED", "candidate": COMMIT,
                                 "environment_digest": ENV, "evidence_ids": dict(att)}},
        {"entity_type": "task", "entity_id": "tsk_build", "state": "SUCCEEDED", "version": 5, "last_seq": 4,
         "data": {"project_id": PRJ, "kind": "IMPLEMENTATION", "obligation_set": {
             "candidate": COMMIT, "attempt_id": AID, "expected": [{"id": ob} for ob, _ in observed],
             "observed": [{"obligation_id": ob, "evidence_id": e, "outcome": "PASS", "candidate": COMMIT}
                          for ob, e in observed]}}},
    ]


def _suite(*pairs):
    return record_digest(sorted([h, bytes_digest(b)] for h, b in pairs))


def _evidence(producer, *, eid=EID, ob=OB, suite=None, details=f"{H}: PASS  ok", outcome="PASS"):  # noqa: F811
    rec = record(id=eid, level=2, obligation_id=ob,
                 subject={"requirement": {"id": REQ, "version": 2, "criterion_id": CRIT}, "source_commit": COMMIT,
                          "artifact_digests": ["sha256:" + "1" * 64]},
                 test_suite={"tier": 2, "suite_id": "protected", "digest": suite or _suite((H, BODY))},
                 result={"outcome": outcome, "details": details, "logs_digest": "sha256:" + "6" * 64, "gaps": []})
    return producer.produce(rec)


@pytest.fixture
def run(tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    """A synthetic run: one protected test of OB, one signed PASS record of it published by the build attempt, a
    current analysis that now refuses it with a check that passed then (the REGRESSION shape)."""
    monkeypatch.setattr(VAPI, "validate_design_compilation", lambda content: [])
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": False, "detail": "now refused"}}})
    ns = SimpleNamespace(ev=EvidenceStore(tmp_path / "evidence.sqlite", verifier, project_id=PRJ), producer=producer,
                         tmp=tmp_path)
    yield ns
    ns.ev.close()


def _archive(run, name, *, rows=None, tests=None, evidence_store="store"):
    store = run.ev if evidence_store == "store" else evidence_store
    return write_archive(run.tmp / "archive", name, _Engine(rows or _rows()), PRJ,
                         _Protected(tests or {H: (_test_record(), BODY)}), CONTROLLER, evidence_store=store)


def _case(d, inv=()):
    r = replay_archive(load(d), inv)
    return next(t for t in r["tests"] if t["handle"] == H)


def _not_body(*texts):
    assert not any(MARK in t for t in texts)


# --------------------------------------------------------------------------------------------------- positive case
def test_signed_evidence_of_the_exact_archived_test_is_a_bound_positive_and_its_refusal_a_regression(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "pos")
    assert archive_problems(d) == []
    c = _case(d)
    assert c["evidence_authority"] == "PASS" and c["bound_positive"] and c["unbound"] == []
    assert c["classification"] == "REGRESSION" and c["evidence_ids"] == [EID] and c["attempt"] == AID
    r = replay(run.tmp / "archive")
    assert not r["ok"] and [x["handle"] for x in r["false_refusals"]] == [H]
    # the protected body stays in protected-tests.json only: never in the evidence file, the index, a case or the
    # printable summary
    _not_body(*((d / f).read_text() for f in ("evidence.json", "archive.json", "projections.jsonl")),
              json.dumps(r["runs"]), json.dumps(public_summary(r)))
    assert MARK in (d / "protected-tests.json").read_text()


def test_strengthening_and_correct_rejection_stay_distinct_from_regression(run, monkeypatch):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "str")
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": True, "detail": ""}, "a_new_check": {"ok": False, "detail": "x"}}})
    c = _case(d)
    assert c["evidence_authority"] == "PASS" and c["classification"] == "STRENGTHENED"
    inv = [{"run": "str", "obligation": OB, "reason": "defective test", "ref": "RM-x", "defective_test": True}]
    c = _case(d, inv)
    assert c["classification"] == "CORRECT_REJECTION" and c["evidence_authority"] == "EXCLUDED"


# ------------------------------------------------------------------------------------------- negative: exact test
def test_evidence_that_ran_another_body_of_the_test_is_excluded_not_a_regression(run):
    run.ev.append_evidence(_evidence(run.producer, suite=_suite((H, BODY + b"# another body\n"))))
    d = _archive(run, "dig")
    c = _case(d)
    assert c["evidence_authority"] == "EXCLUDED" and not c["bound_positive"]
    assert c["classification"] == "UNCONFIRMED" and "do not compose" in " ".join(c["unbound"])
    assert replay(run.tmp / "archive")["ok"]


def test_evidence_whose_suite_lacks_the_test_or_does_not_name_it_is_not_a_positive(run):
    tests = {H: (_test_record(), BODY), H2: (_test_record("OB-2", "2026-12-12T00:00:01.000Z"), BODY2)}
    run.ev.append_evidence(_evidence(run.producer, suite=_suite((H2, BODY2))))      # ran a suite of the OTHER test
    c = _case(_archive(run, "lack", tests=tests))
    assert c["evidence_authority"] == "EXCLUDED" and "without this archived test body" in " ".join(c["unbound"])
    # a record over the right suite whose signed details do not name this test as a PASS check: unconfirmed
    first = run.ev
    first.close()
    run.ev = EvidenceStore(run.tmp / "evidence2.sqlite", first.verifier, project_id=PRJ)
    run.ev.append_evidence(_evidence(run.producer, suite=_suite((H, BODY), (H2, BODY2)), details=f"{H2}: PASS"))
    c = _case(_archive(run, "named", tests=tests))
    assert c["evidence_authority"] == "UNCONFIRMED" and "does not name test" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"


def test_evidence_not_derived_from_the_build_attempt_is_excluded(run):
    other = evidence_id_for("art_01MA24Z87N2PJHJ00VM0V1Z5VY", OB)                   # another attempt's id
    run.ev.append_evidence(_evidence(run.producer, eid=other))
    c = _case(_archive(run, "att", rows=_rows(observed=((OB, other),))))
    assert c["evidence_authority"] == "EXCLUDED" and "is not attempt" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"


# ------------------------------------------------------------------------------------ negative: revoked / invalid
def test_revoked_evidence_is_excluded(run):
    run.ev.append_evidence(_evidence(run.producer))
    run.ev.append_revocation(sign_revocation(run.producer.signer, VERIFIER["id"], EID, "SUITE_DEFECT", dict(VERIFIER)))
    d = _archive(run, "rev")
    assert load(d)["revoked_evidence"] == [EID]
    c = _case(d)
    assert c["evidence_authority"] == "EXCLUDED" and "revoked" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED" and replay(run.tmp / "archive")["ok"]


def test_invalidated_evidence_is_excluded(run, tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "inv")
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [
        {"run": "inv", "evidence_ids": [EID], "reason": "vacuous", "ref": "RM-43"}]}))
    r = replay(run.tmp / "archive", invalidations=f)
    c = r["runs"][0]["tests"][0]
    assert c["evidence_authority"] == "EXCLUDED" and c["classification"] == "UNCONFIRMED" and r["ok"]


# --------------------------------------------------------------------------------- negative: missing authority
def test_an_archive_without_its_revocation_list_is_unconfirmed_never_an_empty_revocation_set(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "norev")
    meta = json.loads((d / "archive.json").read_text())
    del meta["revoked_evidence"]                                       # the revocation list is not in the archive
    (d / "archive.json").write_text(json.dumps(meta))
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and not c["bound_positive"]
    assert "revocations were not archived" in " ".join(c["unbound"]) and c["classification"] == "UNCONFIRMED"

    class Unreadable:                                                  # revocations unreadable at archive time
        def revoked_ids(self):
            raise OSError("revocation table unreadable")

        def get(self, eid):
            return run.ev.get(eid)
    d = _archive(run, "unread", evidence_store=Unreadable())
    assert load(d)["revoked_evidence"] is None
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and c["classification"] == "UNCONFIRMED"
    assert replay(run.tmp / "archive")["ok"]                           # listed, not a regression


def test_an_evidence_id_the_store_does_not_hold_is_unconfirmed(run):
    d = _archive(run, "absent")                                        # EID observed, never appended to the store
    ev = load(d)["evidence"]
    assert ev["not_in_store"] == [EID] and ev["records"] == {} and archive_problems(d) == []
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "not in the run's evidence store" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"


def test_no_evidence_store_a_rejected_signature_or_a_format_1_archive_is_unconfirmed(run):
    run.ev.append_evidence(_evidence(run.producer))
    c = _case(_archive(run, "nostore", evidence_store=None))
    assert c["evidence_authority"] == "UNCONFIRMED" and "no evidence authority" in " ".join(c["unbound"])

    class Rejecting:
        def revoked_ids(self):
            return set()

        def get(self, eid):
            raise EvidenceRejected("signature: no valid signature")
    d = _archive(run, "rej", evidence_store=Rejecting())
    assert load(d)["evidence"]["rejected"] == {EID: "EvidenceRejected"}
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "failed re-verification" in " ".join(c["unbound"])

    d = _archive(run, "legacy")                                        # an archive written before CP20-04
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({k: v for k, v in meta.items() if k != "expected"}
                                               | {"format": "asmh-run-archive/1"}))
    (d / "evidence.json").unlink()
    assert archive_problems(d) == []
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and c["classification"] == "UNCONFIRMED"
    with pytest.raises(NotFound):
        run.ev.get(evidence_id_for(AID, "OB-unknown"))


# ---------------------------------------------------------------------------------- negative: archive completeness
def test_a_declared_item_missing_from_the_archive_is_archive_incomplete_and_blocks(run):
    tests = {H: (_test_record(), BODY), H2: (_test_record("OB-2", "2026-12-12T00:00:01.000Z"), BODY2)}
    run.ev.append_evidence(_evidence(run.producer, suite=_suite((H, BODY), (H2, BODY2))))
    root = run.tmp / "archive"

    d = _archive(run, "t-gone", tests=tests)                          # a declared protected test removed
    kept = [t for t in json.loads((d / "protected-tests.json").read_text()) if t["handle"] != H2]
    (d / "protected-tests.json").write_text(json.dumps(kept))
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({**meta, "protected_tests": 1}))   # even with the count made to agree
    assert archive_problems(d) == [f"declared protected test(s) missing: {H2}"]

    d = _archive(run, "e-gone", tests=tests)                          # a declared evidence record removed
    ev = json.loads((d / "evidence.json").read_text())
    (d / "evidence.json").write_text(json.dumps({**ev, "records": {}}))
    assert archive_problems(d) == [f"declared evidence missing: {EID}"]

    d = _archive(run, "undeclared", tests=tests)                      # a projection names evidence never declared
    rows = [json.loads(x) for x in (d / "projections.jsonl").read_text().splitlines()]
    task = next(r for r in rows if r["type"] == "task")
    task["data"]["obligation_set"]["observed"].append({"obligation_id": "OB-2", "evidence_id": "evd_undeclared",
                                                       "outcome": "PASS"})
    (d / "projections.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert archive_problems(d) == ["evidence named by archived projections but not declared: evd_undeclared"]

    d = _archive(run, "f-gone", tests=tests)                          # the evidence file itself
    (d / "evidence.json").unlink()
    assert archive_problems(d) == ["missing evidence.json"]

    r = replay(root)
    assert not r["ok"] and r["archives"] == 0
    assert {x["archive"] for x in r["incomplete"]} == {"run-t-gone", "run-e-gone", "run-undeclared", "run-f-gone"}
    assert {x["classification"] for x in r["incomplete"]} == {"ARCHIVE_INCOMPLETE"}
    _not_body(json.dumps(public_summary(r)))
