"""Checkpoint 20 review CP20-04: exact positive replay authority (asmh.evals.run_archive).

A replay case is a positive (evidence_authority PASS, the only kind that can be a blocking REGRESSION) only when the
signed evidence record, re-verified by B's evidence store at archive time, binds the test's obligation, criterion and
APPROVED requirement version, the verified candidate and the build task's attempt (evidence_id_for /
evidence_attempt_problems), and D's direct binding of that record (asmh.verify.api.evidence_tests over the event log,
archived per evidence id) reports no problem and lists this handle with the digest of the ARCHIVED body and outcome
PASS. A differing digest, revoked or invalidated evidence is EXCLUDED; missing authority (no signed record, an id the
store did not hold, revocations not archived, any problem D reports: no test for the obligation, an attempt recorded
before the per-test binding, no attempt listing the record; an archive written before the binding) is UNCONFIRMED; an
archive that misses a declared item is ARCHIVE_INCOMPLETE and blocks. Synthetic archives only, signed with B's
synthetic-key fixtures; the protected body never leaves protected-tests.json.

Checkpoint 21 cold review P2-5: archives are sealed with a runner key (here a per-test key file under tmp_path). The
tests below that edit an archive to reach one classification re-seal it with that key afterwards (as the runner could),
so they test the classification and not the seal; an archive of an earlier format has its seal removed (archives of
those formats were never sealed). The seal itself is tested in test_cp21_replay_seal.py.

Checkpoint 21 review CP21-03: the runner also commits every archive it writes to its authenticated archive inventory.
A re-sealed archive is committed again (as the runner could, :func:`recommit`); an archive turned into one of an
earlier format is modelled as never committed (:func:`forget`: an owner-style ``retire`` entry), since archives of
those formats predate the inventory. The inventory itself is tested in test_cp22_archive_inventory.py."""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

import asmh.verify.api as VAPI
from asmh.core.api import Event, NotFound, bytes_digest, freeze, record_digest
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import (INVALIDATIONS_FORMAT, archive_problems, load, public_summary, replay,
                                    replay_archive, write_archive)
from asmh.thread.api import EvidenceRejected, EvidenceStore, sign_revocation
from asmh.verify.api import CONTROLLER, evidence_id_for
from tests.dev.test_evidence import PRJ, REQ, producer, record, signer, verifier  # noqa: F401 (B's fixtures)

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
EXECUTOR = {"identity": "synthetic-executor", "isolation": "CONTAINER"}
XENV = record_digest(EXECUTOR)                                  # the attempt's environment digest (its executor's)
NOT_RAN = object()


def _ran(*entries, ob=OB):
    """The attempt's ``tests`` (D, finish_attempt): {obligation: [{handle, test_digest, outcome}]}."""
    return {ob: [{"handle": h, "test_digest": bytes_digest(b), "outcome": o} for h, b, o in entries]}


RAN = _ran((H, BODY, "PASS"))


@pytest.fixture(autouse=True)
def seal_key(tmp_path):
    """The runner's archive seal key for this test (never the real runner config directory)."""
    path = tmp_path / "runner-config" / "asmh" / "run-archive-seal.key"
    old = os.environ.get(RA.SEAL_KEY_ENV)
    os.environ[RA.SEAL_KEY_ENV] = str(path)
    yield path
    if old is None:
        os.environ.pop(RA.SEAL_KEY_ENV, None)
    else:
        os.environ[RA.SEAL_KEY_ENV] = old


def recommit(d, op="commit", **extra):
    """Append an inventory entry for archive ``d`` with this runner's key (as the runner could): ``commit`` its present
    digest, or ``retire`` it (CP21-03; the inventory lies before the classification under test)."""
    key, why = RA._seal_key(create=False)
    assert key is not None, why
    inv = RA._read_inventory(key)
    assert inv["status"] == "VALID", inv["problems"]
    inv = RA._append(key, inv, {"op": op, "root": RA._root_id(d.parent), "run": d.name[len("run-"):],
                                "digest": RA._content_digest(d), **extra})
    RA._write_head(d.parent, key, inv["head"])


def forget(d):
    """An archive of an earlier format was never committed in the runner's inventory (it predates it)."""
    recommit(d, "retire", reason="test model: an archive of an earlier format predates the inventory")


def reseal(d):
    """Seal an edited archive again with this runner's key (the classification under test lies past the seal), and
    commit it again in the runner's inventory (CP21-03), as the runner could."""
    key, why = RA._seal_key(create=False)
    assert key is not None, why
    (d / RA.SEAL).unlink()
    RA._seal(d, json.loads((d / "archive.json").read_text())["run"], key)
    recommit(d)


def unseal(d):
    """An archive of a format written before the seal has no seal."""
    (d / RA.SEAL).unlink()


def legacy(d):
    """Record an unsealed archive of an earlier format as a pre-seal archive, as the runner's one-time legacy manifest
    would (CP21 cold review 2 N2-07: once the runner holds a seal key, an unsealed archive the sealed manifest does not
    record is ARCHIVE_INCOMPLETE). The test's earlier archive created the key and an empty manifest; it is recorded
    again here (the classification under test lies past the manifest, tested in test_cp21_replay_seal.py)."""
    (d.parent / RA.LEGACY_MANIFEST).unlink(missing_ok=True)
    assert d.name in RA.record_legacy(d.parent, write=True)["archives"]
    forget(d)


# ------------------------------------------------------------------ synthetic run: engine store and protected store
class _Engine:
    """Projections and the controller-written event log of the verification attempts (what D's evidence_tests reads:
    version 1 STARTED, version 2 the terminal projection)."""

    def __init__(self, rows, logged=True):
        self.rows = [SimpleNamespace(**r) for r in rows]
        self.logged = logged                                 # False: the attempt's projection only, no event log

    @contextmanager
    def read(self):
        yield SimpleNamespace(projections=SimpleNamespace(list=lambda: list(self.rows)),
                              events=SimpleNamespace(since=lambda *_a, **_k: []))

    def iter_events(self):
        out = []
        for r in self.rows:
            if r.entity_type != "record:verification_attempt" or not self.logged:
                continue
            last = dict(r.data)
            first = {k: last[k] for k in ("subject", "run_id", "candidate", "started_at", "project_id")}
            for v, data in ((1, dict(first, status="STARTED")), (2, last)):
                # cp23 F-EVALS-03: the production event type (cp23 B1: readers take the OPENED payload from
                # ``Event.payload``; the envelope's payload is the stored, possibly sealed, form)
                out.append(Event(freeze({
                    "id": f"evt_{r.entity_id}_{v}", "project_id": PRJ, "actor": dict(VERIFIER),
                    "subject": {"type": r.entity_type, "id": r.entity_id, "version": v},
                    "payload": {"projection": {"data": data}}})))
        return iter(out)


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


def _rows(*, observed=((OB, EID),), attempt_ids=None, ran=RAN):
    """``ran``: the attempt's per-obligation tests (NOT_RAN: an attempt finished before D's per-test binding)."""
    att = attempt_ids if attempt_ids is not None else {ob: e for ob, e in observed}
    attempt = {"project_id": PRJ, "status": "EXECUTED", "subject": {"kind": "task", "id": "tsk_build"},
               "run_id": None, "candidate": COMMIT, "started_at": "2026-12-12T00:00:00.000Z",
               "finished_at": "2026-12-12T00:01:00.000Z", "executor": dict(EXECUTOR), "environment_digest": XENV,
               "isolation": EXECUTOR["isolation"], "evidence_ids": dict(att), "outcome": "PASS"}
    if ran is not NOT_RAN:
        attempt["tests"] = ran
    return [
        {"entity_type": "requirement", "entity_id": REQ, "state": "APPROVED", "version": 3, "last_seq": 1,
         # cp23 fix wave 2 (P2-EVALS-03): K5 requirement.schema.json requires kind and statement (routed since
         # Fverify-01); a row without them replays as LEGACY_UNROUTABLE
         "data": {"project_id": PRJ, "version": 2, "kind": "FUNCTIONAL",
                  "statement": "The service returns a stored item to the client.", "acceptance_criteria": [
             {"id": CRIT, "given": "a stored item", "when": "the client reads it", "then": "it is returned"}]}},
        {"entity_type": "record:design_compilation", "entity_id": "rec_design", "state": "RECORDED", "version": 1,
         "last_seq": 2, "data": {"project_id": PRJ, "content": {"test_obligations": [{"id": OB}, {"id": "OB-2"}]}}},
        {"entity_type": "record:verification_attempt", "entity_id": AID, "state": "RECORDED", "version": 2,
         "last_seq": 3, "data": attempt},
        {"entity_type": "task", "entity_id": "tsk_build", "state": "SUCCEEDED", "version": 5, "last_seq": 4,
         "data": {"project_id": PRJ, "kind": "IMPLEMENTATION", "obligation_set": {
             "candidate": COMMIT, "attempt_id": AID, "expected": [{"id": ob} for ob, _ in observed],
             "observed": [{"obligation_id": ob, "evidence_id": e, "outcome": "PASS", "candidate": COMMIT}
                          for ob, e in observed]}}},
    ]


def _suite(*pairs):
    return record_digest(sorted([h, bytes_digest(b)] for h, b in pairs))


def _evidence(producer, *, eid=EID, ob=OB, suite=None, details="1/1", outcome="PASS"):  # noqa: F811
    rec = record(id=eid, level=2, obligation_id=ob, environment_digest=XENV,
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
    # checkpoint 23 CP23-06: the paid step's archive root ($ASMH_RUN_ARCHIVE) is this synthetic run's (setup only: a
    # gate pass is bound to the root it replayed, require_gate_pass recomputes the paid step's)
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(tmp_path / "archive"))
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": False, "detail": "now refused"}}})
    ns = SimpleNamespace(ev=EvidenceStore(tmp_path / "evidence.sqlite", verifier, project_id=PRJ), producer=producer,
                         tmp=tmp_path)
    yield ns
    ns.ev.close()


def _archive(run, name, *, rows=None, tests=None, evidence_store="store", logged=True):
    store = run.ev if evidence_store == "store" else evidence_store
    return write_archive(run.tmp / "archive", name, _Engine(rows or _rows(), logged), PRJ,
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
    ev = load(d)["evidence"]
    assert ev["binding_authority"] == RA.BINDING_AUTHORITY                   # D's binding, taken at archive time
    assert ev["tests"] == {EID: {"attempt_id": AID, "obligation_id": OB, "problems": [],
                                 "tests": [{"handle": H, "test_digest": bytes_digest(BODY), "outcome": "PASS"}],
                                 "suite": {"tier": 2, "suite_id": "protected", "digest": _suite((H, BODY))}}}
    c = _case(d)
    # the signed details ("1/1") do not name the handle and the suite digest is not searched: the binding alone counts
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
    legacy = _archive(run, "str-unconfirmed")              # before the evidence is in the store: no PASS authority
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "str")
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": True, "detail": ""}, "a_new_check": {"ok": False, "detail": "x"}}})
    # checkpoint 22 FEVALS-05 (owner 2026-12-18, Option A): a new check refusing a bound positive blocks (was
    # STRENGTHENED); STRENGTHENED stays for unconfirmed evidence
    c = _case(d)
    assert c["evidence_authority"] == "PASS" and c["classification"] == "NEW_CHECK_REFUSES_BOUND_POSITIVE"
    c = _case(legacy)
    assert c["evidence_authority"] == "UNCONFIRMED" and c["classification"] == "STRENGTHENED"
    # FEVALS-05: a plain (unsigned) defective_test entry no longer releases anything; only an owner-signed record
    # does (tests/dev/test_cp22d_replay_gate.py)
    inv = [{"run": "str", "obligation": OB, "reason": "defective test", "ref": "RM-x", "defective_test": True}]
    c = _case(d, inv)
    assert c["classification"] == "NEW_CHECK_REFUSES_BOUND_POSITIVE" and c["evidence_authority"] == "EXCLUDED"


# ------------------------------------------------------------------------------------------- negative: exact test
def test_evidence_whose_attempt_ran_another_body_of_the_test_is_excluded_not_a_regression(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "dig", rows=_rows(ran=_ran((H, BODY + b"# another body\n", "PASS"))))
    c = _case(d)
    assert c["evidence_authority"] == "EXCLUDED" and not c["bound_positive"]
    assert c["classification"] == "UNCONFIRMED" and "test digest differs" in " ".join(c["unbound"])
    assert replay(run.tmp / "archive")["ok"]


def test_evidence_whose_attempt_ran_only_other_tests_or_failed_this_one_is_excluded(run):
    tests = {H: (_test_record(), BODY), H2: (_test_record(created="2026-12-12T00:00:01.000Z"), BODY2)}
    run.ev.append_evidence(_evidence(run.producer, suite=_suite((H, BODY), (H2, BODY2))))
    c = _case(_archive(run, "lack", tests=tests, rows=_rows(ran=_ran((H2, BODY2, "PASS")))))
    assert c["evidence_authority"] == "EXCLUDED" and f"ran no test {H}" in " ".join(c["unbound"])
    c = _case(_archive(run, "fail", tests=tests, rows=_rows(ran=_ran((H, BODY, "FAIL"), (H2, BODY2, "PASS")))))
    assert c["evidence_authority"] == "EXCLUDED" and "'FAIL' in its attempt" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"
    c = _case(_archive(run, "both", tests=tests, rows=_rows(ran=_ran((H, BODY, "PASS"), (H2, BODY2, "PASS")))))
    assert c["evidence_authority"] == "PASS" and c["classification"] == "REGRESSION"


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
    # FEVALS-05: the unsigned entry keeps the evidence out of the bound positives but releases nothing: the refusal
    # of the verified evidence still blocks (only an owner-signed record releases it, test_cp22d_replay_gate.py)
    assert c["evidence_authority"] == "EXCLUDED" and c["classification"] == "REGRESSION" and not r["ok"]
    assert r["bound_positives"] == 0 and c["gate_bound_positive"]


# --------------------------------------------------------------------------------- negative: missing authority
def test_no_test_recorded_for_the_obligation_is_unconfirmed(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "notest", rows=_rows(ran=_ran((H2, BODY2, "PASS"), ob="OB-2")))
    assert load(d)["evidence"]["tests"][EID]["problems"] == [f"attempt {AID} ran no protected test for obligation {OB}"]
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and not c["bound_positive"]
    assert "ran no protected test for obligation" in " ".join(c["unbound"]) and c["classification"] == "UNCONFIRMED"
    assert replay(run.tmp / "archive")["ok"]


def test_an_attempt_recorded_before_the_per_test_binding_is_unconfirmed_never_inferred(run):
    run.ev.append_evidence(_evidence(run.producer, details=f"{H}: PASS  ok"))       # the old free text names it
    c = _case(_archive(run, "pre", rows=_rows(ran=NOT_RAN)))
    assert c["evidence_authority"] == "UNCONFIRMED" and "records no executed tests" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"
    # an attempt only in the projections (not the controller-written event log): no attempt lists the evidence
    c = _case(_archive(run, "nolog", logged=False))
    assert c["evidence_authority"] == "UNCONFIRMED" and "listed by 0 verification attempts" in " ".join(c["unbound"])


def test_an_archive_written_before_the_test_binding_is_legacy_and_unconfirmed(run):
    run.ev.append_evidence(_evidence(run.producer, details=f"{H}: PASS  ok"))
    d = _archive(run, "fmt2")
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({**meta, "format": "asmh-run-archive/2"}))
    ev = json.loads((d / "evidence.json").read_text())
    (d / "evidence.json").write_text(json.dumps({k: v for k, v in ev.items() if k not in ("tests",
                                                                                          "binding_authority")}))
    unseal(d)
    assert archive_problems(d) and not replay(run.tmp / "archive")["ok"]    # unrecorded: a removed seal (N2-07)
    legacy(d)
    assert archive_problems(d) == []
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "legacy" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED" and replay(run.tmp / "archive")["ok"]


def test_an_archive_without_its_revocation_list_is_unconfirmed_never_an_empty_revocation_set(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "norev")
    meta = json.loads((d / "archive.json").read_text())
    del meta["revoked_evidence"]                                       # the revocation list is not in the archive
    (d / "archive.json").write_text(json.dumps(meta))
    reseal(d)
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
    unseal(d)
    legacy(d)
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

    d = _archive(run, "b-gone", tests=tests)                          # a record's test binding removed
    ev = json.loads((d / "evidence.json").read_text())
    (d / "evidence.json").write_text(json.dumps({**ev, "tests": {}}))
    reseal(d)
    assert archive_problems(d) == [f"evidence without its archived test binding: {EID}"]

    d = _archive(run, "t-gone", tests=tests)                          # a declared protected test removed
    kept = [t for t in json.loads((d / "protected-tests.json").read_text()) if t["handle"] != H2]
    (d / "protected-tests.json").write_text(json.dumps(kept))
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({**meta, "protected_tests": 1}))   # even with the count made to agree
    reseal(d)
    assert archive_problems(d) == [f"declared protected test(s) missing: {H2}"]

    d = _archive(run, "e-gone", tests=tests)                          # a declared evidence record removed
    ev = json.loads((d / "evidence.json").read_text())
    (d / "evidence.json").write_text(json.dumps({**ev, "records": {}}))
    reseal(d)
    assert archive_problems(d) == [f"declared evidence missing: {EID}"]

    d = _archive(run, "undeclared", tests=tests)                      # a projection names evidence never declared
    rows = [json.loads(x) for x in (d / "projections.jsonl").read_text().splitlines()]
    task = next(r for r in rows if r["type"] == "task")
    task["data"]["obligation_set"]["observed"].append({"obligation_id": "OB-2", "evidence_id": "evd_undeclared",
                                                       "outcome": "PASS"})
    (d / "projections.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    reseal(d)
    assert archive_problems(d) == ["evidence named by archived projections but not declared: evd_undeclared"]

    d = _archive(run, "f-gone", tests=tests)                          # the evidence file itself
    (d / "evidence.json").unlink()
    assert archive_problems(d) == ["missing evidence.json"]

    r = replay(root)
    assert not r["ok"] and r["archives"] == 0
    assert {x["archive"] for x in r["incomplete"]} == {"run-b-gone", "run-t-gone", "run-e-gone", "run-undeclared",
                                                       "run-f-gone"}
    assert {x["classification"] for x in r["incomplete"]} == {"ARCHIVE_INCOMPLETE"}
    _not_body(json.dumps(public_summary(r)))
