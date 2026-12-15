"""Review CP18-07: signed verification evidence binds the exact immutable verification attempt. Two attempts of the same
task, candidate, obligation and environment publish evidence with different ids (each id derives from its attempt and
obligation and is inside the signed record), so evidence never verifies as another attempt's, even when every
semantic field matches. A missing or abbreviated source commit is refused. Real components: A's engine, B's signer and
evidence store, D's VerificationController and VerifierService on the isolated Docker executor."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, ValidationError, new_id, thaw
from asmh.verify import api as V
from asmh.verify.attempts import (COMMIT, attempts_of, evidence_attempt_problems, evidence_id_for, finish_attempt,
                                  start_attempt)
from tests.dev.test_evidence_obligation_id import REQ, run as synthetic
from tests.dev.test_signed_evidence import SUITE as SYN_SUITE, pub  # noqa: F401 (fixture)
from tests.dev.test_verification_attempts import CTL
from tests.dev.test_verify_flow import Flow, signing  # noqa: F401,F811
from tests.dev.test_verify_service import needs_grader

CLOCK = lambda: "2026-12-15T09:00:00Z"  # noqa: E731


def job(f):
    return thaw(f.p.proj("task", f.task).data["verification_job"])


def two_identical_attempts(tmp_path, signing):  # noqa: F811
    """The same task, candidate and executor verified twice: identical candidate, obligations and environment (fixed
    commit dates make both repositories' commit the same SHA)."""
    mp = pytest.MonkeyPatch()
    for k in ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"):
        mp.setenv(k, "2026-12-15T09:00:00Z")
    f = Flow(tmp_path, signing)
    f.verify(tmp_path)
    first = job(f)["attempt_id"]
    f.verify(tmp_path)
    second = job(f)["attempt_id"]
    mp.undo()
    att = {a["id"]: a for a in attempts_of(f.e, f.prj)}
    return f, att[first], att[second]


# ------------------------------------------------------------------ pure parts
def test_evidence_ids_derive_from_attempt_and_obligation():
    a, b = new_id("art"), new_id("art")
    x = evidence_id_for(a, "TO-1")
    assert x == evidence_id_for(a, "TO-1") and x.startswith("evd_" + a[4:14]) and len(x) == 30
    assert len({x, evidence_id_for(a, "TO-2"), evidence_id_for(b, "TO-1")}) == 3
    for bad in (("evd_" + a[4:], "TO-1"), ("art_short", "TO-1"), (a, ""), (None, "TO-1")):
        with pytest.raises(ValidationError):
            evidence_id_for(*bad)


def test_an_attempt_without_a_full_source_commit_is_refused(tmp_path, signing):  # noqa: F811
    f = Flow(tmp_path, signing)
    e, pid = f.e, f.prj
    for cand in (None, "", "abc123", "C" * 40):
        with pytest.raises(ValidationError, match="full source commit"):
            start_attempt(e, pid, subject={"kind": "task", "id": new_id("tsk")}, run_id="run_a", candidate=cand,
                          clock=CLOCK)
    # a STARTED record written around start_attempt (no candidate) is flagged on read
    rid = new_id("art")
    e.put_record("verification_attempt", rid, {"status": "STARTED", "subject": {"kind": "task", "id": "tsk_x"},
                                               "run_id": None, "candidate": None, "started_at": CLOCK()},
                 project_id=pid, actor=dict(CTL), idempotency_key=f"attempt:{rid}:started")
    a = next(a for a in attempts_of(e, pid) if a["id"] == rid)
    assert any("not a full source commit" in p for p in a["problems"])


def test_published_records_carry_the_attempt_bound_id_and_a_second_publish_is_refused(pub):  # noqa: F811
    aid = new_id("art")
    recs = pub.records(synthetic(), requirement_versions={REQ: 1}, suite=SYN_SUITE, attempt_id=aid)
    assert {r["id"] for r in recs} == {evidence_id_for(aid, r["obligation_id"]) for r in recs}
    ids = pub.publish(synthetic(), requirement_versions={REQ: 1}, suite=SYN_SUITE, attempt_id=aid)
    assert all(pub.store.get(e)["id"] == evidence_id_for(aid, ob) for ob, e in ids.items())
    with pytest.raises(Conflict):                         # one record per attempt and obligation
        pub.publish(synthetic(), requirement_versions={REQ: 1}, suite=SYN_SUITE, attempt_id=aid)


# ------------------------------------------------------------------ the production path (VerificationController)
@needs_grader
def test_two_identical_attempts_publish_distinct_evidence_bound_to_each(tmp_path, signing):  # noqa: F811
    f, a1, a2 = two_identical_attempts(tmp_path, signing)
    d1, d2 = a1["data"], a2["data"]
    assert d1["candidate"] == d2["candidate"] and COMMIT.match(d1["candidate"])
    assert d1["environment_digest"] == d2["environment_digest"] and set(d1["evidence_ids"]) == set(d2["evidence_ids"])
    assert not a1["problems"] and not a2["problems"]
    for ob in d1["evidence_ids"]:
        r1, r2 = f.store.get(d1["evidence_ids"][ob]), f.store.get(d2["evidence_ids"][ob])
        assert r1["id"] != r2["id"] and r1["obligation_id"] == r2["obligation_id"] == ob
        assert r1["subject"] == r2["subject"] and r1["environment_digest"] == r2["environment_digest"]
        assert evidence_attempt_problems(r1, a1) == [] and evidence_attempt_problems(r2, a2) == []
        # swapped between the two otherwise identical attempts: refused both ways
        assert any("is not attempt" in p for p in evidence_attempt_problems(r1, a2))
        assert any("is not attempt" in p for p in evidence_attempt_problems(r2, a1))


@needs_grader
def test_an_attempt_claiming_another_attempts_evidence_has_problems(tmp_path, signing):  # noqa: F811
    f, a1, _a2 = two_identical_attempts(tmp_path, signing)
    d1 = a1["data"]
    thief = start_attempt(f.e, f.prj, subject=dict(d1["subject"]), run_id=d1["run_id"], candidate=d1["candidate"],
                          clock=CLOCK)
    finish_attempt(f.e, f.prj, thief, "EXECUTED", clock=CLOCK, executor=d1["executor"],
                   evidence_ids=d1["evidence_ids"], outcome="PASS")
    t = next(a for a in attempts_of(f.e, f.prj) if a["id"] == thief)
    assert any("not bound to this attempt" in p for p in t["problems"])
    rec = f.store.get(next(iter(d1["evidence_ids"].values())))
    assert evidence_attempt_problems(rec, t) != []


@needs_grader
def test_evidence_with_another_source_commit_or_environment_is_refused(tmp_path, signing):  # noqa: F811
    f, a1, _ = two_identical_attempts(tmp_path, signing)
    ob, eid = next(iter(a1["data"]["evidence_ids"].items()))
    rec = dict(f.store.get(eid))
    assert any("source commit" in p for p in evidence_attempt_problems(
        dict(rec, subject=dict(rec["subject"], source_commit="f" * 40)), a1))
    assert any("source commit" in p for p in evidence_attempt_problems(
        dict(rec, subject={k: v for k, v in rec["subject"].items() if k != "source_commit"}), a1))
    assert any("environment" in p for p in evidence_attempt_problems(
        dict(rec, environment_digest="sha256:" + "0" * 64), a1))
    assert evidence_attempt_problems({k: v for k, v in rec.items() if k != "obligation_id"}, a1) == [
        "the evidence names no obligation"]
    assert "evidence_attempt_problems" in V.__all__ and "evidence_id_for" in V.__all__
