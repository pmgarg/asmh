"""Checkpoint 24 round 3 (S1.11.3, FR-GT-05): approvals that bind evidence ids kept in D's protected store go STALE in the
transaction of the evidence change.

The human TEST_REVIEW of a qualification packet (subject ("protected_test_qualification", handle), CR-0024 C8) binds the
test body digest, the requirement version AND the candidate evidence ids the packet showed, which D's protected store
records (ProtectedTestStore.record_qualification_evidence). Before this change a new packet's evidence replaced the
binding in D's store only: the GRANTED approval bound to the earlier evidence stayed GRANTED until a use-time check or the
plane's restale sweep (approval_restale job) found it. Now the change runs through ControlPlane.record_qualification_evidence:
one put_record transaction (record:qualification_evidence) whose `then` makes D's write and whose record observer offers
A04 to every live approval of the handle; B's dependency_new_version guard re-reads the binds from D's store and the
approval goes STALE in that same transaction. The production packet build (QualificationTestReview._build ->
build_packet(record_evidence=...)) uses this route; the plane's persistent stores refuse the write on any other path.

TRUST ANCHORS: the binding is what D's controller-only protected store holds (qualification_test_binds reads it; the
plane's persistent store is sealed, tier 2, written only by the verification controller). The state record
record:qualification_evidence is an audit of the change and the transaction carrier, never read as the binding. Who can
write: D's store only through the plane's route (SerializedStore.ROUTED); the state record by any put_record caller (so it
is not trusted). Probes: ABSENT (no live approval of the handle: nothing moves; another handle's approval untouched),
EMPTY (an empty evidence set is refused by D and the whole transaction rolls back), OLDER COPY (the earlier evidence put
back: the STALE approval stays STALE), ALTERED WITH ITS METADATA (a consistent state record naming other evidence written
directly, without D's write: the guard re-reads D and the approval stays GRANTED), ALTERNATE PATH (D's write called
directly on the plane's store is refused; D refusing foreign evidence rolls the transaction back)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ReadView, SqliteStateStore, ValidationError, new_id
from asmh.verify.api import QUALIFICATION_SUBJECT
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_protected_store as T
from tests.dev.test_integration_flow import Platform, to_requirements

E = {n: new_id("evd") for n in ("01", "02", "03", "05", "09", "77")}   # K5 evidence ids
RITA = {"id": "rita", "kind": "human"}          # a human reviewer of the plane's directory (TEST_REVIEW: reviewer)


def OK(ids, candidate):
    return []


@pytest.fixture
def world(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    store = SqliteStateStore(tmp_path / "state.db")
    # revoked_evidence: the signed revocations over the project stores (A11); none revoked here
    p = Platform(store, protected_root=tmp_path / "w-protected", sandbox_roots=(work,), revoked_evidence=frozenset)
    to_requirements(p)
    ps = p.cp.protected_store_of(p.prj)
    handles = []
    for i, body in enumerate((b"def test_a():\n    assert 1\n", b"def test_b():\n    assert 2\n")):
        h = ps.admit(CONTROLLER, T.ptest(project_id=p.prj, body=body, criterion=T.CRIT if i == 0 else T.CRIT2),
                     body, obligation=T.obligation(), approved_criteria=(T.CRIT, T.CRIT2), critical=True)
        ps.vacuity_check(CONTROLLER, h, object())               # a valid INAPPLICABLE (no candidate import)
        assert ps.vacuity_verified(h) == (True, "")
        handles.append(h)
    p.db_path = tmp_path / "state.db"
    yield p, ps, handles
    store.close()


def _grant(p, handle):
    """A human qualification TEST_REVIEW of `handle` bound to what D's store binds now, GRANTED by rita."""
    rid = p.approvals.request(project_id=p.prj, kind="TEST_REVIEW",
                              scope={"action": "approve.TEST_REVIEW", "target": f"{QUALIFICATION_SUBJECT}/{handle}"},
                              binds=_binds(p, handle), subject=(QUALIFICATION_SUBJECT, handle),
                              requested_by=dict(CONTROLLER), required_role="reviewer")
    p.approvals.grant(rid, dict(RITA), p.proj("approval", rid).data["binds_digest"])
    assert p.state("approval", rid) == "GRANTED"
    return rid


def _binds(p, handle):
    ps = p.cp.protected_store_of(p.prj)
    now = ps.review_binds_now(CONTROLLER, handle, purpose="test")
    return dict(now, evidence_ids=ps.qualification_evidence(handle))


def _qualifies(p, handle, ids):
    with p.store.read() as u:
        return p.cp.approval_guards.qualifying_test_review(ReadView(u), p.prj, handle, evidence_ids=ids)


def _versions(p, handle):
    rec = p.proj("record:qualification_evidence", p.cp.protected_store_of(p.prj).reference(handle))
    return 0 if rec is None else rec.version


def test_at_fr_gt_05_new_packet_evidence_marks_the_bound_qualification_review_stale_in_the_same_transaction(world):
    """Proves AT-FR-GT-05 (evidence versions, composed plane, durable SQLite state store and D's persistent protected
    store): changing the evidence a GRANTED qualification TEST_REVIEW binds (a new packet's candidate evidence recorded
    for the test) marks the approval STALE in the same transaction as the change (the A04 event is caused by the change's
    record event and committed right after it); the approval of another test is untouched; the earlier evidence put back
    never revives it; the state survives a restart of the state store."""
    p, ps, (h, other) = world
    assert p.cp.record_qualification_evidence(p.prj, h, [E["01"], E["02"]], candidate="c1", evidence_problems=OK) \
        == sorted([E["01"], E["02"]])
    p.cp.record_qualification_evidence(p.prj, other, [E["09"]], candidate="c1", evidence_problems=OK)
    apr, apr_other = _grant(p, h), _grant(p, other)
    assert _qualifies(p, h, [E["01"], E["02"]]) == (True, "")

    rec = p.cp.record_qualification_evidence(p.prj, h, [E["03"]], candidate="c2", evidence_problems=OK)
    assert rec == [E["03"]] and ps.qualification_evidence(h) == [E["03"]]
    assert p.state("approval", apr) == "STALE"  # AT-FR-GT-05: NEGATIVE changed-evidence-marks-review-stale
    assert p.state("approval", apr_other) == "GRANTED"                   # ABSENT: no approval of this handle moved  # AT-FR-GT-05: POSITIVE unchanged-evidence-approval-stays-granted
    with p.store.read() as u:
        evs = list(u.events.since(0))
    ref = ps.reference(h)
    (change,) = [e for e in evs if e.envelope["subject"]["id"] == ref
                 and (e.payload.get("projection") or {}).get("version") == 2]
    (stale,) = [e for e in evs if e.envelope["subject"]["id"] == apr and e.envelope.get("transition_id") == "A04"]
    assert stale.envelope.get("causation_id") == change.id                       # caused by the evidence change ...  # AT-FR-GT-05: NEGATIVE stale-caused-by-the-evidence-change
    seqs = [e.seq for e in evs]
    assert seqs.index(stale.seq) == seqs.index(change.seq) + 1                   # ... committed with it
    assert _qualifies(p, h, [E["03"]])[0] is False

    p.cp.record_qualification_evidence(p.prj, h, [E["01"], E["02"]], candidate="c1", evidence_problems=OK)
    assert p.state("approval", apr) == "STALE"                           # OLDER COPY: never revived
    assert _qualifies(p, h, [E["01"], E["02"]])[0] is False

    again = SqliteStateStore(p.db_path)                                  # durable: a reopened store reads the same
    try:
        with again.read() as u:
            assert u.projections.get("approval", apr).state == "STALE"
            assert u.projections.get("approval", apr_other).state == "GRANTED"
    finally:
        again.close()


def test_fr_gt_05_evidence_binding_trust_anchor_probes(world):
    """Trust-anchor probes of the evidence binding (module docstring): EMPTY and foreign evidence are refused by D and
    roll the whole transaction back (no record version, approval still GRANTED and qualifying); a consistent state record
    naming other evidence, written without D's write, changes no binding; D's write called directly on the plane's store
    (the old production path) is refused."""
    p, ps, (h, _other) = world
    p.cp.record_qualification_evidence(p.prj, h, [E["01"]], candidate="c1", evidence_problems=OK)
    apr = _grant(p, h)
    v = _versions(p, h)
    for bad, problems in (([], OK), ([E["02"]], lambda ids, c: ["evd_02: evidence of another candidate"])):
        with pytest.raises((ValidationError, PolicyDenied)):
            p.cp.record_qualification_evidence(p.prj, h, bad, candidate="c2", evidence_problems=problems)
        assert _versions(p, h) == v and ps.qualification_evidence(h) == [E["01"]]
        assert p.state("approval", apr) == "GRANTED" and _qualifies(p, h, [E["01"]]) == (True, "")
    # ALTERED WITH ITS METADATA: a state record naming other evidence, without D's write
    p.eng.put_record("qualification_evidence", ps.reference(h),
                     {"handle": h, "evidence_ids": [E["77"]], "candidate": "c9"},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=new_id("evt"), expected_version=v)
    assert p.state("approval", apr) == "GRANTED" and ps.qualification_evidence(h) == [E["01"]]
    # ALTERNATE PATH: D's write on the plane's store, outside the plane's transaction
    with pytest.raises(PolicyDenied, match="only through the control plane"):
        ps.record_qualification_evidence(CONTROLLER, h, [E["05"]], candidate="c5", evidence_problems=OK)
    assert ps.qualification_evidence(h) == [E["01"]] and p.state("approval", apr) == "GRANTED"
    # the restale sweep has nothing left to do: the transaction already decided every live approval
    assert p.cp.restale_approvals(p.prj) == []
