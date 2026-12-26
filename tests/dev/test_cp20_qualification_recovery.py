"""Checkpoint 20 review CP20-01: the qualification test review is recoverable across process loss.

The packet is a durable generation (record:qualification_review <project>: packet digest, basis, complete approval
inventory). These tests drive the composed trial of test_cp19_qualification_test_review and inject crashes:

* while approvals are being requested (only some exist): a new process reconciles the rest, never twice;
* while a signed decision is being applied (only some approvals decided): a new process finishes the batch against
  the ORIGINAL packet (a rebuild would leave out the test already granted and no longer match the signature), keeps
  the committed decision, and the trial reaches DONE;
* a changed basis makes a new generation that keeps the committed review, marks a superseded request STALE and
  refuses a decision signed for the earlier packet, another project's packet or a contradicting verdict.

Cold review CP21 P1-4/P2-9: a contradicting batch decides nothing; a test denied in an earlier generation is asked
again in a new one, once, by concurrent processes (the project's lock; without it, the record's optimistic concurrency
and the same answer for a duplicate); a revoked grant is asked again in the same generation and an applied decision is
never replayed onto it; malformed and refused decision files are moved aside under durable unique names; any process
that finds an open generation says so; a process lost between D's recorded evidence or the packet file and the
generation record leaves no packet to sign; the suite is checked before D's store is written.

The crash is an exception raised inside the approval service at the named point; the conductor does not catch it (it
is no refusal), so the run ends there with whatever was committed. The test then uses a fresh QualificationTestReview
(no memory of the first) as the new process would, and drives the same trial on from committed state."""
from __future__ import annotations

import contextlib
import json

import pytest

from asmh.evals.test_review_packet import (DECISION_FILE, GENERATION_RECORD, PACKET_FILE, QUALIFICATION_SUBJECT,
                                           QualificationTestReview)
from tests.dev.test_cp19_qualification_test_review import (_qualification_approvals, _resume, _sign,  # noqa: F401
                                                           owner)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader

WAIT = {"human_wait_s": 0.0, "durable_limits": True}


class ProcessLost(BaseException):
    """The process died at this point (nothing after it ran)."""


def _fresh(p, tmp_path, trust, inner=None, *, log=None, cls=QualificationTestReview):
    """The port as a NEW process composes it: no memory of the packet, the requests or the decisions."""
    return cls(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
               product_qualification=p.plane.product_qualification,
               inner=inner, log=log or (lambda m: None))      # N3-05: the project's vacuity port is read from p.cp


def _trial_with_crash(store, evidence, base_registry, tmp_path, trust, *, method, after):  # noqa: F811
    """The composed trial whose ApprovalService.<method> dies on qualification approvals after `after` calls."""
    crash = {"armed": True, "made": 0}
    port = {}

    def test_review(p, inner):
        port["p"] = p
        port["it"] = _fresh(p, tmp_path, trust, inner)
        real = getattr(p.cp.approvals, method)

        def wrapped(*a, **kw):
            qual = kw.get("subject", ("",))[0] == QUALIFICATION_SUBJECT if method == "request" else \
                any(x.entity_id == a[0] for x in _qualification_approvals(p))
            if qual and crash["armed"] and crash["made"] >= after:
                raise ProcessLost(f"process lost in approvals.{method}")
            out = real(*a, **kw)
            crash["made"] += 1 if qual else 0
            return out
        setattr(p.cp.approvals, method, wrapped)
        return port["it"]
    from asmh.evals.source_review import reviewer_principals
    test_review.principals = reviewer_principals(trust)
    try:
        p, rec, op, agents = trial(store, evidence=evidence, rounds=300, work=tmp_path / "w", merges=True,
                                   policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review)
    except ProcessLost:                     # the conductor's process died: everything it committed stays
        return port["p"], None, port["it"], crash
    return p, rec, port["it"], crash


def _record_versions(p):
    with p.cp.store.read() as u:
        return u.projections.get(f"record:{GENERATION_RECORD}", p.prj).version


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_process_lost_between_approval_requests_is_reconciled_once(store, evidence, base_registry, tmp_path,
                                                                     owner):  # noqa: F811
    cred, trust = owner
    p, rec, port, crash = _trial_with_crash(store, evidence, base_registry, tmp_path, trust, method="request", after=1)
    gen = port.generation(p.prj)
    assert rec is None, "the process should have died in its second request"
    assert gen is not None and gen["generation"] == 1 and len(gen["tests"]) >= 2, gen
    assert len(_qualification_approvals(p)) == 1                  # only the first request committed
    crash["armed"] = False
    new = _fresh(p, tmp_path, trust)
    made = new.step(p.prj)
    asked = _qualification_approvals(p, "REQUESTED")
    assert len(made) == len(gen["tests"]) - 1 and len(asked) == len(gen["tests"])
    assert {a.data["subject"]["id"]: a.data["binds_digest"] for a in asked} == \
        {h: t["binds_digest"] for h, t in gen["tests"].items()}  # exactly the recorded inventory
    assert new.step(p.prj) == [] and len(_qualification_approvals(p)) == len(gen["tests"])   # idempotent
    assert new.generation(p.prj)["generation"] == 1               # the same generation, never a new packet
    # the person's decision over the recorded packet finishes the trial
    packet = new.packet(p.prj, gen)
    (new._gen_dir(p.prj, gen) / DECISION_FILE).write_text(json.dumps(_sign(cred, packet)))
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers, port.refused)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_process_lost_while_applying_a_decision_resumes_on_the_original_packet(store, evidence, base_registry,
                                                                                 tmp_path, owner):  # noqa: F811
    cred, trust = owner
    p, rec, port, crash = _trial_with_crash(store, evidence, base_registry, tmp_path, trust, method="grant", after=1)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    gen = port.generation(p.prj)
    packet = port.packet(p.prj, gen)
    assert len(packet["tests"]) >= 2
    d = port._gen_dir(p.prj, gen)
    (d / DECISION_FILE).write_text(json.dumps(_sign(cred, packet)))
    with pytest.raises(ProcessLost):
        _resume(p)
    assert len(_qualification_approvals(p, "GRANTED")) == 1 and (d / DECISION_FILE).is_file()   # partial, file kept
    first = _qualification_approvals(p, "GRANTED")[0]
    # a rebuild now would leave out the granted test: its digest is not the one the person signed
    rebuilt = port._build(p.prj, port._basis(p.prj)[0])
    assert {t["handle"] for t in rebuilt["tests"]} == {t["handle"] for t in packet["tests"]} - {
        first.data["subject"]["id"]}
    crash["armed"] = False
    new = _fresh(p, tmp_path, trust)
    new.decide(dict(first.data, id=first.entity_id))
    granted = _qualification_approvals(p, "GRANTED")
    assert len(granted) == len(packet["tests"]) and not _qualification_approvals(p, "REQUESTED")
    assert [a for a in granted if a.entity_id == first.entity_id][0].version == first.version   # kept, not re-decided
    assert new.decided and set(new.decided[0]["applied"]) == {t["handle"] for t in packet["tests"]} - {
        first.data["subject"]["id"]}
    assert new.generation(p.prj)["generation"] == 1 and not new.refused
    new.decide(dict(first.data, id=first.entity_id))              # a third application changes nothing
    assert len(new.decided) == 1 and not new.refused
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_new_generation_keeps_committed_reviews_and_refuses_stale_foreign_and_contradicting_decisions(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    cred, trust = owner
    p, rec, port, crash = _trial_with_crash(store, evidence, base_registry, tmp_path, trust, method="grant", after=1)
    gen1 = port.generation(p.prj)
    packet1 = port.packet(p.prj, gen1)
    d1 = port._gen_dir(p.prj, gen1)
    (d1 / DECISION_FILE).write_text(json.dumps(_sign(cred, packet1)))
    with pytest.raises(ProcessLost):
        _resume(p)
    crash["armed"] = False
    (first,) = _qualification_approvals(p, "GRANTED")
    kept = first.data["subject"]["id"]
    v1 = _record_versions(p)

    class Rebased(QualificationTestReview):
        """The basis moved on (stands for a product digest change that leaves this test's evidence ids and the
        suite as they were; tests/dev/test_cp21_product_qualification_packet.py changes the product for real)."""
        def _basis(self, project_id):
            scope, basis = super()._basis(project_id)
            return scope, basis and basis + "+rebased"

    new = Rebased(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
                  product_qualification=p.plane.product_qualification, log=lambda m: None)
    # the generation-1 decision is now stale: refused, nothing more granted, the file moved aside
    new.decide(dict(first.data, id=first.entity_id))
    assert new.refused and "stale" in new.refused[-1]["reason"] and not (d1 / DECISION_FILE).exists()
    assert len(_qualification_approvals(p, "GRANTED")) == 1
    new.step(p.prj)
    gen2 = new.generation(p.prj)
    assert gen2["generation"] == 2 and _record_versions(p) == v1 + 1
    assert kept not in gen2["tests"] and set(gen2["tests"]) == {t["handle"] for t in packet1["tests"]} - {kept}
    assert [a.state for a in _qualification_approvals(p) if a.entity_id == first.entity_id] == ["GRANTED"]  # kept
    packet2 = new.packet(p.prj, gen2)
    d2 = new._gen_dir(p.prj, gen2)
    # substituted: the generation-1 signed decision placed in generation 2's folder answers another packet
    (d2 / DECISION_FILE).write_text(json.dumps(_sign(cred, packet1)))
    new.decide(dict(first.data, id=first.entity_id))
    assert "another packet" in new.refused[-1]["reason"]
    # foreign: a decision for another project's packet with the same tests
    other = dict(packet2, project_id="prj_other")
    (d2 / DECISION_FILE).write_text(json.dumps(_sign(cred, other)))
    new.decide(dict(first.data, id=first.entity_id))
    assert "another packet" in new.refused[-1]["reason"]
    # a tampered packet file is not the recorded packet: refused before any verdict is read
    (d2 / PACKET_FILE).write_text(json.dumps(dict(packet2, candidate="0" * 40)))
    (d2 / DECISION_FILE).write_text(json.dumps(_sign(cred, packet2)))
    new.decide(dict(first.data, id=first.entity_id))
    assert "not the recorded packet" in new.refused[-1]["reason"]
    (d2 / PACKET_FILE).write_text(json.dumps(packet2, indent=1, sort_keys=True) + "\n")
    # the person's decision for generation 2 is applied; nothing is requested twice
    (d2 / DECISION_FILE).write_text(json.dumps(_sign(cred, packet2)))
    new.decide(dict(first.data, id=first.entity_id))
    assert len(_qualification_approvals(p, "GRANTED")) == len(packet1["tests"]) and not _qualification_approvals(
        p, "REQUESTED")
    assert len(_qualification_approvals(p)) == len(packet1["tests"])
    # contradicting: a later decision that DENYs what the person already granted is refused, never overwrites
    (d2 / DECISION_FILE).write_text(json.dumps(_sign(cred, packet2, {t["handle"]: "DENY" for t in packet2["tests"]})))
    new.decide(dict(first.data, id=first.entity_id))
    assert "contradicts decisions already committed" in new.refused[-1]["reason"]
    assert len(_qualification_approvals(p, "GRANTED")) == len(packet1["tests"])


# ------------------------------------------------------------------------------- cold review CP21 P1-4 and P2-9

def _composed(store, evidence, base_registry, tmp_path, trust, *, cls=QualificationTestReview, arm=None):  # noqa: F811
    """The composed trial with the port `cls`; `arm(p)` installs crash injection before the first round. A process
    lost (ProcessLost out of the conductor) returns (p, None, port) with whatever was committed."""
    port = {}

    def test_review(p, inner):
        port["p"] = p
        port["it"] = _fresh(p, tmp_path, trust, inner, cls=cls)
        if arm is not None:
            arm(p)
        return port["it"]
    from asmh.evals.source_review import reviewer_principals
    test_review.principals = reviewer_principals(trust)
    try:
        p, rec, op, agents = trial(store, evidence=evidence, rounds=300, work=tmp_path / "w", merges=True,
                                   policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review)
    except ProcessLost:
        return port["p"], None, port["it"]
    return p, rec, port["it"]


def _signed(cred, packet, items=None, notes=""):
    from asmh.evals.test_review_packet import confirmation_phrase, decision_body, sign_decision
    body = decision_body(packet, items or {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id, notes=notes)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def _state(p, rid):
    return [a.state for a in _qualification_approvals(p) if a.entity_id == rid][0]


def _aside(d, kind):
    return sorted(x.name for x in d.iterdir()
                  if x.name.startswith(f"{DECISION_FILE}.{kind}-") and not x.name.endswith(".reason.txt"))


def test_the_suite_is_checked_before_anything_is_written_to_ds_store():
    """P2-9: a product qualified with another protected suite is refused before the store is touched (no
    null-candidate run, no recorded qualification evidence)."""
    from asmh.core.api import PolicyDenied
    from asmh.evals.test_review_packet import CONTROLLER, build_packet

    class Store:
        def __init__(self):
            self.calls = []

        def suite_digest(self):
            self.calls.append("suite_digest")
            return "sha256:" + "1" * 64

        def __getattr__(self, name):
            self.calls.append(name)
            raise AssertionError(f"the store was used ({name}) before the suite was checked")

    st = Store()
    product = {"qualifying": True, "problems": [], "candidate": "c" * 40, "digest": "sha256:" + "2" * 64,
               "protected_suite": "sha256:" + "3" * 64}
    with pytest.raises(PolicyDenied, match="protected suite changed"):
        build_packet(st, CONTROLLER, project_id="prj_x", candidate="c" * 40, criterion_of=lambda c: None,
                     evidence_ids_of=lambda h: [], evidence_problems_of=lambda ob: (lambda ids, c: []),
                     already_qualifying=lambda h, ids: False, product=product)
    assert st.calls == ["suite_digest"]


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_contradicting_batch_decides_nothing_refusals_are_durable_and_a_revoked_grant_is_asked_again(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    import os
    import time
    from asmh.core.api import record_digest
    cred, trust = owner
    p, rec, port = _composed(store, evidence, base_registry, tmp_path, trust)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    gen = port.generation(p.prj)
    packet, d = port.packet(p.prj, gen), port._gen_dir(p.prj, gen)
    asked = _qualification_approvals(p, "REQUESTED")
    assert len(asked) == len(gen["tests"]) >= 2
    assert gen["requests"] == {a.data["subject"]["id"]: a.entity_id for a in asked}     # recorded per test
    ask = dict(asked[0].data, id=asked[0].entity_id)

    # P2-9: a process that did not make the generation finds it open and says so, once
    seen = []
    second = _fresh(p, tmp_path, trust, log=seen.append)
    assert second.step(p.prj) == [] and second.step(p.prj) == []
    assert sum("QUALIFICATION TEST REVIEW NEEDED" in m for m in seen) == 1, seen

    # P2-9: a malformed decision file: left while it may still be written, refused once it stayed unchanged
    (d / DECISION_FILE).write_text('{"body": {"format": ')
    second.decide(ask)
    assert (d / DECISION_FILE).is_file() and not second.refused
    old = time.time() - 60
    os.utime(d / DECISION_FILE, (old, old))
    second.decide(ask)
    assert "malformed" in second.refused[-1]["reason"] and not (d / DECISION_FILE).exists()
    (malformed,) = _aside(d, "refused")
    assert "malformed" in (d / (malformed + ".reason.txt")).read_text()

    # P1-4: the person granted one test already; a decision that contradicts it is refused with NOTHING decided
    first, rest = packet["tests"][0]["handle"], [t["handle"] for t in packet["tests"][1:]]
    req_first = gen["requests"][first]
    person = {"id": cred.identity, "kind": "human"}
    p.cp.approvals.grant(req_first, person, gen["tests"][first]["binds_digest"])
    (d / DECISION_FILE).write_text(json.dumps(_signed(cred, packet, {first: "DENY", **{h: "APPROVE" for h in rest}})))
    third = _fresh(p, tmp_path, trust)              # a restarted process: no in-memory refusal count to reuse
    third.decide(ask)
    assert "contradicts decisions already committed" in third.refused[-1]["reason"], third.refused
    assert [a.entity_id for a in _qualification_approvals(p, "GRANTED")] == [req_first]    # no partial effect
    assert {a.data["subject"]["id"] for a in _qualification_approvals(p, "REQUESTED")} == set(rest)
    refused = _aside(d, "refused")
    assert len(refused) == 2 and malformed in refused                # the earlier refusal is not overwritten
    assert all((d / (x + ".reason.txt")).is_file() for x in refused)

    # the person's consistent decision: the earlier grant kept, the rest granted, recorded and moved aside as applied
    ok = _signed(cred, packet)
    (d / DECISION_FILE).write_text(json.dumps(ok))
    third.decide(ask)
    assert len(_qualification_approvals(p, "GRANTED")) == len(packet["tests"]) and not _qualification_approvals(
        p, "REQUESTED")
    assert set(third.decided[-1]["applied"]) == set(rest) and not (d / DECISION_FILE).exists()
    # N3-02: a decision is identified by the digest of its signed body
    assert len(_aside(d, "applied")) == 1 and record_digest(ok["body"]) in third.generation(p.prj)["applied"]

    # P2-9: the grant is revoked while the product stays the same: the test is asked again in the SAME generation
    p.cp.approvals.revoke(req_first, person)
    made = third.step(p.prj)
    gen1 = third.generation(p.prj)
    assert len(made) == 1 and gen1["generation"] == 1 and gen1["requests"][first] == made[0].split()[-1] != req_first
    assert _state(p, gen1["requests"][first]) == "REQUESTED" and _state(p, req_first) == "REVOKED"
    assert third.step(p.prj) == []                                   # asked once
    # the decision applied before is never applied to the new request (a replayed copy is refused) ...
    (d / DECISION_FILE).write_text(json.dumps(ok))
    third.decide(ask)
    assert "applied in full before" in third.refused[-1]["reason"]
    assert _state(p, gen1["requests"][first]) == "REQUESTED"
    # ... the person's new decision is, and the trial completes
    (d / DECISION_FILE).write_text(json.dumps(_signed(cred, packet, notes="re-reviewed after the revocation")))
    third.decide(ask)
    assert _state(p, gen1["requests"][first]) == "GRANTED" and third.problems(p.prj) == []
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_test_denied_in_an_earlier_generation_is_asked_again_once_by_concurrent_processes(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    cred, trust = owner

    class Shiftable(QualificationTestReview):
        """D's product digest moves on by `shift` (a product change that leaves every test's binds, evidence ids
        and the suite as they were), for every process at once."""
        shift = ""

        def _basis(self, project_id):
            scope, basis = super()._basis(project_id)
            return scope, basis and basis + Shiftable.shift

    p, rec, port = _composed(store, evidence, base_registry, tmp_path, trust, cls=Shiftable)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    gen1 = port.generation(p.prj)
    packet1 = port.packet(p.prj, gen1)
    first, rest = packet1["tests"][0]["handle"], [t["handle"] for t in packet1["tests"][1:]]
    (port._gen_dir(p.prj, gen1) / DECISION_FILE).write_text(
        json.dumps(_signed(cred, packet1, {first: "DENY", **{h: "APPROVE" for h in rest}})))
    end = _resume(p)
    assert end.outcome != "DONE"
    (denied,) = [a for a in _qualification_approvals(p, "DENIED")]
    assert denied.data["subject"]["id"] == first

    # the product moves on; the denied test's binds do not: generation 2 asks it again. Two processes reconcile at
    # once (B steps while A is about to request): the project's lock makes B leave it to A
    Shiftable.shift = "+moved"
    a_proc, b_proc = _fresh(p, tmp_path, trust, cls=Shiftable), _fresh(p, tmp_path, trust, cls=Shiftable)
    real = p.cp.approvals.request

    def racing(other, unlocked=False):
        raced = {"done": False}

        def request(*args, **kw):
            if not raced["done"]:
                raced["done"] = True
                if unlocked:                       # another host: the lock does not reach it
                    other._exclusive = lambda pid: contextlib.nullcontext(True)
                other.step(p.prj)
            return real(*args, **kw)
        return request, raced

    p.cp.approvals.request, raced = racing(b_proc)
    try:
        assert len(a_proc.step(p.prj)) == 1
    finally:
        p.cp.approvals.request = real
    assert raced["done"]
    gen2 = a_proc.generation(p.prj)
    assert gen2["generation"] == 2 and set(gen2["tests"]) == {first}          # the granted tests still qualify
    assert gen2["tests"][first]["binds_digest"] == denied.data["binds_digest"]  # the same question as the denial
    (asked,) = [a for a in _qualification_approvals(p, "REQUESTED")]
    assert asked.data["subject"]["id"] == first and gen2["requests"][first] == asked.entity_id
    assert a_proc.step(p.prj) == [] and b_proc.step(p.prj) == []

    # the person denies it again; the product moves on again. Now the racing process is on another host (no lock):
    # one request is recorded (optimistic concurrency on the record), the other is the same question
    d2 = a_proc._gen_dir(p.prj, gen2)
    (d2 / DECISION_FILE).write_text(json.dumps(_signed(cred, a_proc.packet(p.prj, gen2), {first: "DENY"})))
    a_proc.decide(dict(asked.data, id=asked.entity_id))
    assert _state(p, asked.entity_id) == "DENIED"
    Shiftable.shift = "+moved twice"
    p.cp.approvals.request, raced = racing(b_proc, unlocked=True)
    try:
        a_proc.step(p.prj)
    finally:
        p.cp.approvals.request = real
    assert raced["done"]
    gen3 = a_proc.generation(p.prj)
    assert gen3["generation"] == 3 and set(gen3["tests"]) == {first}
    open_ = _qualification_approvals(p, "REQUESTED")
    assert len(open_) == 2 and gen3["requests"][first] in {a.entity_id for a in open_}
    assert a_proc.step(p.prj) == []                                           # recorded: never asked a third time

    # the person answers generation 3 (both open approvals are that one question); the trial completes
    d3 = a_proc._gen_dir(p.prj, gen3)
    (d3 / DECISION_FILE).write_text(json.dumps(_signed(cred, a_proc.packet(p.prj, gen3))))
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers, port.refused)
    assert {_state(p, a.entity_id) for a in open_} == {"GRANTED"} and not _qualification_approvals(p, "REQUESTED")
    assert _state(p, denied.entity_id) == "DENIED"


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_process_lost_while_building_a_generation_gives_no_packet_and_is_rebuilt(
        store, evidence, base_registry, tmp_path, owner, monkeypatch):  # noqa: F811
    from asmh.verify.protected_store import ProtectedTestStore
    cred, trust = owner
    crash = {"evidence": True, "record": False, "recorded": 0}
    real_rqe = ProtectedTestStore.record_qualification_evidence

    def rqe(self, *a, **kw):
        if crash["evidence"] and crash["recorded"] >= 1:
            raise ProcessLost("process lost between record_qualification_evidence calls")
        out = real_rqe(self, *a, **kw)
        crash["recorded"] += 1
        return out
    monkeypatch.setattr(ProtectedTestStore, "record_qualification_evidence", rqe)

    def arm(p):
        real_put = p.cp.engine.put_record

        def put_record(record_type, *a, **kw):
            if record_type == GENERATION_RECORD and crash["record"]:
                crash["record"] = False
                raise ProcessLost("process lost between the packet file and the generation record")
            return real_put(record_type, *a, **kw)
        p.cp.engine.put_record = put_record

    p, rec, port = _composed(store, evidence, base_registry, tmp_path, trust, arm=arm)
    reviews = tmp_path / "reviews" / p.prj
    # (1) lost after D's store recorded one test's evidence, before the packet: no generation, nothing to sign
    assert rec is None and crash["recorded"] == 1
    assert port.generation(p.prj) is None and not _qualification_approvals(p)
    assert not reviews.exists() or not list(reviews.rglob(PACKET_FILE))
    # (2) a new process is lost after the packet is written and before the generation record: the person is never
    # given a packet that no generation records
    crash["evidence"], crash["record"] = False, True
    with pytest.raises(ProcessLost):
        _fresh(p, tmp_path, trust).step(p.prj)
    assert port.generation(p.prj) is None and not _qualification_approvals(p)
    assert list(reviews.rglob("packet-*.json")) and not list(reviews.rglob(PACKET_FILE))
    # (3) the next process builds the generation again, gives the recorded packet and requests every test
    new = _fresh(p, tmp_path, trust)
    made = new.step(p.prj)
    gen = new.generation(p.prj)
    assert gen["generation"] == 1 and len(made) == len(gen["tests"]) >= 2
    packet = new.packet(p.prj, gen)                                  # the given file is the recorded packet
    assert {t["handle"] for t in packet["tests"]} == set(gen["tests"]) == set(gen["requests"])
    (new._gen_dir(p.prj, gen) / DECISION_FILE).write_text(json.dumps(_signed(cred, packet)))
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers, port.refused)
