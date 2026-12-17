"""Checkpoint 20 review CP20-01: the qualification test review is recoverable across process loss.

The packet is a durable generation (record:qualification_review <project>: packet digest, basis, complete approval
inventory). These tests drive the composed trial of test_cp19_qualification_test_review and inject crashes:

* while approvals are being requested (only some exist): a new process reconciles the rest, never twice;
* while a signed decision is being applied (only some approvals decided): a new process finishes the batch against
  the ORIGINAL packet (a rebuild would leave out the test already granted and no longer match the signature), keeps
  the committed decision, and the trial reaches DONE;
* a changed basis makes a new generation that keeps the committed review, marks a superseded request STALE and
  refuses a decision signed for the earlier packet, another project's packet or a contradicting verdict.

The crash is an exception raised inside the approval service at the named point; the conductor does not catch it (it
is no refusal), so the run ends there with whatever was committed. The test then uses a fresh QualificationTestReview
(no memory of the first) as the new process would, and drives the same trial on from committed state."""
from __future__ import annotations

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


class ProcessLost(RuntimeError):
    """The process died at this point (nothing after it ran)."""


def _fresh(p, tmp_path, trust, inner=None):
    """The port as a NEW process composes it: no memory of the packet, the requests or the decisions."""
    return QualificationTestReview(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
                                   product_qualification=p.plane.product_qualification,
                                   vacuity_executor=p.cp.vacuity_executor, inner=inner, log=lambda m: None)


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
                  product_qualification=p.plane.product_qualification, vacuity_executor=p.cp.vacuity_executor,
                  log=lambda m: None)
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
