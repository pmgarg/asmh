"""Checkpoint 21 cold review 2: the qualification test review (asmh.evals.test_review_packet.QualificationTestReview).

* N2-03: applied decisions are bound per test. A decision that answered a test's request (even when the decision as a
  whole was only partly applied) never answers a later request of that test: after the owner revokes the grant it
  made, the same signed file is refused with nothing applied, moved aside under a durable unique name, and only the
  person's fresh decision answers the new request. The binding is kept in the generation record, so a restarted
  process refuses it too.
* N2-04: every current critical test of the product is reconciled, not only the generation's inventory. A test kept
  outside the generation (its review qualified when the packet was built, or a generation with nothing to review)
  whose grant is revoked is asked again, in a new generation of the same product whose packet lists it, so the person
  can answer it and the trial completes (no permanent stall).
* P2-9 residual: the refusal file the person reads is written atomically and durably (tmp + fsync + rename + dir
  fsync); a process lost while writing it leaves the earlier refusal as it was.

The composed trial is the one of test_cp19_qualification_test_review / test_cp20_qualification_recovery."""
from __future__ import annotations

import json
import os

import pytest

from asmh.core.api import record_digest
from asmh.evals.test_review_packet import DECISION_FILE, REFUSAL_FILE, QualificationTestReview
from tests.dev.test_cp19_qualification_test_review import _qualification_approvals, _resume, owner  # noqa: F401
from tests.dev.test_cp20_qualification_recovery import ProcessLost, _aside, _composed, _fresh, _signed, _state
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_partly_applied_decision_never_answers_a_test_again_after_its_grant_is_revoked(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    cred, trust = owner
    person = {"id": cred.identity, "kind": "human"}
    p, rec, port = _composed(store, evidence, base_registry, tmp_path, trust)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    gen = port.generation(p.prj)
    packet, d = port.packet(p.prj, gen), port._gen_dir(p.prj, gen)
    a, b = sorted(gen["tests"])[:2]
    req_b = gen["requests"][b]
    # a process lost after requesting b but before recording it: b has no recorded request yet
    assert port._put_generation(p.prj, gen, "requests",
                                requests={k: v for k, v in gen["requests"].items() if k != b})
    gen = port.generation(p.prj)
    req_a = gen["requests"][a]
    ask = dict(next(x for x in _qualification_approvals(p) if x.entity_id == req_a).data, id=req_a)
    decision = json.dumps(_signed(cred, packet))
    mine = record_digest(json.loads(decision)["body"])          # N3-02: the digest of the signed body
    (d / DECISION_FILE).write_text(decision)
    port.decide(ask)
    # partly applied: a granted, b left for the reconciliation, the file stays
    assert _state(p, req_a) == "GRANTED" and _state(p, req_b) == "REQUESTED" and (d / DECISION_FILE).exists()

    # the owner revokes a's grant (a problem found with the test) before anything else happens
    p.cp.approvals.revoke(req_a, person)
    # (1) the decision's answered request is REVOKED: the decision can no longer be completed; refused with nothing
    # applied (b is not granted either), moved aside so a fresh signature is needed
    port.decide(ask)
    assert port.refused and "already answered" in port.refused[-1]["reason"], port.refused
    assert _state(p, req_b) == "REQUESTED" and _state(p, req_a) == "REVOKED"
    assert not (d / DECISION_FILE).exists() and len(_aside(d, "refused")) == 1
    # the binding is in the generation record: (decision digest, test, request answered)
    assert (mine, a, req_a) in {(e["decision"], e["handle"], e["approval"])
                                for e in port.generation(p.prj)["answered"]}

    # (2) a is asked again in the same generation; b's open request is taken
    port.step(p.prj)
    gen = port.generation(p.prj)
    new_a = gen["requests"][a]
    assert new_a != req_a and _state(p, new_a) == "REQUESTED" and gen["requests"][b] == req_b
    # the SAME pre-revocation decision placed again, read by a restarted process (no memory of the first): it is
    # never applied to the new request of the test it answered; nothing applied, moved aside again
    (d / DECISION_FILE).write_text(decision)
    restarted = _fresh(p, tmp_path, trust)
    restarted.decide(ask)
    assert restarted.refused and "already answered" in restarted.refused[-1]["reason"], restarted.refused
    assert _state(p, new_a) == "REQUESTED" and _state(p, req_b) == "REQUESTED"
    assert not (d / DECISION_FILE).exists() and len(_aside(d, "refused")) == 2
    assert restarted.problems(p.prj)

    # the person's fresh decision answers the new request and b; the trial completes
    (d / DECISION_FILE).write_text(json.dumps(_signed(cred, packet, notes="re-reviewed after the revocation")))
    restarted.decide(ask)
    assert _state(p, new_a) == "GRANTED" and _state(p, req_b) == "GRANTED" and _state(p, req_a) == "REVOKED"
    assert restarted.problems(p.prj) == [] and not _qualification_approvals(p, "REQUESTED")
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers, port.refused)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_kept_test_whose_grant_is_revoked_is_asked_in_a_new_generation_whose_packet_lists_it(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    cred, trust = owner
    person = {"id": cred.identity, "kind": "human"}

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
    assert len(gen1["tests"]) >= 2
    ask = dict(_qualification_approvals(p)[0].data, id=_qualification_approvals(p)[0].entity_id)
    kept = sorted(gen1["tests"])[0]
    grant1 = gen1["requests"][kept]
    p.cp.approvals.grant(grant1, person, gen1["tests"][kept]["binds_digest"])

    # the product moves on: generation 2 holds only the tests still to review; `kept` qualifies and stays outside
    Shiftable.shift = "+moved"
    seen = []
    new = _fresh(p, tmp_path, trust, cls=Shiftable, log=seen.append)
    new.step(p.prj)
    gen2 = new.generation(p.prj)
    assert gen2["generation"] == 2 and kept not in gen2["tests"] and gen2["tests"]
    (new._gen_dir(p.prj, gen2) / DECISION_FILE).write_text(json.dumps(_signed(cred, new.packet(p.prj, gen2))))
    new.decide(ask)
    assert new.problems(p.prj) == [] and not _qualification_approvals(p, "REQUESTED")

    # the owner revokes the kept test's grant; the product is unchanged. The gate refuses, and the test is asked
    # again (never a permanent stall), in a new generation whose packet lists it
    p.cp.approvals.revoke(grant1, person)
    assert new.problems(p.prj)
    made = new.step(p.prj)
    gen3 = new.generation(p.prj)
    assert len(made) == 1 and gen3["generation"] == 3 and set(gen3["tests"]) == {kept}, (made, gen3["tests"])
    (asked,) = _qualification_approvals(p, "REQUESTED")
    assert asked.data["subject"]["id"] == kept and gen3["requests"][kept] == asked.entity_id
    assert gen3["reasked"] == [kept] and kept not in gen3["kept"] and set(gen2["tests"]) <= set(gen3["kept"])
    packet3 = new.packet(p.prj, gen3)
    assert [t["handle"] for t in packet3["tests"]] == [kept]
    assert any("QUALIFICATION TEST REVIEW NEEDED" in m and "gen-3" in m for m in seen), seen
    assert new.step(p.prj) == [] and new.generation(p.prj)["generation"] == 3          # asked once, stable
    (new._gen_dir(p.prj, gen3) / DECISION_FILE).write_text(json.dumps(_signed(cred, packet3)))
    new.decide(ask)
    assert _state(p, asked.entity_id) == "GRANTED" and new.problems(p.prj) == []

    # a generation with NOTHING to review (every test qualifies): a revoked grant is asked again there too
    Shiftable.shift = "+moved twice"
    assert new.step(p.prj) == []
    gen4 = new.generation(p.prj)
    assert gen4["generation"] == 4 and gen4["tests"] == {} and gen4["packet_digest"] is None
    assert new.problems(p.prj) == []
    p.cp.approvals.revoke(asked.entity_id, person)
    assert new.problems(p.prj)
    made = new.step(p.prj)
    gen5 = new.generation(p.prj)
    assert len(made) == 1 and gen5["generation"] == 5 and set(gen5["tests"]) == {kept}, (made, gen5["tests"])
    packet5 = new.packet(p.prj, gen5)
    assert [t["handle"] for t in packet5["tests"]] == [kept]
    (new._gen_dir(p.prj, gen5) / DECISION_FILE).write_text(json.dumps(_signed(cred, packet5)))
    new.decide(ask)
    assert new.problems(p.prj) == [] and not _qualification_approvals(p, "REQUESTED")
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers, port.refused)


def test_the_refusal_file_is_written_atomically_and_durably(tmp_path, monkeypatch):
    """P2-9 residual: the refusal the person reads replaces the earlier one only whole and durably: written to a
    temporary file in the same folder, fsynced, renamed over it, then the folder fsynced. A process lost while
    writing it leaves the earlier refusal as it was and no temporary file."""
    port = object.__new__(QualificationTestReview)      # _refuse needs only these (no control plane)
    port.refused, port.log = [], (lambda m: None)
    d = tmp_path / "gen-1"
    d.mkdir()
    f, refusal = d / DECISION_FILE, d / REFUSAL_FILE
    refusal.write_text("PolicyDenied: an earlier refusal\n")
    events = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        events.append(("fsync", os.path.realpath(os.readlink(f"/proc/self/fd/{fd}"))))
        return real_fsync(fd)

    def replace(src, dst):
        events.append(("replace", os.path.realpath(src), os.path.realpath(dst)))
        return real_replace(src, dst)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    raw = b'{"body": {"format": "not a decision"}}'
    f.write_bytes(raw)
    port._refuse("prj_x", {"generation": 1}, f, raw, "PolicyDenied: a new refusal")
    assert refusal.read_text() == "PolicyDenied: a new refusal\n"
    target, folder = os.path.realpath(refusal), os.path.realpath(d)
    renames = [i for i, e in enumerate(events) if e[0] == "replace" and e[2] == target]
    assert len(renames) == 1, events
    i = renames[0]
    tmp = events[i][1]
    assert os.path.dirname(tmp) == folder and tmp != target
    assert ("fsync", tmp) in events[:i], events                      # the content is durable before the rename
    assert ("fsync", folder) in events[i + 1:], events               # the rename is durable
    assert not [x for x in d.iterdir() if x.name.endswith(".tmp")]

    # a process lost while writing the next refusal: the earlier one is intact, nothing half-written is left
    def lost(fd):
        raise ProcessLost("process lost while writing the refusal")
    monkeypatch.setattr(os, "fsync", lost)
    raw2 = b'{"body": {"format": "another bad one"}}'
    f.write_bytes(raw2)
    with pytest.raises(ProcessLost):
        port._refuse("prj_x", {"generation": 1}, f, raw2, "PolicyDenied: a refusal that was lost")
    assert refusal.read_text() == "PolicyDenied: a new refusal\n"
    assert not [x for x in d.iterdir() if x.name.endswith(".tmp")]
