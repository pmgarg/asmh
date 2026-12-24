"""K2 guard evidence_current_signed (T12) over B's signed evidence store: only signed, CURRENT controller evidence of
the candidate under verification, with the outcome the obligation set claims, lets a task reach SUCCEEDED."""
from __future__ import annotations

import dataclasses
import json
import sqlite3

import pytest

from asmh.thread.api import (EvidenceProducer, EvidenceStore, evidence_current_signed, evidence_guards,
                             sign_revocation)
from tests.dev.test_evidence import COMMIT, CURRENT, record, signer, verifier, producer  # noqa: F401

CTRL = "asmh-verification-controller"
E1, E2, E3 = "evd_01J00000000000000000000001", "evd_01J00000000000000000000002", "evd_01J00000000000000000000003"


def task(observed, kind="IMPLEMENTATION", by=CTRL, candidate=COMMIT):
    return {"kind": kind, "project_id": record()["project_id"],
            "obligation_set": {"by": by, "candidate": candidate, "expected": [], "observed": observed}}


def ob(eid, outcome="PASS", current=True, channel="CONTROLLER_OBSERVED"):
    return {"obligation_id": "ob-1", "evidence_id": eid, "outcome": outcome, "current": current, "channel": channel}


@pytest.fixture
def store(tmp_path, producer, verifier):  # noqa: F811
    s = EvidenceStore(tmp_path / "ev.sqlite", verifier, project_id=record()["project_id"])
    s.append_evidence(producer.produce(record()))
    s.append_evidence(producer.produce(record(id=E2, result={"outcome": "FAIL", "details": "1/3",
                                                             "logs_digest": "sha256:" + "6" * 64, "gaps": []})))
    yield s
    s.close()


def test_signed_current_evidence_passes(store):
    ok, why = evidence_current_signed(task([ob(E1), ob(E2, "FAIL")]), store, CURRENT)
    assert ok, why


def test_missing_or_unrecorded_evidence_blocks(store):
    assert evidence_current_signed(task([]), store, CURRENT) == (False, "no evidence")
    assert evidence_current_signed(task([], kind="REVIEW"), store, CURRENT)[0]
    assert not evidence_current_signed(task([ob(E1)], by="builder"), store, CURRENT)[0]
    assert not evidence_current_signed({"kind": "IMPLEMENTATION"}, store, CURRENT)[0]
    ok, why = evidence_current_signed(task([ob("evd_01J000000000000000000000ZZ")]), store, CURRENT)
    assert not ok and "not signed evidence" in why
    assert not evidence_current_signed(task([ob(E1)]), None, CURRENT)[0]


def test_claimed_outcome_must_match_the_signed_record(store):
    ok, why = evidence_current_signed(task([ob(E2, "PASS")]), store, CURRENT)
    assert not ok and "signed evidence says FAIL" in why


def test_stale_revoked_and_other_candidate_evidence_blocks(store, signer):  # noqa: F811
    ok, why = evidence_current_signed(task([ob(E1)]), store, dataclasses.replace(CURRENT, environment_digest="x"))
    assert not ok and "STALE" in why and "environment" in why
    ok, why = evidence_current_signed(task([ob(E1)], candidate="b" * 40), store, CURRENT)
    assert not ok and "another candidate" in why
    store.append_revocation(sign_revocation(signer, CTRL, E1, "VERIFIER_DEFECT", {"id": CTRL, "kind": "service"}))
    ok, why = evidence_current_signed(task([ob(E1)]), store, CURRENT)
    assert not ok and "REVOKED" in why


def test_forged_row_written_behind_the_store_is_not_signed_evidence(store, tmp_path):
    """Someone with database access inserts an evidence row whose envelope is not validly signed: the guard reads it
    through the store, which re-verifies, so it does not count."""
    raw = sqlite3.connect(tmp_path / "ev.sqlite")
    (env,) = raw.execute("SELECT envelope FROM evidence WHERE evidence_id = ?", (E2,)).fetchone()
    e = json.loads(env)
    e["signatures"][0]["sig"] = e["signatures"][0]["sig"][::-1]
    raw.execute("INSERT INTO evidence (record_id, kind, evidence_id, subject_key, outcome, signer, payload_digest, "
                "envelope) VALUES (?,?,?,?,?,?,?,?)", (E3, "EVIDENCE", E3, "k", "PASS", CTRL, "d", json.dumps(e)))
    raw.close()
    ok, why = evidence_current_signed(task([ob(E3)]), store, CURRENT)
    assert not ok and "not signed evidence" in why


def test_candidate_reported_and_not_current_observations_are_left_to_obligation_guards(store):
    assert evidence_current_signed(task([ob(E1), ob("evd_01J000000000000000000000ZZ", channel="CANDIDATE_REPORTED"),
                                         ob("evd_01J000000000000000000000ZY", current=False)]), store, CURRENT)[0]


class _Provenance:
    """The guard's view as ReadView.field_writer answers it (checkpoint 30: T12 asks who last changed the task's
    obligation set): the set on the task, written by `actor`."""

    def __init__(self, data, actor):
        self.data, self.actor = data, actor

    def field_writer(self, entity_type, entity_id, key):
        return self.data[key], self.actor


def test_guard_registry_entry(store):
    g = evidence_guards(lambda pid: store, lambda pid, d: CURRENT)["evidence_current_signed"]
    data = task([ob(E1)])

    def ctx(view):
        return type("C", (), {"entity": type("E", (), {"data": data, "entity_id": "tsk_01J00000000000000000000001"})(),
                              "command": type("K", (), {"project_id": None})(), "view": view})()
    assert g(ctx(_Provenance(data, {"id": CTRL, "kind": "service"})))[0]
    g2 = evidence_guards(lambda pid: None, lambda pid, d: CURRENT)["evidence_current_signed"]
    assert not g2(ctx(_Provenance(data, {"id": CTRL, "kind": "service"})))[0]
    # checkpoint 30: the set must be the controller's own record (another writer, or no provenance: refused)
    ok, why = g(ctx(_Provenance(data, {"id": "asmh-control-plane", "kind": "service"})))
    assert not ok and "not by the verification controller" in why
    ok, why = g(ctx(None))
    assert not ok and "provenance" in why


def test_producer_is_only_the_controller(signer):  # noqa: F811
    assert EvidenceProducer(signer).identity == CTRL


def test_signed_envelopes_are_served_verified_for_replay(store, signer, verifier, tmp_path):  # noqa: F811
    """A's replay re-verifies signatures itself: envelope() and revocation_envelopes() return the stored signed
    envelopes, each verified before it is served; a tampered row is refused, not served."""
    env = store.envelope(E1)
    assert verifier.verify_evidence(env).record["id"] == E1
    env["payload"] = "x"                                                    # a copy: the store is unchanged
    assert verifier.verify_evidence(store.envelope(E1)).record["id"] == E1
    with pytest.raises(Exception, match="not found"):
        store.envelope(E3)
    assert store.revocation_envelopes() == []
    store.append_revocation(sign_revocation(signer, CTRL, E1, "VERIFIER_DEFECT", {"id": CTRL, "kind": "service"}))
    (rev,) = store.revocation_envelopes()
    assert verifier.verify_revocation(rev).record["evidence_id"] == E1
    raw = sqlite3.connect(tmp_path / "ev.sqlite")
    (e2,) = raw.execute("SELECT envelope FROM evidence WHERE evidence_id = ?", (E2,)).fetchone()
    bad = json.loads(e2)
    bad["signatures"][0]["sig"] = bad["signatures"][0]["sig"][::-1]
    raw.execute("INSERT INTO evidence (record_id, kind, evidence_id, subject_key, outcome, signer, payload_digest, "
                "envelope) VALUES (?,?,?,?,?,?,?,?)", (E3, "EVIDENCE", E3, "k", "PASS", CTRL, "d", json.dumps(bad)))
    raw.close()
    with pytest.raises(Exception):  # noqa: B017 - the verifier's own refusal type
        store.envelope(E3)
