"""What an approval of a release binds of the evidence of its gates (FR-RL-02; found by the path test: a scanner was replaced while a release waited,
so its gates held the old answer beside the new one, and no approval of it could ever hold). Handmade records; the rule is the deployment verifier's."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.release.api import deciding
from asmh.release import deploy_verifier
from asmh.sched import release_machine as M

OLD, NEW, OTHER = "evd_old", "evd_new", "evd_other"


def record(i, outcome, at, item="SEC-1"):
    return {"id": i, "created_at": at, "result": {"outcome": outcome}, "test_suite": {"suite_id": f"asmh-release-gates/{item}"},
            "subject": {"gate_item": {"gate": "SECURITY", "item": item}}}


class Store(dict):
    revoked: tuple = ()

    def revoked_ids(self):
        return set(self.revoked)


def bound(monkeypatch, store, stale=()):
    monkeypatch.setattr(deploy_verifier, "stale_reasons", lambda r, current: ["another suite"] if r["id"] in stale else [])
    monkeypatch.setattr(M, "manifest_of", lambda view, rid: {"artifacts": [{"digest": "sha256:a"}], "requirement_versions": []})
    monkeypatch.setattr(M, "manifest_digest", lambda view, rid: "sha256:m")
    rows = {"release": NS(entity_id="rel_1", state="PRE_STAGING_CHECKS", data={"project_id": "prj_1"}),
            "record:gate_status": NS(data={"gates": {"SECURITY": {"evidence_ids": sorted(store)}, "DATA": {"evidence_ids": ["evd_late"]}}})}
    gates = NS(catalogue=NS(gates={"SECURITY": {"stage": "PRE_STAGING"}, "DATA": {"stage": "PRE_PRODUCTION"}}))
    machine = M.ReleaseMachine(NS(_gates={"prj_1": gates}))
    machine.deciding = lambda view, rid, ids: deciding(store, None, ids)
    return machine.binds(NS(projection=lambda kind, i: rows[kind]), "rel_1")["evidence_ids"]


@pytest.mark.parametrize("old, stale", [("UNVERIFIABLE", ()), ("PASS", (OLD,)), ("FAIL", (OLD,))], ids=["decided nothing", "of an older scanner", "a refusal of an older scanner"])
def test_an_answer_that_a_newer_one_replaced_is_not_bound(monkeypatch, old, stale):
    """AT-FR-RL-02"""
    assert bound(monkeypatch, Store({OLD: record(OLD, old, "1"), NEW: record(NEW, "PASS", "2"), OTHER: record(OTHER, "PASS", "1", "SEC-2")}), stale) == [NEW, OTHER]


def test_of_two_answers_that_both_pass_the_newer_one_is_bound(monkeypatch):
    """AT-FR-RL-02, CR-0137: found by the whole release: the sign-in question was answered, a check that had passed was signed again, and the approval held
    both; the verification service rightly calls the older one replaced, so the deployer refused every approval of this release."""
    assert bound(monkeypatch, Store({OLD: record(OLD, "PASS", "1"), NEW: record(NEW, "PASS", "2")})) == [NEW]


def test_a_pass_about_another_file_or_another_duty_is_no_successor(monkeypatch):
    """AT-FR-RL-02"""
    def about(i, at, **more):
        r = record(i, "PASS", at)
        return {**r, "subject": {**r["subject"], **more.pop("subject", {})}, **more}
    store = Store({"evd_a": about("evd_a", "1", obligation_id="obl_1"), "evd_b": about("evd_b", "2", obligation_id="obl_2"),
                   "evd_c": about("evd_c", "3", subject={"artifact_digests": ["sha256:b"]})})
    assert bound(monkeypatch, store) == ["evd_a", "evd_b", "evd_c"]


@pytest.mark.parametrize("store, stale", [
    ({OLD: record(OLD, "FAIL", "1"), NEW: record(NEW, "PASS", "2")}, ()), ({OLD: record(OLD, "PASS", "1"), OTHER: record(OTHER, "PASS", "2", "SEC-2")}, (OLD,))],
    ids=["a refusal that still counts", "stale and nothing newer about the item"])
def test_what_still_counts_or_has_no_successor_stays_bound(monkeypatch, store, stale):
    """AT-FR-RL-02: leaving it out would hide it from the person who approves and from the verifier."""
    assert bound(monkeypatch, Store(store), stale) == sorted(store)
