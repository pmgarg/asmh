"""AT-FR-RL-03, AT-FR-POL-06 (CR-0132 point 3, PROPOSED: counts for no acceptance before the owner approves it): the control plane's side of the security review that a
release needs no sign-in (asmh/sched/sign_in_reviews.py). What the verification controller's service does with the signature: tests/dev/test_controller_release_gates.py.

Real: the approval service with its guards, the log, the channel in which a person signs, the signature, the rule over the sources. STAND-IN: the records from which the
sources and the release are read (given by hand). Trusts: the reviewers' register. Probed: the reviewer's own sentence, no answer, an answer without a signature, by the
author, by a service, for another commit and for sources that changed, a "no", a source that names a sign-in, a release that ended."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView
from asmh.sched import sign_in_reviews as S
from asmh.verify.api import SIGN_IN_DENIED, SIGN_IN_SUBJECT, SIGN_IN_WAITS
from asmh.verify.signed_in import signed_in_interfaces
from tests.dev import sign_in_words as SW
from tests.dev import signed_approvals as SA
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_late_owner_operations import later_machines
from tests.dev.test_phase2_research import plane, records  # noqa: F401
from tests.dev.test_phase2_research_sources import desk  # noqa: F401
from tests.dev.test_phase5_research import research  # noqa: F401

REQ = "req_01J00000000000000000000001"
IDENTITY = {"statement": "Employees must prove their identity before accessing records."}          # the reviewer's own probe: no word of the list


class Release:
    def __init__(self, f, root, monkeypatch):
        self.f, self.cp, self.state = f, f.cp, "PRE_STAGING_CHECKS"
        self.man = {"project_id": f.prj, "source_commit": "1" * 40, "source_tree": "2" * 40}
        self.wrote, self.over, self.version = ["run_1"], dict(IDENTITY), 1
        monkeypatch.setattr(S, "sign_in_facts", self.facts)
        monkeypatch.setattr(S, "makers", lambda _view, _man: {"authors": self.wrote, "reviewers": []})
        monkeypatch.setattr(S, "manifest_of", lambda _view, _rid: self.man)
        monkeypatch.setattr(S, "releases", lambda _view, _pid: [SimpleNamespace(entity_id="rel_1", state=self.state)])
        self.root = root

    def facts(self, _view, _pid, _profiles):
        reqs = {REQ: SA.requirement(REQ, version=self.version, **self.over)}
        design = SA.design(self.f.prj, {"TO-A": [f"{REQ}.AC1"]}, {REQ: self.version})
        needed = signed_in_interfaces(reqs, {REQ: {"relevant": False, "why": "the rule", "by": "RULE"}}, design, ())
        return {"needed": needed, "threat": {"models": [], "missing": ""}, "sources": (reqs, design, [])}

    def look(self, *, signs_itself=False):
        return S.sign_in_answer(self.cp, self.man, signs_itself=signs_itself)

    def open(self):
        with self.cp.store.read() as u:
            return [{"id": p.entity_id, **p.data} for p in ReadView(u).projections("approval") if p.state == "REQUESTED" and p.data["subject"]["type"] == SIGN_IN_SUBJECT]

    def sign(self, verdict="APPROVE"):
        (a,) = self.open()
        return SW.person_answers(self.cp, self.root, a, verdict=verdict)


@pytest.fixture
def release(plane, tmp_path, monkeypatch):  # noqa: F811
    later_machines(monkeypatch)
    f = plane(phase=5, enabled_phase=5)
    f.new_product()
    return Release(f, tmp_path, monkeypatch)


def test_no_word_of_a_sign_in_is_no_answer_and_a_person_is_asked_once(release):
    """AT-FR-RL-03: "Employees must prove their identity" names no word of the list. SEC-1 stays open, one person is asked, and reads the sentence itself."""
    for _ in range(3):
        assert release.look()["needed"] == [SIGN_IN_WAITS] and release.look()["review"] == {}
    (asked,) = release.open()
    assert asked["required_role"] == "reviewer" and {"run_1", "tsk_writer"} <= set(asked["authors"])
    packet = release.sign("DENY")
    (shown,) = [d for k, d in packet["content"].items() if k.startswith("record:sign_in_review_request/")]
    assert shown["requirements"][0]["statement"] == IDENTITY["statement"] and shown["commit"] == "1" * 40 and shown["interfaces"][0]["id"] == "IF-CALC"
    assert "DENY, also when you cannot tell" in packet["effect"]
    assert release.look()["needed"] == [SIGN_IN_DENIED] and release.look()["review"]["signed"]["body"]["verdict"] == "DENY"
    assert not release.open()                                    # and a "no" is not asked again


def test_a_signed_yes_closes_the_question_for_this_commit_and_these_sources_only(release):
    """AT-FR-RL-03: the honest case; another commit, and a requirement that changed, are asked about anew."""
    release.look()
    release.over = {}
    assert release.look()["needed"] == [SIGN_IN_WAITS]
    asked = release.open()
    assert len(asked) == 2                                       # the older question lapses with its sources
    with release.cp.store.read() as u:
        binds = [S.sign_in_binds(release.cp, ReadView(u), a["subject"]["id"]) for a in asked]
    assert sum(b is None for b in binds) == 1
    (now,) = [a for a, b in zip(asked, binds) if b is not None]
    release.open = lambda: [now]
    release.sign()
    got = release.look()
    assert got["needed"] == [] and got["review"]["signed"]["body"]["verdict"] == "APPROVE" and set(got["review"]) == {"packet", "signed"}
    release.man = {**release.man, "source_commit": "3" * 40}
    assert release.look()["needed"] == [SIGN_IN_WAITS]
    release.man = {**release.man, "source_commit": "1" * 40}
    assert release.look()["needed"] == []
    release.version = 2
    assert release.look()["needed"] == [SIGN_IN_WAITS]


def test_the_release_path_asks_the_service_again_once_the_person_has_answered(release, monkeypatch):
    """AT-FR-RL-03: the answer is part of what SEC-1 is asked about, so an earlier open answer does not stand for it; the signature goes along."""
    from asmh.sched import release_gates as G
    monkeypatch.setattr(G, "release_run", lambda *_: {"id": "vrun_1"})
    monkeypatch.setattr(G.ReleaseGates, "_verified", lambda *_: {("SECURITY", "SEC-2"): G.Answer("PASS", "x", {"risky": []})})
    monkeypatch.setitem(release.cp.currency_ports, release.f.prj, (None, lambda *a, **k: {}))
    monkeypatch.setattr(release.cp, "phase2", SimpleNamespace(gates=SimpleNamespace(gate_signer=lambda _pid: "the service")))
    gates = G.ReleaseGates(release.cp, file=None, more=None, targets=None)
    first = gates.adversarial(release.man)
    assert first["signed_in"] == [SIGN_IN_WAITS] and first["review"] == {} and gates.adversarial(release.man) == first
    release.sign()
    then = gates.adversarial(release.man)
    assert then["signed_in"] == [] and then["review"]["signed"]["body"]["verdict"] == "APPROVE" and then["of"] != first["of"]


def test_a_yes_without_a_signature_counts_only_where_the_plane_signs_itself(release):
    """AT-FR-RL-03: with the verification controller's service the plane hands over the signature or nothing."""
    release.cp.directory.principals["olivia-owner"] = {"kind": "human", "roles": ["owner", "reviewer"]}
    release.look()
    (a,) = release.open()
    release.cp.approvals.grant(a["id"], {"kind": "human", "id": "olivia-owner"}, a["binds_digest"])
    (why,) = release.look()["needed"]
    assert "without a signature" in why and release.look()["review"] == {}
    assert release.look(signs_itself=True)["needed"] == []


def test_neither_the_author_nor_an_agent_answers(release):
    """AT-FR-POL-06: who wrote a part of the change, and what is no person, decides nothing here."""
    release.wrote = ["run_1", "human:olivia-owner"]
    release.cp.directory.principals["olivia-owner"] = {"kind": "human", "roles": ["owner", "reviewer"]}
    release.look()
    (a,) = release.open()
    for who in ({"kind": "human", "id": "olivia-owner"}, {"kind": "service", "id": "asmh-control-plane"}, {"kind": "agent_role", "id": "run_1"}):
        with pytest.raises((PolicyDenied, PreconditionFailed)):
            release.cp.approvals.grant(a["id"], who, a["binds_digest"])
    assert release.look(signs_itself=True)["needed"] == [SIGN_IN_WAITS]


def test_nobody_is_asked_where_a_source_names_a_sign_in_and_an_ended_release_waits_for_nobody(release):
    release.over = {"statement": "A manager signs in."}
    assert "signs in" in release.look()["needed"][0] and not release.open()
    release.over = dict(IDENTITY)
    release.look()
    (a,) = release.open()
    release.state = "FAILED"
    with release.cp.store.read() as u:
        assert S.sign_in_binds(release.cp, ReadView(u), a["subject"]["id"]) is None
