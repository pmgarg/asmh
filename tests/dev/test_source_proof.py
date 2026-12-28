"""CR-0130 (PROPOSED: counts for no acceptance before the owner approves it). AT-FR-RL-02, NFR-SE-09: the build service signs as a release only what the owner's
baseline or the verification controller's signed merges show to be the project's source (asmh/release/source_proof.py).

Real: the signatures, the keys, the trust record, the statements. STAND-IN: version 4 of the trust policy (tests/dev/trust_v4.py), without which no merge can be shown.
Trusts: the owner's key, the controller's key, the state of the service. Probed: absent, empty, older copy, altered together with its metadata, another place."""
from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from asmh.core.api import PolicyDenied, ReadView, Unavailable, canonical_json
from asmh.release.source_proof import SourceProof
from asmh.release.trust import signed_body
from asmh.sched.integration.source_signing import statements
from asmh.security.api import merge_statement, source_statement
from asmh.verify.typed_records import TYPED_RECORD_PREDICATE
from asmh.verify.source_records import latest_record
from tests.dev import deploy_case as D
from tests.dev import trust_v4
from tests.dev.deploy_case import ssh_sign

UNMERGED = "9" * 40


@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    with pytest.MonkeyPatch.context() as m:
        return D.Signers(tmp_path_factory.mktemp("v4"), trust_v4.in_force(m))


class World:
    def __init__(self, at, signers):
        self.s, self.at, self.now = signers, at, D.NOW
        self.case = D.Case(at, signers).make()
        with self.case.store.read() as u:
            self.merges = statements(ReadView(u), D.P)
        self.source = self.service()

    def service(self):
        return SourceProof(self.at / "sources.json", owner=lambda: self.s.owner, policy=self.s.policy, records=self.s.records, now=lambda: self.now)

    def trust(self, *, key=None, **over):
        record = {**self.case.trust, **over}
        return {"record": record, "signed_by": {"identity": "owner-1", "key_id": self.s.key_id}, "signature": ssh_sign(key or self.s.owner_key, signed_body(record))}

    def latest(self, count=2, *, who=D.CONTROLLER_ID, branch=D.BRANCH):
        chain = [merge_statement(e, self.s.records, project_id=D.P) for e in self.merges][:count]
        return self.s.sign(canonical_json(source_statement(latest_record(D.P, branch, "shop", chain, D.iso(self.now)))), who=who)

    def proof(self, count=2, **over):
        return {"trust": self.trust(), "merges": self.merges, "latest": self.latest(count), **over}

    def ask(self, commit=D.C2, tree=D.T2, proof=None, **over):
        self.source.shown(D.P, **{"repository": D.REPO, "branch": D.BRANCH, "commit": commit, "tree": tree, "proof": proof or self.proof(), **over})


@pytest.fixture
def w(tmp_path, signers, monkeypatch):
    trust_v4.in_force(monkeypatch)
    return World(tmp_path, signers)


def test_the_newest_settled_merge_and_the_owners_baseline_are_the_projects_source(w):
    w.ask(D.BASE, D.T1, {"trust": w.trust(), "merges": [], "latest": None})           # nothing is merged yet
    w.ask(D.C1, D.T1, w.proof(1))
    w.ask()
    w.ask()                                                                            # the same release is built again


REFUSED = {
    "a commit that was never merged": (lambda w: {"commit": UNMERGED}, "is not the newest settled merge"),
    "only the control plane's word": (lambda w: {"proof": {"trust": {}, "merges": [], "latest": None}}, "has no version"),
    "a proof with a word more": (lambda w: {"proof": {**w.proof(), "merged": True}}, "was only named"),
    "no answer about the newest merge": (lambda w: {"proof": w.proof(latest=None)}, "no signed answer"),
    "a merge that is not the newest": (lambda w: {"commit": D.C1, "tree": D.T1}, "is not the newest settled merge"),
    "no statements": (lambda w: {"proof": w.proof(merges=[])}, "has no signed source provenance"),
    "a gap in the statements": (lambda w: {"proof": w.proof(merges=w.merges[1:])}, "without a gap"),
    "another tree than was merged": (lambda w: {"tree": D.T1}, "names the tree"),
    "the answer about another branch": (lambda w: {"proof": w.proof(latest=w.latest(branch="dev"))}, "the answer is about"),
    "a baseline that a stranger signed": (lambda w: {"commit": UNMERGED, "proof": w.proof(trust=w.trust(key=w.s.stranger_key, source_baseline=UNMERGED))}, "signature invalid"),
    "a baseline changed after it was signed": (lambda w: {"commit": UNMERGED, "proof": w.proof(trust={**w.trust(), "record": {**w.case.trust, "source_baseline": UNMERGED}})}, "signature invalid"),
    "another repository": (lambda w: {"repository": D.REPO + "-fork"}, "another repository or branch"),
    "another branch": (lambda w: {"branch": "dev"}, "another repository or branch"),
    "a record of another project": (lambda w: {"proof": w.proof(trust=w.trust(project_id=D.OTHER))}, "is for"),
    "a record without a baseline": (lambda w: {"commit": None, "proof": w.proof(trust=w.trust(source_baseline=None))}, "is not the newest"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_a_source_that_nothing_signed_shows_is_refused(w, name):
    change, words = REFUSED[name]
    with pytest.raises(PolicyDenied, match=words):
        w.ask(**change(w))
    assert not w.source.state.exists()
    w.ask()                                                                            # and the honest one is not in its way


def test_an_answer_that_the_build_service_signed_itself_is_refused(w, monkeypatch):
    monkeypatch.setitem(w.s.service.record_signers, TYPED_RECORD_PREDICATE, frozenset({D.BUILD_IDENTITY}))       # a signing service that would sign it
    with pytest.raises(PolicyDenied):
        w.ask(proof=w.proof(latest=w.latest(who=D.BUILD_IDENTITY)))


def test_an_old_answer_about_the_newest_merge_is_refused(w):
    proof = w.proof()
    w.now += timedelta(minutes=61)
    with pytest.raises(PolicyDenied, match="ask again"):
        w.ask(proof=proof)


def test_what_was_built_is_not_followed_by_something_older(w):
    first, merged = {"trust": w.trust(), "merges": [], "latest": None}, w.proof(1)
    w.ask(D.C1, D.T1, copy.deepcopy(merged))
    with pytest.raises(PolicyDenied, match="later source"):
        w.ask(D.BASE, D.T1, first)
    w.ask()
    w.source = w.service()                                                             # started again
    for commit, proof in ((D.C1, merged), (D.BASE, first), (D.BASE, {**first, "trust": w.trust(version=2)})):         # a new record with the old baseline is no new baseline
        with pytest.raises(PolicyDenied, match="later source"):
            w.ask(commit, D.T1, proof)
    w.ask(UNMERGED, D.T1, {"trust": w.trust(version=2, source_baseline=UNMERGED), "merges": [], "latest": None})         # the owner began anew
    with pytest.raises(PolicyDenied, match="version 1 was handed over"):
        w.ask()
    with pytest.raises(PolicyDenied, match="another baseline before"):
        w.ask(D.BASE, D.T1, {**first, "trust": w.trust(version=2)})


@pytest.mark.parametrize("text", ["", "[]", "{\"x\": 1}", "{\"x\": {\"trust\": 1}}"])
def test_a_state_that_cannot_be_read_builds_nothing(w, text):
    w.source.state.write_text(text)
    with pytest.raises(Unavailable):
        w.ask()


def test_under_the_policy_in_force_only_the_baseline_can_be_shown(tmp_path):
    """Version 3 of the trust policy has no signed merges, so until the owner approves version 4 an ordinary merge gets no release."""
    signers = D.Signers(tmp_path)
    case, source = D.Case(tmp_path, signers).make(), None
    source = SourceProof(tmp_path / "s.json", owner=lambda: signers.owner, policy=signers.policy, records=signers.records, now=lambda: D.NOW)
    trust = {"record": case.trust, "signed_by": {"identity": "owner-1", "key_id": signers.key_id}, "signature": ssh_sign(signers.owner_key, signed_body(case.trust))}
    about = {"repository": D.REPO, "branch": D.BRANCH, "proof": {"trust": trust, "merges": [], "latest": None}}
    source.shown(D.P, commit=D.BASE, tree=D.T1, **about)
    with pytest.raises(PolicyDenied, match="not the baseline"):
        source.shown(D.P, commit=D.C2, tree=D.T2, **about)
