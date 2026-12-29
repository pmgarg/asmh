"""CR-0130 (PROPOSED: counts for no acceptance before the owner approves it). AT-FR-RL-02, NFR-SE-09: the build service signs as a release only what the owner's
baseline or the verification controller's signed merges show to be the project's source (asmh/release/source_proof.py).

Real: the signatures, the keys, the trust record, the statements. STAND-IN: version 4 of the trust policy (tests/dev/trust_v4.py), without which no merge can be shown.
Trusts: the owner's key, the controller's key, the state of the service. Probed: absent, empty, older copy, altered together with its metadata, another place; an answer
that is true and was given to an earlier question; the loss of the service's state."""
from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from asmh.core.api import PolicyDenied, ReadView, Unavailable, canonical_json, record_digest
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.release import source_proof as S
from asmh.release.source_proof import SourceProof
from asmh.release.trust import signed_body
from asmh.sched.integration.source_signing import statements
from asmh.security.api import merge_statement, source_statement
from asmh.verify.typed_records import TYPED_RECORD_PREDICATE
from tests.dev import deploy_case as D
from tests.dev import trust_v4
from tests.dev.deploy_case import ssh_sign
from tests.dev.owner_signing import owner_key
from tests.dev.source_words import begin

UNMERGED = "9" * 40


@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    with pytest.MonkeyPatch.context() as m:
        return D.Signers(tmp_path_factory.mktemp("v4"), trust_v4.in_force(m))


HISTORY = {D.BASE: [], D.C1: [D.BASE], D.C2: [D.BASE, D.C1]}          # what each commit stands on


class World:
    def __init__(self, at, signers):
        self.s, self.at, self.now, self.gone = signers, at, D.NOW, []
        self.owner = ReviewerTrust(ReviewerRegister([*signers.owner.register.entries, owner_key()[0]]))
        self.case = D.Case(at, signers).make()
        with self.case.store.read() as u:
            self.merges = statements(ReadView(u), D.P)
        self.source = self.service()

    def service(self):
        return SourceProof(self.at / "sources.json", owner=lambda: self.owner, policy=self.s.policy, records=self.s.records, revoked=lambda: self.gone, now=lambda: self.now)

    def trust(self, *, key=None, **over):
        record = {**self.case.trust, **over}
        return {"record": record, "signed_by": {"identity": "owner-1", "key_id": self.s.key_id}, "signature": ssh_sign(key or self.s.owner_key, signed_body(record))}

    def latest(self, operation, count=2, *, who=D.CONTROLLER_ID, branch=D.BRANCH, repository=D.REPO):
        """The verification controller's answer when so many merges are settled."""
        chain = [merge_statement(e, self.s.records, project_id=D.P) for e in self.merges][:count]
        last = {"commit": chain[-1]["verified"]["commit"], "digest": record_digest(chain[-1]), "sequence": chain[-1]["sequence"]} if chain else None
        return self.s.sign(canonical_json(source_statement({"format": "asmh-source-provenance/1", "kind": "LATEST", "project_id": D.P, "branch": branch, "repository": repository,
                                                            "operation": operation, "signed_at": D.iso(self.now), "latest": last})), who=who)

    def proof(self, **over):
        return {"trust": self.trust(), "merges": self.merges, "history": None, **over}

    def begun(self, proof, **how):
        """The owner signs the number that the service names in its refusal; what was handed over with it."""
        with pytest.raises(PolicyDenied, match="knows no earlier release") as e:
            self.source.asks(D.P, repository=D.REPO, branch=D.BRANCH, commit=D.BASE, tree=D.T1, proof=proof)
        return {**proof, "history": begin(str(e.value), proof["trust"]["record"], **{"project": D.P, "at": self.now, **how})}

    def question(self, commit=D.C2, tree=D.T2, proof=None, **over):
        return self.source.asks(D.P, **{"repository": D.REPO, "branch": D.BRANCH, "commit": commit, "tree": tree, "proof": proof or self.proof(), **over})

    def ask(self, commit=D.C2, tree=D.T2, proof=None, *, count=2, answer=None, stands_on=None, **over):
        """A whole build: the question, then the answer of this moment. `answer(operation)`: what is handed over in its place."""
        asked = self.question(commit, tree, proof, **over)
        self.source.shown(asked["operation"], self.latest(asked["operation"], count) if answer is None else answer(asked["operation"]),
                          contains=(HISTORY.get(commit, []) if stands_on is None else stands_on).__contains__)


@pytest.fixture
def new(tmp_path, signers, monkeypatch):
    """The service has built nothing of this project."""
    trust_v4.in_force(monkeypatch)
    return World(tmp_path, signers)


@pytest.fixture
def w(new):
    """The owner began the history, and the first release was of the baseline."""
    new.ask(D.BASE, D.T1, new.begun(new.proof(merges=[])), count=0)
    return new


def test_the_newest_settled_merge_and_the_owners_baseline_are_the_projects_source(w):
    w.ask(D.BASE, D.T1, w.proof(merges=[]), count=0)                                   # nothing is merged yet
    w.ask(D.C1, D.T1, count=1)
    w.ask()
    w.ask()                                                                            # the same release is built again


REFUSED = {
    "a commit that was never merged": (lambda w: {"commit": UNMERGED}, "has no signed source provenance"),
    "only the control plane's word": (lambda w: {"proof": {"trust": {}, "merges": [], "history": None}}, "has no version"),
    "a proof with a word more": (lambda w: {"proof": {**w.proof(), "merged": True}}, "was only named"),
    "no answer about the newest merge": (lambda w: {"answer": lambda op: None}, "no signed answer"),
    "a merge that is not the newest": (lambda w: {"commit": D.C1, "tree": D.T1}, "is not the newest settled merge"),
    "the owner's baseline after a merge": (lambda w: {"commit": D.BASE, "tree": D.T1}, "was merged after it"),
    "a merge while the controller knows of none": (lambda w: {"count": 0}, "is not the newest settled merge"),
    "no statements": (lambda w: {"proof": w.proof(merges=[])}, "has no signed source provenance"),
    "a gap in the statements": (lambda w: {"proof": w.proof(merges=w.merges[1:])}, "without a gap"),
    "another tree than was merged": (lambda w: {"tree": D.T1}, "names the tree"),
    "the answer about another branch": (lambda w: {"answer": lambda op: w.latest(op, branch="dev")}, "the answer is about"),
    "a true answer that nothing was merged, about a part of the name": (lambda w: {"commit": D.BASE, "tree": D.T1, "count": 0, "answer": lambda op: w.latest(op, 0, repository="shop")},
                                                                       "in other words"),
    "a true answer that nothing was merged, about a fork": (lambda w: {"commit": D.BASE, "tree": D.T1, "answer": lambda op: w.latest(op, 0, repository=D.REPO + "-fork")}, "the answer is about"),
    "the answer to another question": (lambda w: {"answer": lambda op: w.latest("bld_" + "0" * 32)}, "another operation"),
    "a baseline that a stranger signed": (lambda w: {"commit": UNMERGED, "proof": w.proof(trust=w.trust(key=w.s.stranger_key, source_baseline=UNMERGED))}, "signature invalid"),
    "a baseline changed after it was signed": (lambda w: {"commit": UNMERGED, "proof": w.proof(trust={**w.trust(), "record": {**w.case.trust, "source_baseline": UNMERGED}})}, "signature invalid"),
    "another repository": (lambda w: {"repository": D.REPO + "-fork"}, "another repository or branch"),
    "another branch": (lambda w: {"branch": "dev"}, "another repository or branch"),
    "a record of another project": (lambda w: {"proof": w.proof(trust=w.trust(project_id=D.OTHER))}, "is for"),
    "a record without a baseline": (lambda w: {"commit": None, "proof": w.proof(trust=w.trust(source_baseline=None))}, "was only named"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_a_source_that_nothing_signed_shows_is_refused(w, name):
    change, words = REFUSED[name]
    before = w.source.state.read_text()
    with pytest.raises(PolicyDenied, match=words):
        w.ask(**change(w))
    assert w.source.state.read_text() == before
    w.ask()                                                                            # and the honest one is not in its way


def test_an_answer_that_the_build_service_signed_itself_is_refused(w, monkeypatch):
    monkeypatch.setitem(w.s.service.record_signers, TYPED_RECORD_PREDICATE, frozenset({D.BUILD_IDENTITY}))       # a signing service that would sign it
    with pytest.raises(PolicyDenied):
        w.ask(answer=lambda op: w.latest(op, who=D.BUILD_IDENTITY))


def test_the_source_is_checked_against_the_newest_merge_at_the_time_of_the_signature(w, monkeypatch):
    """CR-0130, the reviewer's sentence: "An earlier signed latest-source statement shall not establish currency merely because it is less than one hour old." A second merge
    settles while the first is built; the answer that was true a minute before says nothing any more."""
    first = w.question(D.C1, D.T1)
    true_then = w.latest(first["operation"], 1)
    w.source.shown(first["operation"], true_then, contains=HISTORY[D.C1].__contains__)       # the honest case: nothing was merged meanwhile
    w.now += timedelta(minutes=1)
    with pytest.raises(PolicyDenied, match="another operation"):                              # the next build of the same commit gets the same words
        w.ask(D.C1, D.T1, answer=lambda op: true_then)
    with pytest.raises(PolicyDenied, match="no open question"):                              # and its own question is over
        w.source.shown(first["operation"], true_then, contains=HISTORY[D.C1].__contains__)
    with pytest.raises(PolicyDenied, match="is not the newest settled merge"):               # what the controller says now
        w.ask(D.C1, D.T1)
    late, clock = w.question(), [S.time.monotonic()]
    monkeypatch.setattr(S.time, "monotonic", lambda: clock[0])
    clock[0] += S.ANSWER_S + 1
    with pytest.raises(PolicyDenied, match="no open question"):                              # an answer that comes too late
        w.source.shown(late["operation"], w.latest(late["operation"]), contains=HISTORY[D.C2].__contains__)
    asked = w.question()
    w.source = w.service()
    with pytest.raises(PolicyDenied, match="no open question"):                              # nor after a new start
        w.source.shown(asked["operation"], w.latest(asked["operation"]), contains=HISTORY[D.C2].__contains__)
    w.ask()


def test_a_new_baseline_counts_only_when_it_stands_on_the_newest_merge(w):
    w.ask()
    anew = w.proof(trust=w.trust(version=2, source_baseline=UNMERGED), merges=[])
    with pytest.raises(PolicyDenied, match="was merged after it"):
        w.ask(UNMERGED, D.T1, anew)
    w.ask(UNMERGED, D.T1, anew, stands_on=[D.C1, D.C2])


def test_evidence_that_the_owner_withdrew_shows_no_merge(w):
    w.gone = [D.MERGED["id"]]
    with pytest.raises(PolicyDenied, match="revoked|withdrawn"):
        w.ask()
    w.gone = ["evd_01J00000000000000000000009"]
    w.ask()


def test_after_the_loss_of_its_history_nothing_is_signed_until_the_owner_signs_anew(w):
    """CR-0130: "Loss of the build service's recorded source history shall require independently verified recovery or fresh owner authorisation before release signing
    resumes." An older baseline, whose signature is good, was enough before."""
    older = w.proof(merges=[])
    w.ask()
    w.source.state.unlink()
    for commit, tree, proof in ((D.BASE, D.T1, older), (D.C2, D.T2, None)):
        with pytest.raises(PolicyDenied, match="the history was lost. Nothing is signed until"):
            w.ask(commit, tree, proof)
    proof = w.begun(w.proof())
    w.source = w.service()                                                                   # the number stays the same until it is signed
    w.ask(proof=proof)
    w.source.state.unlink()
    with pytest.raises(PolicyDenied, match="names another history"):                         # what the owner signed for the first loss is no word on the second
        w.ask(proof=proof)


BEGINS = {
    "a stranger's key": (lambda w: {"key": owner_key("mallory")}, "not registered"),
    "another number": (lambda w: {"history": "hst_" + "0" * 32}, "another history"),
    "another trust record": (lambda w: {"trust": "sha256:" + "0" * 64}, "another trust record"),
    "a word more": (lambda w: {"sequence": 1}, "another history or another trust record"),
    "another project": (lambda w: {"project": D.OTHER}, "project"),
    "another operation": (lambda w: {"operation": "end"}, "authorized 'end'"),
    "yesterday's signature": (lambda w: {"at": D.NOW - timedelta(days=1)}, "not in force"),
    "a signature for a week": (lambda w: {"hours": 168}, "longer than")}


@pytest.mark.parametrize("name", BEGINS)
def test_a_history_begins_only_with_the_owners_signature_over_this_loss_and_this_record(new, name):
    change, why = BEGINS[name]
    proof = new.begun(new.proof(merges=[]), **change(new))
    with pytest.raises(PolicyDenied, match=why):
        new.ask(D.BASE, D.T1, proof, count=0)
    new.ask(D.BASE, D.T1, new.begun(new.proof(merges=[])), count=0)


def test_what_was_built_is_not_followed_by_something_older(w):
    first = w.proof(merges=[])
    w.ask(D.C1, D.T1, count=1)
    with pytest.raises(PolicyDenied, match="later source"):
        w.ask(D.BASE, D.T1, first, count=0)
    w.ask()
    w.source = w.service()                                                             # started again
    for commit, proof, count in ((D.C1, None, 1), (D.BASE, first, 0), (D.BASE, {**first, "trust": w.trust(version=2)}, 0)):         # a new record with the old baseline is no new baseline
        with pytest.raises(PolicyDenied, match="later source"):
            w.ask(commit, D.T1, proof, count=count)
    w.ask(UNMERGED, D.T1, w.proof(trust=w.trust(version=2, source_baseline=UNMERGED), merges=[]), stands_on=[D.C2])         # the owner began anew
    with pytest.raises(PolicyDenied, match="version 1 was handed over"):
        w.ask()
    with pytest.raises(PolicyDenied, match="another baseline before"):
        w.ask(D.BASE, D.T1, {**first, "trust": w.trust(version=2)})


@pytest.mark.parametrize("text", ["", "[]", "{\"x\": 1}", "{\"projects\": {\"x\": {\"trust\": 1}}, \"open\": {}}", "{\"projects\": {}}"])
def test_a_state_that_cannot_be_read_builds_nothing(w, text):
    w.source.state.write_text(text)
    with pytest.raises(Unavailable):
        w.ask()


def test_under_the_policy_in_force_only_the_baseline_can_be_shown(tmp_path):
    """Version 3 of the trust policy has no signed merges, so until the owner approves version 4 an ordinary merge gets no release."""
    signers = D.Signers(tmp_path)
    w = World(tmp_path, signers)
    proof = w.begun(w.proof(merges=[]))
    about = {"project_id": D.P, "repository": D.REPO, "branch": D.BRANCH, "commit": D.BASE, "tree": D.T1, "proof": proof}
    assert w.source.asks(**about) is None
    w.source.shown(None, None, contains=[].__contains__, about=about)
    with pytest.raises(PolicyDenied, match="not the baseline"):
        w.source.asks(**{**about, "commit": D.C2, "tree": D.T2})
