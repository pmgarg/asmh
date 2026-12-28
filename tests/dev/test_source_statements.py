"""CR-0131 (PROPOSED), NFR-SE-09 for phase 4: the verification controller's signed statement of each settled merge. AT-NFR-SE-09: only a whole chain from the
source baseline that the owner authorised to exactly the released commit counts, and what nobody signed is never shown as signed.

Real: git repositories, keys, signatures, evidence store, event log, and in the last part the verification controller's service. STAND-INS: version 4 of the trust
policy (tests/dev/trust_v4.py), and before the last part the runs of a tree, given as a list. The check before a deployment: test_deploy_verifier_matrix.py."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, ValidationError, projection, record_digest
from asmh.release.statements import BuildRecords
from asmh.sched.integration.source_signing import SourceSigning
from asmh.security.api import INTEGRATION_CONTROLLER, LiveKeyRegister, SourceProvenanceLog, latest_statement, merge_chain, merge_statement, same_repository, source_statement
from asmh.thread.api import EvidenceStore
from asmh.verify import source_records as S
from asmh.verify.api import SourceSigner
from asmh.verify.controller_client import packed
from tests.dev import deploy_case as D
from tests.dev import trust_v4
from tests.dev.test_controller_service import NOW, PRJ, RUN, TVS, _publish, verified, zone  # noqa: F401 (fixtures)
from tests.dev.test_source_track import Repo

SHOP = "https://git.example.test/shop"
PLANE = {"id": INTEGRATION_CONTROLLER, "kind": "service"}


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    with pytest.MonkeyPatch.context() as m:
        return D.Signers(tmp_path_factory.mktemp("keys"), trust_v4.in_force(m))


class World:
    """The merges of one project: each a real commit, a log entry, a settled intent, and evidence about its candidate."""

    def __init__(self, at, keys):
        self.keys, self.repo, self.now, self.n = keys, Repo(at / "repo"), D.NOW, 0
        self.base = self.head = self.repo.commit("a")
        self.engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.log = SourceProvenanceLog(self.engine)
        self.store = EvidenceStore(at / "evidence.sqlite", keys.records, project_id=D.P)
        self.runs = [{"attempt": "run_1", "outcome": "PASS"}]
        self.signer = SourceSigner(D.P, SimpleNamespace(sign=lambda who, payload, kind: keys.sign(payload, who=who)), store=self.store, policy=keys.policy,
                                   runs=lambda tree, mr: self.runs, before=lambda: self.signing.signed(), now=lambda: self.now)
        self.signing = SourceSigning(self.engine, D.P, sign=lambda claim: self.signer.merge(self.repo.p, claim), records=keys.records, policy=keys.policy)

    def evidence(self, commit, **over):
        self.n += 1
        rec = D.evidence(self.n, gate="FUNCTIONALITY", **over)
        rec["subject"]["source_commit"] = commit
        self.store.append_evidence(self.keys.producer().produce(rec))
        return rec["id"]

    def merge(self, name, *, state="CONFIRMED", repo="shop", onto=None, **said):
        """A candidate that began at the first commit, so its merge into a later head is a tree of its own."""
        old = onto or self.head
        self.repo.git("checkout", "-q", "--detach", self.base)
        candidate = self.repo.commit(name)
        new = self.repo.merge(old, candidate)
        intent = f"int_{name}"
        entry = {"project_id": D.P, "repo": repo, "branch": "main", "old": old, "new": new, "tree": self.repo.tree_of(new), "parents": self.repo.parents_of(new),
                 "merge_request": f"mr_{name}", "intent_id": intent, "gate_evidence": [self.evidence(candidate)], "actor": PLANE, "at": f"2026-12-28T12:00:{self.n:02d}.000Z",
                 "candidate": candidate, "policy_version": "1", **said}
        self.log.record(**entry)
        with self.engine.store.transaction() as u:
            u.projections.put(projection("side_effect_intent", intent, state, 1, {"project_id": D.P, "kind": "MERGE"}), expected_version=0)
        self.head = new
        return entry

    def envelopes(self):
        with self.engine.store.read() as u:
            return [p.data["envelope"] for p in u.projections.list("record:source_statement")]

    def chain(self, commit=None, baseline="", **over):
        return merge_chain(self.envelopes(), self.keys.records, **{"project_id": D.P, "branch": "main", "repository": SHOP, "commit": commit or self.head,
                                                                   "baseline": self.base if baseline == "" else baseline, "revoked": self.store.revoked_ids(), **over})


@pytest.fixture
def w(tmp_path, keys, monkeypatch):
    trust_v4.in_force(monkeypatch)
    return World(tmp_path, keys)


def refused(w, words):
    said = w.signing.work()
    assert said[-1]["action"] == "SOURCE_NOT_SIGNED" and words in said[-1]["reason"], said
    return said


# --------------------------------------------------------------------------- "shall distinguish independently verified commit and tree facts from ..."
def test_the_statement_keeps_what_was_verified_apart_from_what_the_integration_controller_observed(w):
    entry = w.merge("b")
    assert w.signing.work() == [{"action": "SOURCE_SIGNED", "commit": entry["new"]}] and w.signing.work() == []
    rec = merge_statement(w.envelopes()[0], w.keys.records, project_id=D.P)
    v, o = rec["verified"], rec["observed"]
    assert v == {"commit": entry["new"], "tree": entry["tree"], "parents": entry["parents"], "old": entry["old"], "candidate": entry["candidate"],
                 "evidence": [{"id": entry["gate_evidence"][0], "digest": record_digest(w.store.get(entry["gate_evidence"][0]))}],
                 "tree_runs": [{"run": "run_1", "outcome": "PASS"}]}
    assert o["by"] == INTEGRATION_CONTROLLER and (o["repository"], o["moved"]) == ("shop", {"from": entry["old"], "to": entry["new"]})
    assert not set(v) & {"moved", "repository", "merge_request", "intent"}
    body = json.loads(base64.b64decode(w.envelopes()[0]["payload"]))
    for name, value in (("moved", o["moved"]), ("repository", "shop")):                     # an observation among the verified facts is no such statement
        with pytest.raises(ValidationError):
            source_statement({**body["predicate"]["record"], "verified": {**v, name: value}})


@pytest.mark.parametrize("said, words", [
    ({"tree": "c" * 40}, "another tree or other parents"),
    ({"candidate": "d" * 40}, "was not handed over"),
    ({"gate_evidence": ["evd_01J00000000000000000000077"]}, "not found"),
    ({"policy_version": "2"}, "the merge under 2")])
def test_what_the_log_says_and_the_commits_or_records_do_not_is_signed_by_nobody(w, said, words):
    w.merge("b", **said)
    refused(w, words)
    assert w.envelopes() == []


def test_a_tree_that_is_not_the_merge_of_the_candidate_is_not_signed(w):
    """The commit has the right parents, and somebody put another file into it."""
    w.repo.git("checkout", "-q", "--detach", w.base)
    candidate = w.repo.commit("b")
    w.repo.merge(w.base, candidate)
    (w.repo.p / "x").write_text("x")
    w.repo.git("add", "x")
    w.repo.git("commit", "-q", "--amend", "-m", "merge")
    new = w.repo.git("rev-parse", "HEAD")
    w.log.record(project_id=D.P, repo="shop", branch="main", old=w.base, new=new, tree=w.repo.tree_of(new), parents=w.repo.parents_of(new), merge_request="m",
                 intent_id="int_x", gate_evidence=[w.evidence(candidate)], actor=PLANE, at=D.iso(D.NOW), candidate=candidate, policy_version="1")
    with w.engine.store.transaction() as u:
        u.projections.put(projection("side_effect_intent", "int_x", "CONFIRMED", 1, {}), expected_version=0)
    refused(w, "is the tree")


@pytest.mark.parametrize("runs", [[], [{"attempt": "run_1", "outcome": "FAIL"}], [{"attempt": "run_1", "outcome": "PASS"}, {"attempt": "run_2", "outcome": "FAIL"}]])
def test_without_an_own_run_of_exactly_this_tree_nothing_is_signed(w, runs):
    w.merge("b")
    w.runs = runs
    refused(w, "no own run of exactly the tree")


def test_evidence_that_failed_was_revoked_or_is_about_another_commit_carries_no_merge(w):
    e = w.merge("b")
    w.store.append_revocation(w.keys.producer().revoke(e["gate_evidence"][0], "TAMPERING", {"id": D.CONTROLLER_ID, "kind": "service"}))
    refused(w, "it was revoked")
    with pytest.raises(PolicyDenied, match="it is no PASS"):
        S.evidence_facts({**e, "gate_evidence": ["x"]}, [{**w.store.get(e["gate_evidence"][0]), "id": "x", "result": {"outcome": "FAIL"}}], [], D.P)
    with pytest.raises(PolicyDenied, match="about another commit"):
        S.evidence_facts({**e, "candidate": e["new"]}, [w.store.get(e["gate_evidence"][0])], [], D.P)


@pytest.mark.parametrize("state, signs", [("CONFIRMED", True), ("RECONCILED", True), ("AUTHORIZED", False), ("DISPATCHED", False), ("OUTCOME_UNKNOWN", False), ("FAILED", False)])
def test_only_a_settled_merge_is_signed(w, state, signs):
    w.merge("b", state=state)
    assert (w.signing.work()[0]["action"] == "SOURCE_SIGNED") is signs and len(w.envelopes()) == signs
    if not signs:                                                                              # nor by the signer itself, whoever asks
        claim = {k: None for k in S.CLAIM} | {k: t() if isinstance(t, type) and t is not S.Mapping else {} for k, t in S.CLAIM.items() if not isinstance(t, tuple)}
        with pytest.raises(PolicyDenied, match="only a merge that is CONFIRMED"):
            S.claim_of({**claim, "parents": [], "gate_evidence": [], "policy_version": "1", "intent_state": state}, w.keys.policy)


# --------------------------------------------------------------------------- "The complete provenance chain shall terminate at the exact released commit ..."
def test_the_chain_ends_at_the_released_commit_and_begins_at_the_owners_baseline(w):
    es = [w.merge(n) for n in "bcd"]
    assert [x["action"] for x in w.signing.work()] == ["SOURCE_SIGNED"] * 3
    assert [r["verified"]["commit"] for r in w.chain()] == [e["new"] for e in es]
    assert [r["verified"]["commit"] for r in w.chain(commit=es[1]["new"], tree=es[1]["tree"])] == [e["new"] for e in es[:2]]
    assert [r["verified"]["commit"] for r in w.chain(baseline=es[0]["new"])] == [e["new"] for e in es[1:]]
    for over, words in (({"baseline": None}, "no source baseline is authorised"), ({"baseline": "f" * 40}, "is not the owner's baseline"),
                        ({"commit": es[0]["candidate"]}, "has no signed source provenance"), ({"baseline": w.head}, "nothing was merged after"),
                        ({"tree": es[0]["tree"]}, "names the tree"), ({"branch": "dev"}, "about the branch main"),
                        ({"repository": "https://git.example.test/fork"}, "about the repository shop"), ({"project_id": D.OTHER}, "no signed source provenance")):
        with pytest.raises(PolicyDenied, match=words):
            w.chain(**over)


def test_a_missing_link_ends_the_chain_and_the_next_merge_does_not_hide_it(w):
    w.merge("b")
    w.signing.work()
    gap = w.merge("c", state="OUTCOME_UNKNOWN")
    w.merge("d")
    said = refused(w, "is OUTCOME_UNKNOWN")
    assert len(said) == 1 and len(w.envelopes()) == 1                                           # d waits for c
    envelope = w.signer.merge(w.repo.p, claim_of(w, gap["new"], w.head))                         # and signed on its own it joins nothing
    with pytest.raises(PolicyDenied, match="follows no other one"):
        merge_chain([*w.envelopes(), envelope], w.keys.records, project_id=D.P, branch="main", repository=SHOP, commit=w.head, baseline=w.base)


def claim_of(w, old, new):
    from asmh.sched.integration.source_signing import FIELDS
    with w.engine.store.read() as u:
        rid, d = next((p.entity_id, dict(p.data)) for p in u.projections.list("record:source_provenance") if p.data["new"] == new)
    return {**{k: d.get(k) for k in FIELDS}, "repository": d["repo"], "intent_state": "CONFIRMED", "log_record": {"id": rid, "digest": record_digest(d)}}


def test_a_branch_that_went_back_is_not_signed_again(w):
    first = w.merge("b")
    w.merge("c")
    w.signing.work()
    w.merge("d", onto=first["new"])
    refused(w, "only moves forward")


def test_a_circle_or_two_statements_of_one_commit_are_refused(w, monkeypatch):
    """What the signer never makes; the check does not rest on that."""
    es = [w.merge("b"), w.merge("c")]
    w.signing.work()
    recs = w.chain()
    recs[0]["verified"].update(old=es[1]["new"], parents=[es[1]["new"], es[0]["candidate"]])
    recs[0]["observed"]["moved"]["from"] = es[1]["new"]
    recs[0]["follows"] = {"commit": es[1]["new"], "digest": record_digest(recs[1])}
    recs[1]["follows"]["digest"] = record_digest(recs[0])
    signing = SimpleNamespace(sign=lambda who, payload, kind: w.keys.sign(payload, who=who))
    circle = [S.signed(signing, r) for r in recs]
    with pytest.raises(PolicyDenied, match="."):
        merge_chain(circle, w.keys.records, project_id=D.P, branch="main", repository=SHOP, commit=w.head, baseline=w.base)
    with pytest.raises(PolicyDenied, match="two different signed statements"):
        merge_chain([*w.envelopes(), circle[1]], w.keys.records, project_id=D.P, branch="main", repository=SHOP, commit=w.head, baseline=w.base)


# --------------------------------------------------------------------------- "Historical unsigned entries shall not be represented as ... signed ..."
def test_an_entry_from_before_is_never_signed_later_and_alone_carries_nothing(w, monkeypatch):
    with monkeypatch.context() as m:
        for module in ("signer", "source_track"):
            m.setattr(f"asmh.security.{module}.active_trust_policy", lambda: {"policy_id": "asmh-trust-policy-v3", "digest": record_digest(D.POLICY)})
        old = w.merge("b")
    assert w.signing.work() == [] and w.envelopes() == []
    with pytest.raises(PolicyDenied, match="an entry of the log without a signature is none"):
        w.chain()
    with pytest.raises(PolicyDenied, match="an entry from before is not signed later"):         # nor when the control plane asks for it
        w.signer.merge(w.repo.p, claim_of(w, w.base, old["new"]))
    new = w.merge("c")
    assert w.signing.work() == [{"action": "SOURCE_SIGNED", "commit": new["new"]}]
    with pytest.raises(PolicyDenied, match="is not the owner's baseline"):
        w.chain()
    assert [r["verified"]["commit"] for r in w.chain(baseline=old["new"])] == [new["new"]]        # only the owner moves the beginning


def test_under_the_trust_policy_in_force_today_nobody_signs_source_provenance(w, tmp_path):
    w.merge("b")
    record = json.loads(base64.b64decode(w.signer.merge(w.repo.p, claim_of(w, w.base, w.head))["payload"]))["predicate"]["record"]
    with pytest.MonkeyPatch.context() as m:
        for module in ("signer", "source_track"):
            m.setattr(f"asmh.security.{module}.active_trust_policy", lambda: {"policy_id": "asmh-trust-policy-v3", "digest": record_digest(D.POLICY)})
        today = D.Signers(tmp_path)
        with pytest.raises(PolicyDenied, match="names no typed record 'source provenance'"):
            S.signed(SimpleNamespace(sign=lambda who, payload, kind: today.sign(payload, who=who)), record)
    assert SourceSigning(w.engine, D.P, sign=None, records=today.records, policy=D.POLICY).work() == []
    with pytest.raises(PolicyDenied, match="knows no signed source provenance"):
        S.claim_of(claim_of(w, w.base, w.head), D.POLICY)


# --------------------------------------------------------------------------- the newest statement
def test_the_signed_answer_about_the_newest_merge_is_refused_after_an_hour(w):
    ask = dict(project_id=D.P, branch="main", repository=SHOP)
    assert latest_statement(w.signer.latest("main", "shop"), w.keys.records, now=w.now, **ask) is None
    w.merge("b")
    last = w.merge("c")
    w.signing.work()
    said = w.signer.latest("main", "shop")
    got = latest_statement(said, w.keys.records, now=w.now + timedelta(minutes=59), **ask)
    assert got == {"commit": last["new"], "sequence": 2, "digest": record_digest(w.chain()[-1])}
    for now in (w.now + timedelta(minutes=61), w.now - timedelta(minutes=6)):
        with pytest.raises(PolicyDenied, match="ask again"):
            latest_statement(said, w.keys.records, now=now, **ask)
    with pytest.raises(PolicyDenied, match="the answer is about"):
        latest_statement(said, w.keys.records, now=w.now, **{**ask, "branch": "dev"})
    with pytest.raises(PolicyDenied, match="no LATEST statement"):                              # the one is not the other
        latest_statement(w.envelopes()[0], w.keys.records, now=w.now, **ask)
    with pytest.raises(PolicyDenied, match="no MERGE statement"):
        merge_statement(said, w.keys.records, project_id=D.P)


@pytest.mark.parametrize("name, same", [("shop", True), ("acme/shop", True), ("ACME/Shop", True), ("fork", False), ("other/shop", False), ("", False), ("op", False), ("x/acme/shop", False)])
def test_the_name_in_the_log_is_the_end_of_the_owners_address(name, same):
    assert same_repository(name, "https://github.com/acme/shop.git") is same


# --------------------------------------------------------------------------- the verification controller's own service
@pytest.fixture
def v4(monkeypatch):
    return trust_v4.in_force(monkeypatch)


@pytest.fixture
def merged(v4, zone, verified, tmp_path):  # noqa: F811
    """A candidate that the service verified and signed for, merged into a branch that moved on; `run`: the service runs a commit."""
    first = verified.verify()
    r = Repo(tmp_path / "main")
    base = r.commit("README")
    r.git("fetch", "-q", str(tmp_path / "a" / "repo"), first.candidate.commit)
    r.git("checkout", "-q", "--detach", base)
    r.git("read-tree", "-u", "--reset", first.candidate.commit)
    r.git("commit", "-q", "-m", "the candidate")
    candidate = r.git("rev-parse", "HEAD")
    r.git("checkout", "-q", "--detach", base)
    old = r.commit("NOTES")
    new = r.merge(old, candidate)

    def run(commit):
        return verified.verifier.verify(repo=r.p, commit=commit, plan=TVS.plan(project_id=PRJ), builder=TVS.BUILDER, candidate_run=RUN, verifying_run="run_v")
    ids = sorted(_publish(verified, run(candidate)).values())
    claim = {"repository": "shop", "branch": "main", "old": old, "new": new, "candidate": candidate, "tree": r.tree_of(new), "parents": r.parents_of(new), "merge_request": "mr",
             "intent_id": "int", "intent_state": "CONFIRMED", "gate_evidence": ids, "policy_version": "1.0.0", "trust_policy": trust_v4.ENTRY["digest"], "at": NOW,
             "log_record": {"id": "art", "digest": "sha256:" + "a" * 64}}
    return SimpleNamespace(repo=r, run=run, claim=claim, ids=ids, base=base, shown=[verified.kept.envelope(i) for i in ids],
                           held=packed(zone.service, r.p, new, candidate))


def test_the_service_signs_a_merge_from_its_own_runs_and_evidence_only(v4, zone, verified, merged):  # noqa: F811
    """The service has the word of the control plane for the move of the branch, and for nothing else."""
    r, run, claim, ids, old, new = merged.repo, merged.run, merged.claim, merged.ids, merged.claim["old"], merged.claim["new"]
    with pytest.raises(PolicyDenied, match="no own run of exactly the tree"):                    # it ran the candidate, not yet the merge
        verified.publisher.sign_merge(r.p, claim)
    assert run(new).outcome == "PASS"
    for said, words in (({"tree": "c" * 40}, "another tree or other parents"), ({"parents": [old]}, "another tree or other parents"),
                        ({"intent_state": "DISPATCHED"}, "only a merge that is CONFIRMED"), ({"trust_policy": record_digest(D.POLICY)}, "not signed later"),
                        ({"old": merged.base}, "is not the first of the two parents")):
        with pytest.raises(PolicyDenied, match=words):
            verified.publisher.sign_merge(r.p, {**claim, **said})
    shown = merged.shown
    foreign = {**shown[0], "signatures": [{**shown[0]["signatures"][0], "sig": base64.b64encode(b"x" * 64).decode()}]}
    for evidence, words in ((shown[:1], "rested on"), ([*shown[1:], foreign], "evidence that this service signed")):
        with pytest.raises(PolicyDenied, match=words):
            zone.service.job("source_provenance", {"repository": merged.held, "claim": claim, "evidence": evidence})
    assert verified.publisher.latest_merge("main", "shop") and not [e for e in zone.controller.entries(PRJ) if e["kind"] == "SOURCE"]
    envelope = verified.publisher.sign_merge(r.p, claim)
    records = BuildRecords(v4, LiveKeyRegister(zone.sz.records), require_project_keys=True)
    rec = merge_statement(envelope, records, project_id=PRJ)
    assert rec["verified"]["tree"] == r.tree_of(new) and [e["id"] for e in rec["verified"]["evidence"]] == ids and len(rec["verified"]["tree_runs"]) == 1
    assert merge_statement(verified.publisher.sign_merge(r.p, claim), records, project_id=PRJ) == rec      # asked again after a lost answer
    got = latest_statement(verified.publisher.latest_merge("main", "shop"), records, project_id=PRJ, branch="main", repository=SHOP, now=datetime.now(timezone.utc))
    assert got == {"commit": new, "digest": record_digest(rec), "sequence": 1}
