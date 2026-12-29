"""CR-0131 (PROPOSED), NFR-SE-09 for phase 4: the verification controller's signed statement of each settled merge. AT-NFR-SE-09: only a whole chain from the
source baseline that the owner authorised to exactly the released commit counts, and what nobody signed is never shown as signed.

Real: git repositories, keys, signatures, evidence store, event log, and in the last part the verification controller's service. STAND-INS: version 4 of the trust
policy (tests/dev/trust_v4.py), before the last part what is approved and which attempt ran (World.held), and in the last part the sandbox in which the
service runs the whole product (`product_says`). The check before a deployment: test_deploy_verifier_matrix.py."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, ValidationError, projection, record_digest, thaw
from asmh.release.statements import BuildRecords
from asmh.sched.integration.source_signing import SourceSigning
from asmh.security.api import INTEGRATION_CONTROLLER, LiveKeyRegister, SourceProvenanceLog, latest_statement, merge_chain, merge_statement, same_repository, source_statement
from asmh.thread.api import EvidenceStore
from asmh.verify import source_records as S
from asmh.verify.api import SourceSigner
from asmh.verify.controller_client import RemoteProduct, packed
from asmh.verify.controller_orders import REVOCATION as S_REVOKED
from tests.dev import deploy_case as D
from tests.dev import trust_v4
from tests.dev import test_controller_gates as GATES
from tests.dev.test_controller_gates import gate  # noqa: F401 (fixture)
from tests.dev.test_controller_service import MANIFEST, NOW, PRJ, TVS, zone  # noqa: F401 (fixture)
from tests.dev.test_source_track import Repo

SHOP = "https://git.example.test/shop"
AC1, AC2 = f"{D.REQ}.AC1", f"{D.REQ}.AC2"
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
        self.attempts: dict[str, dict] = {}                                                 # attempt id -> what ran, of the plane's own records
        self.later: list[str] = []
        self.must = S.Must({"TO-1": (AC1,)}, (), frozenset(), False)
        self.published: dict[str, str] = {}
        self.signer = SourceSigner(D.P, SimpleNamespace(sign=lambda who, payload, kind: keys.sign(payload, who=who)), store=self.store, policy=keys.policy,
                                   held=self.held, before=lambda: self.signing.signed(), now=lambda: self.now)
        self.signing = SourceSigning(self.engine, D.P, sign=lambda claim: self.signer.merge(self.repo.p, claim), records=keys.records, policy=keys.policy)

    def evidence(self, commit, shows=AC1, tree=None, attempt=None, **over):
        """Of obligation TO-1 on a commit, or of a gate item (`shows`) on a tree."""
        self.n += 1
        rec = D.evidence(self.n, **over)
        about = {"requirement": {"id": D.REQ, "version": 1, "criterion_id": shows}} if tree is None else {"gate_item": {"gate": "QUALITY", "item": shows}}
        rec["subject"] = {"source_commit": commit, "artifact_digests": [D.FILE if tree is None else record_digest({"git_tree": tree})], **about}
        rec |= {"scope": "CRITERION", "obligation_id": "TO-1"} if tree is None else {}
        self.store.append_evidence(self.keys.producer().produce(rec))
        self.published[rec["id"]] = attempt
        return rec["id"]

    def held(self, claim, facts, repo):
        rows = [{**S.evidence_row(r), "attempt": self.published[r["id"]]} for r in self.store.all_evidence()]
        return S.Held(self.must, self.attempts.get(claim["integration"].get("attempt_id")), self.later, rows, None, D.POL)

    def verify_merge(self, name, old, candidate, tree, task="tsk_1"):
        """The integration attempt: the prospective merge, its evidence and that of the gates."""
        prospective, aid = self.repo.git("commit-tree", tree, "-p", old, "-p", candidate, "-m", "prospective"), f"art_{name}"
        self.attempts[aid] = {"id": aid, "run": f"run_{name}", "commit": prospective, "tree": tree, "parents": [old, candidate], "task": task, "outcome": "PASS"}
        self.whole = {"MERGE": self.evidence(prospective, attempt=aid), **{g: self.evidence(candidate, g, tree) for g in S.GATES}}
        return {"digest": D.POL, "attempt_id": aid, "commit": prospective}

    def merge(self, name, *, state="CONFIRMED", repo="shop", onto=None, **said):
        """A candidate that began at the first commit, so its merge into a later head is a tree of its own."""
        old = onto or self.head
        self.repo.git("checkout", "-q", "--detach", self.base)
        candidate = self.repo.commit(name)
        new = self.repo.merge(old, candidate)
        intent, tree = f"int_{name}", self.repo.tree_of(new)
        mine = self.evidence(candidate)
        entry = {"project_id": D.P, "repo": repo, "branch": "main", "old": old, "new": new, "tree": tree, "parents": self.repo.parents_of(new), "task": "tsk_1",
                 "integration": self.verify_merge(name, old, candidate, tree), "merge_request": f"mr_{name}", "intent_id": intent, "gate_evidence": [mine], "actor": PLANE, "at": f"2026-12-28T12:{self.n // 60:02d}:{self.n % 60:02d}.000Z",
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
                 "integration": {"attempt": "art_b", "run": "run_b", "commit": entry["integration"]["commit"], "task": "tsk_1", "outcome": "PASS"},
                 "mandatory": [{"shows": s, "on": on, "id": i, "digest": record_digest(w.store.get(i)), "outcome": "PASS"} for s, on, i in (
                     (f"TO-1#{AC1}", "CANDIDATE", entry["gate_evidence"][0]), (f"TO-1#{AC1}", "MERGE", w.whole["MERGE"]), *((g, "MERGE", w.whole[g]) for g in S.GATES))]}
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
                 intent_id="int_x", gate_evidence=[w.evidence(candidate)], actor=PLANE, at=D.iso(D.NOW), candidate=candidate, policy_version="1", task="tsk_1",
                 integration=w.verify_merge("x", w.base, candidate, w.repo.tree_of(new)))
    with w.engine.store.transaction() as u:
        u.projections.put(projection("side_effect_intent", "int_x", "CONFIRMED", 1, {}), expected_version=0)
    refused(w, "is the tree")


# --------------------------------------------------------------------------- "shall bind the exact integration attempt and its complete applicable mandatory evidence"
def _attempt(w, **over):
    aid = next(iter(w.attempts))
    w.attempts[aid] = {**w.attempts[aid], **over}


def _elsewhere(w):
    """A run that met the same tree: of a commit with the old head alone as its parent."""
    a = next(iter(w.attempts.values()))
    _attempt(w, commit=w.repo.git("commit-tree", a["tree"], "-p", a["parents"][0], "-m", "another"), parents=a["parents"][:1])


def _gone(w, what):
    w.store.append_revocation(w.keys.producer().revoke(w.whole[what], "TAMPERING", {"id": D.CONTROLLER_ID, "kind": "service"}))


ATTEMPTS = {
    "it has no such attempt": (lambda w: w.attempts.clear(), "no own integration attempt art_b"),
    "another attempt than the merge was authorised on": (lambda w: _attempt(w, id="art_other"), "no own integration attempt art_b"),
    "a run of the same tree in another commit": (_elsewhere, "and the merge names"),
    "a merge of other commits with the same tree": (lambda w: _attempt(w, parents=["1" * 40, "2" * 40]), "it is no merge of"),
    "a run of another tree": (lambda w: _attempt(w, tree="c" * 40), "ran the tree"),
    "a run for another task": (lambda w: _attempt(w, task="tsk_2"), "was for the task tsk_2"),
    "it failed": (lambda w: _attempt(w, outcome="FAIL"), "ended FAIL"),
    "a later run of the same merge failed": (lambda w: w.later.append("FAIL"), "was followed by a run"),
    "no evidence of it": (lambda w: w.published.update({w.whole["MERGE"]: "art_other"}), f"TO-1#{AC1} on the merge: none"),
    "revoked evidence of it": (lambda w: _gone(w, "MERGE"), f"TO-1#{AC1} on the merge: none"),
    "revoked evidence of a gate": (lambda w: _gone(w, "ARC-3"), "ARC-3 on the merge: none"),
    "a criterion that nothing shows": (lambda w: setattr(w, "must", S.Must({"TO-1": (AC1, AC2)}, (), frozenset(), False)), f"TO-1#{AC2} on the candidate: none"),
    "another obligation that nothing shows": (lambda w: setattr(w, "must", S.Must({"TO-1": (AC1,), "TO-2": (AC1,)}, (), frozenset(), False)), f"TO-2#{AC1} on the candidate: none"),
    "a journey that nobody ran": (lambda w: setattr(w, "must", S.Must({"TO-1": (AC1,)}, (("TO-9", AC2),), frozenset(), False)), f"TO-9#{AC2} on the candidate: none"),
    "a constraint that nobody evaluated": (lambda w: setattr(w, "must", S.Must({"TO-1": (AC1,)}, (), frozenset({"con_1@1"}), False)), "CONSTRAINTS on the merge: none"),
    "a product that nobody ran": (lambda w: setattr(w, "must", S.Must({"TO-1": (AC1,)}, (), frozenset(), True)), "PRODUCT on the merge: none"),
    "a task without an obligation": (lambda w: setattr(w, "must", S.Must({}, (), frozenset(), False)), "the task has no obligation"),
}


@pytest.mark.parametrize("name", ATTEMPTS)
def test_an_unrelated_run_or_an_incomplete_selection_establishes_no_verified_merge(w, name):
    """In each case the log, the commits and the evidence that the merge decision named are all right, and there is an own run of exactly this tree."""
    w.merge("b")
    change, words = ATTEMPTS[name]
    change(w)
    refused(w, words)
    assert w.envelopes() == []


@pytest.mark.parametrize("item, outcome, signs", [("QLT-1", "UNVERIFIABLE", True), ("QLT-1", "FAIL", False), ("ARC-1", "FAIL", False)])
def test_a_gate_that_failed_is_no_verified_merge_and_one_that_is_open_is_named_as_open(w, item, outcome, signs):
    e = w.merge("b")
    newest = w.evidence(e["candidate"], item, e["tree"], result={"outcome": outcome, "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []})
    if not signs:
        refused(w, f"{item} on the merge: {outcome}")
        return
    assert w.signing.work()[0]["action"] == "SOURCE_SIGNED"
    assert [(m["id"], m["outcome"]) for m in w.chain()[0]["verified"]["mandatory"] if m["shows"] == item] == [(newest, outcome)]


def test_evidence_under_another_policy_bundle_than_the_one_in_force_is_none(w):
    e = w.merge("b")
    w.evidence(e["candidate"], "QLT-1", e["tree"], policy_bundle={"version": "2", "digest": "sha256:" + "2" * 64})
    refused(w, "under another policy bundle than the one in force")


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
        rid, d = next((p.entity_id, thaw(p.data)) for p in u.projections.list("record:source_provenance") if p.data["new"] == new)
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
def op(n=1):
    return f"bld_{n:032x}"


def test_the_signed_answer_is_for_one_operation_and_at_most_an_hour(w):
    ask = dict(project_id=D.P, branch="main", repository=SHOP, operation=op())
    assert latest_statement(w.signer.latest("main", "shop", op()), w.keys.records, now=w.now, **ask) is None
    w.merge("b")
    last = w.merge("c")
    w.signing.work()
    said = w.signer.latest("main", "shop", op(2))
    got = latest_statement(said, w.keys.records, now=w.now + timedelta(minutes=59), **{**ask, "operation": op(2)})
    assert got == {"commit": last["new"], "sequence": 2, "digest": record_digest(w.chain()[-1])}
    whole = latest_statement(w.signer.latest("main", SHOP, op(3)), w.keys.records, now=w.now, **{**ask, "operation": op(3)})
    assert whole == got                                                                         # by the owner's address: never "none was merged" for another spelling
    for now in (w.now + timedelta(minutes=61), w.now - timedelta(minutes=6)):
        with pytest.raises(PolicyDenied, match="ask again"):
            latest_statement(said, w.keys.records, now=now, **{**ask, "operation": op(2)})
    with pytest.raises(PolicyDenied, match="the answer is about"):
        latest_statement(said, w.keys.records, now=w.now, **{**ask, "branch": "dev", "operation": op(2)})
    with pytest.raises(PolicyDenied, match="no LATEST statement"):                              # the one is not the other
        latest_statement(w.envelopes()[0], w.keys.records, now=w.now, **ask)
    with pytest.raises(PolicyDenied, match="no MERGE statement"):
        merge_statement(said, w.keys.records, project_id=D.P)


def test_an_answer_that_was_issued_before_establishes_nothing_by_replay(w):
    """A minute old, well signed, and true when it was given: then came another merge. The next operation asks again and gets the new head."""
    ask = dict(project_id=D.P, branch="main", repository=SHOP, now=w.now + timedelta(minutes=1))
    w.merge("b")
    w.signing.work()
    old = w.signer.latest("main", "shop", op(1))
    second = w.merge("c")
    w.signing.work()
    for operation in (op(2), "", None):
        with pytest.raises(PolicyDenied, match="given for another operation"):
            latest_statement(old, w.keys.records, operation=operation, **ask)
    assert latest_statement(w.signer.latest("main", "shop", op(2)), w.keys.records, operation=op(2), **ask)["commit"] == second["new"]
    with pytest.raises(PolicyDenied, match="has its answer already"):
        w.signer.latest("main", "shop", op(2))
    for odd in ("", "bld_1", op() + "0", None, "BLD_" + "0" * 32):
        with pytest.raises(ValidationError, match="one operation of the asker"):
            w.signer.latest("main", "shop", odd)


@pytest.mark.parametrize("which, what", [(0, "MERGE"), (0, "QLT-1"), (1, "MERGE")])
def test_a_revocation_ends_the_authority_of_the_head_and_of_what_follows(w, which, what):
    """Not after an hour: at once, also when the evidence is of an earlier merge, and also by the chain itself."""
    w.merge("b")
    first = w.whole
    w.merge("c")
    w.signing.work()
    assert w.signer.latest("main", "shop", op(1)) and len(w.chain()) == 2
    w.whole = (first, w.whole)[which]
    _gone(w, what)
    with pytest.raises(PolicyDenied, match="rests on evidence that was revoked"):
        w.signer.latest("main", "shop", op(2))
    with pytest.raises(PolicyDenied, match="rests on evidence that was revoked"):
        w.chain()


@pytest.mark.parametrize("name, same", [("shop", True), ("acme/shop", True), ("ACME/Shop", True), ("fork", False), ("other/shop", False), ("", False), ("op", False), ("x/acme/shop", False)])
def test_the_name_in_the_log_is_the_end_of_the_owners_address(name, same):
    assert same_repository(name, "https://github.com/acme/shop.git") is same


# --------------------------------------------------------------------------- the verification controller's own service
@pytest.fixture
def v4(monkeypatch):
    return trust_v4.in_force(monkeypatch)


@pytest.fixture
def steps(v4, zone, gate, monkeypatch):  # noqa: F811
    """A candidate that the service verified and signed for, and a branch that moved on meanwhile; then, one by one, what a merge of the two needs."""
    from asmh.verify import controller_product as P
    git, c = gate.git, gate.candidate()
    git("checkout", "-q", "--detach", gate.target)
    (gate.repo / "notes.md").write_text("moved on\n")
    git("add", "notes.md")
    git("commit", "-q", "-m", "moved on")
    old = gate.target = git("rev-parse", "HEAD")
    tree = git("merge-tree", "--write-tree", old, c.commit).splitlines()[0]
    prospective, new = (git("commit-tree", tree, "-p", old, "-p", c.commit, "-m", m) for m in ("prospective", "merge"))
    c.tree = tree                                                 # what the merge into the branch as it is now would be
    shown = gate.verify(c)
    w = SimpleNamespace(repo=gate.repo, git=git, old=old, new=new, tree=tree, prospective=prospective, candidate=c.commit, shown=shown, verdict="PASS",
                        ids=[_id(e) for e in shown], held=packed(zone.service, gate.repo, new, c.commit), publisher=gate.publisher, tasks=gate.tasks)
    w.claim = {"repository": "shop", "branch": "main", "old": old, "new": new, "candidate": c.commit, "tree": tree, "parents": [old, c.commit], "merge_request": "mr",
               "intent_id": "int", "intent_state": "CONFIRMED", "gate_evidence": sorted(w.ids), "policy_version": "1.0.0", "trust_policy": trust_v4.ENTRY["digest"], "at": NOW,
               "log_record": {"id": "art", "digest": "sha256:" + "a" * 64}, "task": GATES.TASK, "integration": {}}

    def attempt(commit=prospective):
        """A whole verification of the commit by the service, with its signed evidence: {attempt_id, commit}."""
        first = _id(gate.verify(SimpleNamespace(commit=commit, tree=tree))[0])
        return {"attempt_id": next(e["attempt"] for e in zone.controller.entries(PRJ) if e.get("evidence") == first), "commit": commit}

    def judge(**lies):
        on = SimpleNamespace(commit=c.commit, tree=tree)
        assert gate.architecture(on, GATES.decision(), **lies)["outcomes"] | gate.quality(on, **lies)["outcomes"] == dict.fromkeys(S.GATES, "PASS")

    def product(verdict="PASS"):
        monkeypatch.setattr(P, "run_product", lambda candidate, manifest, *a, **kw: ({"journeys": []}, {"verdict": verdict, "reasons": []}, {}, None, []))
        monkeypatch.setattr(P, "docker_image_id", lambda tag: "sha256:1")
        RemoteProduct(zone.service).run(gate.repo, prospective, {"project_id": PRJ, "requirements_digest": D.POL, "manifest": MANIFEST}, None, packaged=False, replay=False,
                                        judge=None, browser=False)
    w.attempt, w.judge, w.product = attempt, judge, product
    w.sign = lambda **said: w.publisher.sign_merge(w.repo, {**w.claim, **said})
    return w


def _id(envelope):
    return json.loads(base64.b64decode(envelope["payload"]))["predicate"]["id"]


@pytest.fixture
def merged(steps):
    steps.claim["integration"] = steps.attempt()
    steps.judge()
    steps.product()
    return steps


def test_the_service_signs_a_merge_only_with_its_exact_attempt_and_all_mandatory_evidence(v4, zone, steps):  # noqa: F811
    """The caller names what it likes; what is missing is found by the service itself, in its own ledger."""
    w = steps
    with pytest.raises(PolicyDenied, match="no own integration attempt None"):                   # it ran the candidate, not yet the merge
        w.sign()
    other = w.attempt(w.git("commit-tree", w.tree, "-p", w.old, "-m", "the same tree"))           # a whole and passing run of exactly this tree
    with pytest.raises(PolicyDenied, match="it is no merge of"):
        w.sign(integration=other)
    mine = w.claim["integration"] = w.attempt()
    with pytest.raises(PolicyDenied, match="and the merge names"):
        w.sign(integration={**mine, "commit": w.new})
    with pytest.raises(PolicyDenied, match="ARC-1 on the merge: none; ARC-3 on the merge: none; QLT-1 on the merge: none; PRODUCT on the merge: none"):
        w.sign()
    w.judge()
    with pytest.raises(PolicyDenied, match="not complete: PRODUCT on the merge: none"):
        w.sign()
    w.product("FAIL")
    with pytest.raises(PolicyDenied, match="PRODUCT on the merge: FAIL"):
        w.sign()
    w.product()
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] == "SOURCE"]
    assert w.sign()["signatures"]


def test_the_service_signs_a_merge_from_its_own_runs_and_evidence_only(v4, zone, merged):  # noqa: F811
    """The service has the word of the control plane for the move of the branch, and for nothing else."""
    w, claim = merged, merged.claim
    for said, words in (({"tree": "c" * 40}, "another tree or other parents"), ({"parents": [w.old]}, "another tree or other parents"),
                        ({"intent_state": "DISPATCHED"}, "only a merge that is CONFIRMED"), ({"trust_policy": record_digest(D.POLICY)}, "not signed later"),
                        ({"old": w.git("rev-parse", w.old + "^")}, "is not the first of the two parents"), ({"task": "tsk_other"}, "none of the build tasks")):
        with pytest.raises(PolicyDenied, match=words):
            w.sign(**said)
    foreign = {**w.shown[0], "signatures": [{**w.shown[0]["signatures"][0], "sig": base64.b64encode(b"x" * 64).decode()}]}
    for evidence, words in ((w.shown[:1], "rested on"), ([*w.shown[1:], foreign], "evidence that this service signed")):
        with pytest.raises(PolicyDenied, match=words):
            zone.service.job("source_provenance", {"repository": w.held, "claim": claim, "evidence": evidence, "tasks": w.tasks, "accepted": []})
    assert w.publisher.latest_merge("main", "shop", op(9)) and not [e for e in zone.controller.entries(PRJ) if e["kind"] == "SOURCE"]
    envelope = w.sign()
    records = BuildRecords(v4, LiveKeyRegister(zone.sz.records), require_project_keys=True)
    rec = merge_statement(envelope, records, project_id=PRJ)
    v = rec["verified"]
    assert v["tree"] == w.tree and [e["id"] for e in v["evidence"]] == sorted(w.ids) and v["integration"]["attempt"] == claim["integration"]["attempt_id"]
    tests = [f"{o}#{c}" for o, cs in sorted(GATES.WANT.items()) for c in cs]
    assert sorted((m["shows"], m["on"]) for m in v["mandatory"]) == sorted(
        [(t, on) for t in tests for on in ("CANDIDATE", "MERGE")] + [(x, "MERGE") for x in (*S.GATES, "PRODUCT")])
    assert {e["id"] for e in v["evidence"]} == {m["id"] for m in v["mandatory"] if m["on"] == "CANDIDATE"}
    assert merge_statement(w.sign(), records, project_id=PRJ) == rec                              # asked again after a lost answer
    ask = dict(project_id=PRJ, branch="main", repository=SHOP, now=datetime.now(timezone.utc))
    said = w.publisher.latest_merge("main", "shop", op(1))
    assert latest_statement(said, records, operation=op(1), **ask) == {"commit": w.new, "digest": record_digest(rec), "sequence": 1}
    with pytest.raises(PolicyDenied, match="given for another operation"):
        latest_statement(said, records, operation=op(2), **ask)
    with pytest.raises(PolicyDenied, match="has its answer already"):
        w.publisher.latest_merge("main", "shop", op(1))
    # the ledger's line of a revocation (how the owner's signed order writes it: test_controller_orders.py)
    zone.controller.ledger(PRJ, {"kind": S_REVOKED, "evidence": next(m["id"] for m in v["mandatory"] if m["shows"] == "QLT-1")})
    for ask_again in (lambda: w.publisher.latest_merge("main", "shop", op(3)), w.sign):
        with pytest.raises(PolicyDenied, match="was revoked|QLT-1 on the merge: none"):
            ask_again()


def test_what_was_approved_since_is_mandatory_too(v4, zone, merged):  # noqa: F811
    """The design in force gains an obligation of this task's criterion before the merge is signed: the old selection is incomplete now."""
    from tests.dev import signed_approvals as SA
    w = merged
    SA.show(zone.service, SA.requirement(TVS.REQ), GATES.small(), obligations={**GATES.WANT, "TO-NEW": [TVS.C1]}, interfaces=GATES.compilation()["interfaces"], day=1)
    with pytest.raises(PolicyDenied, match="TO-NEW#.* on the candidate: none; TO-NEW#.* on the merge: none"):
        w.sign()
