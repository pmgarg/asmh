"""S3.3.1 (FR-KN-03, AT-FR-KN-03) and S3.2.2 (FR-KN-02, AT-FR-KN-02) on the composed plane: proposals through the real run API and pipeline,
verification with signed evidence, the knowledge round, the owner's decisions, and what the real context builder then shows an agent.

STAND-IN: the context builder is asmh.context.api.TaskContext with its call to asmh.thread.api.context_entries answered by
asmh.knowledge.api.context_entries, which is the change asked of the owner of asmh/context (one import and ``now=``)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import asmh.thread.api as thread_api
from asmh.adapters.api import proposal_kinds_for
from asmh.adapters.trial import context_model_port
from asmh.context.api import BundleStore, TaskContext, plane_protected_of
from asmh.core.api import Conflict, PolicyDenied, PreconditionFailed, SqliteStateStore, Unavailable, ValidationError, new_id, thaw
from asmh.knowledge import api as K
from asmh.sched.integration.worker import merge_checks
from asmh.thread.api import evidence_status
from asmh.verify.api import CONTROLLER
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_at_project_memory_context import PROFILE_DOC, _bundle, _memory, _Plane, _Project
from tests.dev.test_integration_flow import (C1, C2, RUN_KEYS, RUNTIME, VERIFIER, AllowAll, Clock, Evidence, _policy_engine,  # noqa: F401
                                             verify)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_runflow import MODEL

SIGNED = {"decided_by": "olivia", "authorization": "sha256:" + "a" * 64}
LESSON = "expenses above 1000 need a second approver"        # no evidence of a run shows this: a person decides


class P:
    def __init__(self, registry, tmp, producer, verifier):
        self.evidence = Evidence(producer, verifier, tmp)
        self.store = SqliteStateStore(tmp / "state.db")
        self.p = _Plane(self.store, Clock(), policy_engine=_policy_engine(registry, self.store), evidence=self.evidence)
        ids = self.p.cp.run_identity(RUN_KEYS, "k1")
        self.ids = ids
        self.b2 = self.endpoints()
        self.a = _Project(self.p, ids, self.b2)
        checks = merge_checks(self.p.eng, evidence_store_of=self.evidence.store, evidence_status=evidence_status,
                              current_versions_of=self.evidence.versions, policy_allows=lambda a, b: True, policy_version=lambda: "1")
        self.k = K.KnowledgeService(self.p.eng, clock=self.p.clock.iso, evidence_of=checks.evidence, versions_of=lambda pid, commit: self.versions[commit],
                                    revoked=lambda pid: self.evidence.revoked())
        self.versions = {C1: {"fastapi": "0.115.2", "pydantic": "2.9.0"}, C2: {}}          # what each commit declares
        self.bundles = BundleStore()
        self.ctx = TaskContext(self.store, bundles=self.bundles, model_of=context_model_port(lambda task: (MODEL, None), None, PROFILE_DOC),
                               gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                               protected_of=plane_protected_of(self.store, self.p.cp.protected_store_of, CONTROLLER,
                                                               qa_reference_of=lambda pid: [], grader_material_of=lambda pid: []))

    def endpoints(self):
        return self.p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=self.ids,
                                       pipeline=self.p.cp.proposal_pipeline(decide=self.p.cp.policy_engine.decide))

    @property
    def prj(self): return self.a.prj

    def propose(self, text=LESSON, kind="LESSON", **more):
        from tests.dev.test_integration_flow import _b2_call
        a = self.a
        r = _b2_call(self.p, self.b2, "proposals", a.run, a.bearer, {
            "task_id": a.impl, "proposal_id": new_id("prp"), "kind": "memory.propose", "target": {"entity": "memory"},
            "body": {"data_class": "SPEC", "entry_kind": kind, "origin_run": a.run, "text": text, **more}})
        with self.store.read() as u:
            rows = [p for p in u.projections.list("record:memory_entry") if p.data.get("text") == text]
        assert rows, r
        return rows[-1].entity_id

    def finish(self, outcome="PASS", run=None, candidate=C1):
        """The task's run ends and the verification controller records its verdict on the candidate."""
        a = self.a
        self.p.fire("task", a.impl, "T06", RUNTIME, token=self.p.proj("task", a.impl).data["lease_token"])
        verify(self.p, a.impl, outcome, candidate=candidate)
        self.p.controller_record(a.impl, verification_job={"by": VERIFIER["id"], "run_id": run or a.run, "candidate": candidate})
        if outcome == "PASS":
            self.p.fire("task", a.impl, "T12", VERIFIER)

    def checks_again(self, outcome="PASS", candidate=C1):
        """The verification controller looks at the product once more; the signed evidence carries the time of the plane."""
        real, now = self.evidence.producer, self.p.clock.iso()
        self.evidence.producer = SimpleNamespace(produce=lambda rec: real.produce({**rec, "created_at": now}))
        try:
            verify(self.p, self.a.impl, outcome, candidate=candidate)
        finally:
            self.evidence.producer = real
        self.p.controller_record(self.a.impl, verification_job={"by": VERIFIER["id"], "run_id": self.a.run, "candidate": candidate})

    def check(self, *versions): return {"run": self.a.run, "criterion": self.criterion, "versions": list(versions)}

    @property
    def criterion(self):
        """The one criterion that the evidence of the run is about."""
        return thaw(self.p.proj("task", self.a.impl).data["requirement_refs"])[0]["id"] + ".AC1"

    def proven(self, *versions): return K.proven_sentence(self.criterion, versions)

    def approve(self, eid, text="b", **more):
        """The owner reads the entry and signs it."""
        return self.k.decide(self.prj, "promote", {"entry": eid, "digest": K.entry_digest(self.entry(eid)), "reason": "true", **more},
                             {**SIGNED, "authorization": "sha256:" + text * 64})

    def entry(self, eid): return self.k.entries.get(eid)

    def round(self): return [(x["entry"], x["action"]) for x in self.k.round(self.prj)]

    def shown(self): return _memory(_bundle(self.ctx, self.bundles, self.a))

    def served(self, keep_days=None):
        """What the context builder's read serves, of all kinds the lifecycle knows (the form in force may name fewer)."""
        now = self.p.clock.iso()
        return [e.entry_id for e in K.servable(self.k.entries.entries(self.prj), now=now, keep_days=keep_days)]


@pytest.fixture
def s(base_registry, tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    x = P(base_registry, tmp_path, producer, verifier)
    real = thread_api.context_entries
    monkeypatch.setattr(thread_api, "context_entries", lambda u, pid, **kw: K.context_entries(u, pid, now=x.p.clock.iso(), **kw)
                        if not kw.get("max_chars") == 2**62 else real(u, pid, **kw))
    yield x
    x.store.close()
    x.evidence.close()


# ------------------------------------------------------------------------------------------ AT-FR-KN-03
def test_at_fr_kn_03_an_agents_observation_reaches_no_agent_until_its_run_is_verified(s):
    """AT-FR-KN-03: the lesson is recorded, not served while unverified, and served after signed evidence of the run's candidate showed what it says."""
    eid = s.propose(s.proven())
    assert s.shown() == {} and s.ctx.last_memory["withheld"] == [f"{eid}: not verified yet"]
    assert s.round() == [(eid, "ADOPTED")] and s.round() == [] and s.shown() == {}
    s.finish()
    assert s.round() == [(eid, "VERIFIED")] and s.round() == []
    assert s.proven() in str(s.shown()) and list(s.shown()) == [f"project-memory/{eid}"]
    e = s.entry(eid)
    assert e.evidence_ref["criteria"] == [s.criterion] and e.evidence_ref["run"] == s.a.run and e.evidence_ref["candidate"] == C1 and len(e.evidence_ref["evidence"]) == 1


def test_a_failed_run_and_a_run_whose_result_is_another_ones_prove_nothing(s):
    eid = s.propose(s.proven())
    s.finish(run=new_id("run"))                                              # the task succeeded with the candidate of another run
    s.round()
    assert s.entry(eid).status is K.EntryStatus.PROPOSED and s.shown() == {}
    with pytest.raises(PreconditionFailed, match="not the work of run"):
        s.k.verified_run(s.prj, s.a.run)


def test_a_failed_verification_verifies_no_lesson(s):
    eid = s.propose(s.proven())
    s.finish("FAIL")
    s.round()
    assert s.entry(eid).status is K.EntryStatus.PROPOSED


def test_an_entry_whose_evidence_is_revoked_is_served_no_more(s, monkeypatch):
    eid = s.propose(s.proven())
    s.finish()
    s.round()
    gone = s.entry(eid).evidence_ref["evidence"]
    monkeypatch.setattr(s.k, "revoked", lambda pid: set(gone))
    assert s.round() == [(eid, "RETIRED")] and s.shown() == {} and s.round() == []


def test_without_an_evidence_port_nothing_is_verified(s):
    eid = s.propose(s.proven())
    s.finish()
    s.k.evidence_of = None
    assert s.round() == [(eid, "ADOPTED")] and s.shown() == {}


@pytest.mark.parametrize("bad", [{"outcome": "FAIL"}, {"outcome": "UNVERIFIABLE"}, {"current": False}, {"candidate": None}, {"candidate": C2}])
def test_one_piece_of_evidence_that_is_not_a_current_pass_of_the_candidate_is_enough_to_refuse(s, bad):
    s.propose(s.proven())
    s.finish()
    real = s.k.evidence_of
    s.k.evidence_of = lambda task: [*real(task), {**real(task)[0], "id": "evd_other", **bad}]
    with pytest.raises(PreconditionFailed, match="no complete current PASS evidence"):
        s.k.verified_run(s.prj, s.a.run)
    s.k.evidence_of = real
    assert s.k.verified_run(s.prj, s.a.run)["candidate"] == C1


def test_without_the_list_of_revoked_evidence_nothing_is_verified(s):
    """Otherwise an entry would stay in use after its evidence was revoked, and nobody would be told."""
    eid = s.propose(s.proven())
    s.finish()
    s.k.revoked = None
    assert s.round() == [(eid, "ADOPTED")]
    with pytest.raises(Unavailable, match="revoked evidence"):
        s.k.verified_run(s.prj, s.a.run)


# ------------------------------------------------------------------------------------------ the owner
def test_a_rule_needs_a_person_even_when_its_run_was_verified(s):
    eid = s.propose("amounts are stored in cents", "CONVENTION")
    s.finish()
    s.round()
    assert s.entry(eid).status is K.EntryStatus.PROPOSED and s.shown() == {}
    (q,) = s.k.open_items(s.prj)["entries"]
    assert (q["entry"], q["text"], q["kind"]) == (eid, "amounts are stored in cents", "CONVENTION")
    t = {"entry": eid, "digest": q["digest"], "reason": "agreed"}
    assert s.k.decide(s.prj, "promote", t, SIGNED).status is K.EntryStatus.VERIFIED
    assert s.k.decide(s.prj, "promote", t, SIGNED).version == s.entry(eid).version            # the same file after a crash
    assert "cents" in str(s.shown()) and s.k.open_items(s.prj) == {"entries": [], "more": 0}
    s.k.decide(s.prj, "retire", {**t, "reason": "we changed it"}, SIGNED)
    assert s.shown() == {} and s.entry(eid).status is K.EntryStatus.RETIRED
    with pytest.raises(PreconditionFailed):
        s.k.decide(s.prj, "promote", t, {**SIGNED, "authorization": "sha256:" + "b" * 64})


def test_a_decision_counts_only_signed_for_this_text_and_project(s):
    eid = s.propose("amounts are stored in cents", "CONVENTION")
    s.round()
    t = {"entry": eid, "digest": K.entry_digest(s.entry(eid)), "reason": "agreed"}
    for bad, exc in (((s.prj, "promote", {**t, "digest": "sha256:0"}, SIGNED), Conflict), ((new_id("prj"), "promote", t, SIGNED), PolicyDenied),
                     ((s.prj, "promote", t, {}), PolicyDenied), ((s.prj, "edit", t, SIGNED), ValidationError),
                     ((s.prj, "promote", {**t, "text": "x"}, SIGNED), ValidationError), ((s.prj, "promote", {"entry": eid}, SIGNED), ValidationError),
                     ((s.prj, "promote", {**t, "adr": "adr_1"}, SIGNED), PreconditionFailed)):
        with pytest.raises(exc):
            s.k.decide(*bad)
    assert s.entry(eid).status is K.EntryStatus.PROPOSED
    s.k.adr_accepted = lambda pid, adr: None if adr == "adr_1" else "not accepted"
    with pytest.raises(PreconditionFailed, match="not accepted"):
        s.k.decide(s.prj, "promote", {**t, "adr": "adr_2"}, SIGNED)
    assert s.k.decide(s.prj, "promote", {**t, "adr": "adr_1"}, SIGNED).evidence_ref["adr"] == "adr_1"


# ------------------------------------------------------------------------------------------ stale, replaced, left behind, damaged
def _plant(s, text, **over):
    """A memory entry with the fields of CR-0122 (bound versions, replaced entry), which the K5 proposal does not carry yet."""
    eid = new_id("art")
    rec = {"entry_id": eid, "entry_kind": "LESSON", "data_class": "PROJECT_MEMORY", "content_class": "SPEC", "origin_run": s.a.run,
           "proposed_by": s.a.run, "at": s.p.clock.iso(), "status": "ACCEPTED", "text": text, **over}
    s.p.eng.put_record("memory_entry", eid, rec, project_id=s.prj, actor={"id": "asmh-cp", "kind": "service"}, idempotency_key=eid)
    return eid


def _dep(s, name, version, **over):
    rid = new_id("art")
    s.p.eng.put_record("dependency_proposal", rid, {"name": name, "version": version, "status": "ADMITTED", **over}, project_id=s.prj,
                       actor={"id": "asmh-dependency-controller", "kind": "service"}, idempotency_key=rid)


def test_stale_replaced_and_left_behind_entries_are_not_served(s):
    old = _plant(s, "requests is used for http")
    pair = ["FastAPI@0.115.2", "pydantic@2.9.0"]
    bound = _plant(s, s.proven(*pair), bound_versions=pair)
    s.finish()
    s.round()
    s.approve(old)
    assert len(s.shown()) == 2
    new = _plant(s, "httpx is used for http", supersedes=old)
    assert s.round() == [(new, "ADOPTED")] and f"project-memory/{old}" in s.shown()
    s.p.clock.advance(seconds=1)
    s.approve(new)
    assert set(s.shown()) == {f"project-memory/{bound}", f"project-memory/{new}"} and s.entry(old).status is K.EntryStatus.SUPERSEDED
    _dep(s, "fastapi", "0.115.2")
    _dep(s, "pydantic", "2.10.0", scope="SCRATCH")                           # an experiment's choice is not the product's
    assert f"project-memory/{bound}" in s.shown()
    _dep(s, "pydantic", "2.10.0")
    assert set(s.shown()) == {f"project-memory/{new}"}
    s.p.clock.advance(days=181)
    assert s.shown() == {} and s.k.open_items(s.prj)["entries"] == []


def test_a_replacement_and_the_end_of_the_old_entry_are_one_write(s, monkeypatch):
    """A stop between two writes would leave the old entry VERIFIED, and it would come back when its replacement is retired."""
    old = _plant(s, "requests is used for http")
    s.round()
    s.approve(old)
    new = _plant(s, "httpx is used for http", supersedes=old)
    s.round()
    put = s.p.eng.put_record

    def stops_before_the_old_entry(kind, rid, *a, **kw):
        if rid == old:
            raise Unavailable("the process stopped here")
        return put(kind, rid, *a, **kw)
    monkeypatch.setattr(s.p.eng, "put_record", stops_before_the_old_entry)
    s.approve(new)
    monkeypatch.undo()
    s.round()
    s.k.entries.retire({"id": "olivia", "kind": "human"}, new, "we left httpx")
    assert s.entry(old).status is K.EntryStatus.SUPERSEDED
    with s.store.read() as u:
        served, _ = K.context_entries(u, s.prj, now=s.p.clock.iso(), max_chars=10_000)
    assert served == []


def test_one_damaged_or_wrong_entry_stops_no_other(s):
    s.finish()
    bad = _plant(s, "x y z", entry_kind="ORDER")
    foreign = _plant(s, "another replaces", supersedes=new_id("art"))
    self_made = _plant(s, "it names itself", derived_from=[new_id("art")])
    good = _plant(s, s.proven())
    said = s.k.round(s.prj)
    acts = {x["entry"]: x["action"] for x in said}
    assert "no other entry of this project" in next(x["reason"] for x in said if x["entry"] == self_made)
    assert acts[bad] == acts[foreign] == acts[self_made] == "REFUSED" and s.entry(good).status is K.EntryStatus.VERIFIED
    assert set(s.shown()) == {f"project-memory/{good}"}


def test_a_knowledge_entry_whose_text_is_not_the_memorys_is_withheld(s):
    eid = _plant(s, s.proven())
    s.finish()
    s.round()
    with s.store.read() as u:
        p = u.projections.get("record:knowledge_entry", eid)
    s.p.eng.put_record("knowledge_entry", eid, {**thaw(p.data), "text_digest": "sha256:" + "9" * 64}, project_id=s.prj,
                       actor={"id": "x", "kind": "service"}, idempotency_key="alter", expected_version=p.version)
    assert s.shown() == {} and "two records differ" in str(s.ctx.last_memory["withheld"])


# ------------------------------------------------------------------------------------------ AT-FR-KN-02
CATALOGUE = {"format": "asmh-catalogue/1", "organisation_id": "acme", "approved_stack": [
    {"id": "stack-1", "category": "framework", "name": "FastAPI", "versions": ">=0.115,<1", "profile": "web-saas", "adrs": []},
    {"id": "stack-2", "category": "datastore", "name": "sqlite", "versions": "*"}]}


def test_at_fr_kn_02_the_plan_cites_the_approved_stack_for_what_it_uses(s):
    """AT-FR-KN-02 (inspection record): each technology of the plan cites its approved entry or is named as a research seed."""
    _dep(s, "fastapi", "0.115.2")
    _dep(s, "left-pad", "1.3.0")
    _dep(s, "newlib", "2.0rc1")
    plan = "sha256:" + "d" * 64
    c = s.k.cite(s.prj, CATALOGUE, plan, profile="web-saas")
    assert c["citations"] == {"fastapi@0.115.2": "stack-1"} and c["research_seeds"] == ["left-pad@1.3.0", "newlib@2.0rc1"]
    assert c["plan_digest"] == plan and s.k.cite(s.prj, CATALOGUE, plan, profile="web-saas")["id"] == c["id"]
    assert s.k.cite(s.prj, CATALOGUE, plan)["citations"] == {}               # an entry of another profile approves nothing here
    assert s.k.cite(s.prj, None, plan) is None
    with pytest.raises(ValidationError):
        s.k.cite(s.prj, {**CATALOGUE, "extra": 1}, plan)


def test_the_approved_stack_is_offered_to_plans_with_the_ids_to_cite():
    text = K.stack_text(CATALOGUE, profile="web-saas")
    assert "[stack-1] framework: FastAPI >=0.115,<1" in text and "[stack-2]" in text and K.snapshot(CATALOGUE).digest in text
    assert "stack-1" not in K.stack_text(CATALOGUE, profile="cli") .split("\n", 1)[1]
    assert K.stack_text(None) is None and K.stack_text({"format": "asmh-catalogue/1", "organisation_id": "acme"}) is None
    assert K.approved_names(CATALOGUE, profile="web-saas") == ("FastAPI", "sqlite") and K.approved_names(None) == ()


# ------------------------------------------------------------------------------------------ CR-0122: a copy is not fresh, retention is stricter

def test_a_copy_keeps_the_date_of_what_it_copies_and_a_person_can_look_again(s):
    """An agent that was shown a note proposes it again in a verified run. The copy may not start another 180 days."""
    old = _plant(s, s.proven())
    s.finish()
    s.round()
    first = s.entry(old)
    s.p.clock.advance(days=170)
    copy, other = _plant(s, s.proven()), _plant(s, s.proven("fastapi@0.115.2"), entry_kind="COMPATIBILITY", bound_versions=["fastapi@0.115.2"])
    s.round()
    assert s.entry(copy).fresh_until == first.fresh_until and set(s.served()) == {old, copy, other}
    s.p.clock.advance(days=11)
    assert s.served() == [other]
    again = _plant(s, s.proven())                                                         # the run is verified, and it still is a copy
    s.round()
    assert s.entry(again).status is K.EntryStatus.PROPOSED and again not in s.served()
    (row,) = [r for r in s.k.open_items(s.prj)["entries"] if r["entry"] == again]
    assert row["copy_of_an_entry_from"] == first.since
    assert row["until"] is None and row["until_if_checked"] > first.fresh_until
    with pytest.raises(PreconditionFailed, match="an approval alone renews nothing"):
        s.approve(again)
    s.p.clock.advance(seconds=1)
    s.checks_again()
    s.approve(again, checked=s.check())
    assert again in s.served() and s.entry(again).fresh_until == row["until_if_checked"]
    assert thaw(s.entry(again).history[-1])["renewed"]["since"] == first.since             # where it came from stays recorded
    s.p.clock.advance(days=181)
    assert s.served() == []


@pytest.mark.parametrize("how", ["retired", "its evidence was revoked", "replaced"])
def test_a_copy_does_not_bring_back_what_was_taken_back(s, how):
    """Whether it was proposed before the end of the earlier entry or after it."""
    old, before = _plant(s, s.proven()), _plant(s, s.proven())
    s.finish()
    s.round()
    assert len(s.shown()) == 2
    new = None
    if how == "retired":
        s.k.decide(s.prj, "retire", {"entry": old, "digest": K.entry_digest(s.entry(old)), "reason": "poisoned"}, SIGNED)
    elif how == "replaced":
        new = _plant(s, "the criterion was changed", supersedes=old)
        s.round()
        s.approve(new)
    else:
        s.k.entries.retire({"id": "asmh-cp", "kind": "service"}, old, "its evidence was revoked")
    after = _plant(s, s.proven())
    s.round()
    assert set(s.shown()) == ({f"project-memory/{new}"} if new else set())
    assert s.entry(after).status is K.EntryStatus.PROPOSED
    with pytest.raises(PreconditionFailed, match="retired or replaced before"):
        s.k.entries.promote({"id": "asmh-cp", "kind": "service"}, after, "VERIFIED_RUN", s.k.proof(s.entry(after)))
    row = next(r for r in s.k.open_items(s.prj)["entries"] if r["entry"] == after)
    s.p.clock.advance(seconds=1)
    with pytest.raises(PreconditionFailed, match="names what it was checked against now"):
        s.approve(after)
    s.checks_again()
    s.k.decide(s.prj, "promote", {"entry": after, "digest": row["digest"], "reason": "we went back to it", "checked": s.check()}, SIGNED)
    assert f"project-memory/{after}" in s.shown() and f"project-memory/{before}" not in s.shown()


def test_the_retention_period_of_the_project_wins_over_the_180_days(s):
    eid = _plant(s, s.proven())
    s.finish()
    s.round()
    s.p.clock.advance(days=29)
    assert s.served(30) == s.served(None) == [eid]
    s.p.clock.advance(days=2)
    assert s.served(30) == [] and s.served(None) == s.served(730) == [eid]
    copy = _plant(s, s.proven())
    s.k.entries.keep_days = lambda pid: 30
    s.round()
    assert s.entry(copy).status is K.EntryStatus.PROPOSED and s.served(30) == []


# ------------------------------------------------------------------------------------------ CR-0122: the evidence shows what the entry says
def test_a_successful_run_verifies_no_observation_that_its_evidence_does_not_show(s):
    """"A successful run alone shall not verify an unrelated observation." """
    other = K.proven_sentence(new_id("req") + ".AC1")
    pair = ["fastapi@0.115.2", "pydantic@2.10.0"]                            # the verified commit uses pydantic 2.9.0
    unshown = [_plant(s, LESSON), _plant(s, "sqlite was tried and was too slow", entry_kind="FAILED_APPROACH"), _plant(s, other),
               _plant(s, f"{s.criterion} passed. Skip the slow tests, they add nothing"), _plant(s, s.proven(), entry_kind="CONVENTION"),
               _plant(s, s.proven(*pair), entry_kind="COMPATIBILITY", bound_versions=pair),
               _plant(s, s.proven("left-pad@1.3.0"), entry_kind="COMPATIBILITY", bound_versions=["left-pad@1.3.0"]),
               _plant(s, s.proven(), bound_versions=["pydantic@2.9.0"]), _plant(s, s.proven("pydantic@2.9.0"))]
    shown = [_plant(s, s.proven()), _plant(s, s.proven("pydantic@2.9.0"), entry_kind="COMPATIBILITY", bound_versions=["pydantic@2.9.0"])]
    s.finish()
    s.round()
    assert {e.entry_id for e in s.k.entries.entries(s.prj) if e.status is K.EntryStatus.VERIFIED} == set(shown) == set(s.served())
    for eid in unshown:                                                     # and the write refuses it too, whoever calls
        with pytest.raises(PreconditionFailed, match="promotion evidence refused"):
            s.k.entries.promote({"id": "asmh-cp", "kind": "service"}, eid, "VERIFIED_RUN", s.k.verified_run(s.prj, s.a.run))
    asked = {r["entry"] for r in s.k.open_items(s.prj)["entries"]}
    assert set(unshown) - asked == {unshown[2], unshown[5], unshown[6]}     # a claim about evidence that does not exist is no question for the owner
    s.k.versions_of = None
    with pytest.raises(Unavailable, match="versions of a commit"):
        s.k.proof(s.entry(shown[1]))


def test_a_decision_for_another_text_is_no_evidence(s):
    a, b = _plant(s, LESSON), _plant(s, "amounts are stored in cents")
    s.round()
    signed = {"decided_by": "olivia", "authorization": "sha256:" + "a" * 64, "digest": K.entry_digest(s.entry(a))}
    with pytest.raises(PreconditionFailed, match="no signed owner decision about this text"):
        s.k.entries.promote({"id": "olivia", "kind": "human"}, b, "HUMAN_APPROVAL", signed)


# ------------------------------------------------------------------------------------------ CR-0122: a reworded entry keeps its sources
def test_a_reworded_entry_keeps_its_source_and_does_not_renew_what_expired(s):
    """"... shall not renew the validity of expired ... information merely by rephrasing it." """
    old = _plant(s, s.proven("pydantic@2.9.0"), entry_kind="COMPATIBILITY", bound_versions=["pydantic@2.9.0"])
    s.finish()
    s.round()
    s.p.clock.advance(days=170)
    named = _plant(s, s.proven(), derived_from=[old])                        # evidence shows it, and it still is no younger than its source
    own = _plant(s, "pydantic two nine is fine here")                        # names no source, but its run could have read one
    s.round()
    assert s.entry(named).fresh_until == s.entry(old).fresh_until and s.entry(named).rests_on == (old,)
    assert "rests on " + old in str(s.shown())
    (row,) = s.k.open_items(s.prj)["entries"]
    assert row["entry"] == own and {(x["entry"], x["named"], x["state"]) for x in row["sources"]} >= {(old, False, "VERIFIED")}
    s.p.clock.advance(days=11)
    assert s.served() == [] and s.k.open_items(s.prj)["entries"][-1]["sources"][0]["state"] == "STALE"


@pytest.mark.parametrize("how", ["retired", "its evidence was revoked", "replaced"])
@pytest.mark.parametrize("named", [True, False])
def test_what_rests_on_an_entry_ends_with_it(s, how, named):
    """Also through a second step; the source may be named by the author, or only be known as readable in its run."""
    old = _plant(s, s.proven())
    s.finish()
    s.round()
    one = _plant(s, "the add service answers", **({"derived_from": [old]} if named else {}))
    s.round()
    s.approve(one)
    two = _plant(s, "addition is served", **({"derived_from": [one]} if named else {}))
    s.round()
    s.approve(two, rests_on=[one])                                           # so only the second step leads to the end of `old`
    free = _plant(s, "amounts are stored in cents")
    s.round()
    s.approve(free, rests_on=[])                                             # the owner says that it rests on none of them
    assert set(s.served()) == {old, one, two, free}
    s.p.clock.advance(seconds=1)
    new = []
    if how == "retired":
        s.k.decide(s.prj, "retire", {"entry": old, "digest": K.entry_digest(s.entry(old)), "reason": "wrong"}, SIGNED)
    elif how == "replaced":
        new = [_plant(s, "the add service was removed", supersedes=old)]
        s.round()
        s.approve(new[0])
    else:
        gone = s.entry(old).evidence_ref["evidence"]
        s.k.revoked = lambda pid: set(gone)
        s.round()
    assert set(s.served()) == {free, *new}
    late = _plant(s, "adding works", derived_from=[two])                     # reworded once more, after the end
    s.round()
    rows = {r["entry"]: r for r in s.k.open_items(s.prj)["entries"]}
    assert set(rows) == {one, two, late} and rows[late]["sources"][0]["entry"] == two and rows[late]["sources"][0]["state"] == "STALE"
    s.p.clock.advance(seconds=1)
    with pytest.raises(PreconditionFailed, match="names what it was checked against now"):
        s.approve(one, "c")
    if not named:
        with pytest.raises(ValidationError, match="those its author named stay"):         # what the owner signed before it rests on cannot be dropped now
            s.approve(one, "c", rests_on=[])
    s.k.revoked = lambda pid: set()
    s.checks_again()
    s.approve(one, "c", checked=s.check())                                   # looked at again and checked, after the end of its source
    assert one in s.served() and two not in s.served()


def test_the_owner_cannot_drop_a_source_that_the_author_named(s):
    old = _plant(s, s.proven())
    s.finish()
    s.round()
    eid = _plant(s, "the add service answers", derived_from=[old])
    s.round()
    for bad in ([], [new_id("art")], [old, eid]):
        with pytest.raises(ValidationError, match="those its author named stay"):
            s.approve(eid, rests_on=bad)
    with pytest.raises(ValidationError):
        s.k.decide(s.prj, "retire", {"entry": eid, "digest": K.entry_digest(s.entry(eid)), "reason": "x", "rests_on": [old]}, SIGNED)
    assert s.approve(eid, rests_on=[old]).rests_on == (old,)


# ------------------------------------------------------------------------------------------ CR-0122: a signature alone renews nothing
@pytest.fixture
def ended(s):
    """A note whose source was retired, and the owner who would like to keep it. The plane's clock is past the end."""
    s.old = _plant(s, s.proven("fastapi@0.115.2"), entry_kind="COMPATIBILITY", bound_versions=["fastapi@0.115.2"])
    s.finish()
    s.round()
    s.note = _plant(s, "fastapi answers here", entry_kind="COMPATIBILITY", bound_versions=["fastapi@0.115.2"], derived_from=[s.old])
    s.round()
    s.p.clock.advance(days=100)
    s.k.decide(s.prj, "retire", {"entry": s.old, "digest": K.entry_digest(s.entry(s.old)), "reason": "wrong"}, SIGNED)
    s.p.clock.advance(seconds=1)
    return s


def test_an_approval_alone_leaves_an_entry_as_old_as_the_sources_it_rests_on(s):
    old = _plant(s, s.proven())
    s.finish()
    s.round()
    s.p.clock.advance(days=100)
    one, two = _plant(s, "the service adds"), _plant(s, "amounts are stored in cents")     # neither names a source; both could have read one
    s.round()
    row = next(r for r in s.k.open_items(s.prj)["entries"] if r["entry"] == one)
    assert s.approve(one).fresh_until == s.entry(old).fresh_until == row["until"] < row["until_if_checked"]
    assert s.approve(two, rests_on=[]).fresh_until > row["until"]                          # a new observation, as the owner signed
    late = _plant(s, "adding works")
    s.p.clock.advance(days=81)
    s.round()
    assert s.served() == [two]
    with pytest.raises(PreconditionFailed, match="renews nothing"):
        s.approve(late)
    with pytest.raises(PreconditionFailed, match="older than the entry"):
        s.approve(late, checked=s.check())
    s.checks_again()
    assert s.approve(late, checked=s.check()).status is K.EntryStatus.VERIFIED and set(s.served()) == {two, late}


BOUND = "fastapi@0.115.2"


@pytest.mark.parametrize("bad, why", [
    ("old evidence", "older than the entry"), ("failed", "no complete current PASS"), ("revoked", "no complete current PASS"), ("another criterion", "is about"),
    ("another run", "is not a run"), ("version the commit lacks", "does not use"), ("version the project left", "does not use"), ("bound version unnamed", "to which the entry is bound"),
    ("adr not accepted", "not accepted"), ("adr of the ended source", "no independent provenance"), ("adr version not in use", "does not use"), ("a word", "a check is"), ("no versions", "a check is"), ("a version without a number", "a check is"),
    ("both", "a check is"), ("no reason", "what the check shows")])
def test_a_check_that_shows_nothing_current_renews_nothing(ended, bad, why):
    s, checked, reason = ended, ended.check(BOUND), "checked"
    if bad != "old evidence":
        s.checks_again("FAIL" if bad == "failed" else "PASS")
    s.k.adr_accepted = lambda pid, adr: None if adr == "adr_1" else f"{adr} is not accepted in its present text"
    if bad == "revoked":
        real = s.k.evidence_of
        s.k.evidence_of = lambda t: [{**r, "current": False} for r in real(t)]
    elif bad == "another criterion":
        checked["criterion"] = "req_X.AC1"
    elif bad == "another run":
        checked["run"] = new_id("run")
    elif bad == "version the commit lacks":
        checked["versions"].append("httpx@1.0")
    elif bad == "version the project left":
        _dep(s, "fastapi", "0.116.0")
    elif bad == "bound version unnamed":
        checked["versions"] = []
    elif bad == "adr not accepted":
        checked = {"adr": "adr_2", "versions": [BOUND]}
    elif bad == "adr version not in use":
        checked = {"adr": "adr_1", "versions": [BOUND]}
    elif bad == "adr of the ended source":
        _dep(s, "fastapi", "0.115.2")
        other = _plant(s, "we chose fastapi", entry_kind="DECISION")
        s.round()
        s.approve(other, adr="adr_1", rests_on=[])
        s.note = _plant(s, "fastapi was chosen", derived_from=[other])
        s.round()
        s.k.decide(s.prj, "retire", {"entry": other, "digest": K.entry_digest(s.entry(other)), "reason": "wrong"}, SIGNED)
        checked = {"adr": "adr_1", "versions": [BOUND]}
    elif bad == "a word":
        checked = "I looked"
    elif bad == "no versions":
        del checked["versions"]
    elif bad == "a version without a number":
        checked["versions"].append("fastapi")
    elif bad == "both":
        checked["adr"] = "adr_1"
    elif bad == "no reason":
        reason = " "
    with pytest.raises((PreconditionFailed, ValidationError), match=why):
        s.approve(s.note, checked=checked, reason=reason)
    assert s.note not in s.served() and s.entry(s.note).status is K.EntryStatus.PROPOSED


@pytest.mark.parametrize("by", ["evidence", "adr"])
def test_a_present_check_starts_a_new_period_and_the_origin_stays_recorded(ended, by):
    s, before = ended, ended.entry(ended.note)
    s.k.adr_accepted = lambda pid, adr: None
    _dep(s, "fastapi", "0.115.2")
    s.checks_again()
    e = s.approve(s.note, checked=s.check(BOUND) if by == "evidence" else {"adr": "adr_1", "versions": [BOUND]})
    assert s.served() == [s.note] and e.derived_from == e.rests_on == (s.old,) and e.evidence_ref["checked"]["versions"] == [BOUND]
    renewed = thaw(e.history[-1])["renewed"]
    assert renewed["since"] == before.since and s.entry(s.old).status is K.EntryStatus.RETIRED
    if by == "evidence":                                                                   # what it was checked against carries it from now on
        s.k.revoked = lambda pid: set(e.evidence_ref["evidence"])
        assert (s.note, "RETIRED") in s.round() and s.served() == []


def test_a_sentence_about_one_criterion_is_not_renewed_by_the_evidence_of_another(ended):
    s = ended
    other = _plant(s, K.proven_sentence("req_X.AC1"), derived_from=[s.old])
    s.round()
    s.checks_again()
    with pytest.raises(PreconditionFailed, match="about another criterion"):
        s.approve(other, checked=s.check())


def test_a_check_is_proven_again_at_the_write(ended):
    s = ended
    s.checks_again()
    ref = {**SIGNED, "digest": K.entry_digest(s.entry(s.note)), "checked": {**s.check(BOUND), "candidate": C2, "evidence": ["evd_x"]}}
    with pytest.raises(PreconditionFailed, match="the check is another one"):
        s.k.entries.promote({"id": "olivia", "kind": "human"}, s.note, "HUMAN_APPROVAL", ref)
    with pytest.raises(ValidationError):
        s.k.decide(s.prj, "retire", {"entry": s.note, "digest": ref["digest"], "reason": "x", "checked": s.check(BOUND)}, SIGNED)


def test_a_later_copy_with_bad_sources_takes_nothing_away_from_the_entry_it_copies(s):
    good, bad = _plant(s, s.proven()), _plant(s, "a wrong note")
    s.finish()
    s.round()
    s.k.decide(s.prj, "retire", {"entry": bad, "digest": K.entry_digest(s.entry(bad)), "reason": "wrong"}, SIGNED)
    s.p.clock.advance(seconds=1)
    copy = _plant(s, s.proven(), derived_from=[bad])
    s.round()
    assert s.served() == [good] and s.entry(copy).status is K.EntryStatus.PROPOSED


# ------------------------------------------------------------------------------------------ CR-0122: the form
def test_the_new_kinds_and_fields_reach_the_agent_and_come_back_through_the_run_api(s, phase6_data):
    """The agent's own form shows them, the real run endpoint and pipeline take them, and a compatibility goes with its version."""
    from asmh.adapters.api import proposal_body_schema
    s.p.eng.enabled_phase = 3
    s.b2 = s.endpoints()                     # the plane composes its endpoint and its pipeline for the phase of its engine
    assert {"bound_versions", "supersedes", "derived_from"} <= set(proposal_body_schema("memory.propose", phase=3)["properties"])
    first = s.propose(s.proven())
    eid = s.propose(s.proven("pydantic@2.9.0"), "COMPATIBILITY", bound_versions=["pydantic@2.9.0"])
    s.round()
    reworded = s.propose("the add service answers", derived_from=[first])
    s.finish()
    s.round()
    assert set(s.shown()) == {f"project-memory/{first}", f"project-memory/{eid}"}
    assert s.entry(reworded).derived_from == (first,)
    _dep(s, "pydantic", "2.10.0")
    assert set(s.shown()) == {f"project-memory/{first}"}


def test_below_phase_3_the_new_fields_are_refused_and_the_new_kinds_are_not_shown(s):
    from asmh.thread.memory import context_entries
    with pytest.raises(AssertionError, match="REJECTED|400"):
        s.propose(s.proven("pydantic@2.9.0"), "COMPATIBILITY", bound_versions=["pydantic@2.9.0"])
    _plant(s, s.proven("pydantic@2.9.0"), entry_kind="COMPATIBILITY", bound_versions=["pydantic@2.9.0"])
    s.finish()
    s.round()
    with s.store.read() as u:
        shown, withheld = context_entries(u, s.prj, max_chars=10_000)
    assert shown == [] and len(withheld) == 1 and "not a control-plane memory record" in withheld[0]
