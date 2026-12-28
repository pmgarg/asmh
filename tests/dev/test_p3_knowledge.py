"""S3.3.1 (FR-KN-03, AT-FR-KN-03) and S3.2.2 (FR-KN-02, AT-FR-KN-02) on the composed plane: proposals through the real run API and pipeline,
verification with signed evidence, the knowledge round, the owner's decisions, and what the real context builder then shows an agent.

STAND-IN: the context builder is asmh.context.api.TaskContext with its call to asmh.thread.api.context_entries answered by
asmh.knowledge.api.context_entries, which is the change asked of the owner of asmh/context (one import and ``now=``)."""
from __future__ import annotations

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
LESSON = "expenses above 1000 need a second approver"


class P:
    def __init__(self, registry, tmp, producer, verifier):
        self.evidence = Evidence(producer, verifier, tmp)
        self.store = SqliteStateStore(tmp / "state.db")
        self.p = _Plane(self.store, Clock(), policy_engine=_policy_engine(registry, self.store), evidence=self.evidence)
        ids = self.p.cp.run_identity(RUN_KEYS, "k1")
        self.b2 = self.p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                                          pipeline=self.p.cp.proposal_pipeline(decide=self.p.cp.policy_engine.decide))
        self.ids, self.a = ids, _Project(self.p, ids, self.b2)
        checks = merge_checks(self.p.eng, evidence_store_of=self.evidence.store, evidence_status=evidence_status,
                              current_versions_of=self.evidence.versions, policy_allows=lambda a, b: True, policy_version=lambda: "1")
        self.k = K.KnowledgeService(self.p.eng, clock=self.p.clock.iso, evidence_of=checks.evidence, revoked=lambda pid: self.evidence.revoked())
        self.bundles = BundleStore()
        self.ctx = TaskContext(self.store, bundles=self.bundles, model_of=context_model_port(lambda task: (MODEL, None), None, PROFILE_DOC),
                               gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                               protected_of=plane_protected_of(self.store, self.p.cp.protected_store_of, CONTROLLER,
                                                               qa_reference_of=lambda pid: [], grader_material_of=lambda pid: []))

    @property
    def prj(self): return self.a.prj

    def propose(self, text=LESSON, kind="LESSON"):
        from tests.dev.test_integration_flow import _b2_call
        a = self.a
        r = _b2_call(self.p, self.b2, "proposals", a.run, a.bearer, {
            "task_id": a.impl, "proposal_id": new_id("prp"), "kind": "memory.propose", "target": {"entity": "memory"},
            "body": {"data_class": "SPEC", "entry_kind": kind, "origin_run": a.run, "text": text}})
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

    def entry(self, eid): return self.k.entries.get(eid)

    def round(self): return [(x["entry"], x["action"]) for x in self.k.round(self.prj)]

    def shown(self): return _memory(_bundle(self.ctx, self.bundles, self.a))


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
    """AT-FR-KN-03: the lesson is recorded, not served while unverified, and served after the run's candidate passed with signed evidence."""
    eid = s.propose()
    assert s.shown() == {} and s.ctx.last_memory["withheld"] == [f"{eid}: not verified yet"]
    assert s.round() == [(eid, "ADOPTED")] and s.round() == [] and s.shown() == {}
    s.finish()
    assert s.round() == [(eid, "VERIFIED")] and s.round() == []
    assert LESSON in str(s.shown()) and list(s.shown()) == [f"project-memory/{eid}"]
    e = s.entry(eid)
    assert e.evidence_ref["run"] == s.a.run and e.evidence_ref["candidate"] == C1 and len(e.evidence_ref["evidence"]) == 1


def test_a_failed_run_and_a_run_whose_result_is_another_ones_prove_nothing(s):
    eid = s.propose()
    s.finish(run=new_id("run"))                                              # the task succeeded with the candidate of another run
    s.round()
    assert s.entry(eid).status is K.EntryStatus.PROPOSED and s.shown() == {}
    with pytest.raises(PreconditionFailed, match="not the work of run"):
        s.k.verified_run(s.prj, s.a.run)


def test_a_failed_verification_verifies_no_lesson(s):
    eid = s.propose()
    s.finish("FAIL")
    s.round()
    assert s.entry(eid).status is K.EntryStatus.PROPOSED


def test_an_entry_whose_evidence_is_revoked_is_served_no_more(s, monkeypatch):
    eid = s.propose()
    s.finish()
    s.round()
    gone = s.entry(eid).evidence_ref["evidence"]
    monkeypatch.setattr(s.k, "revoked", lambda pid: set(gone))
    assert s.round() == [(eid, "RETIRED")] and s.shown() == {} and s.round() == []


def test_without_an_evidence_port_nothing_is_verified(s):
    eid = s.propose()
    s.finish()
    s.k.evidence_of = None
    assert s.round() == [(eid, "ADOPTED")] and s.shown() == {}


@pytest.mark.parametrize("bad", [{"outcome": "FAIL"}, {"outcome": "UNVERIFIABLE"}, {"current": False}, {"candidate": None}, {"candidate": C2}])
def test_one_piece_of_evidence_that_is_not_a_current_pass_of_the_candidate_is_enough_to_refuse(s, bad):
    s.propose()
    s.finish()
    real = s.k.evidence_of
    s.k.evidence_of = lambda task: [*real(task), {**real(task)[0], "id": "evd_other", **bad}]
    with pytest.raises(PreconditionFailed, match="no complete current PASS evidence"):
        s.k.verified_run(s.prj, s.a.run)
    s.k.evidence_of = real
    assert s.k.verified_run(s.prj, s.a.run)["candidate"] == C1


def test_without_the_list_of_revoked_evidence_nothing_is_verified(s):
    """Otherwise an entry would stay in use after its evidence was revoked, and nobody would be told."""
    eid = s.propose()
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
    bound = _plant(s, "fastapi works with pydantic", bound_versions=["FastAPI@0.115.2", "pydantic@2.9.0"])
    s.finish()
    s.round()
    assert len(s.shown()) == 2
    new = _plant(s, "httpx is used for http", supersedes=old)
    assert s.round() == [(new, "ADOPTED"), (new, "VERIFIED")]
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
    s.finish()
    s.round()
    new = _plant(s, "httpx is used for http", supersedes=old)
    put = s.p.eng.put_record

    def stops_before_the_old_entry(kind, rid, *a, **kw):
        if rid == old:
            raise Unavailable("the process stopped here")
        return put(kind, rid, *a, **kw)
    monkeypatch.setattr(s.p.eng, "put_record", stops_before_the_old_entry)
    s.round()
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
    good = _plant(s, "the build needs node 22")
    acts = dict(s.round())
    assert acts[bad] == acts[foreign] == "REFUSED" and s.entry(good).status is K.EntryStatus.VERIFIED
    assert set(s.shown()) == {f"project-memory/{good}"}


def test_a_knowledge_entry_whose_text_is_not_the_memorys_is_withheld(s):
    eid = _plant(s, "the build needs node 22")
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
    old = _plant(s, "The build needs node 22.")
    s.finish()
    s.round()
    first = s.entry(old)
    s.p.clock.advance(days=170)
    copy, other = _plant(s, "the  build needs `node 22`"), _plant(s, "the build needs a lock file")
    s.round()
    assert s.entry(copy).fresh_until == first.fresh_until and set(s.shown()) == {f"project-memory/{x}" for x in (old, copy, other)}
    s.p.clock.advance(days=11)
    assert set(s.shown()) == {f"project-memory/{other}"}
    again = _plant(s, "the build needs node 22")                                          # the run is verified, and it still is a copy
    s.round()
    assert s.entry(again).status is K.EntryStatus.PROPOSED and f"project-memory/{again}" not in s.shown()
    (row,) = [r for r in s.k.open_items(s.prj)["entries"] if r["entry"] == again]
    assert row["copy_of_an_entry_from"] == first.since
    s.k.decide(s.prj, "promote", {"entry": again, "digest": row["digest"], "reason": "still true"}, SIGNED)
    assert f"project-memory/{again}" in s.shown() and s.entry(again).fresh_until == row["until"] > first.fresh_until
    s.p.clock.advance(days=181)
    assert s.shown() == {}


@pytest.mark.parametrize("how", ["retired", "its evidence was revoked", "replaced"])
def test_a_copy_does_not_bring_back_what_was_taken_back(s, monkeypatch, how):
    """Whether it was proposed before the end of the earlier entry or after it."""
    old = _plant(s, "requests is used for http")
    before = _plant(s, "Requests is used for HTTP")
    s.finish()
    s.round()
    assert len(s.shown()) == 2
    new = None
    if how == "retired":
        s.k.decide(s.prj, "retire", {"entry": old, "digest": K.entry_digest(s.entry(old)), "reason": "poisoned"}, SIGNED)
    elif how == "replaced":
        new = _plant(s, "httpx is used for http", supersedes=old)
    else:
        s.k.entries.retire({"id": "asmh-cp", "kind": "service"}, old, "its evidence was revoked")
    after = _plant(s, "requests is used for http!")
    s.round()
    assert set(s.shown()) == ({f"project-memory/{new}"} if new else set())
    assert s.entry(after).status is K.EntryStatus.PROPOSED
    with pytest.raises(PreconditionFailed, match="retired or replaced before"):
        s.k.entries.promote({"id": "asmh-cp", "kind": "service"}, after, "VERIFIED_RUN", s.k.verified_run(s.prj, s.a.run))
    row = next(r for r in s.k.open_items(s.prj)["entries"] if r["entry"] == after)
    s.p.clock.advance(seconds=1)
    s.k.decide(s.prj, "promote", {"entry": after, "digest": row["digest"], "reason": "we went back to it"}, SIGNED)
    assert f"project-memory/{after}" in s.shown() and f"project-memory/{before}" not in s.shown()


def test_the_retention_period_of_the_project_wins_over_the_180_days(s):
    eid = _plant(s, LESSON)
    s.finish()
    s.round()

    def served(keep):
        with s.store.read() as u:
            return [m["entry_id"] for m in K.context_entries(u, s.prj, now=s.p.clock.iso(), max_chars=10_000, keep_days=keep)[0]]
    s.p.clock.advance(days=29)
    assert served(30) == served(None) == [eid]
    s.p.clock.advance(days=2)
    assert served(30) == [] and served(None) == served(730) == [eid]
    copy = _plant(s, LESSON)
    s.k.entries.keep_days = lambda pid: 30
    s.round()
    assert s.entry(copy).status is K.EntryStatus.PROPOSED and served(30) == []


def test_the_new_kinds_and_fields_of_the_change_text_reach_the_agent(s, monkeypatch):
    """With the form of CR-0122 (not in force: the overlay file is applied here) a compatibility note keeps its versions, and is dropped with them."""
    from asmh.thread import memory
    from tests.dev.test_p3_change_texts import MEMORY, overlaid_forms
    form = overlaid_forms().validator(MEMORY)
    eid = _plant(s, "fastapi works with pydantic", entry_kind="COMPATIBILITY", bound_versions=["pydantic@2.9.0"])
    s.finish()
    s.round()
    assert s.shown() == {}                                                                # the form in force knows three kinds
    monkeypatch.setattr(memory, "_validator", lambda: form)
    assert set(s.shown()) == {f"project-memory/{eid}"}
    _dep(s, "pydantic", "2.10.0")
    assert s.shown() == {}
