"""Phase 2 C10 on the composed plane (S2.4.1-S2.4.4, S2.6.3, S2.6.4, S2.7.1, S2.7.8, S2.7.9; reviews R8, R10).

What P07 trusts: the event log (who wrote the last version of a record) and the records in force now. It repeats the
compilation, the coverage derivation and the architecture comparison. Probed per record: absent, empty, older copy,
altered, foreign project, and a consistent content written by another identity."""
from __future__ import annotations

import re

import pytest

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import InMemoryStateStore, ReadView, ValidationError, new_id, thaw
from asmh.sched import design_stage as DS
from asmh.sched import phase2_design as PD
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_trial import api, iface, submission  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

AGENT = {"id": "planner:run_01J00000000000000000000002", "kind": "agent_role"}


def test_the_phase_2_loop_compiles_the_design_and_reaches_a_verified_merged_increment(  # AT-FR-AC-05
        producer, verifier, base_registry, tmp_path):  # noqa: F811
    """The whole composed loop of phase 1 with deployed_phase=2 and no other change: the DESIGN record P07 accepts is the
    compiler's, the build is verified against the compiled obligations of both tiers, merged, indexed again, and the
    design's implementation state ends INTEGRATED for what signed evidence covers while its design state never moved."""
    store, world = InMemoryStateStore(), []
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, agents = IF.trial(store, evidence=ev, rounds=60, work=tmp_path / "w", merges=True,
                                       policy_registry=base_registry, world=world)
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
        with store.read() as u:
            view = ReadView(u)
            d = current_design_record(view, p.prj)
            comp = thaw(d.data)["content"]
            assert PD.provenance_problem(view, "design_compilation", d.entity_id, PD.CONTROLLER) is None
        assert {o["tier"] for o in comp["test_obligations"]} == {1, 2}
        assert {n["design_state"] for n in comp["nodes"]} == {"DESIGNED"}
        assert {n["implementation_state"] for n in comp["nodes"]} == {"NOT_STARTED"}
        (st,) = p.listing(f"record:{PD.IMPLEMENTATION}")
        assert st.data["design_digest"] == design_record_digest(d.data)
        assert {k: st.data["interfaces"][k] for k in ("IF-ADD", "IF-HEALTH")} == {
            "IF-ADD": "INTEGRATED", "IF-HEALTH": "INTEGRATED"}, thaw(st.data["interfaces"])
        (cov,) = p.listing(f"record:{PD.COVERAGE}")
        assert cov.data["report"]["verdict"] == "COMPLETE"
        # C08 in the same loop. This trial records no baseline 0, so the only candidate has nothing to be analysed
        # against: refused with its reason, and the full suite ran
        (ia,) = p.listing("record:impact_analysis")
        assert (ia.data["status"], ia.data["reason"]) == ("REFUSED", "the project has no verified baseline")
        # the merged increment is the next baseline: indexed, and with the implemented interfaces the reuse catalogue
        repo = p.cp.repositories[p.prj]
        assert repo.step(p.prj) == [] and repo.current()[0] is not None, repo.current()[2]        # a round of the trial indexed it
        specs = PD.read_specs(repo)
        with store.read() as u:
            cat = PD.build_catalogue(ReadView(u), p.prj, repo, specs)
        assert cat["status"] == "CURRENT" and cat["commit"] == repo.current()[0].commit
        assert {"IF-ADD", "IF-HEALTH"} <= {e["id"] for e in cat["entries"]}
    finally:
        ev.close()
        store.close()


# ------------------------------------------------------------------------------------------------ the DESIGN stage
CRIT = IF.crit()


def designing(criterion=None, *, risk=None, refs=None, more=(), **kw):
    """A project in DESIGN on a phase 2 plane with one approved requirement, and one per (priority, criterion) of
    `more` (their criterion ids: `p.more`)."""
    p = IF.Platform(InMemoryStateStore(), deployed_phase=2, **kw)
    elic = IF.to_requirements(p)
    if refs is None:
        rid, apr = IF.approved_requirement(p, elic, criterion)
    else:
        rid = p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
            "title": "Approve expense", "statement": "A manager can approve a pending expense.", "kind": "FUNCTIONAL",
            "priority": "MANDATORY", "acceptance_criteria": [criterion or CRIT], "source_refs": refs,
            "assumption_ids": []}, idempotency_key="d1")
        p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key="s1")
        apr = p.proj("requirement", rid).data["pending_spec_approval"]
        IF.quality_review(p)
    p.grant(apr, IF.OWNER)
    p.fire("requirement", rid, "Q02")
    p.more = []
    for n, (priority, extra) in enumerate(more):
        r = p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
            "title": f"Expense part {n}", "statement": f"A manager can see part {n} of the expenses.",
            "kind": "FUNCTIONAL", "priority": priority, "acceptance_criteria": [extra],
            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []},
            idempotency_key=f"more{n}")
        p.req.submit_spec(r, review=p.req.current_review(r), elicitation_report=None, idempotency_key=f"s-more{n}")
        IF.quality_review(p)
        p.grant(p.proj("requirement", r).data["pending_spec_approval"], IF.OWNER)
        p.fire("requirement", r, "Q02")
        p.more.append(f"{r}.AC1")
    if risk:
        prj = p.proj("project", p.prj)
        p.eng.record_data("project", p.prj, {"risk_class": risk}, expected_version=prj.version, project_id=p.prj,
                          actor=IF.SVC, note="test: risk")
    IF.to_design(p)
    return p, f"{rid}.AC1"


def submit(p, comp, key="s"):
    return p.cp.design_compiler.commit(p.prj, comp, by=AGENT, idempotency_key=key)


def current(p):
    with p.store.read() as u:
        return current_design_record(ReadView(u), p.prj)


def problem(p):
    with p.store.read() as u:
        v = ReadView(u)
        return p.cp.design_compiler.problem(v, p.prj, current_design_record(v, p.prj), p.clock.dt())


def p07(p):
    from asmh.core.api import PreconditionFailed
    from asmh.sched.project import fire_project
    try:
        fire_project(p.eng, p.prj, "P07", actor=IF.SVC, key=new_id("evt"))
    except PreconditionFailed as e:
        return e.extensions["failed"]
    return []


def rewrite(p, record_type, rid, change, actor):
    """Another identity commits a changed copy of a controller's record."""
    r = p.proj(f"record:{record_type}", rid)
    data = {k: v for k, v in thaw(r.data).items() if k != "project_id"}
    change(data)
    return p.eng.put_record(record_type, rid, data, project_id=p.prj, actor=actor, idempotency_key=new_id("evt"),
                            expected_version=r.version)


def review_design(p):
    p.cp.design_stage.step(p.prj)
    for a in p.listing("approval"):
        if a.state == "REQUESTED" and a.data["kind"] == "REVIEW" and a.data["required_role"] == "reviewer":
            p.grant(a.entity_id, IF.REVIEWER)
    p.cp.design_stage.step(p.prj)
    IF.protected_tests(p, thaw(current(p).data)["content"])


def test_p07_accepts_only_the_compilers_record():
    p, c = designing()
    assert any("no accepted design" in f for f in p07(p))                                  # absent
    rec = submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c])]))
    assert thaw(rec.data)["submitted_by"] == AGENT
    assert problem(p) == "no controller coverage report of the current design (SR-01)"
    review_design(p)
    assert problem(p) is None
    assert submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c])])).version == rec.version   # same key
    good = thaw(current(p).data)
    # altered, in the controller's own name: the content no longer is what its proposal compiles to
    rewrite(p, "design_compilation", rec.entity_id, lambda d: d["content"]["test_obligations"].pop(), PD.CONTROLLER)
    assert "differs from the compiler's output" in problem(p)
    # the genuine content written by an agent, and a manual record of a person
    rewrite(p, "design_compilation", rec.entity_id, lambda d: d.update(content=good["content"]), AGENT)
    assert "was not written by asmh-design-controller" in problem(p)
    IF.manual_design(p, IF.compilation(p, kind="API_OPERATION"), rid=rec.entity_id, version=current(p).version)
    assert "not produced by the design compiler" in problem(p) and any("not produced by" in f for f in p07(p))
    # foreign project: another project's reuse catalogue is not this design's
    rewrite(p, "design_compilation", rec.entity_id, lambda d: (d.clear(), d.update(
        {k: v for k, v in good.items() if k != "project_id"}, compiled={**good["compiled"], "catalogue": {
            **good["compiled"]["catalogue"], "id": new_id("art")}})), PD.CONTROLLER)
    assert problem(p) == "the design's reuse catalogue is missing or altered"
    rewrite(p, "design_compilation", rec.entity_id, lambda d: d.update(compiled=good["compiled"]), PD.CONTROLLER)
    review_design(p)                              # the review of the record in force, and its architecture checks
    assert problem(p) is None and p07(p) == []
    assert p.state("project", p.prj) == "IMPLEMENTATION"


def test_the_coverage_report_is_the_verification_controllers_and_of_this_design():
    p, c = designing()
    submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c])]))
    review_design(p)
    (r,) = p.listing(f"record:{PD.COVERAGE}")
    old = thaw(r.data)
    rewrite(p, PD.COVERAGE, r.entity_id, lambda d: None, PD.CONTROLLER)                    # the same text, another writer
    assert "was not written by asmh-verification-controller" in problem(p)
    p, c = designing()
    submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c])]))
    review_design(p)
    (r,) = p.listing(f"record:{PD.COVERAGE}")
    rewrite(p, PD.COVERAGE, r.entity_id, lambda d: d["report"].update(compilation=old["report"]["compilation"]),
            PD.VERIFICATION_CONTROLLER)
    assert "of another version" in problem(p)
    p.cp.design_stage.step(p.prj)                                                          # derived again
    assert problem(p) is None
    submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c], state_effects=["expense"])]), key="s2")
    assert "of another version" in problem(p)                                              # older copy


def test_the_author_is_told_in_the_run_what_does_not_compile():
    p, c = designing()
    for change, want in ((lambda d: d.update(domain_profile="web"), "is not a domain profile"),
                         (lambda d: d.update(domain_profile="TELECOM_PROTOCOL"), "is not in profile TELECOM_PROTOCOL"),
                         (lambda d: d["interfaces"][0]["signature"].pop("event_in"), "SR-08"),
                         (lambda d: d["interfaces"][0].update(produces=["expense.approved"]), "no declared payload"),
                         (lambda d: d.update(requirement_versions=[]), "omits APPROVED requirement"),
                         (lambda d: d["interfaces"][0].update(realises=["req_01J00000000000000000000000.AC1"]),
                          "name APPROVED criteria only")):
        comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
        change(comp)
        with pytest.raises(ValidationError, match=want):
            submit(p, comp)
    assert current(p) is None


def texts_of(p):
    with p.store.read() as u:
        return DS.approved_criterion_texts(ReadView(u), p.prj)


def _refusals(p):
    return p.listing(f"record:{DS.DESIGN_REFUSAL}")


def _saying(p):
    from tests.dev.test_cr0022_envelope import _with_effect
    comp = IF.compilation(p, kind="API_OPERATION")
    return lambda *effects: {**comp, "test_obligations": [_with_effect(o, *effects) for o in comp["test_obligations"]]}


def test_an_effect_that_is_never_said_for_certain_is_recorded_and_becomes_the_owners_question():
    """V-TCC-01 (CR-0022 condition 12, CR-0090 clauses 1 and 3): refused on every submission, the design stage could only stall."""
    p, criterion = designing()
    say = _saying(p)
    for n in range(DS.MAX_UNSAID_REFUSALS):
        for _ in range(3):                                                        # the same submission, its answer lost: one refusal
            with pytest.raises(ValidationError, match="creates PATH in the working directory") as e:
                submit(p, say("no new files"), f"n{n}")
            # an agent's call is named by its content: each answer asks for other words, so that the next call is a new one
            assert f"`not known, refused {n + 1} times`" in str(e.value)
    assert all([u["said"] for u in thaw(r.data)["unsaid"]] == ["no new files"] for r in _refusals(p))
    with pytest.raises(ValidationError, match="nothing else happens"):            # words that were never asked about are asked about first
        submit(p, say("nothing else happens"), "other words")
    assert criterion in str(e.value) and current(p) is None and len(_refusals(p)) == DS.MAX_UNSAID_REFUSALS + 1
    submit(p, say("no new files"), "taken")
    (gap, *_) = DS.capability_gaps(thaw(current(p).data)["content"], criteria_texts=texts_of(p), phase=2)
    assert "no new files" in gap
    with pytest.raises(ValidationError, match="creates PATH in the working directory"):
        submit(p, say("no new files, not one"), "next version")                    # the next version is asked about again


def test_an_effect_not_said_for_certain_is_never_let_through_with_another_error():
    p, _ = designing()
    say = _saying(p)
    for n in range(DS.MAX_UNSAID_REFUSALS):
        with pytest.raises(ValidationError):
            submit(p, say("no new files"), f"n{n}")
    bad = say("no new files")
    bad["requirement_versions"] = []
    with pytest.raises(ValidationError, match="omits APPROVED requirement"):
        submit(p, bad, "bad")
    assert current(p) is None


def test_an_effect_that_was_said_and_then_left_out_is_in_the_compiled_record():
    """V-RCA-02 on a compiled design: the entry names the criterion, for the author's obligation ids change from one submission to the next."""
    p, criterion = designing()
    say = _saying(p)
    with pytest.raises(ValidationError):
        submit(p, say("no new files", "NETWORK: an email is sent to every member"), "s1")
    renamed = say("none")
    for o in renamed["test_obligations"]:
        o["id"] = f"other-{o['id']}"
    submit(p, renamed, "s2")
    rows = {(r["obligation"], r["said"]) for r in thaw(current(p).data)["said_then_withdrawn"]}
    assert (criterion, "NETWORK: an email is sent to every member") in rows


def test_a_criterion_that_a_later_submission_leaves_out_keeps_what_was_said_of_its_effects():
    """Its interfaces and modes were kept, its side effects were dropped without a word."""
    p, c = designing(more=[("MANDATORY", {**CRIT, "given": "a pending expense", "when": "the expenses are listed", "then": "its amount is shown"})])
    (other,) = p.more
    say = lambda crit, *effects: {"id": f"o-{crit}", "level": "INTEGRATION", "tier": 2, "criteria": [crit], "journeys": [],  # noqa: E731
                                  "contract": {"expected": {"side_effects": list(effects)}}}
    ops = [api("IF-APPROVE", "POST /approve", [c]), api("IF-LIST", "GET /expenses", [other])]
    said = "creates list.log in the working directory"
    submit(p, {**submission(p, ops), "test_obligations": [say(c, "none"), say(other, said)]}, "s1")
    effects = lambda: {x: e for o in thaw(current(p).data)["content"]["test_obligations"] for x in o["criteria"]  # noqa: E731
                       if (e := (o["contract"].get("expected") or {}).get("side_effects"))}
    assert effects()[other] == [said]
    submit(p, {**submission(p, [api("IF-APPROVE", "POST /approve/now", [c])]), "test_obligations": [say(c, "none")]}, "s2")
    assert effects().get(other) == [said]
    assert "said_then_withdrawn" not in current(p).data                           # kept, so nothing was withdrawn


def test_an_effect_of_the_design_in_force_that_its_next_version_leaves_out_is_shown_by_its_criterion():
    """V-YAD-03 on compiled designs: the recorded one has the compiler's obligation ids, the submission its author's; both are read by
    criterion, so an effect that is still said is not listed and one that is gone names where it was."""
    p, criterion = designing()
    say = _saying(p)
    mail, log = "creates mail.log in the working directory", "creates app.log in the working directory"
    submit(p, say(mail, log), "s1")
    assert "said_then_withdrawn" not in current(p).data
    submit(p, say(log), "s2")
    row = {"obligation": criterion, "field": "side_effects", "said": mail, "now": [log]}
    assert thaw(current(p).data)["said_then_withdrawn"] == [row]
    submit(p, say(log, "creates two.log in the working directory"), "s3")         # the list goes on with the design that had it
    assert [r["said"] for r in thaw(current(p).data)["said_then_withdrawn"]] == [mail]
    submit(p, say(log, mail), "s4")                                               # said again: nothing is withdrawn
    assert [r["said"] for r in thaw(current(p).data).get("said_then_withdrawn", ())] == ["creates two.log in the working directory"]


def test_an_effect_that_is_not_said_for_certain_goes_back_to_its_author_first():
    """V-P1B-03 on a compiled design: phase 1 refused it in the run, phase 2 recorded it and asked the owner about a missing verifier."""
    from tests.dev.test_cr0022_envelope import _with_effect
    p, criterion = designing()
    comp = IF.compilation(p, kind="API_OPERATION")
    say = lambda effect: {**comp, "test_obligations": [_with_effect(o, effect) for o in comp["test_obligations"]]}  # noqa: E731
    with pytest.raises(ValidationError, match="creates PATH in the working directory") as e:
        submit(p, say("no new files"))
    assert criterion in str(e.value) and current(p) is None
    submit(p, say("none"), "s2")
    assert not DS.capability_gaps(thaw(current(p).data)["content"], criteria_texts=texts_of(p), phase=2)
    submit(p, say("DATABASE: one row is added"), "s3")                             # said for certain: the owner's question, as before
    assert DS.capability_gaps(thaw(current(p).data)["content"], criteria_texts=texts_of(p), phase=2)


@pytest.mark.parametrize("domain,kinds,level", [
    ("TELECOM_PROTOCOL", [("PROTOCOL_MESSAGE", {"message": "Attach", "fields": ["imsi"], "encoding": "ASN1"}),
                          ("STATE_MACHINE", {"states": ["IDLE", "ATTACHED"], "transitions": ["attach"]})],
     "PROTOCOL_CONFORMANCE"),
    ("SCIENTIFIC_COMPUTING", [("NUMERIC_ROUTINE", {"inputs": ["x"], "outputs": ["y"], "units": "m", "tolerance": 1e-9})],
     "NUMERICAL")])
def test_non_web_domains_compile_through_the_same_stage(domain, kinds, level):             # AT-FR-AC-07
    p, c = designing()
    rec = submit(p, submission(p, [iface(f"IF-X{n}", k, s, [c]) for n, (k, s) in enumerate(kinds)], domain))
    comp = thaw(rec.data)["content"]
    p.cp.design_stage.step(p.prj)
    assert problem(p) is None and comp["domain_profile"] == domain
    assert level in {o["level"] for o in comp["test_obligations"] if o["tier"] == 2}
    if domain == "TELECOM_PROTOCOL":
        assert [s["interfaces"] for s in comp["implementation_order"]] == [["IF-X0"], ["IF-X1"]]
        # these messages name no transport a verifier speaks: P07 stays closed and the gap is the owner's (CR-0022). With
        # `transport: "TCP"` the same profile verifies: test_p2_protocol_trial.py (S2.4.4)
        assert p.listing("record:verifier_capability_gap") and any("no verifier" in f or "route" in f or "NEED_" in f
                                                                   for f in p07(p))


# ------------------------------------------------------------------------------------------------ R8 extraction
def test_an_unread_attachment_is_the_owners_question_and_only_the_owners_answer_counts():  # AT-FR-AC-05
    p, c = designing(refs=[{"source_id": "request", "kind": "SECTION", "value": "S1"},
                           {"source_id": "scan-1", "kind": "REGION", "value": "10,10,200,90"}])
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": "scan-1", "modality": "IMAGE", "extraction": "limit is 500 EUR",
                                    "confidence": 0.99}]
    rec = submit(p, comp)
    (q,) = thaw(rec.data)["content"]["low_confidence_extractions"]                         # the claimed 0.99 is not read
    assert "limit is 500 EUR" in q["question"]
    assert any("extraction question" in x for x in p.cp.design_stage.step(p.prj))
    asks = [a for a in p.listing("approval") if a.state == "REQUESTED"]
    assert [(a.data["required_role"], a.data["subject"]["type"]) for a in asks] == [("owner", "artifact")]  # no design
    assert "design coverage is INCOMPLETE" == problem(p)                                   # REVIEW until it is answered
    with pytest.raises(Exception):
        p.grant(asks[0].entity_id, IF.REVIEWER)
    assert p.cp.design_stage.step(p.prj) == []
    # an agent's own confirmation record is not the controller's
    xid = asks[0].data["subject"]["id"]
    p.eng.put_record(PD.CONFIRMATION, PD._stable(PD.CONFIRMATION, xid),
                     {"extraction": xid, "extraction_digest": DS.content_digest(p.proj(f"record:{PD.EXTRACTION}", xid).data),
                      "approval": asks[0].entity_id}, project_id=p.prj, actor=AGENT, idempotency_key="forged")
    p.cp.design_stage.step(p.prj)
    assert problem(p) == "design coverage is INCOMPLETE"


def test_the_owners_confirmation_compiles_the_design_again():
    p, c = designing()
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": "spec.pdf", "modality": "PDF", "extraction": "two approvers",
                                    "confidence": 0.95}]
    v1 = submit(p, comp)
    p.cp.design_stage.step(p.prj)
    (ask,) = [a for a in p.listing("approval") if a.state == "REQUESTED"]
    p.grant(ask.entity_id, IF.OWNER)
    done = p.cp.design_stage.step(p.prj)
    assert any("confirmed by the owner" in x for x in done) and any(x.startswith("design compiled again") for x in done), done
    d = thaw(current(p).data)
    assert current(p).version > v1.version and d["content"]["low_confidence_extractions"] == []
    assert d["content"]["nodes"][0]["sources"][0]["confidence"] == 0.5 and problem(p) is None
    # another reading of the same source is another question
    comp["nodes"][0]["sources"][0]["extraction"] = "three approvers"
    submit(p, comp, key="s2")
    assert len(thaw(current(p).data)["content"]["low_confidence_extractions"]) == 1
    p.cp.design_stage.step(p.prj)
    assert [a.state for a in p.listing("approval") if a.data["required_role"] == "owner"
            and a.data["subject"]["type"] == "artifact"].count("REQUESTED") == 1


def test_deterministic_extraction_finds_what_is_there_and_nothing_else():
    files = {"limits.csv": b"role,limit\nmanager,500\n", "a.py": b"def f():\n    return 1\n",
             "api.yaml": b"openapi: 3.0.0\ninfo: {version: '1.0'}\npaths: {/x: {get: {operationId: getX}}}\n",
             "m.proto": b"message Ping { string id = 1; }", "bad.yaml": b"a: [", "scan.png": b"\x89PNG"}
    ex = lambda sid, mod, text=None: PD.extract({"source_id": sid, "modality": mod, "confidence": 1, "confirmed_by": "x",  # noqa: E731
                                                 **({"extraction": text} if text else {})}, "Approve an expense.", files.get)
    assert "confirmed_by" not in ex("request", "TEXT", "Approve an expense")
    sure = [ex("request", "TEXT", "Approve  an expense"), ex("a.py", "CODE", "return 1"),
            ex("limits.csv", "TABLE", "manager, 500"), ex("api.yaml", "API_SPEC"), ex("m.proto", "API_SPEC")]
    assert [s["confidence"] for s in sure] == [1.0] * 5
    unsure = [ex("request", "TEXT", "Reject an expense"), ex("request", "TEXT"), ex("nope", "TEXT", "x"),
              ex("limits.csv", "TABLE", "manager,900"), ex("bad.yaml", "API_SPEC", "x"), ex("scan.png", "IMAGE", "x"),
              ex("scan.png", "PDF", "x"), ex("request", "DIAGRAM", "Approve an expense")]
    assert [s["confidence"] for s in unsure] == [0.5] * 8


# ------------------------------------------------------------------------------------------------ FR-AC-11 reuse
OPENAPI = """openapi: 3.0.0
info: {version: "1.0"}
paths:
  /approve:
    post: {operationId: approve, summary: approved, responses: {"200": {description: ok}}}
"""


def test_the_repository_index_is_the_reuse_catalogue(tmp_path):                            # AT-FR-AC-11
    """A brownfield baseline: a route known only from code is adapted under REVIEW, a tracked specification's operation is
    reused, an unavailable or older index keeps P07 closed."""
    from asmh.sched.phase2_repo import RepositoryUnderstanding
    from tests.dev.repo_fixture import git, make_repo, write_tree
    from tests.dev.test_phase2_repo import baseline
    p, c = designing()
    repo = tmp_path / "r"
    c1 = make_repo(repo, {"app.py": "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/reject', "
                                    "methods=['POST'])\ndef reject():\n    return 'x'\n", "api/openapi.yaml": OPENAPI})
    baseline(p, repo, c1, 1)
    sent = submission(p, [api("IF-REJECT", "POST /reject", [c]),
                          iface("IF-APPROVE", "API_OPERATION", {"event_in": "approve.requested",
                                "operation": "POST /approve", "event_out": "approve.completed"}, [c])])
    submit(p, sent)
    p.cp.design_stage.step(p.prj)
    assert "no repository index job is composed" in problem(p)
    ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: repo, workdir=tmp_path / "w", clock=p.clock.iso)
    p.cp.register_repository(ru)
    ru.step()
    done = p.cp.design_stage.step(p.prj)
    assert any(x.startswith("design compiled again") for x in done), done
    d = thaw(current(p).data)
    dec = {x["interface"]: x["decision"] for x in d["compiled"]["reuse_decisions"]}
    assert dec == {"IF-REJECT": "ADAPT_NEEDS_REVIEW", "IF-APPROVE": "REUSE"}, d["compiled"]["reuse_decisions"]
    by = {i["id"]: i for i in d["content"]["interfaces"]}
    (spec,) = [i for i in by.values() if i["location"] == "api/openapi.yaml#approve"]
    assert "IF-APPROVE" not in by and spec["reuse"]["decision"] == "REUSED" and by["IF-REJECT"]["reuse"]["decision"] == "ADAPTED"
    assert "wait for a REVIEW of this design (SR-27)" in problem(p)
    review_design(p)
    assert problem(p) is None
    write_tree(repo, {"app.py": "x = 1\n"})
    git(repo, "commit", "-qam", "c2")
    c2 = git(repo, "rev-parse", "HEAD").strip()
    baseline(p, repo, c2, 2)                                                               # the index is of c1
    assert problem(p) == "the design was compiled against another baseline of the repository"
    p.cp.design_stage.step(p.prj)
    assert "the project's reuse catalogue is not available" in problem(p)


# ------------------------------------------------------------------------------------------------ SR-25
def dims(v, evidence):
    from asmh.arch.api import ARCH_DIMENSIONS
    return [{"dimension": d, "value": v, "evidence": evidence, "method": "ESTIMATED"} for d in ARCH_DIMENSIONS]


def test_the_controller_compares_architectures_on_a_frozen_basis():                        # AT-FR-AC-08, AT-FR-AC-13
    p, c = designing(risk="MEDIUM")
    dc = p.cp.design_compiler
    submit(p, submission(p, [api("IF-ONE", "POST /one", [c])]), key="a")
    submit(p, submission(p, [api("IF-TWO", "POST /two", [c])]), key="b")
    alts = {a["interfaces"][0]: a["id"] for a in dc.alternatives(p.prj)}
    assert set(alts) == {"IF-ONE", "IF-TWO"} and alts["IF-TWO"] == current(p).entity_id
    review_design(p)
    assert any("no controller-derived architecture selection" in f for f in p07(p))
    with p.store.read() as u:
        plan = ReadView(u).projections("record:research_plan")[0].entity_id
    decision = {"id": new_id("art"), "version": 1}

    def compare(one, two):
        return dc.compare(p.prj, [{"name": n, "design": alts[i], "dimensions": dims(v, [plan]),
                                   "feasibility": [{"constraint_id": "LAT", "verdict": "PASS", "evidence": ev}]}
                                  for n, i, v, ev in (("one", "IF-ONE", 0.9, one), ("two", "IF-TWO", 0.2, two))],
                          decision_ref=decision)
    with pytest.raises(ValidationError, match="no frozen architecture basis"):
        compare([], [])
    dc.freeze_basis(p.prj, [{"id": "LAT", "statement": "p95 below 200 ms"}])
    # feasibility is mandatory: a declared PASS without a controller check is UNKNOWN, and nothing is eligible
    assert compare([], [plan])["outcome"] == "NO_ELIGIBLE_ALTERNATIVE"
    f1 = dc.record_feasibility(p.prj, "LAT", alts["IF-ONE"], "FAIL", "load test")
    f2 = dc.record_feasibility(p.prj, "LAT", alts["IF-TWO"], "PASS", "load test")
    out = compare([f1], [f2])
    assert (out["outcome"], out["selected"]) == ("SELECTED", "two")                       # the best score is ineligible
    f3 = dc.record_feasibility(p.prj, "LAT", alts["IF-ONE"], "PASS", "load test, repaired")
    out = compare([f3], [f2])
    assert (out["outcome"], out["selected"]) == ("SELECTED", "one")
    assert thaw(current(p).data)["content"]["interfaces"][0]["id"] == "IF-ONE"            # the selection is the design
    assert any("not REVIEWED by an architect" in f for f in p07(p))
    review_design(p)
    assert not any('architecture' in f for f in p07(p))
    cid = out["comparison"]

    def why():
        with p.store.read() as u:
            return dc.comparison_problem(ReadView(u), p.prj, cid)
    assert why() is None
    dc.record_feasibility(p.prj, "LAT", current(p).entity_id, "FAIL", "load test")         # a later FAIL is in force
    assert "eligibility" in why() or "selected" in why()
    dc.record_feasibility(p.prj, "LAT", current(p).entity_id, "PASS", "load test")
    dc.freeze_basis(p.prj, [{"id": "LAT", "statement": "p95 below 100 ms"}])
    assert "no longer the frozen basis" in why()                                           # older copy of the basis
    rewrite(p, DS.COMPARISON, cid, lambda d: None, AGENT)
    assert "was not written by asmh-design-controller" in why()


def test_phase_1_keeps_its_manual_design_record():
    p = IF.Platform(InMemoryStateStore(), deployed_phase=1)
    assert p.cp.design_compiler is None and p.cp.design_stage.compiler is None


def test_the_owners_question_about_a_design_reads_it_with_the_routes_of_this_plane(monkeypatch):
    """The words shown in it were read with phase 1's routes once; the gaps and the words have to be of the same plane."""
    from asmh.verify import api as verify_api
    p, _ = designing()
    say, asked, routes = _saying(p), [], verify_api.design_routes
    for n in range(DS.MAX_UNSAID_REFUSALS + 1):                                   # refused until the words become the owner's question
        try:
            submit(p, say("no new files"), f"n{n}")
        except ValidationError:
            assert n < DS.MAX_UNSAID_REFUSALS
            continue
        break
    monkeypatch.setattr(verify_api, "design_routes", lambda *a, **k: asked.append(k.get("phase")) or routes(*a, **k))
    p.cp.design_stage.step(p.prj)
    (gap,) = [g for g in p.listing(f"record:{DS.CAPABILITY_GAP_RECORD}")]
    assert gap.data["only_unsaid"] and [u["said"] for u in thaw(gap.data)["unsaid"]] == ["no new files"] * len(gap.data["unsaid"])
    assert asked and set(asked) == {2}


EVENT = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}


@pytest.mark.parametrize("events,schemas,problem", [
    ([{"name": "expense.approved", "payload_schema": EVENT}], (..., ...), None),                    # where K5 has the field
    ([], ({"expense.approved": EVENT}, {"expense.approved": EVENT}), None),
    ([{"name": "expense.approved", "payload_schema": dict(EVENT, required=[])}], (..., {"expense.approved": dict(EVENT, required=[])}), None),      # the signature's own stays
    ([{"name": "expense.approved", "payload_schema": EVENT}], ({"expense.approved": EVENT}, ...), None),            # and what one of them leaves out is filled in
    ([], (..., ...), "state it once in events[]"),
    ([{"name": "expense.approved", "payload_schema": EVENT}, {"name": "expense.approved", "payload_schema": {"type": "object"}}], (..., ...), "state it once in events[]"),
    ([], ([{"event": "expense.approved", "payload_schema": EVENT}], ...), "signature.event_schemas is not readable"),
    ([], ({"expense.approved": EVENT}, None), "signature.event_schemas is not readable")])
def test_the_payload_of_an_event_is_taken_from_where_the_design_states_it(events, schemas, problem):
    """FR-15-2 (FR-AC-05, C10.5): the K5 schema has the planner declare it in events[], which nothing read."""
    p, c1 = designing(more=[("OPTIONAL", dict(IF.crit("the expense list LIST-1 is returned"), when="the manager asks for the list"))])
    pair = [dict(api("IF-APPROVE", "POST /approve", [c1]), produces=["expense.approved"]), dict(api("IF-LIST", "GET /list", [p.more[0]]), consumes=["expense.approved"])]
    for i, s in zip(pair, schemas):
        if s is not ...:
            i["signature"] = dict(i["signature"], event_schemas=s)
    comp = dict(submission(p, pair, "BACKEND_SERVICE"), events=events)
    if problem:
        with pytest.raises(ValidationError, match=re.escape(problem)):
            submit(p, comp)
        return
    submit(p, comp)
    made = thaw(current(p).data)["content"]
    assert made["events"] == [{"name": "expense.approved", "payload_schema": events[0]["payload_schema"] if events else EVENT}]
    assert [(f["producer"], f["consumer"], f["compatibility"]) for f in made["data_flows"]] == [("IF-APPROVE", "IF-LIST", "COMPATIBLE")]


def test_operations_of_two_specifications_with_one_name_are_two_interfaces():
    """FR-14-2 (C10.4): the second file's operation was merged into the first's."""
    p, c1 = designing()
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c1])])
    rid = c1.rsplit(".", 1)[0]
    with p.store.read() as u:
        when = {c["id"]: c for c in thaw(u.projections.get("requirement", rid).data)["acceptance_criteria"]}[c1]["when"]
    word = max(re.findall(r"[a-z]+", when), key=len)                                                    # a word of the criterion names both operations
    comp["nodes"] = [{"requirement": {"id": rid}, "sources": [{"source_id": f, "modality": "API_SPEC"} for f in ("a.yaml", "b.yaml")]}]
    docs = {f: {"openapi": "3.0.0", "paths": {path: {"get": {"operationId": word, "responses": {}}}}} for f, path in (("a.yaml", "/a"), ("b.yaml", "/b"))}
    extracted = {PD._claim(s): {**s, "confidence": 1.0, "document": docs[s["source_id"]]} for s in comp["nodes"][0]["sources"]}
    with p.store.read() as u:
        got = p.cp.design_compiler._proposal(ReadView(u), p.prj, comp, None, extracted, AGENT, None, None)["interfaces"]
    assert sorted(i["signature"]["operation"] for i in got) == ["GET /a", "GET /b", "POST /approve"] and len({i["id"] for i in got}) == 3
