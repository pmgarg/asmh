"""The third external review of phase 8: what the optimiser may no longer supply itself (P8-IR11), how far a result reaches, who stands behind a task and its
tests (P8-IR08), and who owns the project now (the integration condition of records.py)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ReadView, project_owners, record_digest
from asmh.evals.optimiser.control_map import CONFIG_FILE, build
from asmh.evals.optimiser.registration import derived
from asmh.evals.optimiser.rounds import settlement_body
from asmh.evals.optimiser.variants import context_settings
from tests.dev.phase8_world import ADMISSIONS, MANIFESTS, TASKS, TRAINING, VALIDATION, WRITER, World, admit, base, registration_body, signed_by
from tests.dev.test_eval_runner import PUBLIC, REVIEWER, _tests_of
from tests.dev.test_harness_release import svc  # noqa: F401  (fixture)
from tests.dev.test_phase8_loop import OFF, REMINDERS, grant, release, sealed, to_validated, variant_world
from tests.dev.test_phase8_review import broken_try, labelled_by_two, write
from tests.dev.test_sr23_promotion import cred

STRATEGY = f"{CONFIG_FILE}#context.strategy"


@pytest.fixture
def w(tmp_path, monkeypatch, svc):  # noqa: F811
    return World(tmp_path, monkeypatch, svc)


# ------------------------------------------------------------------------------------------------ P8-IR11: the plan's own words count for nothing
OWN = {"registration": {"version": 1, "digest": "sha256:" + "0" * 64}, "training_tasks": ["tr-careless-1", "tr-careless-2"], "validation_tasks": ["va-careless-1"], "classes": ["greenfield", "research"],
       "task_classes": {**dict.fromkeys(TASKS, "greenfield"), "va-careless-1": "research"}, "trials": 3, "models": ["m-1", "m-3"], "token_cap": 10 ** 9, "budget_usd": 400.0}


@pytest.mark.parametrize("field", OWN)
def test_the_optimiser_supplies_nothing_but_the_change(w, field):
    """The reviewer's case, for each part of a plan: no door takes it, and a plan that says it all the same in the optimiser's own record is not evaluated."""
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    with pytest.raises(TypeError):
        w.opt.propose(b, d, **{field: OWN[field]})
    rec = w.propose(b, d)
    n, cid = len(w.agents.calls), "hrc_01J00000000000000000000001"
    assert rec["plan"][field] != OWN[field]
    write(w, cid, {**rec, "candidate_id": cid, "plan": {**rec["plan"], field: OWN[field]}})
    for call in (lambda: w.rounds.validate(b, cid, ADMISSIONS), lambda: w.rounds.security(b, cid)):
        with pytest.raises(PolicyDenied) as e:
            call()
        assert any(field in i for i in e.value.extensions["issues"])
    assert len(w.agents.calls) == n


BAD = [{"trials": {"diagnosis": 3, "round": 1}}, {"trials": 2}, {"models": ["m-1"]}, {"models": ["m-1", "m-1"]}, {"token_cap": 0}, {"token_cap": True}, {"budget_usd": {"diagnosis": 5.0, "round": -1.0}},
       {"budget_usd": {"round": 1.0}}, {"classes": []}, {"classes": ["other"]}, {"tasks_": TRAINING}, {"tasks_": VALIDATION}, {"written_by": ()}, {"written_by": ({"id": "x", "kind": "service"},)},
       {"tests_reviewed_by": ({"id": "x", "kind": "robot", "people": []},)}, {"more": 1}, {"version": 0}]


@pytest.mark.parametrize("patch", BAD, ids=[next(iter(p)) + str(i) for i, p in enumerate(BAD)])
def test_an_incomplete_registration_starts_nothing(w, patch):
    patch = {k.rstrip("_") if k == "tasks_" else k: v for k, v in patch.items()}
    b = base(**OFF)
    w.adopt(b)
    w.evaluation(**patch)
    with pytest.raises(PolicyDenied, match="registration is refused"):
        w.diagnosis(b)
    assert w.agents.calls == []


def test_only_a_present_owner_registers_an_evaluation(w):
    """Not the optimiser, not the evaluation service, not another role or project; nobody goes back to an older version or changes one in use."""
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    mia, lea, forged = cred("mia", "OWNER_APPROVER"), cred("lea", "LABELLER"), cred("olivia", "OWNER_APPROVER")
    w.rounds.trust = w.opt.trust = w.trust = w.register((mia, "Mia Moor"), (lea, "Lea Lang"))
    body, good, n = registration_body(w.prj, 2), w.registered[w.prj], len(w.agents.calls)
    signed = signed_by(w.owner, body)
    for bad in (None, {}, {"body": body}, {"body": body, "signer": "olivia"}, signed_by(forged, body), signed_by(mia, body), signed_by(lea, body), signed_by(w.service, body),
                {**signed, "body": {**body, "token_cap": 10 ** 9}}, signed_by(w.owner, registration_body("prj_01J00000000000000000000001", 2)), signed_by(w.owner, registration_body(w.prj, 1, token_cap=10 ** 9))):
        w.registered[w.prj] = bad
        for call in (lambda: w.diagnosis(b), lambda: w.propose(b, d), lambda: w.rounds.ledger(b.digest(), challenge="c")):
            with pytest.raises(PolicyDenied):
                call()
    w.registered[w.prj] = signed
    assert w.rounds.ledger(b.digest(), challenge="c")["body"]["registration"] == {"version": 2, "digest": record_digest(body)}
    w.registered[w.prj] = good
    with pytest.raises(PolicyDenied, match="version 2 of the evaluation registration was in use already"):
        w.diagnosis(b)
    assert len(w.agents.calls) == n and w.opt.candidates() == []


def test_the_optimiser_checks_the_registration_itself(w):
    """It believes no answer of the service either that no owner signed."""
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    w.opt.service = type("S", (), {"registration": staticmethod(lambda: signed_by(w.service, registration_body(w.prj)))})()
    with pytest.raises(PolicyDenied):
        w.propose(b, d)
    assert w.opt.candidates() == []


def test_another_registration_ends_what_rests_on_the_old_one(w, tmp_path, svc):  # noqa: F811
    """At every step: proposal, round, statement of the cost, conclusion, installation."""
    b = base(**OFF)
    w.adopt(b)
    d = w.diagnosis(b)
    w.evaluation(token_cap=6000)
    with pytest.raises(PolicyDenied, match="diagnose again"):
        w.propose(b, d)
    rec = w.propose(b)
    w.evaluation(token_cap=7000)
    with pytest.raises(PolicyDenied, match="plan of the candidate is refused"):
        w.rounds.validate(b, rec["candidate_id"], ADMISSIONS)
    cid = "hrc_01J00000000000000000000001"
    write(w, cid, {**rec, "candidate_id": cid, "plan": {**rec["plan"], **derived(w.registered[w.prj]["body"])}})
    with pytest.raises(PolicyDenied, match="does not rest on a diagnosis"):                                   # the new plan with the old diagnosis
        w.rounds.validate(b, cid, ADMISSIONS)


@pytest.mark.parametrize("step", ["charge", "conclude", "install"])
def test_another_registration_stops_a_candidate_that_was_validated(w, tmp_path, svc, step):  # noqa: F811
    b = base(**OFF)
    rec = to_validated(w, b)
    cid = rec["candidate_id"]
    call = lambda: w.opt.charge(cid, b)                                                                       # noqa: E731
    if step != "charge":
        s = sealed(w, b, rec, tmp_path)
        call = lambda: w.opt.conclude(cid, b, **s)                                                            # noqa: E731
        if step == "install":
            call()
            grant(w, cid)
            call = lambda: w.opt.install(cid, b, **release(svc, build(b, REMINDERS, True)), installer=lambda *a: pytest.fail("installed"))   # noqa: E731
    w.evaluation(token_cap=6000)
    with pytest.raises(PolicyDenied, match="registered another evaluation since"):
        call()
    assert w.opt.installed()["digest"] == b.digest()


def test_the_registered_version_of_a_task_is_the_one_that_runs(w):
    """The class belongs to a manifest. Another version of the task, admitted as it should be, is not the one that was classified."""
    b = base(**OFF)
    w.adopt(b)
    other = [admit("tr-careless-1", author=("another-writer", "service")), *ADMISSIONS[1:]]
    with pytest.raises(PolicyDenied, match="another version of the task"):
        w.diagnosis(b, admissions=other)
    assert w.agents.calls == []


# ------------------------------------------------------------------------------------------------ P8-IR11: as far as the validation went, and no further
def installed(w, b, rec, tmp_path, svc):  # noqa: F811
    rec = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    assert rec["state"] == "AWAITING_APPROVAL", rec["problems"]
    grant(w, rec["candidate_id"])
    cand = build(b, rec["plan"]["unit"], rec["plan"]["value"])
    return cand, w.opt.install(rec["candidate_id"], b, **release(svc, cand), installer=lambda raw, st: None, variants=w.variants)


def test_a_merged_change_reaches_only_the_classes_and_models_it_was_validated_for(w, tmp_path, svc):  # noqa: F811
    b = base(**OFF)
    cand, done = installed(w, b, to_validated(w, b), tmp_path, svc)
    assert done["disposition"] == {"disposition": "MERGE", "task_classes": ["greenfield"], "models": ["m-1", "m-2"]} and w.opt.installed()["digest"] == cand.digest()
    for model in ("m-1", "m-2"):
        assert w.variants.route("greenfield", model)["context_config"] == context_settings(cand.config())
    for cls, model in (("research", "m-1"), ("greenfield", "m-9"), ("", "m-1")):
        assert w.variants.route(cls, model)["context_config"] == context_settings(b.config()), (cls, model)
    w.adopt(cand, "release-2")                                                                                # people released it, for everything
    assert w.variants.route("research", "m-9")["context_config"] == context_settings(cand.config())


def test_a_change_on_top_of_a_merged_one_reaches_no_further_than_both(w, tmp_path, svc):  # noqa: F811
    """What keeps the old settings keeps those of the last ordinary release, not those of the first change."""
    b = base(**OFF)
    cand, _ = installed(w, b, to_validated(w, b), tmp_path, svc)
    before = w.opt.installed()
    from asmh.evals.optimiser.variants import reach
    got = reach(before, {"task_classes": ["greenfield", "research"], "models": ["m-2", "m-3"]})
    assert got == {"task_classes": ["greenfield"], "models": ["m-2"], "otherwise": context_settings(b.config())}


def test_a_variant_on_a_merged_harness_keeps_to_its_classes(w, tmp_path, svc):  # noqa: F811
    """A variant was compared with the merged default, so it is nothing for a class that does not get that default."""
    b, cid, go = variant_world(w, tmp_path, svc)
    w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    assert w.variants.route("greenfield", "m-1")["variant_id"]
    now, version = w.opt._read("harness_installed", w.prj)
    w.opt._put("harness_installed", w.prj, {**now, "validated": {"task_classes": ["research"], "models": ["m-1"], "otherwise": {"context.strategy": "compact"}}}, version)
    got = w.variants.route("greenfield", "m-1")
    assert got["variant_id"] is None and got["context_config"] == {"context.strategy": "compact"}


def test_a_class_of_the_harness_without_validation_tasks_keeps_the_default(w, tmp_path, svc):  # noqa: F811
    """The reviewer's case the other way round: a class that no task stands for cannot be left out of the plan, so the change is not for everybody."""
    b = base(**OFF)
    w.evaluation(classes=["greenfield", "research"])
    rec = to_validated(w, b)
    assert rec["result"]["classes"] == {"greenfield": pytest.approx(1 / 3), "research": None}
    rec2 = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    assert "for greenfield with m-1, m-2;" in w.approvals._get("approval", w.opt.ask(rec2["candidate_id"])).data["scope"]["target"]
    grant(w, rec["candidate_id"])
    done = w.opt.install(rec["candidate_id"], b, **release(svc, build(b, REMINDERS, True)), installer=lambda *a: pytest.fail("installed for everybody"), variants=w.variants)
    assert done["disposition"] == {"disposition": "ROUTE", "task_classes": ["greenfield"], "models": ["m-1", "m-2"]} and w.opt.installed()["digest"] == b.digest()
    got = {(c, m): bool(w.variants.route(c, m)["variant_id"]) for c in ("greenfield", "research") for m in ("m-1", "m-2", "m-9")}
    assert [k for k, v in got.items() if v] == [("greenfield", "m-1"), ("greenfield", "m-2")]


# ------------------------------------------------------------------------------------------------ P8-IR08: the people behind a task and its tests
def who(id_, kind, *people):
    return [{"id": id_, "kind": kind, "people": list(people)}]


@pytest.mark.parametrize("roles,word", [
    ({}, None), ({"written_by": [WRITER, *who("claude", "agent", "Ann Aal")], "tests_reviewed_by": who("reviewer-agent", "agent", "Tess Thal"), "review_signed_by": who("sam", "human", "Sam Saal")}, None),
    ({"written_by": [{**WRITER, "people": []}]}, "which person wrote this task"), ({"written_by": [WRITER, *who("claude", "agent")]}, "which person wrote this task"),
    ({"tests_reviewed_by": who("reviewer-agent", "agent")}, "which person reviewed its tests"), ({"tests_reviewed_by": []}, "do not say who reviewed its tests"),
    ({"tests_reviewed_by": who("nobody-knows", "human")}, "which person reviewed its tests"), ({"review_signed_by": who("nobody-knows", "human")}, "which person signed that review"),
    ({"written_by": [{**WRITER, "people": ["Wanda Weiss", "Somebody Else"]}]}, "which person wrote this task (Somebody Else)"),                     # named, and unknown to the register
    ({"written_by": [WRITER, *who("claude", "agent", "Ann Aal", "max  MOLL")]}, "does not label"),           # a human behind the agent
    ({"tests_reviewed_by": who("reviewer-agent", "agent", "Max Moll"), "review_signed_by": who("sam", "human", "Sam Saal")}, "does not label"),      # the real reviewer, not the signer
    ({"tests_reviewed_by": who("max-private", "human"), "review_signed_by": who("sam", "human", "Sam Saal")}, "does not label"),                    # known by another key
    ({"review_signed_by": who("max", "human", "Max Moll")}, "does not label"),
    # the reviewer's case (third re-review): the person is stated by another identity of theirs than the one that labels
    ({"written_by": [WRITER, *who("maxwell", "human", "max-private")]}, "does not label"), ({"written_by": [{**WRITER, "people": ["max-private"]}]}, "does not label"),
    ({"written_by": [WRITER, *who("claude", "agent", "Ann Aal", "MAX-private ")]}, "does not label"), ({"tests_reviewed_by": who("reviewer-agent", "agent", "max-private")}, "does not label"),
    ({"review_signed_by": who("sam", "human", "max-private")}, "does not label"), ({"written_by": [WRITER, *who("max-private", "agent", "Ann Aal")]}, "does not label"),
    ({"written_by": [{**WRITER, "people": ["M. Moll"]}]}, "does not label")])                                  # two steps away: M. Moll has the key max-private, which Max Moll has too
def test_an_accuracy_needs_labellers_who_are_shown_to_be_independent(w, roles, word):
    """The reviewer's case: an agent wrote the task and no record says who stood behind it. Then nothing is measured, whoever labelled."""
    b = base(**OFF)
    w.evaluation(**roles)
    d = w.diagnosis(b)
    w.propose(b, d)
    keys = (("max-private", "HELDOUT_TASK_AUTHOR", "Max Moll"), ("max-private", "EXPERT", "M. Moll"), ("sam", "RELEVANCE_REVIEWER", "Sam Saal"), ("ann", "HELDOUT_TASK_AUTHOR", "Ann Aal"))
    labels, _ = labelled_by_two(w, d, *((cred(i, role), p) for i, role, p in keys))
    got = w.opt.accuracy(labels)
    assert got["against_people"]["status"] == ("NOT_ESTABLISHED" if word else "MEASURED") and (word is None) == (got["refused"] == [])
    assert word is None or all(word in r for r in got["refused"])


def test_two_names_of_one_person_are_one_labeller(w):
    """The same mistake on the other side: the register links the keys of both labellers, by a third entry, to one person."""
    b = base(**OFF)
    d = w.diagnosis(b)
    w.propose(b, d)
    labels, _ = labelled_by_two(w, d)
    assert w.opt.accuracy(labels)["against_people"]["status"] == "MEASURED"
    labels, _ = labelled_by_two(w, d, (cred("max", "HELDOUT_TASK_AUTHOR"), "Lea Lang"))
    got = w.opt.accuracy(labels)["against_people"]
    assert got["status"] == "NOT_ESTABLISHED" and len(got["labellers"]) == 1 and got["coverage"]["labelled_by_enough"] == 0


def test_a_contributor_who_becomes_known_later_counts_too(w):
    """The owner registers Max Moll behind the agent only after the diagnosis. What the older statement leaves out changes nothing."""
    b = base(**OFF)
    d = w.diagnosis(b)
    w.propose(b, d)
    labels, _ = labelled_by_two(w, d)
    assert w.opt.accuracy(labels)["against_people"]["status"] == "MEASURED"
    w.evaluation(written_by=[{**WRITER, "people": ["Wanda Weiss", "Max Moll"]}])
    assert w.opt.accuracy(labels)["against_people"]["status"] == "NOT_ESTABLISHED"


def test_a_contributor_who_was_known_at_the_diagnosis_is_not_forgotten(w):
    """A later version of the registration leaves Max Moll out again. The signed diagnosis still says it."""
    b = base(**OFF)
    w.evaluation(written_by=[{**WRITER, "people": ["Wanda Weiss", "Max Moll"]}])
    d = w.diagnosis(b)
    w.propose(b, d)
    labels, _ = labelled_by_two(w, d)
    w.evaluation()
    assert w.opt.accuracy(labels)["against_people"]["status"] == "NOT_ESTABLISHED"


def test_the_signer_of_a_review_is_named_as_the_signer(w):
    """An admission names whoever signed the review of its tests. A registration that names only the reviewer is held against that."""
    b = base(**OFF)
    w.adopt(b)
    signed = PUBLIC.issue(task_id="va-careful-1", task_digest="sha256:" + "d" * 64, set_="VALIDATION", validity_status="VALID", admitted_tests=_tests_of("va-careful-1"),
                          manifest=MANIFESTS[next(a for a in ADMISSIONS if a.admission.task_id == "va-careful-1").admission.manifest_digest],
                          attestation=REVIEWER.attest("sha256:" + "d" * 64, _tests_of("va-careful-1")))
    name, adm = signed.admission.reviewer, [a for a in ADMISSIONS if a.admission.task_id != "va-careful-1"] + [signed]
    rec = w.propose(b)
    with pytest.raises(PolicyDenied, match="signed the review of its tests, its registration does not say so"):
        w.rounds.validate(b, rec["candidate_id"], adm)
    w.opt.withdraw(rec["candidate_id"], "registered again")
    rec = w.propose(b, review_signed_by=who(name, "human"))
    assert w.rounds.validate(b, rec["candidate_id"], adm)


# ------------------------------------------------------------------------------------------------ the integration condition: who owns the project now
def test_a_former_owner_settles_nothing_and_registers_nothing(w):
    """The reviewer's case, with the record that phase 7 writes when a project goes to another owner. What the former owner signed before stays in the book."""
    b = base(**OFF)
    w.adopt(b)
    first = broken_try(w, b)
    w.settle(b)                                                                                               # Olivia owns it: settled
    mia = cred("mia", "OWNER_APPROVER")
    w.rounds.trust = w.opt.trust = w.trust = w.register((mia, "Mia Moor"))
    attempt = broken_try(w, b)
    w.transfer("mia")
    body = settlement_body(w.prj, attempt, "lost")
    with pytest.raises(PolicyDenied, match="olivia is no owner of this project"):
        w.rounds.settle(signed_by(w.owner, body))
    assert [a["state"] for a in w.rounds.account(b.digest())["attempts"]] == ["SETTLED", "BROKEN"] and first["n"] != attempt["n"]
    w.rounds.settle(signed_by(mia, body))
    for call in (lambda: w.diagnosis(b), lambda: (w.evaluation(), w.diagnosis(b))):                          # her older registration, and a new one of hers
        with pytest.raises(PolicyDenied, match="olivia is no owner of this project"):
            call()
    w.evaluation(by=mia)
    assert w.diagnosis(b)
    w.transfer("olivia", former=("mia",))
    with pytest.raises(PolicyDenied, match="mia is no owner of this project"):
        w.diagnosis(b)


def test_who_owns_a_project_now(w):
    def owners(prj=None, **kw):
        with w.eng.store.read() as u:
            return project_owners(ReadView(u), prj or w.prj, **kw)
    created = {"olivia", "olivia-owner"}                                                                      # both as the project was created
    assert owners() == owners(ever=True) == created and owners("prj_01J00000000000000000000001") == set()
    w.transfer("mia", former=("olivia", "otto"))
    assert owners() == {"mia"} and owners(ever=True) == {"mia", "otto", *created}
    w.transfer(None)                                                                                          # a record that names nobody makes nobody an owner
    assert owners() == set()
