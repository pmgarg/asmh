"""VER-06 (owner decision 7, Dec 27 2026): the deterministic trigger of level 3 beside HIGH and CRITICAL risk. Not every web-app
task is security-relevant, and a task of a product without a threat model can be.

What the rule trusts: the committed requirement, design and threat model. A builder writes none of them; a missing model or design
never turns a requirement's own answer off."""
import copy
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asmh.verify.security_relevance import relevance, security_topic  # noqa: E402
from asmh.verify.service import RISKS, select_levels  # noqa: E402
from test_threat_model import model  # noqa: E402


RULED = {"relevant": False, "why": "the rule", "by": "RULE", "who": "olivia"}      # nobody signed: the words answer


def _req(statement="Notes are listed.", when="the list is opened", then="the notes are shown", given="a user", **kw):
    return {"title": "R", "statement": statement, "acceptance_criteria": [{"id": "r.AC1", "given": given, "when": when, "then": then},
                                                                         {"id": "r.AC2", "given": "g", "when": "a user logs in", "then": "ok"}], **kw}


SAID_NO = {"r": {"relevant": False, "why": "read and answered", "by": "PERSON", "who": "vera"}}


def _ask(req, *, comp=None, models=(), criteria=("r.AC1",), **kw):
    return relevance({"r": req}, criteria, comp=comp, models=models, **{"answers": {"r": RULED}, **kw})


def _design(mine=("list",), others=(("other",),)):
    obs = [{"id": "TO-1", "criteria": ["r.AC1"], "interfaces": list(mine)}] + [
        {"id": f"TO-{k}", "criteria": [f"x{k}.AC1"], "interfaces": list(i)} for k, i in enumerate(others, 2)]
    return {"interfaces": [{"id": i} for o in obs for i in o["interfaces"]], "test_obligations": obs}


# ------------------------------------------------------------------ every profile, no threat model
@pytest.mark.parametrize("kw,topic", [
    (dict(statement="A user signs in with e-mail and password."), "authentication"),
    (dict(statement="The tool reads the API key from the settings file."), "authentication"),
    (dict(when="POST /login with a wrong password", then="HTTP 401"), "authentication"),
    (dict(statement="Only the owner can delete a note."), "authorization"),
    (dict(statement="A member never sees another member's notes."), "authorization"),
    (dict(then="HTTP 403"), "HTTP 403"), (dict(then="the answer is 401"), "HTTP 401"),
    # V-XAA-03: a success beside the refusal takes nothing back
    (dict(then="HTTP 200 for the owner of the note and HTTP 403 for anybody else"), "HTTP 403"), (dict(then="HTTP 403, not 200"), "HTTP 403"),
    (dict(then="HTTP 201 with the header and HTTP 401 without it"), "HTTP 401"),
    (dict(then="HTTP 403 and the note is unchanged, GET /notes/1 answers HTTP 200"), "HTTP 403"),
    (dict(statement="The command encrypts the backup file."), "sensitive data"),
    (dict(statement="The card number is masked in the export."), "sensitive data"),
    (dict(statement="The parser refuses path traversal in archive names."), "attack"),
    (dict(prohibitions=[{"id": "P1", "rule": "Passwords are never written to the log."}]), "authentication"),
    (dict(data_class="CUSTOMER_DATA"), "CUSTOMER_DATA"), (dict(data_class="SECRET"), "SECRET"),
    (dict(statement="A request without a token is refused."), "authentication"), (dict(statement="A request with no API key is rejected."), "authentication"),
    (dict(statement="Users without permission cannot open the page."), "authorization"),
    (dict(kind="NON_FUNCTIONAL", quality_characteristic="Security/Confidentiality"), "security")])
def test_a_sensitive_change_of_a_product_without_a_threat_model_counts(kw, topic):
    got, why = _ask(_req(**kw))
    assert got is True and topic in why


def test_a_requirement_derived_from_a_security_requirement_counts():
    parent = {"quality_characteristic": "security"}
    assert _ask(_req(), parents={"r": parent}) == (True, "the parent of requirement r has quality characteristic security")
    assert _ask(_req(), parents={"r": {"quality_characteristic": "usability"}})[0] is False


@pytest.mark.parametrize("kw", [
    {}, dict(given="a logged-in user"), dict(statement="A logged-in user lists the notes."), dict(statement="No login is needed."),
    dict(statement="The service has no authentication and no user accounts."), dict(then="HTTP 200, not 401 or 403"), dict(then="HTTP 200 instead of 403"), dict(then="neither HTTP 401 nor 403 is returned"),
    dict(statement="The service must not require authentication."), dict(statement="Authentication is out of scope."),
    dict(statement="No user accounts, logins, or permissions are added."), dict(statement="Anyone can use it without logging in."),
    dict(statement="GET /health answers 200."), dict(statement="The workshop session starts at 10."), dict(then="HTTP 404"),
    dict(statement="The log in the console shows 3 lines."), dict(statement="Only one user is listed."), dict(data_class="SPEC"),
    dict(statement="The parser returns one token per word."), dict(kind="NON_FUNCTIONAL", quality_characteristic="performance efficiency")])
def test_an_unrelated_change_does_not_count(kw):
    got, why = _ask(_req(**kw))
    assert got is False and "no threat model" in why


def test_a_criterion_of_another_task_does_not_count():
    assert _ask(_req())[0] is False                                              # AC2 is about a login, AC1 is not
    assert _ask(_req(), criteria=("r.AC2",))[0] is True


# ------------------------------------------------------------------ web application with a threat model
def _web(**kw):
    """Every external interface has a flow over the trust boundary and an abuse case, as the threat model's own check demands; "help" is internal."""
    tm = model()
    tm["assets"].append({"id": "help", "name": "help texts", "sensitivity": "LOW"})
    tm["interfaces"] += [{"id": "about", "kind": "WEB_UI", "exposure": "EXTERNAL"}, {"id": "report", "kind": "JOB", "exposure": "INTERNAL"}]
    tm["data_flows"].append({"id": "read", "source": "anon", "target": "system", "interface": "about", "assets": ["help"], "crosses": ["internet"]})
    tm["abuse_cases"].append({"id": "AC-D", "stride": "DENIAL_OF_SERVICE", "boundary": "internet", "interface": "about", "asset": "help",
                              "description": "many calls", "mitigation": "cache"})
    tm.update(kw)
    return tm


@pytest.mark.parametrize("sensitivity", ["LOW", "MEDIUM", "HIGH"])
def test_a_trust_boundary_counts_whatever_the_rating_of_the_data_that_crosses_it(sensitivity):
    """Owner's choice C (Dec 27 2026): an affected trust boundary or security-relevant interface triggers level 3 regardless of the rating."""
    tm = _web(abuse_cases=[])
    tm["assets"][-1]["sensitivity"] = sensitivity
    got, why = _ask(_req(), comp=_design(("about",)), models=[tm])
    assert got is True and "interface about of the threat model" in why and "over the trust boundary internet" in why
    assert _ask(_req(), comp=_design(("report",)), models=[tm], interfaces=["about"])[0] is True      # the task names it


def test_a_web_task_at_an_ordinary_interface_does_not_count():
    got, why = _ask(_req(), comp=_design(("report",)), models=[_web()])
    assert got is False and "no interface it affects" in why


def test_an_abuse_case_makes_its_interface_security_relevant_whatever_it_is_about():
    for stride, about in (("ELEVATION_OF_PRIVILEGE", "authorization"), ("DENIAL_OF_SERVICE", "an abuse of help texts")):
        tm = _web(data_flows=[])
        tm["abuse_cases"][-1]["stride"] = stride
        got, why = _ask(_req(), comp=_design(("about",)), models=[tm])
        assert got is True and f"AC-D ({about})" in why


@pytest.mark.parametrize("sensitivity, counts", [("LOW", False), ("MEDIUM", False), ("HIGH", True)])
def test_medium_data_alone_does_not_count_and_an_operation_on_high_data_does(sensitivity, counts):
    tm = _web()
    tm["assets"].append({"id": "roster", "name": "roster", "sensitivity": sensitivity})
    assert _ask(_req("The roster is sorted by day."), comp=_design(("report",)), models=[tm])[0] is counts
    assert _ask(_req("The roster is sorted by day."), comp=None, models=[tm], answers=SAID_NO)[0] is counts


@pytest.mark.parametrize("comp", [_design(("api",), (("api",), ("api", "x"))), _design(("IF-7",), (("IF-8",),)), _design((), (("api",),)), None],
                         ids=["shared by all", "other names", "no interface named", "no design"])
def test_where_the_interface_does_not_tell_the_tasks_apart_the_answer_of_a_person_decides(comp):
    """V-ZD-03, choice C: the rule's words miss "the server ignores the price sent by the browser", so its "no" is none here."""
    change = _req("The server ignores the number sent by the browser.")
    got, why = _ask(change, comp=comp, models=[_web()])
    assert got is True and "no person has answered for r" in why
    assert _ask(change, comp=comp, models=[_web()], answers=SAID_NO)[0] is False
    assert _ask(change, comp=comp, models=[_web()], answers={"r": {**SAID_NO["r"], "relevant": True}})[0] is True
    assert _ask(change, comp=comp, models=[_web()], answers={})[0] is True
    assert _ask(_req("An employee submits an expense."), comp=comp, models=[_web()], answers=SAID_NO)[0] is True         # an asset at the boundary
    assert _ask(change, comp=comp, models=[_web(data_flows=[], abuse_cases=[])])[0] is False                            # nothing to affect


def test_an_interface_that_every_task_shares_counts_only_for_the_change_that_is_about_the_sensitive_asset():
    comp = _design(("api",), (("api",), ("api", "x")))
    got, why = _ask(_req("The page shows the version number."), comp=comp, models=[_web()], answers=SAID_NO)
    assert got is False and "shared by every obligation" in why
    got, why = _ask(_req("An employee submits an expense."), comp=comp, models=[_web()])
    assert got is True and "expense claims" in why
    assert _ask(_req("The help texts are listed."), comp=comp, models=[_web(interfaces=_web()["interfaces"] + [{"id": "x", "kind": "JOB", "exposure": "INTERNAL"}])], answers=SAID_NO)[0] is False
    assert _ask(_req("The page shows the version number."), comp=_design(("api",), ()), models=[_web()])[0] is True    # the whole design


def test_a_design_with_other_interface_names_is_decided_by_what_the_change_is_about():
    comp = _design(("IF-7",), (("IF-8",),))
    got, why = _ask(_req("The page shows the version number."), comp=comp, models=[_web()], answers=SAID_NO)
    assert got is False and "does not use the threat model's interface names ['about', 'api']" in why
    assert _ask(_req("Expenses are approved."), comp=comp, models=[_web()])[0] is True
    assert _ask(_req("A manager signs in."), comp=comp, models=[_web()])[0] is True


def test_the_requirement_counts_without_a_design_and_whatever_the_model_says():
    quiet = _web(data_flows=[], abuse_cases=[])
    assert _ask(_req("Only the owner can delete a note."), comp=None, models=[quiet])[0] is True
    got, why = _ask(_req(), comp=None, models=[_web()], answers=SAID_NO)
    assert got is False and "no design in force" in why


def test_the_rule_changes_none_of_its_inputs_and_says_the_same_twice():
    tm, comp, req = _web(), _design(("api",)), _req()
    before = copy.deepcopy((tm, comp, req))
    assert _ask(req, comp=comp, models=[tm]) == _ask(req, comp=comp, models=[tm]) and (tm, comp, req) == before


# ------------------------------------------------------------------ what the decision keeps
def test_high_and_critical_risk_select_level_3_for_every_change():
    for risk in RISKS:
        lv = select_levels(task_kind="IMPLEMENTATION", risk_class=risk, has_criteria=True, security_relevant=False)
        assert (3 in lv) is (risk in ("HIGH", "CRITICAL"))
        assert 3 in select_levels(task_kind="IMPLEMENTATION", risk_class=risk, has_criteria=True, security_relevant=True)


def test_long_texts_are_read_in_a_short_time():
    start = time.monotonic()
    for text in ("only the " * 20000, "no a an " * 20000, "log " * 40000, "not any " * 20000 + "x", "only sees " + "a " * 40000):
        security_topic(text)
    assert time.monotonic() - start < 10


def test_the_approved_mutation_threshold_is_unchanged():
    from asmh.verify.policy import POLICY
    assert POLICY["verifier_min_mutation_score"] == 0.70
