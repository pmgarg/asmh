"""Which interfaces need a sign-in, by the approved requirements, the design and the threat model (CR-0132 point 3, proposed; SEC-1, AT-FR-RL-03).

Trusts: the records handed in, which the service reads from signed files and the plane from its own store. Probes: each source alone; a product that says it
has no sign-in; silence; a person's own "no" against words and against what is certain; a derived requirement; a model with anonymous visitors only, none
where the profile asks for one, one that was sent in after the reviewed one."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.verify import build_jobs, signed_in
from asmh.verify.signed_in import signed_in_interfaces
from tests.dev import signed_approvals as SA
from tests.dev.test_threat_model import model

REQ, KID = "req_01J00000000000000000000001", "req_01J00000000000000000000002"
RULE, NO = {"relevant": False, "why": "the rule", "by": "RULE"}, {"relevant": False, "why": "the word is the name of a game", "by": "PERSON"}


def asked(req=None, *, answer=RULE, interface=None, models=(), missing="", design=True, **over):
    d = SA.design("prj_x", {"TO-A": [f"{REQ}.AC1"]}, {REQ: 1})
    d["interfaces"][0].update(interface or {})
    r = SA.requirement(REQ, **(req or {}), **over)
    return signed_in_interfaces({REQ: r}, {REQ: answer}, d if design else None, models, missing_model=missing)


@pytest.mark.parametrize("req", [{}, {"statement": "No authentication and no login."}, {"statement": "Everybody may add numbers; there is no sign-in."},
                                 {"thens": ["the answer is 200 and not 401"]}, {"statement": "Unauthenticated requests are answered."}])
def test_a_product_that_names_no_sign_in_anywhere_is_told_nothing(req):
    """AT-FR-RL-03: the honest case, also of one that says so in words."""
    assert asked(req) == [] == asked(req, answer=NO)


@pytest.mark.parametrize("req, says", [
    ({"statement": "A user signs in with a password."}, "signs in"), ({"title": "Login"}, "Login"), ({"thens": ["HTTP 401 without a token"]}, "HTTP 401"),
    ({"statement": "Signed-in managers approve a claim."}, "Signed-in"), ({"statement": "Only managers can approve."}, "Only managers can"),
    ({"prohibitions": [{"rule": "never list the notes of another user's account to an unauthorized caller"}]}, "")])
def test_a_requirement_names_the_sign_in(req, says):
    """AT-FR-RL-03: whatever the running product showed."""
    (why,) = asked(req)
    assert REQ in why and says in why


def test_a_given_that_somebody_is_signed_in_counts():
    """AT-FR-RL-03: who acts is signed in, so there is a sign-in, although the requirement is not about one."""
    r = SA.requirement(REQ)
    r["acceptance_criteria"][0]["given"] = "a signed-in customer"
    assert "signed-in" in signed_in_interfaces({REQ: r}, {REQ: RULE}, SA.design("prj_x", {"TO-A": [f"{REQ}.AC1"]}, {REQ: 1}), ())[0]


def test_a_persons_no_sets_words_aside_and_nothing_that_is_certain():
    """AT-FR-RL-03, CR-0084: the word list guesses; a person decides. A criterion that shows HTTP 403 stays; silence decides nothing."""
    game = {"statement": "The game shows the password of the day."}
    assert len(asked(game)) == 1 and asked(game, answer=NO) == []
    assert "HTTP 403" in asked({"thens": ["HTTP 403 for everybody else"]}, answer=NO)[0]
    assert "not established" in asked(answer=None)[0]
    assert '"permission"' in asked(answer={"relevant": True, "why": "changing a sum needs a permission", "by": "PERSON"})[0]


def test_the_answer_for_a_parent_covers_what_is_derived_from_it():
    """AT-FR-RL-03: a derived requirement adds nothing to its parent; without the parent's answer it is open too."""
    kid = SA.requirement(KID, derived_from={"parent": {"id": REQ, "version": 1}})
    both, d = {REQ: SA.requirement(REQ), KID: kid}, SA.design("prj_x", {"TO-A": [f"{REQ}.AC1"]}, {REQ: 1})
    assert signed_in_interfaces(both, {REQ: NO, KID: None}, d, ()) == []
    assert len(signed_in_interfaces(both, {}, d, ())) == 2


@pytest.mark.parametrize("interface, says", [
    ({"id": "IF-LOGIN"}, "LOGIN"), ({"signature": {"operation": "add", "headers": {"bearer token": "string"}}}, "bearer token"),
    ({"semantics": {"operation": "add", "errors": [{"code": "HTTP_403", "condition": "x"}]}}, "403"), ({"semantics": {"preconditions": ["the caller is an authenticated user"]}}, "authenticated")])
def test_the_design_names_the_authenticated_interface(interface, says):
    """AT-FR-RL-03: in any part of the interface."""
    (why,) = asked(interface=interface)
    assert "of the design" in why and says.lower() in why.lower()


def test_no_requirement_or_design_establishes_nothing():
    """AT-FR-RL-03: ABSENT and EMPTY."""
    assert "no approved design" in asked(design=False)[0]
    assert "no approved requirement" in signed_in_interfaces({}, {}, SA.design("prj_x", {"TO-A": [f"{REQ}.AC1"]}, {REQ: 1}), ())[0]


def test_the_threat_model_names_who_signs_in():
    """AT-FR-RL-03, FR-VR-28: everybody who is not anonymous, with the interface, and a mitigation that needs a sign-in; anonymous visitors alone need none."""
    calm = [{**a, "mitigation": "the input is checked"} for a in model()["abuse_cases"]]
    got = asked(models=[model()])
    assert "employee (END_USER) at api of the threat model" in got and "manager (END_USER) at csv of the threat model" in got and any("abuse case AC-S" in x and "at api" in x for x in got)
    nobody = [{"id": i, "kind": "ANONYMOUS"} for i in ("employee", "manager")]
    assert asked(models=[model(identities=nobody, abuse_cases=calm)]) == []
    assert "service" in asked(models=[model(identities=[*nobody, {"id": "service", "kind": "SERVICE"}], abuse_cases=calm)])[0]
    assert "no threat model says who uses the product: it is stale" in asked(missing="it is stale")[0]


def test_the_plane_reads_the_three_sources_from_its_records(monkeypatch):
    """AT-FR-RL-03: only approved requirements of this project; a profile that asks for a threat model and has none is open; a model that nobody reviewed yet adds."""
    rows = {"requirement": [("APPROVED", "prj_x", REQ, {}), ("PROPOSED", "prj_x", KID, {"title": "Login"}), ("APPROVED", "prj_y", KID, {"title": "Login"})]}
    P = lambda s, pid, rid, over: SimpleNamespace(state=s, entity_id=rid, data={**SA.requirement(rid, **over), "project_id": pid})  # noqa: E731
    tms = []
    view = SimpleNamespace(projections=lambda kind: [P(*r) for r in rows["requirement"]] if kind == "requirement" else [
        SimpleNamespace(data={"id": f"art_{n}", "seq": n, "project_id": "prj_x", "model": m, "digest": "d", "author": "human:a", "reviewed_by": None}) for n, m in enumerate(tms, 1)])
    monkeypatch.setattr("asmh.req.api.security_answer", lambda _v, _p, _r, _d: RULE)
    monkeypatch.setattr(build_jobs, "current_design_record", lambda *_: "a design")
    monkeypatch.setattr(build_jobs, "_compilation", lambda _d: (SA.design("prj_x", {"TO-A": [f"{REQ}.AC1"]}, {REQ: 1}), ""))
    said = build_jobs.sign_in_facts(view, "prj_x", ())
    assert (said["needed"], said["threat"]) == ([], {"models": [], "missing": ""})
    assert set(said["sources"][0]) == {REQ} and said["sources"][1]["interfaces"] and said["sources"][2] == []
    got = build_jobs.sign_in_facts(view, "prj_x", ("web-saas",))
    assert got["threat"]["missing"] == "no threat model" and len(got["needed"]) == 1
    tms.append(model())
    assert any("employee" in x for x in build_jobs.sign_in_facts(view, "prj_x", ())["needed"])
    assert signed_in.TOPICS == ("authentication", "authorization")
