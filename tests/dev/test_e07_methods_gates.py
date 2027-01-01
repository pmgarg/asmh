"""E07-IR01 and IR02 (reviewer, 1 January 2027): "Every mandatory criterion must have an identified, supported observation method. Unsupported or
uncertain capabilities must remain unroutable. The decision must bind the current requirement version and design digest. Human approval must never
override an established verifier capability restriction." Every gate that rests on a verification route, without the signed yes, with a no, with a
yes to something older, and with a yes to what no route can do. What the table says and how a person signs it: test_verification_methods.py."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, PreconditionFailed, ReadView, thaw
from asmh.verify.api import methods_problem, methods_question, observation as OB
from asmh.verify.build_jobs import current_unrouted
from tests.dev import test_integration_flow as F
from tests.dev import test_verify_test_jobs as TJ
from tests.dev.methods_signed import RITA, answer, ask, record_of, rita_key, sign_methods, unsigned_yes
from tests.dev.test_integration_flow import evidence, producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_verify_protected_store import store as protected_store

# what the rules on words let through, by the reviewer's and our own lists: another program behind a name, and a wait behind a sentence
OPEN = ["the rate is read from BANK", "the payment is sent to BANK", "the stock level is taken from STOCK_SYSTEM",
        "the cart is emptied when the shop closes for the day", "the overdue list shows loans whose due date is in the past",
        "the trip ends on 2027-01-31. Then the seat is free", "the loan ends. Some days later the book is marked overdue"]


def _plane(then=None):
    pl = TJ.Plane.__new__(TJ.Plane)
    p = pl.p = F.Platform(TJ.InMemoryStateStore())
    elic = F.to_requirements(p)
    pl.rid, apr = F.approved_requirement(p, elic, F.crit(then) if then else None)
    p.grant(apr, F.OWNER)
    p.fire("requirement", pl.rid, "Q02")
    pl.stores = {p.prj: protected_store()}
    pl.jobs = TJ.ProtectedTestJobs(p.eng, p.clock.iso, TJ.BUDGET, lambda pid: pl.stores.get(pid))
    pl.crit = f"{pl.rid}.AC1"
    pl.did = pl.design([("TO-1", 2, [pl.crit])], signed=False)
    return pl


def _why(pl):
    with pl.p.store.read() as u:
        return methods_problem(ReadView(u), pl.p.prj, pl.p.eng.confirmed_methods)


def _sign(pl, **kw):
    return sign_methods(pl.p.cp, pl.p.prj, **kw)


def _closed(pl) -> None:
    """Planning, test orders and the route of every later verification are refused, each for itself."""
    why = _why(pl)
    assert why
    acts = pl.jobs.order_missing(pl.p.prj)
    assert [a["action"] for a in acts] == ["WAITING"] and not pl.authoring_tasks(), acts
    assert why in current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"], phase=RUNTIME_PHASE)
    with pytest.raises(PreconditionFailed) as e:
        F.fire_project(pl.p.eng, pl.p.prj, "P07", actor=F.SVC, key=F.new_id("evt"))
    # P07 of phase 2 takes the design compiler's records only and says that first; of such a record: test_p2_verification_methods.py
    assert any(why[:60] in str(x) or "not produced by the design compiler" in str(x) for x in e.value.extensions["failed"]), e.value.extensions["failed"]


def _open(pl) -> None:
    assert _why(pl) is None and current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"], phase=RUNTIME_PHASE) == []
    assert pl.jobs.order_missing(pl.p.prj)[0]["action"] in ("ORDERED", "JOB_OPEN")


def _in_design(pl):
    F.to_design(pl.p)
    return pl


def test_nothing_is_planned_ordered_or_verified_before_a_person_has_signed():
    pl = _in_design(_plane())
    _closed(pl)
    _sign(pl)
    _open(pl)


@pytest.mark.parametrize("then", OPEN)
def test_what_the_word_rules_miss_reaches_no_test_and_no_plan_without_the_person(then):
    pl = _in_design(_plane(then))
    acts = pl.jobs.order_missing(pl.p.prj)
    assert not pl.authoring_tasks() and all(a["action"] != "ORDERED" for a in acts), acts
    assert _why(pl) and current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"], phase=RUNTIME_PHASE)


def test_the_yes_of_the_evaluation_program_or_of_another_design_opens_nothing():
    pl = _in_design(_plane())
    with pytest.raises(Exception):                                                      # the plane itself does not take it
        unsigned_yes(pl.p.cp, pl.p.prj, who=F.SVC)
    _closed(pl)
    with pl.p.store.read() as u:
        q = methods_question(ReadView(u), pl.p.prj)
    other = pl.p.approvals.request(project_id=pl.p.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": "x"}, requested_by=F.SVC,
                                   binds={"artifact_digests": ["sha256:" + "1" * 64]}, subject=q["subject"], required_role="reviewer",
                                   required_acknowledgements=q["acknowledgements"])
    with pytest.raises(Exception):
        pl.p.approvals.grant(other, RITA, pl.p.approvals.record(other)["binds_digest"], acknowledged_assumptions=q["acknowledgements"])
    _closed(pl)


def test_a_yes_that_names_not_every_criterion_is_refused():
    pl = _plane()
    with pl.p.store.read() as u:
        q = methods_question(ReadView(u), pl.p.prj)
    rid = pl.p.approvals.request(project_id=pl.p.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": "x"}, requested_by=F.SVC,
                                 binds={"artifact_digests": [q["digest"]]}, subject=q["subject"], required_role="reviewer",
                                 required_acknowledgements=q["acknowledgements"])
    with pytest.raises(Exception):
        pl.p.approvals.grant(rid, RITA, pl.p.approvals.record(rid)["binds_digest"], acknowledged_assumptions=[])
    assert _why(pl)


@pytest.mark.parametrize("change", ["design", "requirement", "register"])
def test_every_gate_closes_again_when_what_was_signed_has_changed(change, monkeypatch):
    pl = _in_design(_plane())
    _sign(pl)
    assert _why(pl) is None
    if change == "design":
        pl.design([("TO-1", 2, [pl.crit]), ("TO-2", 2, [pl.crit])], rid=pl.did, version=1, signed=False)
    elif change == "requirement":
        new = F.approved_new_version(pl.p, pl.rid)
        pl.p.fire("requirement", pl.rid, "Q04", F.OWNER)
        assert pl.p.state("requirement", new) == "APPROVED"
    else:
        monkeypatch.setitem(OB.LIMITS, "OTHER_PROGRAM", ("use another program of any kind", None))
    assert _why(pl) and _why(pl) in current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"], phase=RUNTIME_PHASE)
    assert all(a["action"] not in ("ORDERED",) for a in pl.jobs.order_missing(pl.p.prj))
    if change != "requirement":                                                  # (a changed requirement needs a new design first)
        _sign(pl)
        assert _why(pl) is None


def test_a_yes_never_gives_a_route_to_a_criterion_that_has_none(monkeypatch):
    """The yes was given; then the verifier's own rules refuse the criterion (here: its words name what no route does). It stays refused, and no
    question is put about it, so nobody can say yes to it either."""
    pl = _in_design(_plane("the order is sent to the SAP system and SAP answers within 200 ms"))
    with pl.p.store.read() as u:
        assert methods_question(ReadView(u), pl.p.prj) is None                          # nobody is asked
    assert _sign(pl) is None
    pl.p.cp.design_stage.step(pl.p.prj)
    assert not [a for a in pl.p.listing("approval") if a.data["subject"]["type"] == OB.SUBJECT]
    assert current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"], phase=RUNTIME_PHASE) and not pl.authoring_tasks()
    # a forged or old yes over the same table changes nothing: the route is computed first, whatever anybody signed
    with pl.p.store.read() as u:
        from asmh.verify.methods import _now
        t = OB.table(*_now(ReadView(u), pl.p.prj)[1])
    yes = [{"digest": OB.table_digest(t), "criteria": [c["criterion"] for c in t["criteria"]]}]
    assert OB.without_way(t) and OB.problems(t, yes) == OB.without_way(t)


def test_the_design_stage_asks_once_and_a_no_goes_back_to_the_design_with_the_words(monkeypatch):
    from asmh.sched import design_stage as DSM
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))      # (the design's run has ended)
    pl = _in_design(_plane())
    step = lambda: pl.p.cp.design_stage.step(pl.p.prj)                                  # noqa: E731
    asked = lambda: [a for a in pl.p.listing("approval") if a.data["subject"]["type"] == OB.SUBJECT]          # noqa: E731
    step(), step()
    (a,) = asked()
    rec = pl.p.proj(f"record:{OB.RECORD}", pl.did)
    assert thaw(a.data["binds"])["artifact_digests"] == [rec.data["table_digest"]] == [OB.table_digest(thaw(rec.data["table"]))]
    assert a.data["required_role"] == "reviewer" and list(a.data["required_acknowledgements"]) == [pl.crit]
    pl.p.approvals.deny(a.entity_id, RITA, notes=f"cannot show: {pl.crit}. the rate comes from a bank")
    assert any("rework DESIGN" in x for x in step())
    (t,) = [t for t in pl.p.tasks() if t.data["kind"] == "DESIGN" and "REVIEW_DENIED" in str(thaw(t.data).get("reason"))]
    assert a.entity_id in str(thaw(t.data)["reason"])
    n = len([t for t in pl.p.tasks() if t.data["kind"] == "DESIGN"])
    step()
    assert len(asked()) == 1 and len([t for t in pl.p.tasks() if t.data["kind"] == "DESIGN"]) == n       # no second question, no second task
    _closed(pl)


def test_a_protected_test_is_not_taken_while_nobody_has_signed():
    from tests.dev import test_cp21_cold_review_4_d as C4
    texts = lambda pid: {}                                                              # noqa: E731
    port = SimpleNamespace(why="no person has confirmed")
    with pytest.raises(PolicyDenied, match="before a person has signed"):
        C4.submit(C4.Ports(), compilation_of=lambda pid: C4._submit_comp(), criteria_texts_of=texts, methods_problem_of=lambda pid: port.why)
    port.why = None
    assert C4.submit(C4.Ports(), compilation_of=lambda pid: C4._submit_comp(), criteria_texts_of=texts, methods_problem_of=lambda pid: port.why)


def test_a_product_is_not_verified_or_qualified_on_methods_nobody_has_signed(producer, verifier, tmp_path):  # noqa: F811
    """The merged product: with the yes it qualifies; after the yes has ended (another table, or taken back) the same evidence no longer does."""
    from dataclasses import replace
    from tests.dev.test_cp20_product_qualification_scope import Product
    q = Product(producer, verifier, tmp_path)
    try:
        q.merge("c" * 40)
        first = q.system()
        scope = q.scope()
        with q.p.store.transaction() as u:
            for a in u.projections.list("approval"):
                if (a.data.get("subject") or {}).get("type") == OB.SUBJECT:
                    u.projections.put(replace(a, state="STALE"))
        again, after = q.system(), q.scope()
        assert "no person has confirmed" not in str(scope) and "no person has confirmed" in str(after), (scope, after)
        assert first["outcome"] == "PASS" and again["outcome"] != "PASS" and "no person has confirmed" in str(again), (first, again)
    finally:
        q.evidence.close()


def test_a_gate_that_asks_again_reads_the_words_once_and_any_change_reads_them_anew(monkeypatch):
    """CI 53076514789: every gate read all words of the design anew inside the store's read (1.4 s for 32 obligations), where the decisions of
    the running agents wait."""
    from asmh.verify import capabilities as CAP
    read, real = [], CAP.obligation_route
    monkeypatch.setattr(CAP, "obligation_route", lambda o, c, **kw: read.append(o["id"]) or real(o, c, **kw))
    monkeypatch.setattr(CAP, "_KEPT", type(CAP._KEPT)())
    pl = _in_design(_plane())
    _sign(pl)
    read.clear()
    _open(pl)
    _open(pl)
    assert read == []
    with pl.p.store.read() as u:
        from asmh.verify.methods import _now
        _, (comp, _, _, texts) = _now(ReadView(u), pl.p.prj)
    want = CAP.design_routes(comp, criteria_texts=texts, phase=RUNTIME_PHASE)
    assert read == [] and want["TO-1"][0]
    want["TO-1"] = (None, "changed by the caller")
    assert CAP.design_routes(comp, criteria_texts=texts, phase=RUNTIME_PHASE)["TO-1"][0] and read == []
    other = {c: {**t, "then": "the order is posted to SAP"} for c, t in texts.items()}
    assert CAP.design_routes(comp, criteria_texts=other, phase=RUNTIME_PHASE)["TO-1"][0] is None and read == ["TO-1"]
    monkeypatch.setitem(CAP.CAPABILITIES["BLACK_BOX_TEST"], "concurrency", True)
    CAP.design_routes(comp, criteria_texts=texts, phase=RUNTIME_PHASE)
    assert read == ["TO-1", "TO-1"]


def test_an_unsigned_yes_of_a_person_opens_no_gate():
    """Reviewer's answer on 679751eb, finding 1: GRANTED by a human, without a signature, test orders went from WAITING to ORDERED."""
    pl = _in_design(_plane())
    _closed(pl)
    first = unsigned_yes(pl.p.cp, pl.p.prj)
    a = pl.p.proj("approval", first)
    assert (a.state, a.data["approver"]["kind"]) == ("GRANTED", "human")
    _closed(pl)
    assert "no person has confirmed" in pl.p.cp._methods_problem(pl.p.prj)                # the port of the test admission (protected_test.submit)
    asked = lambda: [x.entity_id for x in pl.p.listing("approval") if x.data["subject"]["type"] == OB.SUBJECT and x.state == "REQUESTED"]  # noqa: E731
    assert asked() == []
    pl.p.cp.design_stage.step(pl.p.prj), pl.p.cp.design_stage.step(pl.p.prj)
    (again,) = asked()                                                                    # no dead end: the person is asked again, once
    assert again != first
    answer(pl.p.cp, record_of(pl.p.cp, again))
    _open(pl)
    pl.p.cp.design_stage.step(pl.p.prj)
    assert asked() == []


def _kept(pl, rid, **change):
    """The kept decision of the approval `rid`, changed in the store as nobody but the plane's own process could."""
    had = pl.p.proj(f"record:{OB.SIGNED}", rid)
    pl.p.eng.put_record(OB.SIGNED, rid, {**thaw(had.data), **change}, project_id=pl.p.prj, actor=F.SVC, expected_version=had.version, idempotency_key=F.new_id("evt"))
    return thaw(had.data)


@pytest.mark.parametrize("what", ["altered", "another person", "another approval", "a no", "fewer criteria", "key revoked", "no register", "run out", "withdrawn"])
def test_a_yes_counts_only_while_its_own_signature_holds(what):
    from dataclasses import replace
    from asmh.evals.reviewers import ReviewerTrust
    from tests.dev.methods_signed import signed_answer
    from tests.dev.owner_signing import owner_key
    pl = _in_design(_plane())
    cp, rid = pl.p.cp, _sign(pl)
    assert _why(pl) is None
    kept = thaw(pl.p.proj(f"record:{OB.SIGNED}", rid).data)
    if what == "altered":
        body = {**kept["signed"]["body"], "notes": "written later"}
        _kept(pl, rid, signed={**kept["signed"], "body": body})
    elif what == "another person":                                       # a valid signature of a registered owner, and the approval names rita
        cp.reviewer_trust = ReviewerTrust(cp.reviewer_trust.register.add(owner_key()[0]))
        _kept(pl, rid, signed=signed_answer(kept["packet"], owner_key()))
    elif what == "another approval":
        packet = {**kept["packet"], "approval_id": F.new_id("apr")}
        _kept(pl, rid, packet=packet, signed=signed_answer(packet))
    elif what == "a no":
        _kept(pl, rid, signed=signed_answer(kept["packet"], verdict="DENY"))
    elif what == "fewer criteria":
        with pl.p.store.transaction() as u:
            a = u.projections.get("approval", rid)
            u.projections.put(replace(a, data={**dict(a.data), "acknowledged_assumptions": []}))
    elif what == "key revoked":
        cp.reviewer_trust = ReviewerTrust(cp.reviewer_trust.register.revoke(rita_key()[0]["key_id"], "lost laptop (synthetic)"))
    elif what == "no register":
        cp.reviewer_trust = None
    elif what == "run out":                                              # still GRANTED: nothing ends an approval when its time is over
        pl.p.clock.advance(days=8)
        assert pl.p.proj("approval", rid).state == "GRANTED"
    else:
        pl.p.approvals.revoke(rid, RITA)
        assert pl.p.proj("approval", rid).state == "REVOKED"
    assert _why(pl)
    assert [a["action"] for a in pl.jobs.order_missing(pl.p.prj)] == ["WAITING"] and not pl.authoring_tasks()
    assert _why(pl) in current_unrouted(pl.p.eng, pl.p.prj, ["TO-1"])


def test_a_product_is_not_verified_or_qualified_on_an_unsigned_yes(producer, verifier, tmp_path):  # noqa: F811
    from tests.dev.test_cp20_product_qualification_scope import Product
    q = Product(producer, verifier, tmp_path)
    try:
        q.merge("c" * 40)
        for a in q.p.listing("approval"):
            if (a.data.get("subject") or {}).get("type") == OB.SUBJECT and a.state == "GRANTED":
                q.p.approvals.revoke(a.entity_id, RITA)
        assert ask(q.p.cp, q.p.prj) and unsigned_yes(q.p.cp, q.p.prj)
        assert q.system()["outcome"] != "PASS" and "no person has confirmed" in str(q.scope())
    finally:
        q.evidence.close()
