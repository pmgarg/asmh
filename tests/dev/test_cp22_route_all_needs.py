"""Checkpoint 22, CP21-02 (P0 before qualification): a verification route must cover ALL required needs of a test
obligation, on schema-valid composed design compilations (K5 design-compilation, validated with the CR-0020 overlay the
design committer uses).

Before (reviewed a0a88b7, asmh/verify/capabilities.py): ``_choose`` sent a tier-2 obligation to BLACK_BOX_TEST when ANY
interface it names is served over the network, and ``route_needs`` never checked the other interfaces, the trigger's
target or a CALL trigger on the product-validation journey; ``register_limit`` read concurrency and dependency services
only from the obligation's preconditions/sequence/fixtures (as substrings), never from the covered criteria's text. So a
HARDWARE_INTERFACE next to an HTTP operation (even when the CALL trigger names the hardware), a trigger naming no
interface, a CALL-triggered CLI-only obligation, and concurrency or a dependency service written only in the criterion
were all routed as if verifiable.

Now every referenced interface, the trigger kind and the interface its ref names, every criterion text, the contract's
steps and effects and the register's declared limits are needs the chosen route must meet, or the obligation has no
route (the existing UNVERIFIABLE path: capability gap at P07, refusal at submit and in the CR-0024 analysis, a
qualification problem). Each production routing call site is exercised: obligation_route, route_needs, design_routes,
unroutable, route_problem_for_test, test_analysis.analyse, ProtectedTestStore.analyse_test, design_stage.capability_gaps
(and P07 / the design stage controller's escalation), the protected_test.submit committer (with its fallbacks) and
product_qualification."""
from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from asmh.arch.api import current_design_record
from asmh.core.api import PolicyDenied, ReadView, Unavailable, new_id, thaw
from asmh.sched import design_stage as DS
from asmh.verify import test_analysis as TA
from asmh.verify.api import validate_design_compilation
from asmh.verify.capabilities import (BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, UNRESOLVED, design_routes,
                                      obligation_route, route_needs, route_problem_for_test, unroutable)
from asmh.verify.protected_store import CONTROLLER
from tests.dev.cp23_neutral_texts import NEUTRAL_REQUIREMENT
from tests.dev import test_verify_protected_store as PS
from tests.dev.test_cp20_product_qualification_scope import Product
from tests.dev.test_design_stage import NOW, World, _no_request_in_these_fixtures, preds  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_proposals import Ports, submit

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json"
R = PS.REQ                                                      # req_01J00000000000000000000001
AC = {n: f"{R}.AC{n}" for n in range(1, 13)}
PRJ = PS.PROJECT


def itf(iid, kind, realises, *, name, signature, operation):
    """A K5-valid design interface."""
    return {"id": iid, "kind": kind, "name": name, "location": "src/app.py", "signature": dict(signature),
            "consumes": [], "produces": [], "realises": list(realises), "requirement_nodes": ["RN-1"],
            "reuse": {"decision": "NEW"}, "status": "PROPOSED",
            "semantics": {"operation": operation, "postconditions": ["done"], "errors": [], "state_effects": [],
                          "idempotent": False, "version": "1"}}


API = itf("IF-API", "API_OPERATION", [AC[n] for n in (1, 2, 6, 7, 8, 9, 10, 11, 12)], name="POST /readings",
          signature={"method": "POST", "path": "/readings"}, operation="POST /readings")
SENSOR = itf("IF-SENSOR", "HARDWARE_INTERFACE", [AC[1], AC[2]], name="sensor.read",
             signature={"bus": "i2c-1", "register": "0x10"}, operation="read the temperature register")
READING = itf("IF-READING", "DATA_ENTITY", [AC[1]], name="Reading", signature={"fields": "id, celsius"},
              operation="a stored reading")
INSTALL = itf("IF-INSTALL", "CLI_COMMAND", [AC[3]], name="install.sh", signature={"argv": "sh install.sh TARGET"},
              operation="install the service")
CONVERT = itf("IF-CONVERT", "LIBRARY_API", [AC[4], AC[5]], name="to_celsius", signature={"function": "to_celsius"},
              operation="to_celsius")
INTERFACES = (API, SENSOR, READING, INSTALL, CONVERT)


def ob(oid, ifs, crit, *, tier=2, trigger=("CALL", "IF-API"), level="INTEGRATION", **contract):
    """A K5-valid test obligation."""
    c = {"preconditions": [], "inputs": {"celsius": 21}, "trigger": {"kind": trigger[0], "ref": trigger[1]},
         "expected": {}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 201}],
         "polarity": "POSITIVE", "cleanup": []}
    c.update(contract)
    return {"id": oid, "level": level, "interfaces": list(ifs), "criteria": list(crit), "tier": tier, "contract": c}


def design(obligations, *, interfaces=INTERFACES, project_id=PRJ, versions=((R, 1),)):
    """A design compilation from the K5 example, checked against the schema the design committer uses."""
    c = json.loads(EXAMPLE.read_text())
    c.update(project_id=project_id, interfaces=copy.deepcopy(list(interfaces)),
             test_obligations=copy.deepcopy(list(obligations)),
             implementation_order=[{"interfaces": [i["id"] for i in interfaces], "layer": "service", "step": 1}],
             requirement_versions=[{"id": r, "version": v} for r, v in versions])
    errs = validate_design_compilation(c)
    assert errs == [], errs
    return c


def text(given="a running service", when="a client sends POST /readings", then="the response is 201"):
    # CP23 (CP22-05) setup: the production texts (design_stage.approved_criterion_texts, product_loop.criteria_texts)
    # carry the requirement version they are current at; routing compares it with the design's requirement_versions
    # (checkpoint 23 Fverify-01 setup: and the requirement's kind and statement, as the production binding has them)
    return {"given": given, "when": when, "then": then, "requirement": {"id": R, "version": 1, **NEUTRAL_REQUIREMENT}}


# the approved criteria's given/when/then; AC6..AC9 need what no phase 1 route has, written ONLY in the criterion
TEXTS = {AC[1]: text(), AC[2]: text(), AC[3]: text(when="the operator runs install.sh", then="the unit file exists"),
         AC[4]: text(when="to_celsius(70) is called", then="it returns 21.1"), AC[5]: text(),
         AC[6]: text(when="two clients send POST /readings at the same time", then="both readings are stored"),
         AC[7]: text(given="a Postgres database server holding 3 readings"),
         AC[8]: text(then="the response is 201 and a reading.created event is published"),
         AC[9]: text(then="the response is 201 within 200 ms"),
         # benign words: substrings or near misses of need words that must NOT add a need
         AC[10]: text(given="the currency is EUR and a parallelogram shape is configured",
                      when="a client sends POST /readings to redistribute the kafkaesque backlog",
                      then="the response is 201, the event id is returned, and the persisted reading is listed in "
                           "the response of the same request"),
         AC[11]: text(given="", when="", then="")}
# AC12 is covered by an obligation but has no approved text: its needs cannot be derived


SUPPORTED = {
    "TO-API-BY-OPERATION": (ob("TO-API-BY-OPERATION", ["IF-API", "IF-READING"], [AC[1]],
                                trigger=("CALL", "POST /readings")), BLACK_BOX_TEST),
    "TO-API-BY-ID": (ob("TO-API-BY-ID", ["IF-API"], [AC[2]]), BLACK_BOX_TEST),
    "TO-API-BY-PATH": (ob("TO-API-BY-PATH", ["IF-API"], [AC[1]], trigger=("CALL", "/readings")), BLACK_BOX_TEST),
    "TO-API-BENIGN": (ob("TO-API-BENIGN", ["IF-API"], [AC[10]], preconditions=["redistribute the old readings"],
                         fixtures=["a kafkaesque backlog of 3 readings"]), BLACK_BOX_TEST),
    "TO-CONVERT": (ob("TO-CONVERT", ["IF-CONVERT"], [AC[4]], tier=1, trigger=("CALL", "to_celsius")), IN_PROCESS_TEST),
    "TO-INSTALL": (ob("TO-INSTALL", ["IF-INSTALL"], [AC[3]], tier=1, trigger=("CLI", "install.sh")), PRODUCT_JOURNEY),
}

UNSUPPORTED = {
    # the reviewer's probe on a composed design: the CALL trigger names the hardware interface next to an HTTP one
    "TO-MIXED-HW-TRIGGER": (ob("TO-MIXED-HW-TRIGGER", ["IF-API", "IF-SENSOR"], [AC[1]],
                               trigger=("CALL", "IF-SENSOR")), "hardware, device or simulator access"),
    # the HTTP operation is the trigger, the hardware interface is still a required need of the obligation
    "TO-MIXED-HW": (ob("TO-MIXED-HW", ["IF-API", "IF-SENSOR"], [AC[2]], trigger=("CALL", "POST /readings")),
                    "hardware, device or simulator access"),
    "TO-MIXED-LIB": (ob("TO-MIXED-LIB", ["IF-API", "IF-CONVERT"], [AC[4]]), "test host for library calls"),
    "TO-REF-UNKNOWN": (ob("TO-REF-UNKNOWN", ["IF-API"], [AC[1]], trigger=("CALL", "IF-NOWHERE")),
                       "trigger ref 'IF-NOWHERE' names no interface"),
    "TO-REF-FOREIGN": (ob("TO-REF-FOREIGN", ["IF-API"], [AC[1]], trigger=("CALL", "IF-SENSOR")),
                       "which the obligation does not list"),
    "TO-CALL-ENTITY": (ob("TO-CALL-ENTITY", ["IF-API", "IF-READING"], [AC[1]], trigger=("CALL", "IF-READING")),
                       "not served over the candidate's network interface"),
    "TO-CLI-AS-CALL": (ob("TO-CLI-AS-CALL", ["IF-INSTALL"], [AC[3]], tier=1, trigger=("CALL", "IF-INSTALL")),
                       "trigger CALL"),
    "TO-CALL-CLI-TARGET": (ob("TO-CALL-CLI-TARGET", ["IF-API", "IF-INSTALL"], [AC[1]],
                              trigger=("CALL", "install.sh")), "CLI_COMMAND"),
    "TO-CLI-ON-API": (ob("TO-CLI-ON-API", ["IF-API"], [AC[1]], trigger=("CLI", "IF-API")), "CR-0018"),
    "TO-CRIT-CONCURRENCY": (ob("TO-CRIT-CONCURRENCY", ["IF-API"], [AC[6]]), "concurren"),
    "TO-CRIT-DEPENDENCY": (ob("TO-CRIT-DEPENDENCY", ["IF-API"], [AC[7]]), "dependency service"),
    "TO-CRIT-EVENT": (ob("TO-CRIT-EVENT", ["IF-API"], [AC[8]]), "event"),
    "TO-CRIT-TIMING": (ob("TO-CRIT-TIMING", ["IF-API"], [AC[9]]), "timing bound"),
    "TO-CRIT-NO-TEXT": (ob("TO-CRIT-NO-TEXT", ["IF-API"], [AC[1], AC[12]]), f"{AC[12]} has no approved text"),
    # CP23 (CP22-05): moved from SUPPORTED. An approved criterion with an empty given/when/then has needs nobody can
    # check, so it is refused (fail closed) instead of being routed as needless
    "TO-API-EMPTY-TEXT": (ob("TO-API-EMPTY-TEXT", ["IF-API"], [AC[11]]), "have no given/when/then text"),
    "TO-STEP-CONCURRENCY": (ob("TO-STEP-CONCURRENCY", ["IF-API"], [AC[1]],
                               expected={"state_changes": ["both concurrently submitted readings are stored"]}),
                            "concurren"),
}
UNRESOLVED_OB = ob("TO-PARTIAL-REF", ["IF-API", "IF-GONE"], [AC[1]])      # a design defect (SR-01 dangling reference)


def composed():
    return design([o for o, _ in SUPPORTED.values()] + [o for o, _ in UNSUPPORTED.values()] + [UNRESOLVED_OB])


def _ob(comp, oid):
    return next(o for o in comp["test_obligations"] if o["id"] == oid)


# ------------------------------------------------------------------------------------------- the register functions
@pytest.mark.parametrize("oid", sorted(SUPPORTED))
def test_supported_obligations_keep_their_route(oid):
    comp = composed()
    assert obligation_route(_ob(comp, oid), comp, criteria_texts=TEXTS) == (SUPPORTED[oid][1], None)
    assert route_needs(SUPPORTED[oid][1], _ob(comp, oid), comp, criteria_texts=TEXTS) is None


@pytest.mark.parametrize("oid", sorted(UNSUPPORTED))
def test_every_unsupported_need_leaves_the_obligation_without_a_route(oid):
    comp = composed()
    route, why = obligation_route(_ob(comp, oid), comp, criteria_texts=TEXTS)
    assert route is None and UNSUPPORTED[oid][1] in why and why.startswith(oid), why
    assert UNRESOLVED not in why                     # a capability gap the design stage escalates, never skipped


@pytest.mark.parametrize("oid", sorted(UNSUPPORTED))
def test_no_route_meets_an_unsupported_need_when_asked_directly(oid):
    comp = composed()
    for route in (BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY):
        assert route_needs(route, _ob(comp, oid), comp, criteria_texts=TEXTS), (oid, route)


def test_a_partially_unresolved_interface_list_is_a_design_defect_not_a_route():
    comp = composed()
    route, why = obligation_route(UNRESOLVED_OB, comp, criteria_texts=TEXTS)
    assert route is None and UNRESOLVED in why and "IF-GONE" in why, why
    # and P07 refuses the design for it (SR-01 dangling reference), so it is not escalated as a capability gap
    assert "TO-PARTIAL-REF->IF-GONE" in DS.derive_coverage(comp, list(TEXTS))["dangling_references"]


def test_absent_criteria_texts_route_nothing_and_keep_every_contract_need():
    """CP23 (CP22-05, independent review: "empty criteria map routed too"): this test asserted, before checkpoint 23,
    that with criteria_texts={} the SUPPORTED obligations and TO-CRIT-NO-TEXT kept their route. That was the defect:
    with no approved texts nothing shows the criteria-only needs are absent. The assertion now is the reverse: {}
    routes nothing (NEED_CRITERION_TEXT), and the contract needs are still found first where they exist."""
    comp = composed()
    for oid, (o, route) in SUPPORTED.items():
        r, why = obligation_route(o, comp, criteria_texts={})
        assert r is None and why.code == "NEED_CRITERION_TEXT", (oid, why)
    for oid in ("TO-MIXED-HW-TRIGGER", "TO-MIXED-HW", "TO-REF-UNKNOWN", "TO-CLI-AS-CALL", "TO-STEP-CONCURRENCY"):
        assert obligation_route(_ob(comp, oid), comp, criteria_texts={})[0] is None, oid
    r, why = obligation_route(_ob(comp, "TO-CRIT-NO-TEXT"), comp, criteria_texts={})
    assert r is None and why.code == "NEED_CRITERION_TEXT", why


def test_design_routes_and_unroutable_keep_every_obligation_and_its_contract():
    comp = composed()
    before = copy.deepcopy(comp)
    routes = design_routes(comp, criteria_texts=TEXTS)
    assert set(routes) == {o["id"] for o in comp["test_obligations"]}          # one entry per obligation, none dropped
    assert {k: r for k, (r, _) in routes.items() if r} == {k: v[1] for k, v in SUPPORTED.items()}
    gaps = unroutable(comp, criteria_texts=TEXTS)
    assert len(gaps) == len(UNSUPPORTED) + 1 and all(any(g.startswith(k) for g in gaps) for k in UNSUPPORTED)
    assert comp == before                                                          # nothing narrowed or rewritten


def test_the_test_refusal_names_the_missing_need():
    comp = composed()
    for oid, (_, needle) in UNSUPPORTED.items():
        o = _ob(comp, oid)
        for mode in ("BLACK_BOX", "IN_PROCESS"):
            why = route_problem_for_test({"mode": mode}, o, comp, criteria_texts=TEXTS)
            assert why and "no verification route" in why and needle in why, (oid, why)
    for oid, (o, route) in SUPPORTED.items():
        mode = "BLACK_BOX" if route == BLACK_BOX_TEST else "IN_PROCESS"
        why = route_problem_for_test({"mode": mode}, o, comp, criteria_texts=TEXTS)
        assert (why is None) == (route != PRODUCT_JOURNEY), (oid, why)


# ------------------------------------------------------------------------------------------- CR-0024 analysis
BB_BODY = (b"import json, os, urllib.request\n\n\n"
           b"def test_reading_is_stored():\n"
           b"    req = urllib.request.Request(os.environ['ASMH_TARGET'] + '/readings', data=b'{}', method='POST')\n"
           b"    with urllib.request.urlopen(req, timeout=10) as r:\n"
           b"        assert r.status == 201\n")


def test_the_cr0024_analysis_refuses_an_unsupported_route_and_passes_a_supported_one():
    comp = composed()
    rec = {"mode": "BLACK_BOX", "obligation_id": "TO-API-BY-ID"}
    ok = TA.analyse(rec, BB_BODY, _ob(comp, "TO-API-BY-ID"), comp, criteria_texts=TEXTS)
    assert ok["checks"]["route"] == {"ok": True, "detail": ""} and ok["ok"], ok
    for oid, (_, needle) in UNSUPPORTED.items():
        a = TA.analyse(dict(rec, obligation_id=oid), BB_BODY, _ob(comp, oid), comp, criteria_texts=TEXTS)
        assert a["ok"] is False and a["checks"]["route"]["ok"] is False and needle in a["checks"]["route"]["detail"]


def test_the_protected_store_analysis_refuses_the_mixed_hardware_obligation():
    comp = composed()
    s = PS.store()
    for oid, want in (("TO-MIXED-HW-TRIGGER", False), ("TO-CRIT-CONCURRENCY", False), ("TO-API-BY-OPERATION", True)):
        o = _ob(comp, oid)
        h = PS.admit(s, PS.ptest(criterion=o["criteria"][0], mode="BLACK_BOX", oid=oid, body=BB_BODY), ob=o,
                     approved=list(TEXTS), body=BB_BODY)
        a = s.analyse_test(CONTROLLER, h, obligation=o, compilation=comp, criteria_texts=TEXTS)
        assert a["checks"]["route"]["ok"] is want, (oid, a)


# ------------------------------------------------------------------------------------------- protected_test.submit
def _submit(oid, comp, **over):
    o = _ob(comp, oid)
    t = PS.ptest(criterion=o["criteria"][0], mode="BLACK_BOX" if o["tier"] == 2 else "IN_PROCESS", oid=oid,
                 body=BB_BODY)
    kw = dict(obligation_of=lambda pid, x: _ob(comp, x) if any(q["id"] == x for q in comp["test_obligations"])
              else None, approved_criteria_of=lambda pid: list(TEXTS) + [AC[12]],
              compilation_of=lambda pid: comp, criteria_texts_of=lambda pid: TEXTS)
    kw.update(over)
    return submit(Ports(), test=t, body=BB_BODY, **kw)


def test_the_submit_committer_refuses_a_test_for_every_unsupported_need():
    comp = composed()
    for oid, (_, needle) in UNSUPPORTED.items():
        with pytest.raises(PolicyDenied) as e:
            _submit(oid, comp)
        assert needle in str(e.value), (oid, str(e.value))
    for oid in ("TO-API-BY-ID", "TO-API-BY-OPERATION", "TO-API-BENIGN", "TO-CONVERT"):
        assert _submit(oid, comp)["entity"] == "protected_test", oid


def test_the_submit_committer_fails_closed_when_the_design_it_routes_against_is_gone_or_other():
    comp = composed()
    with pytest.raises(Unavailable):                  # the obligation was found, the current design was not
        _submit("TO-API-BY-ID", comp, compilation_of=lambda pid: None)
    other = copy.deepcopy(comp)                       # a design replaced between the two reads: the obligation moved
    _ob(other, "TO-API-BY-ID")["interfaces"] = ["IF-API", "IF-SENSOR"]
    with pytest.raises(PolicyDenied, match="hardware"):
        _submit("TO-API-BY-ID", comp, compilation_of=lambda pid: other)
    gone = copy.deepcopy(comp)
    gone["test_obligations"] = [o for o in gone["test_obligations"] if o["id"] != "TO-API-BY-ID"]
    with pytest.raises(PolicyDenied, match="superseded"):
        _submit("TO-API-BY-ID", comp, compilation_of=lambda pid: gone)


# ------------------------------------------------------------------------------------------- design stage (P07)
def test_capability_gaps_escalate_every_unsupported_need_of_the_composed_design():
    comp = composed()
    gaps = DS.capability_gaps(comp, criteria_texts=TEXTS)
    assert sorted(g.split(":")[0] for g in gaps) == sorted(UNSUPPORTED)       # the design defect is SR-01's
    assert DS.capability_gaps(design([o for o, _ in SUPPORTED.values()]), criteria_texts=TEXTS) == []
    assert DS.capability_gaps(None, criteria_texts=TEXTS) == []                # no design: P07 refuses on its own


class _Approvals:
    def request(self, **kw):
        return new_id("apr")


def _world_design(w, obligations, texts):
    ac = [dict(texts[k], id=c) for k, c in zip(sorted(texts), w.crit)]
    w.patch("requirement", w.rid, acceptance_criteria=ac)
    w.patch("project", w.prj, state="DESIGN")
    with w.store.read() as u:
        versions = sorted(DS.approved_requirement_versions(ReadView(u), w.prj).items())
    remap = {AC[1]: w.crit[0], AC[2]: w.crit[1]}
    used = {x for o in obligations for x in o["interfaces"]}
    ifs = [dict(copy.deepcopy(i), realises=list(w.crit)) for i in (API, SENSOR) if i["id"] in used]
    obs = [dict(copy.deepcopy(o), criteria=[remap[c] for c in o["criteria"]]) for o in obligations]
    w.design(design(obs, interfaces=ifs, project_id=w.prj, versions=versions))


@pytest.mark.parametrize("case,obligations,texts,needle", [
    ("mixed hardware", [UNSUPPORTED["TO-MIXED-HW-TRIGGER"][0], ob("TO-B", ["IF-API"], [AC[2]])],
     {1: text(), 2: text()}, "hardware"),
    ("criterion-only concurrency", [ob("TO-A", ["IF-API"], [AC[1], AC[2]])], {1: TEXTS[AC[6]], 2: text()},
     "concurren"),
    ("criterion-only dependency", [ob("TO-A", ["IF-API"], [AC[1], AC[2]])], {1: text(), 2: TEXTS[AC[7]]},
     "dependency service"),
])
def test_p07_refuses_and_the_design_stage_escalates_the_gap(case, obligations, texts, needle):
    w = World()
    _world_design(w, obligations, texts)
    ok, why = preds().design_coverage_complete(w.ctx())
    assert not ok and "verifier capability gap" in why and needle in why, (case, why)
    esc: list = []
    DS.DesignStageController(w.engine, _Approvals(), lambda: NOW,
                             escalate=lambda pid, payload: esc.append(payload) or new_id("apr")).step(w.prj)
    assert len(esc) == 1 and any(needle in g for g in esc[0]["gaps"]), esc


def test_p07_has_no_gap_for_the_same_design_without_the_unsupported_need():
    w = World()
    _world_design(w, [ob("TO-A", ["IF-API"], [AC[1], AC[2]], trigger=("CALL", "POST /readings"))],
                  {1: TEXTS[AC[10]], 2: text()})
    w.sign_methods()
    ok, why = preds().design_coverage_complete(w.ctx())
    assert ok, why
    esc: list = []
    DS.DesignStageController(w.engine, _Approvals(), lambda: NOW,
                             escalate=lambda pid, payload: esc.append(payload) or new_id("apr")).step(w.prj)
    assert esc == []


# ------------------------------------------------------------------------------------------- product qualification
@pytest.fixture
def q(producer, verifier, tmp_path):  # noqa: F811
    x = Product(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _replace_design(q, mutate):
    with q.p.store.read() as u:
        cur = current_design_record(ReadView(u), q.p.prj)
    content = thaw(cur.data["content"])
    mutate(content)
    assert validate_design_compilation(content) == []
    q.p.eng.put_record("design_compilation", cur.entity_id, {"project_id": q.p.prj, "content": content},
                       project_id=q.p.prj, actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"),
                       expected_version=cur.version)


def test_qualification_keeps_the_supported_route_and_never_qualifies_a_hardware_need(q):
    q.merge("a" * 40)
    assert q.system()["outcome"] == "PASS"
    s = q.scope()
    assert s["qualifying"] and all(o["route"] == BLACK_BOX_TEST for o in s["obligations"]), s["problems"]

    def mixed(c):
        hw = dict(copy.deepcopy(SENSOR), realises=[q.crit])
        c["interfaces"].append(hw)
        c["implementation_order"][0]["interfaces"].append(hw["id"])
        for o in c["test_obligations"]:
            o["interfaces"] = [*o["interfaces"], hw["id"]]
            o["contract"]["trigger"] = {"kind": "CALL", "ref": hw["id"]}
    _replace_design(q, mixed)
    q.merge("b" * 40)
    rec = q.system()                                  # the (test double) verifier reports PASS for both obligations
    # CP23 (CP22-05): before checkpoint 23 this asserted PASS (system verification did not re-route its obligations);
    # system verification now applies the same route rule, so the test double's PASS is never a system PASS
    assert rec["outcome"] == "UNVERIFIABLE" and any("CP22-05" in p and "hardware" in p for p in rec["problems"]), rec
    s = q.scope()
    assert not s["qualifying"]
    assert [o["id"] for o in s["obligations"]] == ["TO-ADD", "TO-LIST"]          # listed, not silently omitted
    assert all(o["route"] is None for o in s["obligations"])
    for oid in ("TO-ADD", "TO-LIST"):
        assert any(p.startswith(f"obligation {oid} has no verification route") and "hardware" in p
                   for p in s["problems"]), s["problems"]


def test_qualification_never_qualifies_a_criterion_only_concurrency_need(q):
    q.merge("a" * 40)
    q.system()
    assert q.scope()["qualifying"]
    with q.p.store.transaction() as u:
        p = u.projections.get("requirement", q.rid)
        ac = [dict(c, when="two managers approve it at the same time") if c.get("id") == q.crit else c
              for c in p.data["acceptance_criteria"]]
        u.projections.put(replace(p, data={**dict(p.data), "acceptance_criteria": ac}))
    s = q.scope()
    assert not s["qualifying"] and all(o["route"] is None for o in s["obligations"])
    assert any("has no verification route" in p and "concurren" in p for p in s["problems"]), s["problems"]
