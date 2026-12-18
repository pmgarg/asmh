"""Checkpoint 23, CP22-05 (independent review, P0 before qualification): verifier routing understated needs.

The reviewer's synthetic API-obligation probes: "A response is 201 within 200 ms" was refused, but "The response is 201
immediately" and "All requests retain unique IDs even if submitted before the preceding response arrives" got
BLACK_BOX_TEST, and an EMPTY criteria map (or an obligation mapping no criterion) routed as well. Now a route is accepted
only when every need class of the obligation (asmh.verify.capabilities.NEED_CLASSES: criteria, interface, trigger,
assertion, observation, input, scenario, event, sequence, timing, concurrency, dependency, state, side effect, cleanup)
is covered (route_coverage); text that is ambiguous for a need class is NOT routed (NEED_CLARIFICATION, a capability
gap: P07 escalates it to the owner, the existing bounded route); the criterion mapping must be complete and current;
and the same rule is applied at P07, test submission, the CR-0024 TEST_REVIEW analysis, task verification (merge),
system verification and product qualification. All designs are schema-valid K5 design compilations.

TRUST ANCHORS (owner standing rule). What the check trusts, and who can write it:
* the design compilation: the CURRENT design record of the project, validated against K5 (compilation_of), written by
  the design agent and admitted by the design committer and P07 - an agent-written input; routing never trusts its
  prose to declare a need ABSENT, only to reveal needs (fail closed);
* the approved criteria texts: committed APPROVED, non-stale requirement records (design_stage.approved_criterion_texts,
  product_loop.criteria_texts), written by the requirements committer after the owner's approval; each text carries
  the requirement {id, version} it is current at;
* the requirement versions the design pins (compilation.requirement_versions), compared with that binding;
* the capability register (CAPABILITIES): source code of the verifier at the reviewed commit.
Probes:
* ABSENT: an obligation with no criteria, criteria_texts={} and a criterion missing from the texts are refused
  (test_the_criterion_mapping_must_be_complete_and_current); an obligation without assertions is refused.
* EMPTY: an approved criterion with empty given/when/then is refused (same test).
* OLDER COPY (rollback): a text of another requirement version than the design pins (older or newer) is refused as
  stale; a text without a version binding against a pinning design is refused.
* ALTERED TOGETHER WITH ITS OWN METADATA: a text whose binding names another requirement than its criterion id is
  refused; a criterion re-approved with new text after a test was admitted is re-routed at task verification and
  system verification (test_composed_production_path_refuses_at_every_gate_and_a_supported_route_completes), so a
  consistent rewrite of the criterion cannot ride on the old admission.
* ALTERNATE PATH/ROUTE: every consumer (P07 capability_gaps, submit, TEST_REVIEW analysis, build_jobs task
  verification, system_jobs/SystemVerification, product qualification) calls the same obligation_route; the tests
  below drive each one. Residual (stated, not fixed): the recognisers are heuristics over free text; they refuse, they
  never prove completeness. Typed, independently reviewed need declarations need a K5 change
  (candidates/integration/cp23-CR-DRAFT-typed-verification-needs.md); CP19-03 and CP20-03 stay OPEN."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ReadView, thaw
from asmh.sched import design_stage as DS
from asmh.verify import capabilities as CAP
from asmh.verify import test_analysis as TA
from asmh.verify.capabilities import (BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, obligation_route,
                                      route_problem_for_test)
from tests.dev.test_cp22_route_all_needs import (AC, API, BB_BODY, CONVERT, INSTALL, INTERFACES, R, SENSOR, _submit,
                                                 design, itf, ob)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader

V1 = {"id": R, "version": 1}


def bt(given="a running service", when="a client sends POST /readings", then="the response is 201", req=V1):
    """An approved criterion text as production gives it: given/when/then and the requirement version it is current at."""
    out = {"given": given, "when": when, "then": then}
    if req is not None:
        # (checkpoint 23 Fverify-01 setup: the production binding also carries the requirement's kind and statement)
        from tests.dev.cp23_neutral_texts import NEUTRAL_REQUIREMENT
        out["requirement"] = {**NEUTRAL_REQUIREMENT, **dict(req)}
    return out


def texts(**over):
    t = {AC[n]: bt() for n in range(1, 13)}
    t[AC[3]] = bt(when="the operator runs install.sh", then="the unit file exists")
    t[AC[4]] = bt(when="to_celsius(70) is called", then="it returns 21.1")
    t.update({AC[int(k[2:])]: v for k, v in over.items()})
    return t


def _ob(comp, oid):
    return next(o for o in comp["test_obligations"] if o["id"] == oid)


def _route_for(then=None, *, given="a running service", when="a client sends POST /readings", **ob_kw):
    tx = texts(AC1=bt(given=given, when=when, then=then or "the response is 201"))
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"), **ob_kw)
    comp = design([o])
    return obligation_route(o, comp, criteria_texts=tx), o, comp, tx


def _refused_everywhere(o, comp, tx, code):
    """The obligation has no route (with the given reason code) at P07, at submit's capability check and in the
    CR-0024 TEST_REVIEW analysis."""
    route, why = obligation_route(o, comp, criteria_texts=tx)
    assert route is None and getattr(why, "code", None) == code, why
    gaps = DS.capability_gaps(comp, criteria_texts=tx)                 # P07: escalated as a verifier capability gap
    assert any(g.startswith(o["id"]) for g in gaps), gaps
    refused = route_problem_for_test({"mode": "BLACK_BOX"}, o, comp, criteria_texts=tx)
    assert refused and "no verification route" in refused, refused
    a = TA.analyse({"mode": "BLACK_BOX", "obligation_id": o["id"]}, BB_BODY, o, comp, criteria_texts=tx)
    assert a["ok"] is False and a["checks"]["route"]["ok"] is False, a
    return why


# --------------------------------------------------------------------------------------- supported routes still route
def test_simple_http_library_api_and_cli_routes_cover_every_need_class():
    http = ob("TO-HTTP", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    lib = ob("TO-LIB", ["IF-CONVERT"], [AC[4]], tier=1, trigger=("CALL", "to_celsius"),
             assertions=[{"subject": "result", "operator": "WITHIN_TOLERANCE", "expected": 21.1,
                          "tolerance": {"abs": 0.1}}])
    cli = ob("TO-CLI", ["IF-INSTALL"], [AC[3]], tier=1, trigger=("CLI", "install.sh"))
    comp = design([http, lib, cli])
    tx = texts()
    for o, route in ((http, BLACK_BOX_TEST), (lib, IN_PROCESS_TEST), (cli, PRODUCT_JOURNEY)):
        assert obligation_route(o, comp, criteria_texts=tx) == (route, None), o["id"]
        cov = getattr(CAP, "route_coverage", None)
        assert cov is not None, "no per-need-class coverage (CP22-05)"
        c = cov(route, o, comp, criteria_texts=tx)
        assert set(CAP.NEED_CLASSES) <= set(c) and all(c[k] == [] for k in CAP.NEED_CLASSES), (o["id"], c)
    assert DS.capability_gaps(comp, criteria_texts=tx) == []


# ------------------------------------------------------------------- the reviewer's phrases and their paraphrases
TIMING_UNRESOLVED = [
    "the response is 201 immediately",                                 # the reviewer's probe
    "the response is 201 right away",
    "the reading is listed as soon as possible",
    "the reading is listed shortly after the request",
    "eventually the reading is listed by GET /readings",
    "the reading appears in the list in real time",
    "the response is 201 without delay",
    "the response is not delayed",
]
TIMING_BOUND = [
    "a response is 201 within 200 ms",                                 # the reviewer's control: refused before too
    "after 5 seconds the reading is no longer listed",
    "the response arrives in under two seconds",
]
OVERLAP = [
    "all requests retain unique IDs even if submitted before the preceding response arrives",   # the reviewer's probe
    "a second request is sent before the first one returns and both readings are stored",
    "the client sends the next reading without waiting for the response",
    "readings posted back-to-back keep distinct IDs",
    "the previous request has not yet completed when the next one is sent",
    "two overlapping requests both get 201",
    "the request does not block other clients",
    "both readings are stored when submitted at the same time",
    "readings sent in parallel are all stored",
]
SEQUENCE_UNRESOLVED = [
    "the reading is listed while the service runs",
    "the reading is listed until it is deleted",
    "the reading is kept as long as the account exists",
    "the client polls GET /readings for the new reading",
]


@pytest.mark.parametrize("then", TIMING_UNRESOLVED)
def test_unresolved_timing_is_not_routed_but_sent_for_clarification(then):
    (route, why), o, comp, tx = _route_for(then)
    assert route is None, f"routed {route}: {then!r} leaves timing semantics unresolved"
    code = _refused_everywhere(o, comp, tx, why.code).code
    assert code in ("NEED_CLARIFICATION", "NEED_TIMING"), why
    if "immediately" in then:
        assert code == "NEED_CLARIFICATION" and "clarif" in why, why          # not silently an SLA, not a PASS


@pytest.mark.parametrize("then", TIMING_BOUND)
def test_a_time_bound_is_a_timing_need(then):
    (route, why), o, comp, tx = _route_for(then)
    assert route is None and why.code == "NEED_TIMING", why
    _refused_everywhere(o, comp, tx, "NEED_TIMING")


@pytest.mark.parametrize("then", OVERLAP)
def test_overlap_phrased_without_the_word_concurrent_is_a_concurrency_need(then):
    (route, why), o, comp, tx = _route_for(then)
    assert route is None and why.code == "NEED_CONCURRENCY", (then, why)
    _refused_everywhere(o, comp, tx, "NEED_CONCURRENCY")


@pytest.mark.parametrize("then", SEQUENCE_UNRESOLVED)
def test_while_until_and_polling_are_not_routed(then):
    (route, why), o, comp, tx = _route_for(then)
    assert route is None and why.code in ("NEED_CLARIFICATION", "NEED_CONCURRENCY"), (then, why)


# ------------------------------------------------------------------------------- the criterion mapping (ABSENT/EMPTY)
def test_the_criterion_mapping_must_be_complete_and_current():
    o = ob("TO-X", ["IF-API"], [AC[1], AC[2]], trigger=("CALL", "POST /readings"))
    comp = design([o])
    good = texts()
    assert obligation_route(o, comp, criteria_texts=good) == (BLACK_BOX_TEST, None)
    cases = {
        "empty criteria map (reviewer)": ({}, None, "NEED_CRITERION_TEXT"),
        "partial map": ({AC[1]: good[AC[1]]}, None, "NEED_CRITERION_TEXT"),
        "unknown criterion": (good, dict(o, criteria=[AC[1], f"{R}.AC99"]), "NEED_CRITERION_TEXT"),
        "missing mapping (reviewer)": (good, {k: v for k, v in o.items() if k != "criteria"}, "NEED_CRITERION_MAPPING"),
        "empty mapping": (good, dict(o, criteria=[]), "NEED_CRITERION_MAPPING"),
        "blank text": (dict(good, **{AC[2]: bt(given="", when="", then="")}), None, "NEED_CRITERION_TEXT"),
        "newer requirement version": (dict(good, **{AC[2]: bt(req={"id": R, "version": 2})}), None,
                                      "NEED_CRITERION_CURRENT"),
        "no version binding": (dict(good, **{AC[2]: bt(req=None)}), None, "NEED_CRITERION_CURRENT"),
        "bound to another requirement": (dict(good, **{AC[2]: bt(req={"id": "req_01J00000000000000000000009",
                                                                      "version": 1})}), None,
                                         "NEED_CRITERION_CURRENT"),
    }
    for name, (tx, ob_, code) in cases.items():
        x = ob_ if ob_ is not None else o
        route, why = obligation_route(x, comp, criteria_texts=tx)
        assert route is None and getattr(why, "code", None) == code, (name, why)
        assert route_problem_for_test({"mode": "BLACK_BOX"}, x, comp, criteria_texts=tx), name
    # OLDER COPY: the design was compiled from v2 and the approved text is still v1 (or the reverse above)
    comp2 = design([o], versions=((R, 2),))
    route, why = obligation_route(o, comp2, criteria_texts=good)
    assert route is None and why.code == "NEED_CRITERION_CURRENT", why
    assert DS.capability_gaps(comp2, criteria_texts=good), "P07 escalates the stale mapping"
    assert DS.capability_gaps(comp, criteria_texts={}), "P07 refuses an empty criteria map"


# ------------------------------------------------------------- needs written only in the trigger, assertions, inputs
def test_needs_written_only_in_trigger_payload_assertions_or_inputs_are_found():
    base = dict(trigger=("CALL", "POST /readings"))
    cases = {
        "inputs: concurrency": (ob("TO-I1", ["IF-API"], [AC[1]], inputs={"concurrent_requests": 5}, **base),
                                "NEED_CONCURRENCY"),
        "inputs: timing": (ob("TO-I2", ["IF-API"], [AC[1]], inputs={"note": "repeat after 5 seconds"}, **base),
                           "NEED_TIMING"),
        "assertion subject: elapsed time": (ob("TO-A1", ["IF-API"], [AC[1]], assertions=[
            {"subject": "elapsed_ms", "operator": "LESS_THAN", "expected": 200}], **base), "NEED_TIMING"),
        "assertion value: published event": (ob("TO-A2", ["IF-API"], [AC[1]], assertions=[
            {"subject": "body", "operator": "CONTAINS", "expected": "a reading.created event is published"}], **base),
            "NEED_EVENTS"),
        "assertion value: unresolved": (ob("TO-A3", ["IF-API"], [AC[1]], assertions=[
            {"subject": "status", "operator": "EQUALS", "expected": "201 immediately"}], **base),
            "NEED_CLARIFICATION"),
        "no assertion": (ob("TO-A4", ["IF-API"], [AC[1]], assertions=[], **base), "NEED_ASSERTION"),
        "sequence: overlap": (ob("TO-S1", ["IF-API"], [AC[1]], sequence=[
            "POST /readings", "POST /readings again before the first response arrives"], **base), "NEED_CONCURRENCY"),
        "cleanup: dependency": (ob("TO-C1", ["IF-API"], [AC[1]], cleanup=["drop the Postgres database"], **base),
                                "NEED_DEPENDENCY"),
    }
    for name, (o, code) in cases.items():
        comp = design([o]) if o["contract"]["assertions"] else None
        if comp is None:                    # K5 requires >= 1 assertion: the refusal is checked on the routing call
            comp = design([ob("TO-A4", ["IF-API"], [AC[1]], **base)])
        route, why = obligation_route(o, comp, criteria_texts=texts())
        assert route is None and getattr(why, "code", None) == code, (name, why)
    # the trigger payload: a callback to another host is a dependency service
    o = ob("TO-T1", ["IF-API"], [AC[1]], **base)
    o["contract"]["trigger"]["payload"] = {"callback_url": "https://hooks.example.com/readings"}
    comp = design([o])
    route, why = obligation_route(o, comp, criteria_texts=texts())
    assert route is None and why.code == "NEED_DEPENDENCY", why


# --------------------------------------------------------------- mixed interfaces, hardware, negation, several criteria
def test_mixed_interfaces_and_unknown_hardware_are_refused():
    evt = itf("IF-EVT", "EVENT_MESSAGE", [AC[1]], name="reading.created", signature={"topic": "readings"},
              operation="reading.created")
    comp = design([ob("TO-M1", ["IF-API", "IF-EVT"], [AC[1]], trigger=("CALL", "POST /readings")),
                   ob("TO-M2", ["IF-API", "IF-CONVERT"], [AC[4]], trigger=("CALL", "POST /readings"))],
                  interfaces=(*INTERFACES, evt))
    for oid in ("TO-M1", "TO-M2"):
        route, why = obligation_route(_ob(comp, oid), comp, criteria_texts=texts())
        assert route is None and why.code == "NEED_INTERFACE", (oid, why)
    # hardware named only in a criterion of an HTTP-only obligation
    for then in ("the temperature sensor reading is returned", "a label is printed on the attached printer",
                 "the reading is sent over the serial port"):
        (route, why), o, comp, tx = _route_for(then)
        assert route is None and why.code in ("NEED_HARDWARE", "NEED_DEPENDENCY"), (then, why)


@pytest.mark.parametrize("then,code", [
    ("the response is appropriate", "NEED_CLARIFICATION"),
    ("the response is 201 and/or 202", "NEED_CLARIFICATION"),
    ("the reading usually appears in GET /readings", "NEED_CLARIFICATION"),
    ("the response is 201 if possible", "NEED_CLARIFICATION"),
    ("the service never times out", "NEED_TIMING"),
    ("the reading is not stored in an external service", "NEED_DEPENDENCY"),
])
def test_negated_or_ambiguous_criteria_need_clarification_not_a_pass(then, code):
    (route, why), o, comp, tx = _route_for(then)
    assert route is None and why.code == code, (then, why)


@pytest.mark.parametrize("then", [
    "the response is 201 and the reading is listed by GET /readings",
    "the response is 404 for a reading created by another user",
    "the response is 201 and its JSON body carries the reading in Celsius",
])
def test_benign_controls_keep_their_route(then):
    assert _route_for(then)[0] == (BLACK_BOX_TEST, None), then


def test_several_criteria_with_one_unobservable_is_refused():
    o = ob("TO-X", ["IF-API"], [AC[1], AC[2]], trigger=("CALL", "POST /readings"))
    comp = design([o])
    tx = texts(AC2=bt(then="the reading is listed immediately"))
    why = _refused_everywhere(o, comp, tx, "NEED_CLARIFICATION")
    assert "immediately" in why, why
    assert obligation_route(o, comp, criteria_texts=texts()) == (BLACK_BOX_TEST, None)


# ------------------------------------------------------------------ the composed production path, gate by gate
def test_submit_refuses_and_admits_on_the_production_committer():
    good = ob("TO-GOOD", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    bad = ob("TO-BAD", ["IF-API"], [AC[2]], trigger=("CALL", "POST /readings"))
    comp = design([good, bad])
    tx = texts(AC2=bt(then="all requests retain unique IDs even if submitted before the preceding response arrives"))
    ports = dict(approved_criteria_of=lambda pid: list(tx), criteria_texts_of=lambda pid: tx)
    with pytest.raises(PolicyDenied, match="concurrent"):
        _submit("TO-BAD", comp, **ports)
    assert _submit("TO-GOOD", comp, **ports)["entity"] == "protected_test"
    with pytest.raises(PolicyDenied, match="no verification route"):      # an empty criteria map admits nothing
        _submit("TO-GOOD", comp, approved_criteria_of=lambda pid: list(tx), criteria_texts_of=lambda pid: {})


def _patch_criterion(p, rid, then):
    """Re-approve the criterion's text in place (same requirement version): the consistent rewrite of a criterion
    after its test was admitted (ALTERED TOGETHER WITH ITS OWN METADATA)."""
    from dataclasses import replace
    with p.store.transaction() as u:
        pr = u.projections.get("requirement", rid)
        d = thaw(pr.data)
        d["acceptance_criteria"] = [dict(c, then=then) for c in d["acceptance_criteria"]]
        u.projections.put(replace(pr, data=d))


PRODUCT = {"build_command": ("python", "-m", "compileall", "-q", "."), "service_command": ("python", "-I", "/ws/server.py"),
           "service_port": 8080, "timeout_s": 60}
OVERLAP_THEN = "all requests retain unique IDs even if submitted before the preceding response arrives"


@needs_grader
def test_composed_production_path_refuses_at_every_gate_and_a_supported_route_completes(producer, verifier,  # noqa
                                                                                         tmp_path):
    """One composed plane (A's control plane, B's evidence store, D's Docker verifier): the supported route verifies
    the task (T12) and the system (PASS); then the criterion is re-approved, in place, as the reviewer's overlap text
    and P07, submit's route check, the TEST_REVIEW analysis, the task's build job, system verification and product
    qualification all refuse it (no gate keeps the earlier routing)."""
    from asmh.arch.api import current_design_record
    from asmh.thread.api import evidence_status
    from asmh.verify.api import SystemVerification, product_qualification, system_jobs
    from tests.dev.test_verify_build_jobs import POLICY, Build
    b = Build(producer, verifier, tmp_path)
    try:
        b.design()
        with b.p.store.read() as u:
            view = ReadView(u)
            comp = DS.compilation_of(current_design_record(view, b.p.prj))[0]
            tx = DS.approved_criterion_texts(view, b.p.prj)
            assert DS.capability_gaps(comp, criteria_texts=tx) == []                 # P07: routable as designed
        (act,) = b.vc.work(b.p.prj, build_job=b.jobs())                                # task verification (T12)
        assert act["action"] == "T12" and act["run_outcome"] == "PASS", act
        sysv = SystemVerification(b.p.eng, b.verifier, b.vc.publisher, b.p.clock.iso)
        sjobs = system_jobs(b.p.eng, repo_of=lambda pid: b.repo, product_of=lambda pid: PRODUCT,
                            protected_store_of=lambda pid: b.store)
        kw = sjobs({"request_id": "art_01J00000000000000000000042", "subject": {"machine": "project", "id": b.p.prj}})
        assert kw["unrouted"] == []
        assert sysv.verify(b.p.prj, "art_01J00000000000000000000042", **kw)["outcome"] == "PASS"   # system PASS

        _patch_criterion(b.p, b.rid, OVERLAP_THEN)
        with b.p.store.read() as u:
            view = ReadView(u)
            tx = DS.approved_criterion_texts(view, b.p.prj)
            gaps = DS.capability_gaps(comp, criteria_texts=tx)                         # P07
            assert gaps and "TO-ADD" in gaps[0] and "concurren" in gaps[0], gaps
            o = _ob(comp, "TO-ADD")
            why = route_problem_for_test({"mode": "BLACK_BOX"}, o, comp, criteria_texts=tx)    # submit's check
            assert why and "no verification route" in why, why
            a = TA.analyse({"mode": "BLACK_BOX", "obligation_id": "TO-ADD"}, BB_BODY, o, comp, criteria_texts=tx)
            assert a["checks"]["route"]["ok"] is False, a                              # TEST_REVIEW analysis
            pq = product_qualification(evidence_store_of=b.evidence.store, protected_store_of=lambda pid: b.store,
                                       evidence_status=evidence_status, policy_digest_of=lambda pid: POLICY["digest"],
                                       environment_digest_of=b.versions_env)   # Fverify-03 setup: live environment
            scope = pq(view, b.p.prj)                                                   # product qualification
            assert not scope["qualifying"]
            assert any("TO-ADD has no verification route" in x for x in scope["problems"]), scope["problems"]
        kw = sjobs({"request_id": "art_01J00000000000000000000043", "subject": {"machine": "project", "id": b.p.prj}})
        assert kw["unrouted"] and "concurren" in kw["unrouted"][0], kw["unrouted"]
        # ALTERNATE ROUTE: a caller that builds its own job (an empty `unrouted`) is re-checked from committed state
        alt = sysv.verify(b.p.prj, "art_01J00000000000000000000045", **dict(kw, unrouted=[]))
        assert alt["outcome"] != "PASS" and any("CP22-05" in x for x in alt["problems"]), alt
        rec = sysv.verify(b.p.prj, "art_01J00000000000000000000043", **kw)             # system verification
        assert rec["outcome"] != "PASS" and any("CP22-05" in x for x in rec["problems"]), rec
        with pytest.raises(PolicyDenied, match="CP22-05"):                             # the task's build job
            b.jobs()({"subject": {"id": b.task}, "request_id": "art_01J00000000000000000000044"})
    finally:
        b.evidence.close()


@needs_grader
def test_task_verification_takes_the_bounded_refusal_route_never_a_pass(producer, verifier, tmp_path):  # noqa: F811
    """The verification worker on a build task whose criterion needs what no route has: the job is refused before any
    verifier call, recorded (verification_errors), and after MAX_VERIFY_ERRORS the task ends by T10 with the reason
    (the existing bounded route), never T12; no attempt, no evidence."""
    from asmh.verify.flow import MAX_VERIFY_ERRORS
    from tests.dev.test_verify_build_jobs import Build
    b = Build(producer, verifier, tmp_path)
    try:
        b.design()
        (req,) = b.vc.pending(b.p.prj)
        kw = b.jobs()(req)                                    # the job as built before the criterion changed
        _patch_criterion(b.p, b.rid, "the response is 201 immediately")
        # ALTERNATE ROUTE: verify_task called directly with that job (not through build_jobs) is refused too
        with pytest.raises(PolicyDenied, match="CP22-05"):
            b.vc.verify_task(b.task, **kw)
        acts = [b.vc.work(b.p.prj, build_job=b.jobs())[0] for _ in range(MAX_VERIFY_ERRORS)]
        assert acts[0]["action"] == "WAITING" and "CP22-05" in acts[0]["reason"], acts[0]
        assert "immediately" in acts[0]["reason"], acts[0]
        assert acts[-1]["action"] == "T10", acts[-1]
        assert b.p.state("task", b.task) != "SUCCEEDED"
        assert not b.p.proj("task", b.task).data.get("obligation_set")              # nothing was verified
    finally:
        b.evidence.close()
