"""Checkpoint 22 cold review 1, findings C1-04 (P1) and C1-08 (P3) on the CP21-02 routing fix, on schema-valid composed
design compilations (the CP21-02 fixtures of test_cp22_route_all_needs).

C1-04: a concurrency, dependency-service or latency need written only in a covered criterion's text was recognised from
a fixed word list (CONCURRENCY_WORDS, DEPENDENCY_WORDS, _TIMING_RE), so ordinary phrasings ("at once", "a DynamoDB table",
"the SQS queue", "within two seconds", "in under a second", ...) kept a BLACK_BOX_TEST route that has no concurrency
harness, starts no dependency service and has uncalibrated timing: a misleading PASS. Now needs are recognised by CLASS
(any time bound or time-dependent behaviour; any simultaneity or several actors at once; any named external service or
infrastructure: an infrastructure noun, a URL to another host, a message/notification verb, or a product-like name in
an infrastructure position that is not the design's own vocabulary) and route to UNVERIFIABLE (the existing capability
gap escalation to the owner at P07, refusal at submit and in the CR-0024 analysis). Phrasings that are clearly benign
keep their route. The phrasings below are not in the reviewer's probe: the rule is a class, not the probe's words.

C1-08: route_problem_for_test and design_stage.capability_gaps decided "design defect" by finding the phrase "names no
interface of the design" inside the reason TEXT, and the trigger ref (design-authored) is embedded in a reason, so a ref
containing the phrase got an unroutable obligation's test admitted and its capability gap dropped. Now every routing
reason carries a structured code (Reason(str) with .code, as the integration controller's REASON_KINDS) and the decision
reads the code, never the wording."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from asmh.sched import design_stage as DS
from asmh.verify import test_analysis as TA
from asmh.verify.capabilities import BLACK_BOX_TEST, obligation_route, route_problem_for_test, unroutable
from tests.dev.test_cp22_route_all_needs import (AC, BB_BODY, TEXTS, UNRESOLVED_OB, _submit, composed, design, ob,
                                                 text)


def _route(criterion):
    texts = dict(TEXTS)
    texts[AC[1]] = criterion
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    comp = design([o])
    return obligation_route(o, comp, criteria_texts=texts), o, comp, texts


# ------------------------------------------------------------------------------------------------ C1-04: need classes
NEEDS = {
    # the cold reviewer's probe (/tmp/w22-rev-probe/tests/test_p02_lexicon.py)
    "probe: at once": (text(when="100 clients send POST /readings at once", then="all 100 readings are stored"),
                       "concurren"),
    "probe: overlapping": (text(when="two overlapping POST /readings requests arrive",
                                then="both readings are stored exactly once"), "concurren"),
    "probe: in flight together": (text(when="two clients send POST /readings, both in flight together",
                                       then="no reading is lost"), "concurren"),
    "probe: DynamoDB": (text(given="a DynamoDB table holding 3 readings"), "dependency"),
    "probe: upstream URL": (text(given="the upstream weather service at https://api.weather.example is up",
                                 then="the response is 201 and the reading carries the upstream forecast"),
                            "dependency"),
    "probe: SQS": (text(then="the response is 201 and the reading is put on the SQS queue"), "dependency"),
    "probe: two seconds": (text(then="the response is 201 within two seconds"), "timing"),
    "probe: under a second": (text(then="the response arrives in under a second"), "timing"),
    # the same classes in phrasings no list in the module names (the rule is a class, not the probe's words)
    "timing: digits and a short unit": (text(then="the response is 201 in 3 s"), "timing"),
    "timing: milliseconds": (text(then="the reading is listed no later than 750 milliseconds after it is sent"),
                             "timing"),
    "timing: minutes in words": (text(given="a reading submitted twenty minutes ago",
                                      then="the reading is reported as stale"), "timing"),
    "timing: a rate": (text(when="a client sends 6 readings per minute", then="the sixth is refused with 429"),
                       "timing"),
    "timing: expiry": (text(then="the upload token expires and a further POST /readings is refused"), "timing"),
    "concurrency: counted actors": (text(when="5 users submit readings for the same sensor",
                                         then="every reading is stored"), "concurren"),
    "concurrency: while another": (text(when="a client sends POST /readings while another request is still being "
                                             "processed", then="both are stored"), "concurren"),
    "concurrency: race": (text(then="no reading is lost when two writers race on the same sensor"), "concurren"),
    "dependency: product before an infrastructure noun": (text(then="the reading is appended to the Kinesis stream"),
                                                          "dependency"),
    "dependency: product after a preposition": (text(then="the reading is stored in Cassandra"), "dependency"),
    "dependency: camel-case product anywhere": (text(given="ScyllaDB holds the readings"), "dependency"),
    "dependency: acronym product": (text(then="the reading is forwarded via MQTT"), "dependency"),
    "dependency: a notification verb": (text(then="the sensor's owner is notified"), "dependency"),
    "dependency: send an email": (text(then="the service sends an email to the sensor's owner"), "dependency"),
    "dependency: enqueue": (text(then="the reading is enqueued for processing"), "dependency"),
    "dependency: external system": (text(given="the billing system of a third-party vendor is reachable"),
                                    "dependency"),
    "dependency: generic database": (text(given="the database holds 3 readings"), "dependency"),
    "dependency: a local product is still a product": (text(given="a local Postgres database holds 3 readings"),
                                                       "dependency"),
    "dependency: an identity provider": (text(when="the user signs in with Google"), "dependency"),
    "dependency: a message channel": (text(then="the owner receives an SMS"), "dependency"),
    "timing: a schedule": (text(then="the export job runs nightly at 02:00"), "timing"),
}

BENIGN = {
    "the CP21-02 benign control (AC10)": TEXTS[AC[10]],
    "a count of data items": text(then="the response is 201 and GET /readings lists 2 readings"),
    "a currency code": text(given="the price currency is EUR", then="the response is 201"),
    "a unit and a format": text(then="the response is 201 and its JSON body carries the reading in Celsius"),
    "another user (sequential)": text(given="a reading created by another user", then="the response is 404"),
    "identifiers": text(then="the response is 201 and the reading id is a UUID in the Location header"),
    "read after write": text(then="the response is 201 and the reading is listed by GET /readings"),
    "a stored reading": text(then="the response is 201 and the reading is stored"),
    "the candidate itself": text(given="a running service on http://localhost:8000"),
    "a time-of-day value": text(given="a reading with timestamp 2026-01-02T10:00:00Z", then="the response is 201"),
    "the candidate's own file store": text(given="an empty SQLite database file in the working directory"),
    "a launch setting": text(given="the service answers on $PORT", then="the response is 201"),
}


@pytest.mark.parametrize("name", sorted(NEEDS))
def test_a_need_written_only_in_criterion_text_is_recognised_by_its_class(name):
    criterion, cls = NEEDS[name]
    (route, why), o, comp, texts = _route(criterion)
    assert route is None, f"{name}: routed {route} although the criterion needs {cls}"
    assert cls in why and why.startswith("TO-X"), why
    # the existing UNVERIFIABLE path: an owner escalation at P07, never a design rework
    gaps = DS.capability_gaps(comp, criteria_texts=texts)
    assert len(gaps) == 1 and cls in gaps[0], gaps
    # and a protected test for it is refused at submit's capability check and in the CR-0024 analysis
    refused = route_problem_for_test({"mode": "BLACK_BOX"}, o, comp, criteria_texts=texts)
    assert refused and "no verification route" in refused and cls in refused, refused
    a = TA.analyse({"mode": "BLACK_BOX", "obligation_id": "TO-X"}, BB_BODY, o, comp, criteria_texts=texts)
    assert a["ok"] is False and cls in a["checks"]["route"]["detail"], a


@pytest.mark.parametrize("name", sorted(BENIGN))
def test_clearly_benign_phrasings_keep_their_route(name):
    (route, why), o, comp, texts = _route(BENIGN[name])
    assert (route, why) == (BLACK_BOX_TEST, None), (name, why)
    assert DS.capability_gaps(comp, criteria_texts=texts) == []


def test_a_product_named_by_the_design_itself_is_not_an_external_dependency():
    """The design's own vocabulary (an interface's name, operation or path) is something the route observes: a
    criterion naming the candidate's own Readings API by name is not a third-party service."""
    (route, why), *_ = _route(text(when="a client calls the Readings API with POST /readings"))
    assert (route, why) == (BLACK_BOX_TEST, None), why


def test_a_need_class_in_a_contract_step_is_recognised_too():
    texts = dict(TEXTS)
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"),
           preconditions=["the Hazelcast cluster holds the previous reading"])
    comp = design([o])
    route, why = obligation_route(o, comp, criteria_texts=texts)
    assert route is None and "dependency" in why, why


# ------------------------------------------------------------------------------------------------ C1-08: reason codes
PROBE_REF = "the sensor names no interface of the design"      # the cold reviewer's trigger ref


def test_a_trigger_ref_quoting_the_design_defect_phrase_is_still_a_capability_gap():
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", PROBE_REF))
    comp = design([o])
    route, why = obligation_route(o, comp, criteria_texts=TEXTS)
    assert route is None and PROBE_REF in why, why
    # decided by a structured code, never by the wording the design authored
    assert getattr(why, "code", None) not in (None, "ROUTE_UNRESOLVED"), (getattr(why, "code", None), why)
    refused = route_problem_for_test({"mode": "BLACK_BOX"}, o, comp, criteria_texts=TEXTS)
    assert refused and "no verification route" in refused, "the unroutable obligation's test was admitted"
    gaps = DS.capability_gaps(comp, criteria_texts=TEXTS)
    assert len(gaps) == 1 and gaps[0].startswith("TO-X"), f"the capability gap was dropped: {gaps}"
    assert unroutable(comp, criteria_texts=TEXTS) == gaps


def test_the_submit_committer_refuses_the_test_of_an_obligation_whose_ref_quotes_the_phrase():
    comp = design([ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", PROBE_REF))])
    with pytest.raises(PolicyDenied, match="no verification route"):
        _submit("TO-X", comp)


def test_a_real_dangling_interface_carries_the_design_defect_code_and_stays_with_the_design_checks():
    comp = composed()
    route, why = obligation_route(UNRESOLVED_OB, comp, criteria_texts=TEXTS)
    assert route is None and getattr(why, "code", None) == "ROUTE_UNRESOLVED", why
    assert route_problem_for_test({"mode": "BLACK_BOX"}, UNRESOLVED_OB, comp, criteria_texts=TEXTS) is None
    assert not any(g.startswith("TO-PARTIAL-REF") for g in DS.capability_gaps(comp, criteria_texts=TEXTS))


def test_every_unroutable_reason_carries_a_code():
    comp = composed()
    reasons = unroutable(comp, criteria_texts=TEXTS)
    assert reasons and all(getattr(r, "code", None) for r in reasons), [(getattr(r, "code", None), r) for r in reasons]


def test_a_reason_without_a_code_is_never_read_as_a_design_defect():
    """Fail closed: a reason that only SAYS it is a design defect (no code) is a capability gap."""
    from asmh.verify import capabilities as C
    assert C.route_reason_kind("TO-X: names no interface of the design (['IF-GONE'])") == C.CAPABILITY_GAP
    assert C.route_reason_kind(C.Reason("ROUTE_UNRESOLVED", "anything at all")) == C.DESIGN_DEFECT
    assert C.route_reason_kind(C.Reason("NEED_TIMING", f"TO-X: {C.UNRESOLVED}")) == C.CAPABILITY_GAP
