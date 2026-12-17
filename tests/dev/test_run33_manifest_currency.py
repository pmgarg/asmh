"""Real-model run 33 (actions run 49765288788): the QA manifest was registered at round 17, before the design existed,
so the registration rules that read the approved design (CR-0018: a mandatory, QA-attested cli-then-file journey for
every CLI-only criterion) had nothing to check, and the merge was AUTHORISED with no such journey. The requirements
digest a manifest binds covers neither the design nor a requirement's state (DRAFT -> APPROVED makes its criteria
mandatory without changing it).

Now every registration rule that reads the requirements or the design (asmh.verify.manifest.binding_errors: mandatory
coverage, CLI-only journeys, prohibitions, K07 durable state, known criteria) is checked again against what is in force:
``RuntimeManifestRegistry.current_problems(req)``. ProductValidation.manifest_ready is False with the reasons (the
integration worker waits; QA registers a new version) and the product-validation merge check refuses (K04). A manifest a
QA pre-attested is read through its recorded criterion mappings."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.verify.manifest import RequirementsView, binding_errors
from asmh.verify.product_loop import ProductValidation
from tests.dev import test_installer_state as IS
from tests.dev import test_integration_flow as IF
from tests.dev.test_cli_only_criteria import itf
from tests.dev.test_qa_preattestation_signed import Trial, attest, keys, register  # noqa: F401 (fixtures)
from tests.dev.test_verify_test_jobs import compilation

C1, C2 = IS.C1, IS.C1.replace("AC1", "AC2")
QA = IS.QA
ROLES = {"qa-1": {"qa"}}
CLI = itf("configure", "CLI_COMMAND", [C1], {"argv": "setup.sh TARGET"}, "configure")
API = itf("sum", "API_OPERATION", [C1], {"method": "GET", "path": "/add"}, "GET /add")
STATEFUL = {"kind": "API_OPERATION", "realises": [C1], "semantics": {"operation": "add", "state_effects": ["writes expense"]}}
DIGEST = "sha256:" + "1" * 64


def view(mandatory=(C1,), design=None, prohibitions=()):
    return RequirementsView(DIGEST, tuple(mandatory), frozenset({C1, C2}), tuple(prohibitions),
                            None if design is None else tuple(design))


def checks_only():
    """What the development QA stand-in registered in run 33 before the design: API checks, no journey."""
    m = IS.manifest(journeys=[], cli=[])
    m["checks"] = [{"id": "dev-sum", "criteria": [C1], "channel": "API", "mandatory": True,
                    "actions": [{"op": "api", "method": "GET", "path": "/add?a=2&b=3"}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "body.sum", "expected": 5}}]
    m["profile"] = dict(m["profile"], oracles=["EXPECTED_OUTPUT"])
    return m


def registered(m, req):
    r = IS.registry()
    r.attest_obligations(m["checks"] + m["journeys"], QA)
    r.register(m, req, produced_by=IS.AGENT)
    return r


# ------------------------------------------------------------------ the rules, against what is in force now
def test_a_manifest_registered_before_the_design_fails_once_a_cli_only_design_is_approved():
    r = registered(checks_only(), view())                                   # no design yet: CR-0018 had nothing to check
    assert r.current_problems(view()) == []
    why = r.current_problems(view(design=[CLI]))
    assert why and any("CLI-only criteria" in w for w in why), why
    assert r.current_problems(view(design=[API])) == []                     # a served interface needs no journey


def test_the_cli_then_file_journey_satisfies_the_later_design():
    assert registered(IS.manifest(), view()).current_problems(view(design=[CLI])) == []


def test_a_criterion_that_became_mandatory_without_a_digest_change_needs_coverage():
    r = registered(checks_only(), view())
    why = r.current_problems(view(mandatory=(C1, C2)))                      # C2's requirement APPROVED after registration
    assert any("FR-VR-33/36" in w and C2 in w for w in why), why


def test_a_later_stateful_design_or_prohibition_needs_its_obligation():
    r = registered(checks_only(), view())
    assert any("K07" in w for w in r.current_problems(view(design=[STATEFUL])))
    assert any("FR-VR-17" in w for w in r.current_problems(view(prohibitions=("PRH-1",))))


def test_no_active_manifest_bound_to_the_requirements_is_one_problem():
    r = registered(checks_only(), view())
    (why,) = r.current_problems(RequirementsView("sha256:" + "2" * 64, (C1,), frozenset({C1}), (), None))
    assert "no ACTIVE runtime manifest" in why


def test_registration_and_the_merge_time_check_are_the_same_rules():
    m = checks_only()
    assert binding_errors(m, view(design=[CLI]), lambda o: True) and binding_errors(m, view(), lambda o: True) == []
    with pytest.raises(Exception, match="CLI-only criteria"):
        registered(copy.deepcopy(m), view(design=[CLI]))


# ------------------------------------------------------------------ the worker's readiness and the K04 merge check
def test_manifest_ready_and_the_merge_check_refuse_with_the_reason():
    p = IF.Platform(InMemoryStateStore())
    rid, _t = IF.to_implementation(p)
    crit = f"{rid}.AC1"
    first = compilation(p.prj, rid, [("TO-SUM", 2, [crit])])
    first["interfaces"] = [itf("sum", "API_OPERATION", [crit], {"method": "GET", "path": "/add"}, "GET /add")]
    IF.manual_design(p, first, review=False)                               # the design in force at registration
    pv = ProductValidation(p.eng, p.clock.iso, services_of=lambda pid: {}, human_roles=lambda i: ROLES.get(i, ()))
    m = checks_only()
    for c in m["checks"]:
        c["criteria"] = [crit]
    reg = pv.registry(p.prj)
    reg.attest_obligations(m["checks"], QA)
    reg.register(m, pv.requirements(p.prj), produced_by=IS.AGENT)          # run 33: before the design had CLI-only criteria
    assert pv.manifest_ready(p.prj) == (True, "")
    comp = compilation(p.prj, rid, [("TO-PKG", 1, [crit])])
    comp["interfaces"] = [itf("configure", "CLI_COMMAND", [crit], {"argv": "setup.sh TARGET"}, "configure")]
    IF.manual_design(p, comp, review=False)
    ok, why = pv.manifest_ready(p.prj)
    assert ok is False and "CLI-only criteria" in why and crit in why, why
    ok, why, ref = pv.merge_check(p.prj)("tsk_x", "tree")
    assert (ok, ref) == (False, None) and why.startswith("K04: ") and "CLI-only criteria" in why
    # QA registers a version with the journey: ready again
    j = dict(IS.journey(), criteria=[crit])
    m2 = IS.manifest([j])
    m2["checks"] = m["checks"]
    m2["profile"] = dict(m2["profile"], oracles=["EXPECTED_OUTPUT", "STATE_MODEL"])
    reg = pv.registry(p.prj)
    reg.attest_obligations(m2["checks"] + m2["journeys"], QA)
    reg.register(m2, pv.requirements(p.prj), produced_by=IS.AGENT)
    assert pv.manifest_ready(p.prj) == (True, ""), pv.manifest_ready(p.prj)


def test_a_pre_attested_manifest_is_rechecked_through_its_mappings(keys, register):  # noqa: F811
    t = Trial(register)
    t.register(attest(keys))
    assert t.pv.manifest_ready(t.p.prj) == (True, "")
    crit = f"{t.rid}.AC1"
    comp = compilation(t.p.prj, t.rid, [("TO-PKG", 1, [crit])])
    comp["interfaces"] = [itf("configure", "CLI_COMMAND", [crit], {"argv": "setup.sh TARGET"}, "configure")]
    IF.manual_design(t.p, comp, review=False)
    ok, why = t.pv.manifest_ready(t.p.prj)
    assert ok is False and "CLI-only criteria" in why, why               # the slice template has no install journey
    assert new_id("art").startswith("art_")


def test_a_qa_key_revoked_after_registration_no_longer_vouches_for_the_manifest(keys, register):  # noqa: F811
    from asmh.verify.qa_signers import QaSignerRegister
    t = Trial(register)
    t.register(attest(keys))
    assert t.pv.manifest_ready(t.p.prj) == (True, "")
    revoked = QaSignerRegister([dict(e, status="REVOKED") for e in register.entries])   # the owner revoked the QA key
    t.pv.qa_signers = lambda: revoked
    ok, why = t.pv.manifest_ready(t.p.prj)
    assert ok is False and "not ACTIVE in the QA signer register" in why, why
    ok, why, _ref = t.pv.merge_check(t.p.prj)("tsk_x", "tree")
    assert ok is False and "not ACTIVE" in why
    t.pv.qa_signers = lambda: None
    assert "no QA signer register" in t.pv.manifest_ready(t.p.prj)[1]
