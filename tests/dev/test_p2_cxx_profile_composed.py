"""Owner decision 7 on the running control plane (S2.7.4, FR-VR-29): the release-scope run of a C++ library runs the mandatory checks of
the C++ profile, and a C++ product whose project did not choose that profile is refused.

TRUST: the project's committed ``profile_ids``, the trusted product configuration (it makes the product a C++ one) and the profile
bundle (the packaged one, CR-0056); none of them is written by the candidate. Probes per check:
tests/dev/test_p2_cxx_profile.py. Here: a defect only a sanitizer sees, ABSENT profile, ABSENT bundle and ANOTHER profile."""
from __future__ import annotations

import pytest

from asmh.gates import api as gates
from asmh.verify import cxx_profile as C
from asmh.verify import test_plan as TP
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as T
from tests.dev import test_testhost_product as TTH
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import needs_native
from tests.dev.test_p2_cxx_profile import DEFECTS, FILES, _defect
from tests.dev.test_p2_native_trial import library  # noqa: F401 (fixture)


def _trial(store, evidence, registry, tmp_path, extra, rounds):  # noqa: F811
    from asmh.core.api import thaw
    files = {**T._files(TTH.SAMPLE), **extra}
    p, rec, _op, _agents = IF.trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True, policy_registry=registry,
                                    script=T._script(IMPLEMENTATION=T._builder(lambda p, t: files)))
    recs = sorted((thaw(r.data) for r in p.listing("record:system_verification")), key=lambda d: d["verified_at"])
    assert recs, (rec.outcome, rec.blockers, rec.errors, rec.actions[-12:])
    return p, rec, recs


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_good_library_passes_every_mandatory_check_and_reaches_the_end(store, evidence, base_registry, tmp_path, library):  # noqa: F811
    p, rec, recs = _trial(store, evidence, base_registry, tmp_path, FILES, 60)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, recs[-1]["problems"], rec.actions[-12:])
    plan = recs[-1]["test_plan"]
    assert plan["profile"] == C.PROFILE and {c: x["outcome"] for c, x in plan["checks"].items()} == dict.fromkeys(C.CHECKS, "PASS")
    assert set(plan["not_defined"]) == {"cross-build", "timing"}
    ran = {c: r["facts"] for c, r in plan["results"].items()}
    tests = len(p.protected_store(p.prj)._tests)                 # each sanitizer ran every protected test, not only some
    assert tests >= 3 and all(f["compiled"] >= 2 for f in ran.values())
    assert all(ran[c]["protected_tests"] == tests for c in C.CHECKS if c != C.STATIC), \
        (tests, {c: f.get("protected_tests") for c, f in ran.items()})


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("hidden", [False, True], ids=["plain", "behind-a-spliced-switch"])
def test_a_memory_error_only_the_sanitizer_sees_is_refused(store, evidence, base_registry, tmp_path, library, hidden):  # noqa: F811
    files = _defect(DEFECTS[C.ASAN])
    if hidden:                                                 # review 4, FV2: this trial ended DONE
        files["src/numlib.cpp"] = files["src/numlib.cpp"].replace("int extra(int n)", '__attribute__((no_san\\\nitize("address"))) int extra(int n)')
    _p, rec, recs = _trial(store, evidence, base_registry, tmp_path, files, 26)
    got = {c: x["outcome"] for c, x in recs[0]["test_plan"]["checks"].items()}
    # a switch in the code is no evidence for any sanitizer, whichever it names
    assert got[C.ASAN] == "FAIL" and got[C.TSAN] == ("FAIL" if hidden else "PASS") and got[C.STATIC] == "PASS", recs[0]["problems"]
    assert {f["obligation_id"] for f in recs[0]["failures"]} <= {f"TP-P-{c}" for c in C.CHECKS}      # every test of the product passed
    assert rec.outcome != "DONE" and all(r["outcome"] == "FAIL" for r in recs)


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("profiles, present, why", [
    (None, True, "names no cpp-native profile"), ([C.PROFILE], False, "no built-in profile bundle")], ids=["not-chosen", "absent"])
def test_a_cpp_product_without_the_profile_in_force_is_refused_with_the_reason(  # noqa: F811
        store, evidence, base_registry, tmp_path, monkeypatch, library, profiles, present, why):
    monkeypatch.setattr(IF, "TRIAL_PROFILES", profiles)
    if not present:                                            # the product's own lookup, asked for a bundle nobody shipped
        lookup = gates.builtin_bundle_path
        monkeypatch.setattr(gates, "builtin_bundle_path", lambda n: lookup(f"{n}-absent"))
    _p, rec, recs = _trial(store, evidence, base_registry, tmp_path, FILES, 26)
    assert rec.outcome != "DONE" and all(r["outcome"] == "UNVERIFIABLE" for r in recs)
    assert why in recs[0]["test_plan"]["problem"] and any(why in x for x in recs[0]["problems"]), recs[0]["problems"]


@pytest.mark.parametrize("profiles, phase, refused", [
    ((), 2, True), (("web-saas",), 2, True), ((C.PROFILE,), 2, False), ((), 1, False)])
def test_only_the_cpp_profile_satisfies_a_cpp_product(monkeypatch, profiles, phase, refused):
    monkeypatch.setattr(TP, "risks_of", lambda e, p: [])
    monkeypatch.setattr(TP, "nfrs_of", lambda v, p: [])
    pp = TP.project_test_plan(None, None, "prj_x", profiles, phase, native=True)
    assert ("names no cpp-native profile" in (pp.problem or "")) is refused and (not refused or pp.plan is None)
    assert TP.project_test_plan(None, None, "prj_x", (), phase).problem is None            # a product of another kind needs none
