"""S1.18.1 and S1.18.2: application runtime manifest, product lifecycle in a separate product sandbox, seeded defects on a real
sample web product (tests/dev/product_sample), and the product evidence store's separation from coding agents.

The Docker tests use the real runner image; CI builds it, so they never skip there (ASMH_REQUIRE_GRADER / no-skip runner).
Oracle and durable-state rules are compared with the reference kernel (design/baseline/tools/asmh_ref) on random inputs."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify import oracles as OR
from asmh.verify.manifest import (RequirementsView, RuntimeManifestRegistry, design_state, has_restart_check,
                                  has_state_model_restart, needs_restart_check, obligation_digest, require_active,
                                  runtime_manifest_current)
from asmh.verify.product_runtime import ServiceSpec, compare_sessions, run_lifecycle, runtime_verdict, sandbox_isolated
from asmh.verify.product_store import ProductEvidenceStore, run_runtime_session
from asmh.verify.service import CONTROLLER, RUNNER_IMAGE, DockerExecutor, freeze, parse_junit
from tests.dev.kernel_differences import left_out

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import oracles as ROR  # noqa: E402
from asmh_ref import product_validation as RPV  # noqa: E402


def _grader_ready() -> bool:
    try:
        DockerExecutor().identity()
        return True
    except Exception:
        return False


needs_grader = pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the runner image (required in CI)")

SAMPLE = Path(__file__).resolve().parent / "product_sample"
PROJECT = "prj_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
C1, C2, C3 = f"{REQ}.AC1", f"{REQ}.AC2", f"{REQ}.AC3"
QA = {"kind": "human", "id": "qa-1"}
OWNER = {"kind": "human", "id": "owner-1"}
AGENT = {"kind": "agent_role", "id": "builder"}
ROLES = {"qa-1": {"qa"}, "owner-1": {"owner"}, "dev-1": {"developer"}}
CLOCK = lambda: "2026-12-12T10:00:00Z"  # noqa: E731


def home_check(crit=C1):
    return {"id": "home", "criteria": [crit], "channel": "API", "actions": [{"op": "api", "method": "GET", "path": "/"}],
            "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}


def persist_check(crit=C2):
    return {"id": "persist", "criteria": [crit], "channel": "API",
            "actions": [{"op": "api", "method": "POST", "path": "/api/expenses", "body": {"amount": 5, "payer": "ana"}},
                        {"op": "restart"}, {"op": "api", "method": "GET", "path": "/api/expenses"}],
            "oracle": {"type": "EXPECTED_OUTPUT", "field": "body.items.0.payer", "expected": "ana"}}


def manifest(**over):
    m = {"build": {"command": ["sh", "build.sh"], "artifact": "dist/expenses_app.tar.gz"}, "install": {"script": "install.sh"},
         "startup": {"command": ["python", "-m", "expenses_app.server"],
                     "env": {"PORT": "8080", "DATA_DIR": "/tmp/data", "LEDGER_URL": "http://ledger:9000"}},
         "dependencies": [{"name": "ledger", "role": "EXTERNAL_READWRITE"}],
         "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health", "dependencies_path": "/dependencies",
                       "timeout_s": 20},
         "interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]},
                        "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"]},
                                {"name": "list_expenses", "kind": "list", "entity": "expense"}],
                        "page_views": {"expenses": "expense"}, "cli": [], "devices": []},
         "journeys": [], "checks": [home_check(), persist_check()], "resource_budgets": {}, "monitoring": {}, "cleanup": {},
         "environment": {"network": "DENY_EXCEPT_DECLARED"},
         "profile": {"category": "WEB_APPLICATION", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]}}
    m.update(over)
    return m


def req_view(digest="sha256:" + "1" * 64, mandatory=(C1, C2), known=(C1, C2, C3), prohibitions=(), interfaces=None):
    return RequirementsView(digest, tuple(mandatory), frozenset(known), tuple(prohibitions), interfaces)


def registry(**kw):
    return RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()), **kw)


def attested_registry(m=None):
    r = registry()
    m = m or manifest()
    r.attest_obligations(m["checks"] + m["journeys"], QA)
    return r


# ------------------------------------------------------------------ manifest registration (FR-VR-36; APV-16..18, K-07, K-08)
def test_complete_manifest_registers_and_binds_requirements():
    r = attested_registry()
    reg = r.register(manifest(), req_view(), produced_by=AGENT)
    assert reg.version == 1 and reg.status == "ACTIVE" and reg.record["mandatory_criteria"] == [C1, C2]
    assert r.active("sha256:" + "1" * 64) == reg and runtime_manifest_current(r, "sha256:" + "1" * 64)


def test_apv16_no_manifest_no_validation_and_stale_after_requirement_change():
    r = attested_registry()
    with pytest.raises(ValidationError):
        require_active(r, "sha256:" + "1" * 64)
    r.register(manifest(), req_view(), produced_by=AGENT)
    assert require_active(r, "sha256:" + "1" * 64).version == 1
    # a requirement change makes the manifest STALE: P12 refuses until a new version is registered
    assert not runtime_manifest_current(r, "sha256:" + "2" * 64)
    with pytest.raises(ValidationError):
        require_active(r, "sha256:" + "2" * 64)
    assert r.latest_active().version == 1


@pytest.mark.parametrize("section", ["build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys",
                                     "resource_budgets", "monitoring", "cleanup", "environment", "profile"])
def test_apv18_incomplete_manifest_refused(section):
    m = manifest()
    del m[section]
    with pytest.raises(ValidationError, match=section):
        attested_registry(manifest()).register(m, req_view(), produced_by=AGENT)


def test_apv17_mandatory_criterion_without_obligation_refused():
    with pytest.raises(ValidationError, match="no mandatory QA-attested"):
        attested_registry().register(manifest(), req_view(mandatory=(C1, C2, C3)), produced_by=AGENT)


def test_k07_unattested_or_candidate_suite_obligation_never_covers():
    r = registry()                                   # nobody attested
    with pytest.raises(ValidationError, match="QA-attested"):
        r.register(manifest(), req_view(), produced_by=AGENT)
    # a label in the manifest is not authority
    m = manifest(checks=[dict(home_check(), source="QA_AUTHORED"), dict(persist_check(), source="CANDIDATE_SUITE")])
    r2 = registry()
    r2.attest_obligations(m["checks"], QA)          # the CANDIDATE_SUITE check is never attested
    with pytest.raises(ValidationError, match=C2.replace(".", r"\.")):
        r2.register(m, req_view(), produced_by=AGENT)


def test_attestation_needs_trusted_qa_role():
    r = registry()
    for p in (AGENT, OWNER, {"kind": "human", "id": "dev-1"}, {"kind": "human", "id": "qa-1x"}, CONTROLLER):
        with pytest.raises(PolicyDenied):
            r.attest_obligations([home_check()], p)
    # changing an attested obligation changes its digest, so it is no longer attested
    r.attest_obligations([home_check()], QA)
    changed = dict(home_check(), oracle={"type": "EXPECTED_OUTPUT", "field": "code", "expected": 500})
    assert r.attested(home_check()) and not r.attested(changed)
    assert obligation_digest(dict(home_check(), mandatory=False)) == obligation_digest(home_check())


@pytest.mark.parametrize("over,match", [
    ({"install": {"script": "/abs/install.sh"}}, "install.script"),
    ({"install": {"script": "../x.sh"}}, "install.script"),
    ({"environment": {"network": "OPEN"}}, "DENY_EXCEPT_DECLARED"),
    ({"environment": {"limits": {"time_ms": -1}}}, "positive"),
    ({"profile": {"category": "GAME", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]}}, "category"),
    ({"profile": {"category": "WEB_APPLICATION", "adapters": [], "oracles": ["EXPECTED_OUTPUT"]}}, "adapters"),
    ({"profile": {"category": "WEB_APPLICATION", "adapters": ["API"], "oracles": ["MAGIC"]}}, "oracles"),
    ({"dependencies": [{"name": "ledger", "role": "MAINFRAME"}]}, "role"),
])
def test_manifest_rules(over, match):
    with pytest.raises(ValidationError, match=match):
        attested_registry().register(manifest(**over), req_view(), produced_by=AGENT)


def test_check_rules_and_durable_state():
    bad = dict(home_check(), id="x", actions=[{"op": "db"}])          # white-box op as an action: not public
    m = manifest(checks=[home_check(), persist_check(), bad])
    with pytest.raises(ValidationError, match="not a public operation"):
        attested_registry(m).register(m, req_view(), produced_by=AGENT)
    # writes declared but no write-restart-observe obligation
    m = manifest(checks=[home_check(), dict(persist_check(), actions=persist_check()["actions"][:1])])
    with pytest.raises(ValidationError, match="writes, restarts"):
        attested_registry(m).register(m, req_view(), produced_by=AGENT)
    # an approved STATEFUL design needs the STATE_MODEL restart journey whatever the manifest says
    with pytest.raises(ValidationError, match="STATE_MODEL"):
        attested_registry().register(manifest(), req_view(interfaces=({"kind": "DATA_ENTITY"},)), produced_by=AGENT)


def test_obligation_criteria_must_be_known_and_ids_unique():
    m = manifest(checks=[home_check(), persist_check(), dict(home_check("req_01J00000000000000000000009.AC1"), id="h2")])
    with pytest.raises(ValidationError, match="no known requirement"):
        attested_registry(m).register(m, req_view(), produced_by=AGENT)
    m = manifest(checks=[home_check(), persist_check(), home_check()])
    with pytest.raises(ValidationError, match="unique"):
        attested_registry(m).register(m, req_view(), produced_by=AGENT)


def test_prohibition_needs_critical_code_review_item():
    with pytest.raises(ValidationError, match="prohibitions"):
        attested_registry().register(manifest(), req_view(prohibitions=(f"{REQ}.PR1",)), produced_by=AGENT)
    review = {"id": "review", "criteria": [C1], "channel": "API", "actions": [], "corroborate": [{"op": "source"}],
              "oracle": {"type": "JUDGED", "family": "code-review",
                         "checklist": [{"item": "no in-memory storage", "critical": True, "prohibition": f"{REQ}.PR1"}]}}
    m = manifest(checks=[home_check(), persist_check(), review],
                 profile={"category": "WEB_APPLICATION", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT", "JUDGED"]})
    assert attested_registry(m).register(m, req_view(prohibitions=(f"{REQ}.PR1",)), produced_by=AGENT).version == 1


def test_k08_new_version_never_narrows_silently():
    r = attested_registry()
    r.register(manifest(), req_view(), produced_by=AGENT)
    # dropping a still-mandatory check without a replacement
    m2 = manifest(checks=[persist_check()])
    r.attest_obligations(m2["checks"], QA)
    with pytest.raises(ValidationError, match="changes or drops check home"):
        r.register(m2, req_view(), produced_by=AGENT)
    # replacement listed, but no QA/owner decision
    new_home = dict(home_check(), id="home-v2", actions=[{"op": "api", "method": "GET", "path": "/?v=2"}])
    m3 = manifest(checks=[new_home, persist_check()], replacements=[{"obligation": "home", "by": ["home-v2"], "reason": "new home page"}])
    r.attest_obligations(m3["checks"], QA)
    with pytest.raises(ValidationError, match="QA or owner role"):
        r.register(m3, req_view(), produced_by=AGENT, decided_by=AGENT, reason="x")
    with pytest.raises(ValidationError, match="QA or owner role"):
        r.register(m3, req_view(), produced_by=AGENT, decided_by=OWNER, reason=" ")
    # replacement that loses coverage
    lossy = dict(new_home, criteria=[C3])
    m4 = manifest(checks=[lossy, persist_check()], replacements=[{"obligation": "home", "by": ["home-v2"], "reason": "new home page"}])
    r.attest_obligations(m4["checks"], QA)
    with pytest.raises(ValidationError, match="loses coverage"):
        r.register(m4, req_view(), produced_by=AGENT, decided_by=OWNER, reason="new home page")
    v2 = r.register(m3, req_view(), produced_by=AGENT, decided_by=OWNER, reason="new home page")
    assert v2.version == 2 and v2.manifest["replacement_decision"]["replaced"] == ["home"]
    assert [v.status for v in r.versions()] == ["SUPERSEDED", "ACTIVE"]
    # declared dependencies, pages and operations are never dropped
    m5 = manifest(checks=m3["checks"], dependencies=[])
    with pytest.raises(ValidationError, match="drops declared dependency"):
        r.register(m5, req_view(), produced_by=AGENT)


def test_registry_persists_through_the_event_log(tmp_path):
    from asmh.core.api import SqliteStateStore, TransitionEngine
    eng = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    r = registry(engine=eng)
    r.attest_obligations(manifest()["checks"], QA)
    r.register(manifest(), req_view(), produced_by=AGENT)
    eng2 = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    r2 = registry(engine=eng2)
    assert r2.active("sha256:" + "1" * 64).version == 1 and r2.attested(home_check())


# ------------------------------------------------------------------ differential against the reference kernel
J = st.recursive(st.none() | st.booleans() | st.integers(-5, 5) | st.floats(allow_nan=True, allow_infinity=True) | st.text(max_size=3),
                 lambda c: st.lists(c, max_size=3) | st.dictionaries(st.sampled_from(["a", "b", "code", "state"]), c, max_size=3),
                 max_leaves=8)
ORACLE = st.fixed_dictionaries({"type": st.sampled_from(list(ROR.ORACLE_TYPES) + ["X"])}, optional={
    "field": st.sampled_from(["a", "b", "code", "a.b", "state"]), "expected": J, "reference": J, "abs_tol": J, "rel_tol": J,
    "observe": st.integers(-3, 3), "property": st.sampled_from(list(ROR.PROPERTIES) + ["x"]),
    "observations": st.lists(st.integers(-3, 3), max_size=3), "normalise": st.lists(st.sampled_from(["strip", "upper", "round:1", "x"]), max_size=2),
    "transitions": st.lists(st.tuples(J, J), max_size=2), "initial": J, "final": J, "required": st.lists(J, max_size=2),
    "after": J, "event": J, "max_ms": J, "min_samples": st.integers(0, 3), "quantile": J, "expected_elements": st.lists(J, max_size=2),
    "forbidden_markers": st.lists(st.text(max_size=2), max_size=2), "recording": st.lists(J, max_size=3),
    "documented_changes": st.dictionaries(st.sampled_from(["0", "1"]), J, max_size=2)})
OBS = st.lists(st.fixed_dictionaries({"observation": st.dictionaries(st.sampled_from(["a", "b", "code", "state", "message", "event"]), J, max_size=3)},
                                     optional={"t_ms": J, "latency_ms": J, "unauthenticated": st.booleans()}), max_size=4)


@settings(max_examples=1500, derandomize=True, deadline=None)
@given(ORACLE, OBS)
def test_oracle_evaluate_matches_reference(oracle, obs):
    try:
        ref = ROR.evaluate(oracle, obs)
    except Exception:
        ref = None                                       # the reference crashed: ours must fail closed
    ours = OR.evaluate(oracle, obs)
    if ref is None:
        assert ours[0] == "UNVERIFIABLE"
    elif ours != ref:
        # S1.17.14 STR-13: ours is stricter than the reference only where the reference decided without an expectation, an
        # observation or a finite value
        assert ours[0] == "UNVERIFIABLE" and ref[0] in ("PASS", "FAIL"), (ours, ref)
        # VER-05: the reference counts every number as a latency, also one that is infinite, a boolean or below 0
        assert left_out("oracle_without_expectation", ours[1] in ("no expected value in the oracle", "no observation",
                                                                  "oracle could not be evaluated: ValueError")) \
            or left_out("latency_not_measured", oracle["type"] == "PERFORMANCE" and ours[1].startswith(
                "no answer code or no latency measured for request(s)")), ours


CHECK = st.fixed_dictionaries({"id": st.text(max_size=2)}, optional={
    "source": st.sampled_from(["QA_AUTHORED", "CANDIDATE_SUITE", "X"]), "channel": st.sampled_from(list(ROR.CHANNELS) + ["X"]),
    "actions": st.lists(st.fixed_dictionaries({"op": st.sampled_from(["api", "page", "click", "restart", "db", "call", "x"])}), max_size=3),
    "oracle": st.fixed_dictionaries({"type": st.sampled_from(list(ROR.ORACLE_TYPES) + ["X"])}, optional={
        "family": st.sampled_from(["", "f"]), "checklist": st.lists(st.fixed_dictionaries({"item": st.sampled_from(["", "i"])}, optional={"critical": st.booleans()}), max_size=2),
        "normalise": st.lists(st.sampled_from(["strip", "round:2", "zz"]), max_size=2)}),
    "weight": J, "limits": st.none() | st.dictionaries(st.sampled_from(["time_ms", "memory_mb", "x"]), J, max_size=2),
    "corroborate": st.lists(st.fixed_dictionaries({"op": st.sampled_from(["logs", "source", "api"])}), max_size=2),
    "corroboration_oracle": st.none() | st.fixed_dictionaries({"type": st.sampled_from(["NUMERICAL", "JUDGED", "STATE_MODEL"])})})


@settings(max_examples=1500, derandomize=True, deadline=None)
@given(CHECK, st.lists(st.sampled_from(list(ROR.ORACLE_TYPES)), max_size=4))
def test_check_spec_errors_match_reference(check, profile):
    try:
        ref = bool(ROR.check_spec_errors(check, profile))
    except Exception:
        ref = True                                       # the reference crashed on it: ours must refuse it
    assert bool(OR.check_spec_errors(check, profile)) == ref


STEP = st.fixed_dictionaries({"do": st.sampled_from(["ui", "api", "restart", "expect_listed", "expect_stored", "check", "observe", "cli"])})
MAN = st.fixed_dictionaries({
    "journeys": st.lists(st.fixed_dictionaries({"steps": st.lists(STEP, max_size=5)}, optional={"mandatory": st.booleans()}), max_size=3),
    "checks": st.lists(st.fixed_dictionaries({"actions": st.lists(st.fixed_dictionaries({"op": st.sampled_from(["api", "restart", "page", "db", "call"])}), max_size=4)},
                                             optional={"mandatory": st.booleans()}), max_size=2),
    "dependencies": st.lists(st.fixed_dictionaries({"name": st.sampled_from(["db", "x"])}, optional={"role": st.sampled_from(list(RPV.DEPENDENCY_ROLES))}), max_size=2),
    "interfaces": st.fixed_dictionaries({"api": st.lists(st.fixed_dictionaries({"name": st.sampled_from(["a", "b"])}, optional={
        "kind": st.sampled_from(["create", "list", "compute", "health", "x"]), "entity": st.sampled_from(["", "e"])}), max_size=3),
        "pages": st.dictionaries(st.sampled_from(["p"]), st.lists(st.fixed_dictionaries({"api": st.sampled_from(["a", "b"])}), max_size=2), max_size=1)}),
    "profile": st.fixed_dictionaries({"oracles": st.lists(st.sampled_from(["STATE_MODEL", "NUMERICAL"]), max_size=2)})})
ITF = st.lists(st.fixed_dictionaries({"kind": st.sampled_from(["DATA_ENTITY", "API_OPERATION", "UI_VIEW", "CONFIG_SCHEMA", "X"])}, optional={
    "semantics": st.fixed_dictionaries({}, optional={"pure": st.booleans(), "state_effects": st.lists(st.just("w"), max_size=1),
                                                     "operation": st.sampled_from(["GET /x", "POST /x", "render", ""])}),
    "signature": st.fixed_dictionaries({}, optional={"operation": st.sampled_from(["GET /x", "DELETE /x", "head /y"])})}), max_size=3)


@settings(max_examples=1500, derandomize=True, deadline=None)
@given(MAN, st.none() | ITF)
def test_durable_state_rules_match_reference(m, interfaces):
    assert needs_restart_check(m) == RPV.needs_restart_check(m)
    assert has_restart_check(m) == RPV.has_restart_check(m)
    assert has_state_model_restart(m) == RPV.has_state_model_restart(m)
    assert design_state(interfaces) == RPV.design_state(interfaces)


def test_lifecycle_and_compare_match_reference_on_simulated_product():
    """Same act() contract: our lifecycle over the reference SimProduct equals the reference lifecycle, fault by fault."""
    for faults in [(), ("NO_START",), ("MOCK_HIDES:db",), ("PACKAGED_DIFFERS",), ("DEV_STATE_ONLY",)]:
        for packaged in (False, True):
            p1 = RPV.SimProduct(RPV.SAMPLE_PRODUCT, set(faults), packaged=packaged)
            p2 = RPV.SimProduct(RPV.SAMPLE_PRODUCT, set(faults), packaged=packaged)
            assert run_lifecycle(p1.act, RPV.SAMPLE_PRODUCT) == RPV.run_lifecycle(p2.act, RPV.SAMPLE_PRODUCT)
    good = {"verdict": "PASS", "reasons": []}
    bad = {"verdict": "FAIL", "reasons": ["check home: FAIL"]}
    for kind in ("PACKAGING", "INTEGRATION"):
        for a in (good, bad):
            for b in (good, bad):
                assert compare_sessions(a, b, kind) == RPV.compare_sessions(a, b, kind)


def test_runtime_verdict_fails_closed():
    m = manifest()
    allpass = {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}
    ok = [{"id": "home", "verdict": "PASS"}, {"id": "persist", "verdict": "PASS"}]
    assert runtime_verdict({"phases": allpass, "checks": ok}, m)["verdict"] == "PASS"
    assert runtime_verdict({"phases": allpass, "checks": ok[:1]}, m)["verdict"] == "UNVERIFIABLE"        # a check missing
    assert runtime_verdict({"phases": dict(allpass, DEPENDENCIES="UNKNOWN"), "checks": ok}, m)["verdict"] == "UNVERIFIABLE"
    assert runtime_verdict({"phases": dict(allpass, START="FAIL"), "checks": []}, m)["verdict"] == "FAIL"
    assert runtime_verdict({"phases": allpass, "checks": [ok[0], {"id": "persist", "verdict": "UNVERIFIABLE"}]}, m)["verdict"] == "UNVERIFIABLE"


# ------------------------------------------------------------------ product evidence store (FR-VR-39)
def test_coding_agent_reads_refused_and_logged():
    s = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    s.put(CONTROLLER, "session", "pvs-1", {"verdict": "PASS"}, purpose="record session")
    s.put(CONTROLLER, "protected_journey", "j-1", {"expected": {"payer": "ana"}}, purpose="register journey")
    s.put(CONTROLLER, "evidence", "ev-1", {"trajectory": []}, purpose="store bundle")
    for kind, item in (("session", "pvs-1"), ("protected_journey", "j-1"), ("evidence", "ev-1")):
        with pytest.raises(PolicyDenied):
            s.get(AGENT, kind, item, purpose="look at the expected values")
        with pytest.raises(PolicyDenied):
            s.get({"kind": "human", "id": "dev-1"}, kind, item, purpose="curious")
        assert s.get(QA, kind, item, purpose="review") and s.get(CONTROLLER, kind, item, purpose="gate")
    with pytest.raises(PolicyDenied):
        s.put(AGENT, "evidence", "ev-2", {}, purpose="plant evidence")
    with pytest.raises(PolicyDenied):
        s.put(QA, "session", "pvs-2", {}, purpose="write")
    with pytest.raises(ValidationError):
        s.get(QA, "session", "pvs-1", purpose=" ")
    with pytest.raises(ValidationError):
        s.put(CONTROLLER, "session", "pvs-1", {}, purpose="overwrite")
    log = s.access_log()
    refused = [r for r in log if not r.allowed]
    assert {(r.principal, r.kind) for r in refused if r.principal == "agent_role:builder"} == {
        ("agent_role:builder", "session"), ("agent_role:builder", "protected_journey"), ("agent_role:builder", "evidence")}
    assert s.verify_log() == []
    object.__setattr__(log[1], "allowed", False)       # tampering breaks the chain
    assert s.verify_log()


def test_sandbox_isolation_check_detects_violations():
    good = {"network_internal": True, "members_expected": True, "networks": ["asmh-pv-s"], "user": "10001:10001",
            "cap_drop": ["ALL"], "privileged": False, "docker_socket": False, "writable_mounts": []}
    assert sandbox_isolated(good, "s") == []
    for k, v in [("network_internal", False), ("members_expected", False), ("networks", ["asmh-pv-s", "bridge"]),
                 ("user", "0"), ("cap_drop", []), ("privileged", True), ("docker_socket", True), ("writable_mounts", ["/ws"])]:
        assert sandbox_isolated(dict(good, **{k: v}), "s")


# ------------------------------------------------------------------ real sample product (S1.18.1 acceptance)
SEEDED = {
    # the product reads a signing key it was never configured with: it crashes at startup; unit tests never run main()
    "cannot_start": ("expenses_app/server.py", "    global STORE\n", "    global STORE\n    os.environ[\"EXPENSES_SIGNING_KEY\"]\n"),
    # the ledger client calls a path the real ledger does not serve; unit tests mock the client
    "mock_hides_integration": ("expenses_app/ledger_client.py", 'HEALTH_PATH = "/health"', 'HEALTH_PATH = "/api/v2/ping"'),
    # the build script leaves the page templates out of the package; the development build has them
    "packaging_differs": ("build.sh", 'tar -czf "$out/dist/expenses_app.tar.gz" expenses_app',
                          'tar -czf "$out/dist/expenses_app.tar.gz" --exclude=templates expenses_app'),
}


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def sample(tmp: Path, variant: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    if variant:
        f, old, new = SEEDED[variant]
        text = (repo / f).read_text()
        assert old in text
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


SERVICES = {"ledger": ServiceSpec("ledger", RUNNER_IMAGE, ("python", "-I", "/svc/ledger.py"), 9000, files=SAMPLE / "services")}


@needs_grader
@pytest.mark.parametrize("variant", [None, *SEEDED])
def test_unit_tests_pass_on_every_variant(tmp_path, variant):
    fc = sample(tmp_path, variant)
    ws = tmp_path / "ws"
    shutil.copytree(fc.root, ws)
    r = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
    assert r.exit_code == 0, r.log_tail
    cases = parse_junit(r.junit)
    assert cases is not None and len(cases) == 5 and all(c[2] == "PASS" for c in cases), cases


@needs_grader
def test_apv14_correct_product_passes_release_candidate(tmp_path):
    s = run_runtime_session(sample(tmp_path), manifest(), stage="RELEASE_CANDIDATE", services=SERVICES)
    assert s.verdict == "PASS", s.reasons
    assert s.phases == {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}
    assert [c["verdict"] for c in s.checks] == ["PASS", "PASS"] and s.defects == []
    assert s.comparisons["development_build"]["verdict"] == "PASS"
    assert s.artifact.startswith("sha256:")
    assert sandbox_isolated(s.separation, s.session) == [] and not s.separation["docker_socket"]
    assert {m["dest"] for m in s.separation["mounts"]} == {"/artifact", "/src"}


@needs_grader
def test_apv01_cannot_start_caught(tmp_path):
    s = run_runtime_session(sample(tmp_path, "cannot_start"), manifest(), stage="INCREMENT", services=SERVICES)
    assert s.verdict == "FAIL" and s.phases["START"] == "FAIL" and s.phases["READY"] == "NOT_RUN"
    assert [d["class"] for d in s.defects] == ["START_FAILURE"]
    start = next(o["observation"] for o in s.observations if o["action"]["op"] == "start")
    assert start.get("crash") and "EXPENSES_SIGNING_KEY" in start.get("tail", "")


@needs_grader
def test_apv07_mock_hides_integration_failure_caught(tmp_path):
    s = run_runtime_session(sample(tmp_path, "mock_hides_integration"), manifest(), stage="INCREMENT", services=SERVICES)
    assert s.phases["HEALTH"] == "PASS" and s.phases["DEPENDENCIES"] == "FAIL" and s.verdict == "FAIL"
    assert "DEPENDENCY_UNREACHABLE" in [d["class"] for d in s.defects]
    dep = next(o["observation"] for o in s.observations if o["action"].get("what") == "dependency")
    assert dep["reported"] == "DOWN" and dep["reachable"] is True          # the dependency is up; the product cannot use it


@needs_grader
def test_apv08_packaged_release_differs_caught(tmp_path):
    s = run_runtime_session(sample(tmp_path, "packaging_differs"), manifest(), stage="RELEASE_CANDIDATE", services=SERVICES)
    assert s.comparisons["development_build"]["verdict"] == "PASS"
    assert s.verdict == "FAIL" and "PACKAGING_DIFFERENCE" in [d["class"] for d in s.defects]
    home = next(c for c in s.checks if c["id"] == "home")
    assert home["verdict"] == "FAIL" and home["failure_class"] == "RUNTIME_ERROR"


@needs_grader
def test_declared_dependency_without_environment_service_is_unverifiable(tmp_path):
    m = manifest(dependencies=[{"name": "ledger", "role": "EXTERNAL_READWRITE"}, {"name": "cache", "role": "CACHE"}])
    s = run_runtime_session(sample(tmp_path), m, stage="INCREMENT", services=SERVICES)
    assert s.phases["DEPENDENCIES"] == "UNKNOWN" and s.verdict == "UNVERIFIABLE"


@needs_grader
@pytest.mark.parametrize("build", ["umask 077; sh build.sh", 'sh build.sh && chmod 000 "$ASMH_BUILD_OUT/dist/expenses_app.tar.gz"'], ids=["umask", "chmod"])
def test_a_build_that_closes_its_output_gives_its_artifact(tmp_path, build):
    """V-YDD-01, as an ordinary user: after `umask 077` in the build the artifact's folder belonged to the product's user alone and the build
    was reported as failed. In a microVM (tests/dev/product_vm_everywhere.py) the installing user could not read it either."""
    from asmh.verify.product_runtime import ProductSandbox
    m = manifest()
    m["build"] = {**m["build"], "command": ["sh", "-c", build]}
    with ProductSandbox(sample(tmp_path), m, SERVICES) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"


@needs_grader
def test_product_sandbox_has_no_route_to_the_signing_service(tmp_path):
    """FR-VR-39: a stand-in signing service on the host's Docker network is reachable from an ordinary container (positive control)
    and unreachable from inside the product sandbox."""
    from asmh.verify.product_runtime import ProductSandbox
    from asmh.verify.product_vm import HostEngine
    _docker = HostEngine().open().docker
    signer = "asmh-test-signer-" + tmp_path.name[-8:].replace("_", "")
    _docker("run", "-d", "--name", signer, "-v", f"{SAMPLE / 'services'}:/svc:ro", RUNNER_IMAGE, "python", "-I", "/svc/ledger.py")
    try:
        ip = json.loads(_docker("inspect", signer).stdout)[0]["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        probe = ("import socket,sys\ntry:\n socket.create_connection((sys.argv[1], 9000), timeout=3); print('OPEN')\n"
                 "except OSError: print('CLOSED')")
        import time
        for _ in range(20):
            ctl = _docker("run", "--rm", RUNNER_IMAGE, "python", "-c", probe, ip).stdout.decode().strip()
            if ctl == "OPEN":
                break
            time.sleep(0.3)
        assert ctl == "OPEN"
        with ProductSandbox(sample(tmp_path), manifest(), SERVICES) as sb:
            assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"
            out = _docker("exec", sb._product, "python", "-c", probe, ip).stdout.decode().strip()
            assert out == "CLOSED"
            # nor the internet or the host gateway
            gw = _docker("exec", sb._product, "python", "-c", probe, "172.17.0.1").stdout.decode().strip()
            assert gw == "CLOSED"
    finally:
        _docker("rm", "-f", signer)


@needs_grader
def test_non_public_check_trace_is_unverifiable(tmp_path):
    m = manifest(checks=[home_check(), persist_check(), dict(home_check(), id="peek", actions=[{"op": "logs"}])])
    s = run_runtime_session(sample(tmp_path), m, stage="INCREMENT", services=SERVICES)
    peek = next(c for c in s.checks if c["id"] == "peek")
    assert peek["verdict"] == "UNVERIFIABLE" and s.verdict == "UNVERIFIABLE"
