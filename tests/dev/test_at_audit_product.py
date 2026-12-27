"""Checkpoint 24 (owner rule 2026-12-18 19:04 UTC): the frozen acceptance tests of epic E1.18 (product execution and
validation) proven on the production code, one test per AT clause list. Real-product cases run the sample web product
(tests/dev/product_sample) in the Docker product sandbox (needs the runner and browser images; never skipped in CI:
ASMH_REQUIRE_GRADER=1). Rules that are the same for every product (registry, currency, gate) are exercised through the
same ProductValidationService the real sessions use; K-01/K-02 non-CRUD cases run the reference kernel's simulated
product through the production act() contract, as the frozen K cases define them (design/baseline/tools/asmh_ref/k_cases.py).

What each check trusts: the session record and evidence bundle are written only by the verification controller
(ProductEvidenceStore.put refuses any other principal); the manifest is QA-attested (obligation digests), never the
candidate's label; requirement digests come from committed requirement records (requirements_view), never the manifest.
"""
from __future__ import annotations

import copy
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ReadView, SqliteStateStore, ValidationError
from asmh.core.transitions import GuardContext
from asmh.verify import journeys as J
from asmh.verify import oracles as OR
from asmh.verify.manifest import RequirementsView, RuntimeManifestRegistry, require_active, runtime_manifest_current
from asmh.verify.product_loop import ProductValidation
from asmh.verify.product_runtime import sandbox_isolated
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ProductValidationService, digest
from asmh.verify.service import CONTROLLER, DockerExecutor, freeze, parse_junit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_product_runtime as TPR  # noqa: E402
import test_product_validation as TPV  # noqa: E402
from test_product_runtime import SAMPLE, SERVICES, git, needs_grader  # noqa: E402

RPV = TPV.RPV
PROJECT, C1, QA, AGENT, ROLES, CLOCK, ENV, REQV = TPV.PROJECT, TPV.C1, TPV.QA, TPV.AGENT, TPV.ROLES, TPV.CLOCK, TPV.ENV, TPV.REQV
OWNER = {"kind": "human", "id": "owner-1"}
ALL_ROLES = dict(ROLES, **{"owner-1": {"owner"}})
SEEDED = {**TPR.SEEDED, **TPV.UI_SEEDED}       # APV-01, APV-07, APV-08 (runtime) and APV-02..06 (journeys) on the real product


def at_manifest():
    """The real product's manifest: the S1.18.3 journey (write, list, restart, list, stored) and API check, with readiness,
    health and dependency probes (S1.18.1)."""
    m = TPV.real_manifest()
    m["readiness"] = {"port": 8080, "ready_path": "/ready", "health_path": "/health", "dependencies_path": "/dependencies",
                      "timeout_s": 20}
    return m


def snapshot(tmp: Path, variant: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    if variant:
        f, old, new = SEEDED[variant]
        text = (repo / f).read_text()
        assert old in text, variant
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def real_service(m=None, roles=ROLES):
    m = m or at_manifest()
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: roles.get(i, ()))
    reg.attest_obligations(m["journeys"] + m["checks"], QA)
    reg.register(m, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: roles.get(i, ()))
    return ProductValidationService(PROJECT, CLOCK, reg, store, SERVICES, human_roles=lambda i: roles.get(i, ()))


def unit_and_contract_tests_pass(fc, tmp: Path) -> None:
    """The product's own unit and contract tests (tests/unit_checks.py, the ledger mocked) on the same frozen snapshot."""
    ws = tmp / "ws"
    shutil.copytree(fc.root, ws)
    r = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
    cases = parse_junit(r.junit)
    assert r.exit_code == 0 and cases and len(cases) == 5 and all(c[2] == "PASS" for c in cases), r.log_tail


def functionality_gate(items):
    return TPV._functionality(items)


_CACHE: dict = {}


def rc_session(tmp_path_factory, variant=None):
    """One RELEASE_CANDIDATE session (packaged build compared with the development build) per variant, shared by the ATs."""
    if variant not in _CACHE:
        tmp = tmp_path_factory.mktemp(f"rc-{variant or 'correct'}")
        fc = snapshot(tmp, variant)
        s = real_service()
        _CACHE[variant] = (s, s.validate(fc, "RELEASE_CANDIDATE", REQV, environment=ENV), fc, tmp)
    return _CACHE[variant]


# ================================================================== AT-FR-VR-32 (S1.18.1)
RUNTIME_DEFECTS = {"cannot_start": "START_FAILURE", "mock_hides_integration": "DEPENDENCY_UNREACHABLE",
                   "packaging_differs": "PACKAGING_DIFFERENCE"}


@needs_grader
@pytest.mark.parametrize("variant", list(RUNTIME_DEFECTS))
def test_at_fr_vr_32_runtime_defects_are_caught_while_unit_and_contract_tests_pass(tmp_path_factory, variant):
    """Proves AT-FR-VR-32: APV-01 (cannot start), APV-07 (dependency hidden by a mock) and APV-08 (packaged build differs)
    are caught by the controller's build/install/launch/readiness/health/dependency phases on the exact frozen subject,
    while the product's unit and contract tests PASS on that same subject; a phase that fails or does not run makes the
    session FAIL and no obligation is credited."""
    s, sess, fc, tmp = rc_session(tmp_path_factory, variant)
    unit_and_contract_tests_pass(fc, tmp)
    r = sess.record
    classes = {s.tickets[t].record["class"] for t in r["defect_tickets"]}
    assert r["verdict"] == "FAIL" and RUNTIME_DEFECTS[variant] in classes, (r["reasons"], classes)
    assert r["sandbox"] == {"fresh": True, "network": "DENY_EXCEPT_DECLARED", "install_script": "install.sh"}
    if variant == "cannot_start":
        assert r["phases"]["START"] == "FAIL" and r["phases"]["READY"] == "NOT_RUN" and r["phases"]["HEALTH"] == "NOT_RUN"
        assert r["journeys"] == [] and r["checks"] == []         # no obligation runs before launch and readiness pass
    if variant == "mock_hides_integration":
        assert r["phases"]["HEALTH"] == "PASS" and r["phases"]["DEPENDENCIES"] == "FAIL"
    if variant == "packaging_differs":
        assert r["comparisons"]["development_build"]["verdict"] == "PASS"


@needs_grader
def test_at_fr_vr_32_apv14_correct_product_passes_and_install_runs_only_the_committed_script(tmp_path_factory, tmp_path):
    """Proves AT-FR-VR-32: APV-14 positive (the correct product passes every phase in an isolated sandbox whose network
    is internal and allows only the declared dependency); an install script that is not committed in the frozen subject
    fails INSTALL and the session, so nothing but the committed script installs the product."""
    s, sess, fc, tmp = rc_session(tmp_path_factory)
    unit_and_contract_tests_pass(fc, tmp)
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    assert r["phases"] == {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    sep = bundle["separation"]
    assert len(sep["networks"]) == 1 and sandbox_isolated(sep, sep["networks"][0][len("asmh-pv-"):]) == []
    assert sep["members_expected"] and any(n.endswith("-dep-ledger") for n in sep["network_members"])   # only the declared dependency
    m = at_manifest()
    m["install"] = {"script": "not-committed.sh"}
    bad = real_service(m).validate(snapshot(tmp_path), "INCREMENT", REQV, environment=ENV)
    assert bad.record["phases"]["INSTALL"] == "FAIL" and bad.verdict == "FAIL"
    assert bad.record["journeys"] == [] and bad.record["checks"] == []


# ================================================================== AT-FR-VR-33 (S1.18.3)
JOURNEY_DEFECTS = {"dead_control": {"CONTROL_NO_EFFECT"}, "fe_be_mismatch": {"INTERFACE_MISMATCH"},
                   "no_persistence": {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"},
                   "state_lost_on_restart": {"STATE_LOST_ON_RESTART"}, "crash_in_journey": {"CRASH", "SERVER_ERROR"}}


@needs_grader
@pytest.mark.parametrize("variant", list(JOURNEY_DEFECTS))
def test_at_fr_vr_33_apv02_to_06_caught_by_journeys_and_by_exploration(tmp_path_factory, variant):
    """Proves AT-FR-VR-33: APV-02 (dead control), APV-03 (FE/BE mismatch), APV-04 (no persistence), APV-05 (state lost
    on restart) and APV-06 (crash in a journey) on the real product are each caught by the QA journey AND by the
    exploratory job (its own finding of the defect's class), while the unit tests PASS."""
    s, sess, fc, tmp = rc_session(tmp_path_factory, variant)
    unit_and_contract_tests_pass(fc, tmp)
    r = sess.record
    assert r["verdict"] == "FAIL", r["reasons"]
    assert r["journeys"][0]["verdict"] == "FAIL"
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    found = {f["class"] for f in bundle["exploration"]["findings"]}
    assert JOURNEY_DEFECTS[variant] & found, found               # exploration alone also finds it
    assert any(x.startswith("exploration finding") for x in r["reasons"])


def test_at_fr_vr_33_apv17_k_p06_and_apv19():
    """Proves AT-FR-VR-33: APV-17 (a manifest that leaves a mandatory criterion without a mandatory QA-attested obligation
    is refused); K-P06-own-suite-only (an obligation from the candidate's own suite, whatever its label, never covers a
    mandatory criterion alone); APV-19 (missing journey evidence is UNVERIFIABLE, never PASS, and blocks APV-1)."""
    m = copy.deepcopy(TPV.SIM_MANIFEST)
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["journeys"], QA)
    two = RequirementsView(REQV.digest, (C1, f"{TPV.REQ}.AC2"), frozenset({C1, f"{TPV.REQ}.AC2"}))
    with pytest.raises(ValidationError, match="no mandatory QA-attested"):
        reg.register(m, two, produced_by=AGENT)                                         # APV-17
    own = copy.deepcopy(m)
    own["journeys"][0]["source"] = "QA_AUTHORED"                                        # a label is not authority
    own["journeys"][0]["steps"] = own["journeys"][0]["steps"] + [{"do": "expect_listed", "op": "list_expenses"}]
    with pytest.raises(ValidationError, match="QA-attested"):
        RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ())).register(own, REQV, produced_by=AGENT)
    reg2 = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    with pytest.raises(PolicyDenied):
        reg2.attest_obligations(own["journeys"], AGENT)                                  # the candidate cannot attest
    # APV-19: the product answers, but the session has no evidence for the mandatory journey
    def drops_journey(snapshot, man, packaged):
        p = RPV.SimProduct(RPV.SAMPLE_PRODUCT, set(), packaged=packaged)
        obs = J.validate(man, p.act)
        obs["journeys"] = []
        return obs, J.derive_product_verdict(obs, man), TPV.SEP, f"art:{snapshot.commit}", []
    s = TPV.service()
    s.runner = drops_journey
    sess = s.validate(TPV.Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert sess.verdict == "UNVERIFIABLE" and any("J-add: MISSING" in x for x in sess.record["reasons"])  # AT-FR-VR-33: NEGATIVE apv19-missing-journey-evidence-unverifiable
    assert C1 not in sess.record["claims"]["verified"]
    assert s.apv_items("rel", REQV, ENV)["APV-1"]["outcome"] != "PASS"


def _library_manifest():
    m = TPV.full({"dependencies": [], "journeys": [], "interfaces": {"pages": {}, "api": []},
                  "profile": {"category": "SCIENTIFIC_COMPUTATION", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL", "PROPERTY"]}})
    m["checks"] = [{"id": "N-sqrt", "criteria": [C1], "mandatory": True, "channel": "TEST_HOST",
                    "actions": [{"op": "call", "fn": "sqrt", "args": [2.0]}],
                    "oracle": {"type": "NUMERICAL", "field": "result", "reference": 1.4142135623730951, "abs_tol": 1e-9,
                               "rel_tol": 0.0}},
                   {"id": "P-mono", "criteria": [C1], "mandatory": True, "channel": "TEST_HOST",
                    "actions": [{"op": "call", "fn": "sqrt", "args": [x]} for x in (1.0, 4.0, 9.0)],
                    "oracle": {"type": "PROPERTY", "property": "non_decreasing", "field": "result", "observations": [0, 1, 2]}}]
    return m


def test_at_fr_vr_33_k01_k02_non_crud_products_are_covered_by_their_own_oracles():
    """Proves AT-FR-VR-33: K-02 (a non-CRUD numerical library is registered with a test-host adapter and NUMERICAL and
    PROPERTY oracles, no pages, journeys or entities; the correct routine is accepted, a wrong one is a CHECK_FAILED
    defect); K-01 oracle cases (state machine, protocol, temporal, performance, security: correct behaviour PASS,
    violations FAIL, too few samples UNVERIFIABLE)."""
    spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"mean": "mean", "sqrt": "isqrt_newton"}}
    m = _library_manifest()
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["checks"], QA)
    assert reg.register(m, REQV, produced_by=AGENT).version == 1

    def runner(faults):
        def run(snapshot, man, packaged):
            p = RPV.SimProduct(spec, set(faults), packaged=packaged)
            obs = J.validate(man, p.act)
            return obs, J.derive_product_verdict(obs, man), TPV.SEP, f"art:{snapshot.commit}", []
        return run
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    s = ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()), runner=runner(()))
    good = s.validate(TPV.Snap("lib-ok"), "INCREMENT", REQV, environment=ENV)
    assert good.verdict == "PASS", good.record["reasons"]  # AT-FR-VR-33: POSITIVE k02-correct-non-crud-library-accepted
    assert good.record["claims"]["verified"] == [C1]
    s.runner = runner({"WRONG_RESULT:sqrt"})
    bad = s.validate(TPV.Snap("lib-bad"), "INCREMENT", REQV, environment=ENV)
    assert bad.verdict == "FAIL" and "CHECK_FAILED" in {s.tickets[t].record["class"] for t in bad.record["defect_tickets"]}  # AT-FR-VR-33: NEGATIVE k02-wrong-non-crud-result-check-failed
    # K-01 oracle units, production evaluator
    O = lambda xs: [{"observation": o, "t_ms": o.get("t"), "latency_ms": o.get("lat"), "unauthenticated": o.get("u", False)}  # noqa: E731
                    for o in xs]
    sm = {"type": "STATE_MACHINE", "initial": "IDLE", "transitions": [["IDLE", "DIALING"], ["DIALING", "CONNECTED"],
                                                                         ["CONNECTED", "IDLE"]], "final": "IDLE"}
    assert OR.evaluate(sm, O([{"state": s_} for s_ in ("IDLE", "DIALING", "CONNECTED", "IDLE")]))[0] == "PASS"
    assert OR.evaluate(sm, O([{"state": "IDLE"}, {"state": "CONNECTED"}]))[0] == "FAIL"
    pr = {"type": "PROTOCOL", "initial": "HELLO", "transitions": [["HELLO", "AUTH"], ["AUTH", "DATA"], ["DATA", "BYE"]],
          "required": ["BYE"]}
    assert OR.evaluate(pr, O([{"message": x} for x in ("HELLO", "AUTH", "DATA", "BYE")]))[0] == "PASS"
    assert OR.evaluate(pr, O([{"message": x} for x in ("HELLO", "AUTH", "DATA")]))[0] == "FAIL"
    tp = {"type": "TEMPORAL", "after": "alarm", "event": "ack", "max_ms": 100}
    assert OR.evaluate(tp, O([{"event": "alarm", "t": 0}, {"event": "ack", "t": 50}]))[0] == "PASS"
    assert OR.evaluate(tp, O([{"event": "alarm", "t": 0}, {"event": "ack", "t": 150}]))[0] == "FAIL"
    pf = {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 200, "min_samples": 20}
    assert OR.evaluate(pf, O([{"lat": 50}] * 25))[0] == "PASS"
    assert OR.evaluate(pf, O([{"lat": 500}] * 25))[0] == "FAIL"
    assert OR.evaluate(pf, O([{"lat": 10}] * 5))[0] == "UNVERIFIABLE"
    sc = {"type": "SECURITY", "forbidden_markers": ["sk_live_"]}
    assert OR.evaluate(sc, O([{"code": 401, "u": True}]))[0] == "PASS"
    assert OR.evaluate(sc, O([{"code": 200, "u": True}]))[0] == "FAIL"


# ================================================================== AT-FR-VR-35 (S1.18.3)
@needs_grader
def test_at_fr_vr_35_runtime_evidence_is_bound_and_anything_else_is_not_current(tmp_path_factory):
    """Proves AT-FR-VR-35: APV-14 (the controller-collected evidence of a real session - screenshots of rendered pages,
    action trajectory, logs, API responses, store reads - and the binding fields artifact, environment, configuration,
    manifest id/digest/version, requirements digest and session are present); APV-12 (a PASS session of another artifact
    does not count); APV-13 (a changed environment makes the session stale); APV-24 (a requirement change makes the
    manifest stale, so the session no longer counts)."""
    s, sess, _fc, _tmp = rc_session(tmp_path_factory)
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    b = r["binding"]
    assert set(b) == {"artifact", "environment", "configuration", "manifest", "requirements_digest", "session"}
    assert all(isinstance(b[k], str) and b[k] for k in ("artifact", "environment", "configuration", "requirements_digest"))
    assert b["session"] == sess.id and b["requirements_digest"] == REQV.digest
    ma = s.registry.active(REQV.digest)
    assert b["manifest"] == {"artifact_id": ma.id, "digest": ma.digest, "version": ma.version}
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert bundle["session"] == sess.id and bundle["subject"] == b["artifact"]
    ops = [o["action"]["op"] for o in bundle["observations"]]
    assert {"build", "install", "start", "api", "page", "click", "db", "restart"} <= set(ops)
    assert digest(bundle) == r["evidence_digest"]                    # the bundle is exactly what the session binds
    pages = [o for o in bundle["observations"] if o["action"]["op"] == "page" and o["observation"].get("status") == "PASS"]
    assert pages and all((o.get("browser") or {}).get("png") and (o["browser"].get("digest") or "").startswith("sha256:")
                         for o in pages), "every rendered page carries a browser screenshot"
    assert any("code" in o["observation"] for o in bundle["observations"] if o["action"]["op"] == "api")   # API responses
    assert bundle["exploration"]["trajectory"] and isinstance(bundle["logs"], list)
    subject = b["artifact"]
    assert s.apv_items(subject, REQV, ENV)["APV-1"]["outcome"] == "PASS"
    assert s.apv_items("other-artifact", REQV, ENV)["APV-1"]["outcome"] != "PASS"                          # APV-12
    assert s.apv_items(subject, REQV, dict(ENV, image="asmh-eval-runner:other"))["APV-1"]["outcome"] == "UNVERIFIABLE"  # APV-13
    changed = RequirementsView("sha256:" + "2" * 64, REQV.mandatory_criteria, REQV.known_criteria)
    assert not runtime_manifest_current(s.registry, changed.digest)                                        # APV-24
    with pytest.raises(ValidationError):
        require_active(s.registry, changed.digest)
    assert s.apv_items(subject, changed, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"


# ================================================================== AT-FR-VR-36 (S1.18.1)
@pytest.mark.parametrize("section", ["build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys",
                                     "resource_budgets", "monitoring", "cleanup", "environment", "profile"])
def test_at_fr_vr_36_apv16_apv17_apv18_manifest_rules(section):
    """Proves AT-FR-VR-36: APV-16 (no manifest, no validation: the service refuses and records no session or evidence),
    APV-17 (a mandatory criterion without a mandatory QA-attested obligation is refused), APV-18 (a manifest missing
    any required section is refused)."""
    s = TPV.service(register=False)
    with pytest.raises(ValidationError, match="no current application runtime manifest"):
        s.validate(TPV.Snap("a"), "INCREMENT", REQV, environment=ENV)
    assert s.sessions == [] and not s.store.access_log()
    m = copy.deepcopy(TPV.SIM_MANIFEST)
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["journeys"], QA)
    two = RequirementsView(REQV.digest, (C1, f"{TPV.REQ}.AC2"), frozenset({C1, f"{TPV.REQ}.AC2"}))
    with pytest.raises(ValidationError, match="no mandatory QA-attested"):
        reg.register(m, two, produced_by=AGENT)
    del m[section]
    with pytest.raises(ValidationError, match=section):
        reg.register(m, REQV, produced_by=AGENT)
    assert reg.versions() == ()


def test_at_fr_vr_36_p12_refuses_a_stale_manifest_after_a_requirement_change_on_the_composed_plane(tmp_path):
    """Proves AT-FR-VR-36 scenario NEG step: on the composed control plane (durable SQLite store), the P12 guard
    runtime_manifest_current passes with QA's ACTIVE manifest bound to the committed requirements, and refuses once a
    requirement changes (new APPROVED version), until a new manifest version is registered."""
    from tests.dev import test_integration_flow as IF
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"))
    rid, _tid = IF.to_implementation(p)
    pv = ProductValidation(p.eng, p.clock.iso, services_of=lambda pid: {}, human_roles=lambda i: {"quinn": {"qa"}}.get(i, ()))
    guard = p.eng.guards["runtime_manifest_current"]

    def p12():
        with p.store.read() as u:
            v = ReadView(u)
            ok = guard(GuardContext(v, None, "project", u.projections.get("project", p.prj), None, None))
        return ok if isinstance(ok, tuple) else (ok, "")
    assert p12()[0] is False                                         # no manifest registered: refused
    assert IF.dev_qa_register(pv, p.prj)
    assert p12()[0] is True
    IF.approved_new_version(p, rid)                                  # the requirement changes
    ok, why = p12()
    assert ok is False and "STALE" in why, why
    assert pv.manifest_ready(p.prj)[0] is False
    assert IF.dev_qa_register(pv, p.prj)                              # QA registers a new version: P12 passes again
    assert p12()[0] is True


def test_at_fr_vr_36_k08_replacement_needs_kept_coverage_and_a_qa_or_owner_decision_and_old_evidence_stops():
    """Proves AT-FR-VR-36 K-08 cases: a registered mandatory obligation is replaced only by a listed replacement that
    keeps every still-mandatory criterion covered, decided by a human with the QA or owner role who did not write it, with a reason; after it,
    a PASS session bound to the older manifest no longer counts."""
    m1 = copy.deepcopy(TPV.SIM_MANIFEST)
    m1["checks"] = [{"id": "home", "criteria": [C1], "channel": "API", "actions": [{"op": "api", "name": "list_expenses"}],
                     "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}]
    m1["profile"]["oracles"] = ["STATE_MODEL", "EXPECTED_OUTPUT"]
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ALL_ROLES.get(i, ()))
    reg.attest_obligations(m1["journeys"] + m1["checks"], QA)
    reg.register(m1, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ALL_ROLES.get(i, ()))
    s = ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ALL_ROLES.get(i, ()),
                                 runner=TPV.sim_runner({}))
    s.validate(TPV.Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert s.apv_items("rel", REQV, ENV)["APV-1"]["outcome"] == "PASS"
    dropped = copy.deepcopy(m1)
    dropped["checks"] = []
    with pytest.raises(ValidationError, match="changes or drops check home"):
        reg.register(dropped, REQV, produced_by=AGENT)                                   # silent narrowing
    new = dict(m1["checks"][0], id="home-v2", actions=[{"op": "api", "name": "list_expenses", "body": {"v": 2}}])
    m2 = copy.deepcopy(m1)
    m2["checks"] = [new]
    m2["replacements"] = [{"obligation": "home", "by": ["home-v2"], "reason": "list call carries the API version"}]
    reg.attest_obligations(m2["checks"], QA)
    for who, why in ((AGENT, "x"), ({"kind": "human", "id": "dev-1"}, "x"), (OWNER, " ")):
        with pytest.raises(ValidationError, match="QA or owner role"):
            reg.register(m2, REQV, produced_by=AGENT, decided_by=who, reason=why)
    lossy = copy.deepcopy(m2)
    lossy["checks"] = [dict(new, criteria=[])]
    reg.attest_obligations(lossy["checks"], QA)
    with pytest.raises(ValidationError, match="loses coverage"):
        reg.register(lossy, REQV, produced_by=AGENT, decided_by=OWNER, reason="x")
    assert reg.active(REQV.digest).version == 1
    with pytest.raises(ValidationError, match="its author never approves it"):               # FR-POL-06, CR-0091
        reg.register(m2, REQV, produced_by=AGENT, decided_by=QA, reason="list call carries the API version")
    v2 = reg.register(m2, REQV, produced_by=AGENT, decided_by=OWNER, reason="list call carries the API version")
    assert v2.version == 2 and v2.manifest["replacement_decision"]["replaced"] == ["home"]
    assert s.apv_items("rel", REQV, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"         # older evidence stops counting


# ================================================================== AT-FR-VR-37 (S1.18.4)
FUN_PASS = {"FUN-1": "PASS", "FUN-2": "PASS", "FUN-3": "PASS"}


@needs_grader
@pytest.mark.parametrize("variant", list(SEEDED))
def test_at_fr_vr_37_apv01_to_08_release_gate_refused_with_fun1_pass(tmp_path_factory, variant):
    """Proves AT-FR-VR-37: APV-01 to APV-08 on the real product: with FUN-1 (and every other FUN item) PASS, the
    FUNCTIONALITY gate fails on APV-1/APV-2 from the failing RELEASE_CANDIDATE session, and the passing test suite does
    not override the discovered mandatory defect; the correct product's gate passes (APV-09 is the merge-tree test)."""
    s, sess, _fc, _tmp = rc_session(tmp_path_factory, variant)
    subject = sess.record["binding"]["artifact"]
    items = s.apv_items(subject, REQV, ENV)
    assert items["APV-1"]["outcome"] != "PASS" and items["APV-2"]["outcome"] == "FAIL"
    ev = functionality_gate({**FUN_PASS, "APV-1": items["APV-1"]["outcome"], "APV-2": items["APV-2"]["outcome"]})
    assert ev.state == "FAIL" and {"APV-1", "APV-2"} <= set(ev.failing_items)
    gs, gsess, _f, _t = rc_session(tmp_path_factory)
    gi = gs.apv_items(gsess.record["binding"]["artifact"], REQV, ENV)
    assert functionality_gate({**FUN_PASS, "APV-1": gi["APV-1"]["outcome"], "APV-2": gi["APV-2"]["outcome"]}).state == "PASS"


@needs_grader
def test_at_fr_vr_37_k04_apv09_apv09n_merge_needs_a_current_pass_session_of_the_exact_merge_tree(tmp_path):
    """Proves AT-FR-VR-37: K-04 (a runnable increment with no runtime manifest is not merged: the worker waits and the
    controller refuses to authorise), APV-09n (once a manifest exists, a merge without a product validation of the merge
    tree is refused), APV-09 (a merge tree that regresses while the candidate alone passes is refused) on the real
    integration controller and repository host."""
    from tests.dev import test_product_loop as TPL
    from tests.dev.test_integration_controller import A, task
    w, pv, wk = TPL.product_world(tmp_path / "ok")
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    (a,) = wk.work(TPL.TIC.PRJ)
    assert a["action"] == "WAITING", a                                  # K-04: no manifest, no merge  AT-FR-VR-37: NEGATIVE k04-runnable-increment-without-manifest-waits
    with pytest.raises(PolicyDenied):  # AT-FR-VR-37: NEGATIVE k04-authorise-refused-without-manifest
        w.ctl.authorise(mr)
    TPL.register(pv)
    with pytest.raises(PolicyDenied) as e:                                # APV-09n: manifest exists, merge tree not validated  AT-FR-VR-37: NEGATIVE apv09n-authorise-refused-without-merge-tree-validation
        w.ctl.authorise(mr)
    assert any("K04" in x or "product validation" in x.lower() for x in e.value.extensions["issues"]), e.value.extensions
    assert w.repo.host.head("main") == w.repo.main
    w2, pv2, wk2 = TPL.product_world(tmp_path / "bad", broken_merge=True)  # APV-09
    TPL.register(pv2)
    t2 = task()
    c2 = w2.repo.commit("a", A)
    mr2 = w2.request(t2, c2, "a")
    w2.facts.ok(t2, c2)
    (a2,) = wk2.work(TPL.TIC.PRJ)
    assert a2["action"] == "REFUSED" and w2.repo.host.head("main") == w2.repo.main  # AT-FR-VR-37: NEGATIVE apv09-regressing-merge-tree-refused
    tree = w2.ctl.requests[mr2].integration.record["tree"]
    s = pv2.current_merge_session(TPL.TIC.PRJ, tree)
    assert "REGRESSION_AFTER_INTEGRATION" in {pv2.service(TPL.TIC.PRJ).tickets[x].record["class"]
                                               for x in s.record["defect_tickets"]}


def test_at_fr_vr_37_apv15_staging_and_production_health_need_a_confirmed_deployment():
    """Proves AT-FR-VR-37 APV-15: STAGING validation without a CONFIRMED staging deployment of the artifacts is refused
    (and PRODUCTION_HEALTH without a confirmed production deployment); nothing is recorded."""
    s = TPV.service()
    for stage in ("STAGING", "PRODUCTION_HEALTH"):
        with pytest.raises(PolicyDenied, match="CONFIRMED deployment"):
            s.validate(TPV.Snap("a"), stage, REQV, environment=ENV)
    assert s.sessions == []
    s.validate(TPV.Snap("a"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert s.apv_items("a", REQV, ENV)["APV-3"]["outcome"] != "PASS"


# ================================================================== AT-FR-VR-39 (S1.18.2)
@needs_grader
def test_at_fr_vr_39_session_records_the_product_sandbox_and_coding_agents_are_refused_and_logged(tmp_path_factory):
    """Proves AT-FR-VR-39: APV-14 (the real session records runtime PRODUCT_SANDBOX, coding_agent_access false and
    sandbox {fresh, DENY_EXCEPT_DECLARED, committed install script}; the sandbox is internal-network, non-root, all caps
    dropped, no Docker socket, no writable host mount); a coding agent's attempt to read that session, its evidence or
    a protected journey is refused and logged in the tamper-evident access log."""
    s, sess, _fc, _tmp = rc_session(tmp_path_factory)
    r = sess.record
    assert r["runtime"] == "PRODUCT_SANDBOX" and r["coding_agent_access"] is False
    assert r["sandbox"] == {"fresh": True, "network": "DENY_EXCEPT_DECLARED", "install_script": "install.sh"}
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    sep = bundle["separation"]
    assert len(sep["networks"]) == 1 and sandbox_isolated(sep, sep["networks"][0][len("asmh-pv-"):]) == []
    assert sep["network_internal"] and not sep["docker_socket"] and not sep["privileged"] and sep["writable_mounts"] == []
    s.store.put(CONTROLLER, "protected_journey", "J-add", {"steps": "protected"}, purpose="register journey")
    for kind, item in (("session", sess.id), ("evidence", r["evidence_digest"]), ("protected_journey", "J-add")):
        with pytest.raises(PolicyDenied):
            s.store.get(AGENT, kind, item, purpose="read the expected values")
    with pytest.raises(PolicyDenied):
        s.store.put(AGENT, "evidence", "forged", {"verdict": "PASS"}, purpose="plant evidence")
    refused = {(e.principal, e.kind) for e in s.store.access_log() if not e.allowed}
    assert {("agent_role:builder", k) for k in ("session", "evidence", "protected_journey")} <= refused
    assert s.store.verify_log() == []


# ================================================================== AT-FR-POL-12 (S1.17.3) on the composed plane
def test_at_fr_pol_12_the_planes_model_gateway_refuses_uninventoried_models_and_requalifies_on_model_change(tmp_path):
    """Proves AT-FR-POL-12 on the composed control plane (durable SQLite store, a committed build run): the model
    gateway the plane builds for the run (C's model_gateway_for port, B's RoutedGateway with the ModelInventory and its
    supplier register) refuses an uninventoried model and an inventoried but unqualified one before anything reaches
    the provider; a qualified model is forwarded; when the provider serves a different model version the next call is
    refused and the entry needs requalification, which only a human can grant, after which calls are forwarded again.
    Proves AT-FR-POL-13 (unqualified supplier refused) on the same composed path: a model of an unqualified supplier is
    refused at the call and cannot even be qualified until a human qualifies the supplier."""
    import json
    from asmh.policy.risk import SupplierRegister
    from asmh.security.ai_governance import ModelInventory
    from asmh.security.api import RunRequirements, ScriptedTransport
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_ai_governance import PROFILE
    from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE
    from tests.dev.test_risk_supplier_baseline import qrec

    ws = IF._workspace(tmp_path)
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), workspace_of=lambda run: ws)
    _, impl = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400})
    p.tick()
    IF.run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    owner = {"id": "olivia", "kind": "human"}
    PROVIDER = ROUTE.gateway.upstream_host                          # the route's provider host (scripted, no spend)
    at = "2026-12-12T00:00:00.000Z"
    suppliers = SupplierRegister(p.eng, project_id=p.prj)
    inv = ModelInventory(p.eng, PROFILE, project_id=p.prj, suppliers=suppliers)
    inv.inventory(provider=PROVIDER, model_id="claude-haiku-5-5", limitations=["no images in phase 1"],
                  risk_classes=["LOW", "MEDIUM"], owner=owner, actor=owner)
    served = {"version": "2026-10-01"}
    forwarded = []

    def upstream(path, headers, body):
        forwarded.append(json.loads(body))
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 20, "output_tokens": 10}}).encode()
    gateway_for = p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                                         transports={"public": ScriptedTransport(upstream)},
                                         requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})),
                                         inventory=inv, observed_version=lambda model: served["version"])
    assert p.cp.model_inventory_problems() == []                 # every composed gateway enforces inventory + suppliers
    gw = gateway_for({"run_id": run})

    def call(model):
        body = json.dumps({"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}).encode()
        st, _c, out = gw.handle("/v1/messages", {"content-type": "application/json"}, body)
        assert st in (200, 429), out
        return st if st == 200 else (st, json.loads(out))
    with pytest.raises(PolicyDenied, match="supplier .* is not qualified"):
        call("claude-haiku-5-5")                                 # FR-POL-13: the provider is an unqualified supplier
    with pytest.raises(PolicyDenied, match="not qualified"):
        inv.qualify(provider=PROVIDER, model_id="claude-haiku-5-5", model_version="2026-10-01",
                    evidence=["conformance-probe:sha256:" + "a" * 64], actor=owner, at=at)
    suppliers.qualify(kind="MODEL", identity=PROVIDER, record=qrec(PROVIDER), actor=owner, at=at)
    with pytest.raises(PolicyDenied, match="NOT_QUALIFIED"):
        call("claude-haiku-5-5")                                 # inventoried, the model itself not yet qualified
    assert forwarded == []
    inv.qualify(provider=PROVIDER, model_id="claude-haiku-5-5", model_version="2026-10-01",
                evidence=["conformance-probe:sha256:" + "a" * 64], actor=owner, at=at)
    assert call("claude-haiku-5-5") == 200 and len(forwarded) == 1  # AT-FR-POL-12: POSITIVE qualified-model-forwarded
    with pytest.raises(PolicyDenied, match="not in the AI model inventory"):  # AT-FR-POL-12: NEGATIVE uninventoried-model-refused
        call("claude-opus-5-5")                                  # uninventoried
    served["version"] = "2026-12-01"                             # the provider changed the model behind the name
    with pytest.raises(PolicyDenied, match="requalification"):  # AT-FR-POL-12: NEGATIVE model-change-refused-until-requalified
        call("claude-haiku-5-5")
    assert inv.entry(PROVIDER, "claude-haiku-5-5")["qualification"]["status"] == "REQUALIFICATION_REQUIRED"
    with pytest.raises(PolicyDenied):
        inv.qualify(provider=PROVIDER, model_id="claude-haiku-5-5", model_version="2026-12-01",
                    evidence=["probe-2"], actor={"id": "asmh-router", "kind": "service"}, at=at)
    inv.qualify(provider=PROVIDER, model_id="claude-haiku-5-5", model_version="2026-12-01",
                evidence=["probe-2"], actor=owner, at=at)
    assert call("claude-haiku-5-5") == 200 and len(forwarded) == 2  # AT-FR-POL-12: POSITIVE requalified-model-forwarded


# ================================================================== AT-FR-VR-28 (S1.17.4) on the composed plane
@pytest.mark.parametrize("kind", ["sqlite"])
def test_at_fr_vr_28_derived_security_obligations_are_items_of_the_composed_security_gate(kind, tmp_path):
    """Proves AT-FR-VR-28 clause 2 on the composed control plane: the SECURITY gate that ControlPlane.gates() builds for
    a Web/SaaS project carries every obligation derived from the current reviewed threat model as a mandatory,
    non-waivable item (so core SECURITY evidence alone never passes it); while the project has no current reviewed
    model the gate carries a mandatory item no evidence can satisfy (fail closed); a project without the profile keeps
    the core catalogue. (Clause 1, SPEC refused without a model: tests/dev/test_threat_model_composed.py.)"""
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.thread.api import CurrentVersions
    from asmh.verify import threat_model as TM
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_threat_model import ALICE, ROLES as TROLES, SEC, WEB, model

    current = CurrentVersions(source_commit="c" * 40, artifact_digests=frozenset({"sha256:" + "a" * 64}), suites={},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inp = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                     required_artifacts=("sha256:" + "a" * 64,))

    class NoEvidence:                   # B's store with nothing in it: the items themselves are what is checked
        def snapshot(self, gate, items, inputs, project_id):
            return (), []

        def on_revocation(self, fn):
            pass
    p = IF.Platform(SqliteStateStore(tmp_path / "web.db"), profiles_of=lambda pid: WEB)
    IF.to_requirements(p)
    svc = p.cp.gates(p.prj, inputs=lambda sid: inp, evidence_store=NoEvidence())
    svc.evidence = NoEvidence()
    ids = lambda ev: {o.item for o in ev.items}                   # noqa: E731
    core = {i.id for i in svc.catalogue.items_of("SECURITY")}
    ev = svc.evaluate("rel_x", "SECURITY")
    assert ev.state != "PASS" and ids(ev) - core, ids(ev)          # no reviewed model: a fail-closed item is present
    with p.eng.store.read() as u:
        digest = TM.requirements_digest(ReadView(u), p.prj)
    reg = TM.ThreatModelRegistry(p.prj, p.clock.iso, human_roles=lambda i: TROLES.get(i, set()), engine=p.eng)
    tm = model(project_id=p.prj, requirements_digest=digest)
    reg.review(reg.submit(tm, ALICE).id, SEC)
    derived = {o.id for o in TM.derive_security_obligations(tm)}
    ev = svc.evaluate("rel_x", "SECURITY")
    assert ids(ev) == core | derived and ev.state != "PASS"
    assert {i.id for i in TM.with_threat_model_items(svc.catalogue, tm).items_of("SECURITY")
            if i.mandatory and not i.waivable} >= derived
    q = IF.Platform(SqliteStateStore(tmp_path / "plain.db"))      # no Web/SaaS profile: core catalogue only
    IF.to_requirements(q)
    qs = q.cp.gates(q.prj, inputs=lambda sid: inp, evidence_store=NoEvidence())
    qs.evidence = NoEvidence()
    assert ids(qs.evaluate("rel_y", "SECURITY")) == core
