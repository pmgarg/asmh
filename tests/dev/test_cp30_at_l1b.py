"""Checkpoint 30 evidence lane L1b (E06, checkpoint 29 re-review sections 2 and 8): acceptance-test cases that no
existing test identified at the required level. Each test drives the production entry the frozen pass condition names
(design/baseline/09-acceptance-tests.md) and marks the assertion that proves the clause; nothing here is a stand-in.

* AT-FR-IN-03 (Demonstration): every human-facing K4 operation is REACHED from the `asmh` CLI over real HTTP (the
  server's own operation match records which K4 operation each command arrived at), and a command that names no K4
  operation never reaches the server.
* AT-FR-AD-02 (composed): on the production ControlPlane's gate service the selection follows the declared inputs by
  the same versioned rule (a declared compliance regime selects COMPLIANCE, recorded with the rule id and rule-table
  version), and an input the rule table does not know is refused, never guessed: nothing is recorded for it.
* AT-FR-VR-04 audit clause, tier 2 (composed): the production ControlPlane's persistent tier-2 store
  (protected_root) logs an allowed controller read and a refused builder read; after a restart of the plane over the
  same state store and root, the audit query lists both with principal, action, purpose and time, chained.
* AT-FR-VR-03 (component): the adversarial observations really carry protected content (the sanitizer's own leak
  oracle detects it in the raw observation), and the sanitized DefectReport of each such observation leaks nothing.
* AT-FR-VR-35 (composed): a product validation session run on a plane composed for THIS test (function scope, so the
  production ControlPlane is composed and called in this node): binding fields and controller evidence present
  (APV-14), another artifact does not count (APV-12), a changed environment is not current (APV-13), a requirement
  change makes the manifest stale so the session no longer counts (APV-24).

TRUST ANCHORS (what the marked assertions trust): the K4 operation table (asmh.policy operations(), frozen OpenAPI);
the gate rule table RULES_VERSION in asmh.gates.applicability (code, builder-writable, reviewed); the tier-2 access log
written only by D's persistent store inside its own transaction and sealed (protected_persist); the session record and
evidence bundle written only by the verification controller. Probes are those of the tests these extend."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, ValidationError, new_id
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_product_runtime import SERVICES, needs_grader

sys.path.insert(0, str(Path(__file__).resolve().parent))


# ============================================================================================ AT-FR-IN-03 (S1.14.1)
def test_at_fr_in_03_every_human_k4_operation_is_reached_from_the_cli_and_an_unknown_command_reaches_nothing():
    """Proves AT-FR-IN-03 as a demonstration: each `asmh` CLI command, run exactly as a user runs it (`main(argv)`)
    against the K4 API over real HTTP, arrives at a K4 operation (the server's operation match, which answers 404 for
    a path that is no operation); the set of operations reached is exactly the human-facing operations of K4 and holds
    no run-token operation. A command naming no K4 operation is refused by the CLI with exit code 2 and no request
    reaches the server."""
    from asmh.api.cli import COMMANDS, PARAM, main as cli
    from asmh.api.server import human_operations
    from asmh.policy.api import operations
    from tests.dev.test_api_cli import Env
    env = Env(InMemoryStateStore())
    try:
        authz = env.app.authorizer
        real_match = authz.match
        reached, statuses = [], []

        def spy(method, path):                       # observes the server's own match; changes nothing
            op, params = real_match(method, path)
            reached.append((op.method.upper(), op.path))
            return op, params
        authz.match = spy
        for (group, verb), (_method, template) in sorted(COMMANDS.items()):
            ids = [f"x{i}" for i, _ in enumerate(PARAM.findall(template))]
            out = io.StringIO()
            code = cli(["--url", env.url, group, verb, *ids], out=out)     # no token: authentication is not tested
            statuses.append((group, verb, code, json.loads(out.getvalue()).get("status")))
        human = {(o.method.upper(), o.path) for o in human_operations()}
        run_ops = {(o.method.upper(), o.path) for o in operations()} - human
        assert set(reached) == human and len(reached) == len(COMMANDS)  # AT-FR-IN-03: POSITIVE every-human-k4-operation-reached-from-the-cli
        assert all(code == 1 and status == 401 for _g, _v, code, status in statuses), statuses   # matched, then 401
        assert run_ops and not set(reached) & run_ops
        before = len(reached)
        for argv in (["approvals", "forge", "x0"], ["projects", "delete", "x0"], ["tasks", "get", "x0"]):
            err = io.StringIO()
            code = cli(["--url", env.url, *argv], out=err)
            assert code == 2 and len(reached) == before, argv  # AT-FR-IN-03: NEGATIVE command-naming-no-k4-operation-reaches-nothing
        with pytest.raises(SystemExit):              # an unknown group: argparse refuses before any request
            cli(["--url", env.url, "deployments", "create"], out=io.StringIO())
        assert len(reached) == before
    finally:
        env.close()


# ============================================================================================ AT-FR-AD-02 (S1.11.1)
def test_at_fr_ad_02_selection_follows_the_declared_inputs_by_one_versioned_rule_and_an_unknown_input_is_refused(
        gate_evidence_store):
    """Proves AT-FR-AD-02 on the composed plane (p.cp.gates, the production ControlPlane's GateService): (a) the
    selection is a function of the declared inputs only: the same release evaluated with and without a declared
    compliance regime selects COMPLIANCE only with it, by the same rule id, and the recorded selection carries the
    rule id and RULES_VERSION; re-evaluating the first inputs gives the first selection again; (b) an input the rule
    table does not know (an unknown change type) is refused at evaluation, never guessed, and nothing is recorded."""
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.gates.applicability import RULES_VERSION
    from asmh.thread.api import CurrentVersions
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE
    ev = gate_evidence_store
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    declared = {"ctx": lambda: ApplicabilityContext("MEDIUM", {"CODE"})}
    p = IF.Platform(InMemoryStateStore(), evidence=ev)
    IF.to_requirements(p)
    svc = p.cp.gates(p.prj, evidence_store=ev.store(p.prj),
                     inputs=lambda sid: GateInputs("PRE_STAGING_CHECKS", declared["ctx"](), current,
                                                   required_artifacts=GART))
    rel = new_id("rel")
    plain = svc.evaluate(rel, "COMPLIANCE")
    assert plain.applicability.applies is False
    declared["ctx"] = lambda: ApplicabilityContext("MEDIUM", {"CODE"}, compliance_regimes={"GDPR"})
    regulated = svc.evaluate(rel, "COMPLIANCE")
    assert regulated.applicability.applies is True and regulated.applicability.rule_id == plain.applicability.rule_id \
        and regulated.inputs_digest != plain.inputs_digest  # AT-FR-AD-02: POSITIVE declared-input-changes-selection-by-the-same-rule
    svc.record(rel, "COMPLIANCE")
    entry = svc.status(rel)["gates"]["COMPLIANCE"]
    assert entry["applicability"] == {"applies": True, "rule_id": plain.applicability.rule_id,
                                      "rules_version": RULES_VERSION}  # AT-FR-AD-02: POSITIVE recorded-selection-names-rule-and-version
    declared["ctx"] = lambda: ApplicabilityContext("MEDIUM", {"CODE"})
    again = svc.evaluate(rel, "COMPLIANCE")
    assert (again.applicability, again.inputs_digest) == (plain.applicability, plain.inputs_digest)
    other = new_id("rel")
    declared["ctx"] = lambda: ApplicabilityContext("MEDIUM", {"CODE", "TELEPORT"})
    with pytest.raises(ValidationError, match="unknown change types"):  # AT-FR-AD-02: NEGATIVE unknown-input-refused-not-guessed
        svc.evaluate(other, "COMPLIANCE")
    with pytest.raises(ValidationError, match="unknown change types"):
        svc.record(other, "COMPLIANCE")
    assert "COMPLIANCE" not in (svc.status(other).get("gates") or {})  # AT-FR-AD-02: NEGATIVE refused-input-records-no-selection


@pytest.fixture
def gate_evidence_store(producer, verifier, tmp_path):  # noqa: F811
    from tests.dev import test_integration_flow as IF
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


# ============================================================================================ AT-FR-VR-04 (S1.9.2)
def test_at_fr_vr_04_the_composed_planes_tier_2_audit_lists_every_access_with_principal_and_time_after_a_restart(
        tmp_path):
    """Proves AT-FR-VR-04, audit clause for tier 2, on the composed plane: the production ControlPlane composed with a
    protected_root hands out D's persistent tier-2 store; the controller's read is allowed and a builder's read is
    refused (PolicyDenied); after the plane is composed again over the same state store and root (a restart), the
    audit query of the store it hands out lists the admit, the allowed read and the refused read with principal,
    action, purpose, suite digest and time, and the hash chain verifies. (Tier 3, the Z6 sealed store, is composed by
    no production root in phase 1: see the map row's limitation.)"""
    from asmh.verify.service import CONTROLLER
    from tests.dev import test_verify_protected_store as T
    from tests.dev.test_integration_flow import Platform, to_requirements
    work = tmp_path / "w"
    work.mkdir()
    kw = dict(protected_root=tmp_path / "w-protected", sandbox_roots=(work,), revoked_evidence=frozenset)
    store = SqliteStateStore(tmp_path / "state.db")
    p = Platform(store, **kw)
    to_requirements(p)
    prj = p.prj
    ps = p.cp.protected_store_of(prj)
    body = b"def test_a():\n    assert 1\n"
    h = ps.admit(CONTROLLER, T.ptest(project_id=prj, body=body), body, obligation=T.obligation(),
                 approved_criteria=(T.CRIT, T.CRIT2), critical=True)
    assert ps.read_body(CONTROLLER, h, purpose="level 2 run") == body
    with pytest.raises(PolicyDenied):  # AT-FR-VR-04: NEGATIVE builder-tier2-read-refused
        ps.read_body(T.AGENTS[0], h, purpose="peek")
    store.close()
    store2 = SqliteStateStore(tmp_path / "state.db")
    try:
        p2 = Platform(store2, **kw)                   # the restart: a new plane over the same state and root
        p2.prj = prj
        s2 = p2.cp.protected_store_of(prj)
        log = s2.access_log()
        assert [(r.principal, r.action, r.purpose, r.allowed) for r in log][-3:] == [
            ("service:asmh-verification-controller", "admit", "protected_test.submit", True),
            ("service:asmh-verification-controller", "read_body", "level 2 run", True),
            ("agent_role:builder", "read_body", "peek", False)]  # AT-FR-VR-04: POSITIVE composed-tier2-audit-lists-accesses-after-restart
        assert all(r.at.endswith("Z") and r.suite_digest.startswith("sha256:") for r in log) \
            and s2.verify_log() == []  # AT-FR-VR-04: POSITIVE composed-tier2-entries-carry-time-and-chain-verifies
    finally:
        store2.close()


# ============================================================================================ AT-FR-VR-03 (S1.9.3)
def test_at_fr_vr_03_observations_that_carry_protected_content_are_sanitized_to_reports_that_leak_nothing():
    """Proves AT-FR-VR-03 (leakage test) with its negative made causal: for every protected test file of the eval
    corpus, at least one adversarial observation carries protected content in its raw form (the sanitizer's own
    literal / 8-gram / test-name oracle finds it), and the DefectReport the sanitizer makes of EACH such observation
    leaks nothing under the same oracle and is a valid K5 defect report."""
    from asmh.schemas import k5
    from asmh.verify.sanitizer import leaks
    from tests.dev.test_verify_sanitizer_monitor import TEST_FILES, _sanitize, adversarial_observations, material
    assert len(TEST_FILES) >= 30
    leaky = 0
    for path in TEST_FILES:
        mat = material(path)
        raw_leaks = [o for o in adversarial_observations(path, mat)
                     if leaks({"observed_behaviour": o.exception_message or ""}, mat)]
        assert raw_leaks, path.name                               # the probe input really carries test content
        for obs in raw_leaks:
            rep = _sanitize(obs, mat).report
            assert leaks(rep, mat) == [], (path.name, rep)  # AT-FR-VR-03: NEGATIVE leaky-observation-sanitized-to-clean-report
            assert k5().issues("entities/defect-report.schema.json", rep) == [], rep
            leaky += 1
    assert leaky >= len(TEST_FILES)


# ============================================================================================ AT-FR-VR-35 (S1.18.3)
@needs_grader
def test_at_fr_vr_35_a_session_on_a_plane_composed_for_this_test_is_bound_and_nothing_else_is_current(
        tmp_path, producer, verifier):  # noqa: F811
    """Proves AT-FR-VR-35 on a verification plane composed in THIS test over the production ControlPlane (durable
    SQLite store, the real sample product in the Docker product sandbox, the default Chromium browser adapter):
    APV-14 (the binding fields artifact, environment, configuration, manifest, requirements digest and session are
    present; the controller's bundle is exactly what the session binds and holds the action trajectory, logs, API
    responses and a screenshot of every rendered page), APV-12 (a PASS session of another artifact does not count),
    APV-13 (a changed environment makes it UNVERIFIABLE), APV-24 (a requirement change makes the manifest stale, so the
    session no longer counts)."""
    from asmh.sched.integration.plane import verification_plane
    from asmh.verify.manifest import RequirementsView, require_active, runtime_manifest_current
    from asmh.verify.product_validation import digest
    from asmh.verify.service import CONTROLLER
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_at_product_plane_browser import AGENT, ENV, QA_HUMAN, REQV, TPA
    from tests.dev.test_verification_plane import _ports
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "plane.db")
    try:
        p = IF.Platform(store, evidence=ev)
        IF.to_requirements(p)
        plane = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path, services_of=lambda pid: SERVICES))
        svc = plane.product.service(p.prj)
        m = TPA.at_manifest()
        svc.registry.attest_obligations(m["journeys"] + m["checks"], QA_HUMAN)
        svc.registry.register(m, REQV, produced_by=AGENT)
        sess = svc.validate(TPA.snapshot(tmp_path / "snap", None), "RELEASE_CANDIDATE", REQV, environment=ENV)
        r = sess.record
        assert r["verdict"] == "PASS", r["reasons"]
        b = r["binding"]
        ma = svc.registry.active(REQV.digest)
        assert set(b) == {"artifact", "environment", "configuration", "manifest", "requirements_digest", "session"} \
            and b["session"] == sess.id and b["requirements_digest"] == REQV.digest \
            and b["manifest"] == {"artifact_id": ma.id, "digest": ma.digest, "version": ma.version}  # AT-FR-VR-35: POSITIVE binding-fields-present
        bundle = svc.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
        assert digest(bundle) == r["evidence_digest"] and bundle["session"] == sess.id \
            and bundle["subject"] == b["artifact"]  # AT-FR-VR-35: POSITIVE controller-bundle-is-what-the-session-binds
        ops = {o["action"]["op"] for o in bundle["observations"]}
        pages = [o for o in bundle["observations"] if o["action"]["op"] == "page" and o["observation"].get("status") == "PASS"]
        assert {"build", "install", "start", "api", "page", "click", "db", "restart"} <= ops and pages \
            and all((o.get("browser") or {}).get("png") and (o["browser"].get("digest") or "").startswith("sha256:")
                    for o in pages) and bundle["exploration"]["trajectory"]  # AT-FR-VR-35: POSITIVE runtime-evidence-collected-by-the-controller
        subject = b["artifact"]
        assert svc.apv_items(subject, REQV, ENV)["APV-1"]["outcome"] == "PASS"  # AT-FR-VR-35: POSITIVE bound-session-counts
        assert svc.apv_items("other-artifact", REQV, ENV)["APV-1"]["outcome"] != "PASS"  # AT-FR-VR-35: NEGATIVE other-artifact-does-not-count
        assert svc.apv_items(subject, REQV, dict(ENV, image="asmh-eval-runner:other"))["APV-1"]["outcome"] \
            == "UNVERIFIABLE"  # AT-FR-VR-35: NEGATIVE changed-environment-is-not-current
        changed = RequirementsView("sha256:" + "2" * 64, REQV.mandatory_criteria, REQV.known_criteria)
        assert not runtime_manifest_current(svc.registry, changed.digest)  # AT-FR-VR-35: NEGATIVE requirement-change-makes-manifest-stale
        with pytest.raises(ValidationError):
            require_active(svc.registry, changed.digest)
        assert svc.apv_items(subject, changed, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"  # AT-FR-VR-35: NEGATIVE session-not-current-after-requirement-change
    finally:
        store.close()
        ev.close()
