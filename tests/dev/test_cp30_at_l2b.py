"""Checkpoint 30 evidence lane L2b (review checkpoint 29 E06): the parts of AT-FR-GT-01, AT-FR-GT-02, AT-NFR-SE-05,
AT-NFR-PR-05, AT-NFR-SE-02 and AT-FR-VR-39 that no mapped test proved, driven on the production path at the AT's
required level (COMPOSED: the production ControlPlane of tests/dev/test_integration_flow.Platform; COMPONENT for the
AT-FR-GT-02 table test).

Trust anchors (what each check trusts, who can write it):
* gates (AT-FR-GT-01/02): B's project-scoped signed evidence store (written only through the controller's signing
  identity; re-verified on every read), the plane's waiver projections, the composition root's GateInputs, and the
  K5 gate catalogue with the applicability rule table (asmh.gates.applicability, a reviewed code change). The
  persisted gate record (record:gate_status) is history, never authority: probes ABSENT (no record: evaluated from
  the stored evidence), ALTERED WITH ITS METADATA (a gate record planted around the evaluator claiming PASS, a signed
  record naming an agent as verifier), ALTERNATE PATH (a second ControlPlane started on the same durable stores).
* model gateway (AT-NFR-SE-05): the plane's model_gateway_for builder, the run's committed task and project (risk
  class, recorded data classes) as a floor under the caller's declaration, the route table.
* telemetry (AT-NFR-PR-05): everything the composed run API stores (event log, projections, the trace collector).
* project isolation (AT-NFR-SE-02): the run token (B's lease-bound workload identity), each project-scoped store.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from asmh.core.api import SqliteStateStore, new_id, record_digest, thaw
from asmh.gates.api import (GATE_STATES, ApplicabilityContext, GateInputs, GateRecords, ItemEvidence, WaiverView,
                            core_catalogue, evaluate_gate)
from asmh.gates.applicability import CHANGE_TYPES, RISK_CLASSES, applies
from asmh.gates.service import EVALUATOR, RECORD as GATE_RECORD
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

CAT = core_catalogue()
GART = ("sha256:" + "a" * 64,)
GCOMMIT, GSUITE = "c" * 40, "sha256:" + "b" * 64
NOW = "2026-12-12T10:00:00Z"
LATER = "2026-12-20T10:00:00Z"
AGENT_CLAIM = {"id": "builder", "kind": "agent_role"}


# ====================================================================================== AT-FR-GT-01 (COMPOSED)
def _gate_record(pid, gate, item, outcome="PASS", verifier_identity=IF.VERIFIER["id"], verifier_kind="service"):
    return {"id": new_id("evd"), "version": 1, "project_id": pid, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-12T09:00:00.000Z", "created_by": dict(IF.VERIFIER), "scope": "GATE_ITEM",
            "subject": {"gate_item": {"gate": gate, "item": item}, "source_commit": GCOMMIT,
                        "artifact_digests": list(GART)},
            "test_suite": {"tier": 2, "suite_id": "gate-checks", "digest": GSUITE}, "environment_digest": IF.ENV,
            "policy_bundle": {"version": "1.0.0-phase1.1", "digest": IF.POL},
            "verifier": {"kind": verifier_kind, "identity": verifier_identity, "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": outcome, "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


def _gate_inputs():
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"gate-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    # MEDIUM risk, a code-only change, no compliance regime, not deployed: COMPLIANCE / DATA / OPERATIONS are
    # NOT_APPLICABLE by their rules; the release is in PRE_STAGING_CHECKS
    return GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current, required_artifacts=GART)


# the stored evidence of the release: gate -> {item: outcome}
SEEDED = {
    "ARCHITECTURE": {"ARC-1": "PASS", "ARC-2": "PASS", "ARC-3": "PASS"},          # -> PASS
    "REGRESSION": {"RGR-1": "PASS"},                                             # -> PASS
    "REQUIREMENTS": {"REQ-1": "FAIL", "REQ-2": "PASS", "REQ-3": "PASS"},         # -> FAIL (mandatory REQ-1)
    "SECURITY": {"SEC-1": "PASS"},                                               # -> PENDING (SEC-2 missing)
}


@pytest.fixture
def gate_plane(producer, verifier, tmp_path):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "state.db")
    p = IF.Platform(store, evidence=ev)
    IF.to_requirements(p)
    for gate, items in SEEDED.items():
        for item, outcome in items.items():
            ev.store(p.prj).append_evidence(producer.produce(_gate_record(p.prj, gate, item, outcome)))
    yield p, ev, store, tmp_path
    ev.close()


def test_at_fr_gt_01_gate_states_are_a_pure_function_of_the_stored_records_on_the_composed_plane(gate_plane):
    """AT-FR-GT-01 on the composed plane (durable SQLite state store, B's signed project evidence store, the gate
    service ControlPlane.gates composes): all ten v1.0 gates of one subject are evaluated and recorded from the stored
    records only; evaluating them again, and evaluating them on a SECOND ControlPlane started on the same stores,
    gives identical states and identical inputs digests (the digest covers every input the evaluation read), and the
    states recorded in the hash-chained log are those states."""
    p, ev, store, tmp = gate_plane
    rel = new_id("rel")
    inputs = _gate_inputs()
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj))
    first = {g: svc.record(rel, g)[0] for g in CAT.gates}
    states = {g: e.state for g, e in first.items()}
    assert set(states) == set(CAT.gates) and len(states) == 10
    assert states == {"ARCHITECTURE": "PASS", "REGRESSION": "PASS", "REQUIREMENTS": "FAIL", "SECURITY": "PENDING",
                      "FUNCTIONALITY": "PENDING", "QUALITY": "PENDING", "SUPPLY_CHAIN": "PENDING",
                      "COMPLIANCE": "NOT_APPLICABLE", "DATA": "NOT_APPLICABLE", "OPERATIONS": "NOT_APPLICABLE"}, states
    again = {g: svc.evaluate(rel, g) for g in CAT.gates}
    assert {g: (e.state, e.inputs_digest, e.evidence_ids) for g, e in again.items()} == \
        {g: (e.state, e.inputs_digest, e.evidence_ids) for g, e in first.items()}  # AT-FR-GT-01: POSITIVE re-evaluation-from-stored-records-is-identical
    recorded = svc.status(rel)["gates"]
    assert {g: (r["state"], r["inputs_digest"]) for g, r in recorded.items()} == \
        {g: (e.state, e.inputs_digest) for g, e in first.items()}
    with p.store.read() as u:
        gate_events = [e for e in u.events.since(0) if e.subject_id == rel]
    assert gate_events and all(dict(e.envelope["actor"])["id"] == EVALUATOR["id"] for e in gate_events)
    store.close()

    # ALTERNATE PATH: a second ControlPlane on the same durable state store and evidence store replays the evaluation
    store2 = SqliteStateStore(tmp / "state.db")
    try:
        p2 = IF.Platform(store2, evidence=ev)
        p2.prj = p.prj
        svc2 = p2.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj))
        replay = {g: svc2.evaluate(rel, g) for g in CAT.gates}
        assert {g: (e.state, e.inputs_digest) for g, e in replay.items()} == \
            {g: (e.state, e.inputs_digest) for g, e in first.items()}  # AT-FR-GT-01: POSITIVE replay-on-a-restarted-plane-gives-identical-states
        assert {g: svc2.status(rel)["gates"][g]["state"] for g in CAT.gates} == states
    finally:
        store2.close()


def test_at_fr_gt_01_no_agent_assertion_reaches_a_gate_state_on_the_composed_plane(gate_plane, producer):  # noqa: F811
    """AT-FR-GT-01 negative (clause "computed only from evidence, approvals, waivers and applicability rules, never
    from an agent assertion") on the composed plane: (1) a gate record written into the plane's state store around
    the evaluator by an agent, claiming PASS for a gate whose stored evidence FAILS (with complete metadata), is not
    the gate's state: the service recomputes FAIL from the stored records and records the correction; (2) a record
    in B's signed evidence store whose verifier is an agent (signed, outcome PASS, every item covered) decides
    nothing: the gate stays PENDING; (3) the evaluation's inputs digest does not move for either assertion."""
    p, ev, store, _tmp = gate_plane
    rel = new_id("rel")
    inputs = _gate_inputs()
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj))
    before = svc.evaluate(rel, "REQUIREMENTS")
    assert before.state == "FAIL"
    # (1) a planted gate record: state PASS with the evaluator's own shape and metadata, written by an agent
    claim = {"subject_id": rel, "gates": {"REQUIREMENTS": {
        "state": "PASS", "evaluated_state": "PASS", "transitions": ["G04"], "trigger": "gate.evaluate",
        "reasons": ["every mandatory item PASS"], "evidence_ids": list(before.evidence_ids), "waiver_ids": [],
        "inputs_digest": before.inputs_digest, "stage": before.stage, "binds": [],
        "applicability": {"applies": True, "rule_id": "APP-ALWAYS", "rules_version": "gate-applicability/1"},
        "evaluated_at": before.evaluated_at}}, "state_changes": []}
    p.eng.put_record(GATE_RECORD, rel, claim, project_id=p.prj, actor=AGENT_CLAIM, idempotency_key="agent-claim")
    assert svc.status(rel)["gates"]["REQUIREMENTS"]["state"] == "PASS"            # the claim is in the store ...
    now = svc.current(rel, "REQUIREMENTS")
    assert now.state == "FAIL" and now.inputs_digest == before.inputs_digest  # AT-FR-GT-01: NEGATIVE planted-agent-gate-record-never-sets-the-state
    assert svc.status(rel)["gates"]["REQUIREMENTS"]["state"] == "FAIL"            # ... and is corrected from evidence

    # (2) a signed evidence record whose verifier is an agent (human-kind identity of a builder run): PASS for the
    # item SECURITY lacks; the gate stays PENDING
    sec_before = svc.evaluate(rel, "SECURITY")
    assert sec_before.state == "PENDING"
    forged = _gate_record(p.prj, "SECURITY", "SEC-2", "PASS", verifier_identity="run-builder-agent",
                          verifier_kind="human")
    ev.store(p.prj).append_evidence(producer.produce(forged))
    sec = svc.evaluate(rel, "SECURITY")
    assert sec.state == "PENDING" and any("not signed by a trusted verifier" in n for o in sec.items
                                          for n in o.notes)  # AT-FR-GT-01: NEGATIVE agent-verifier-evidence-decides-nothing
    assert forged["id"] in sec.evidence_ids                                       # it was read, and ignored


# ====================================================================================== AT-FR-GT-02 (COMPONENT)
def _all_pass(gate):
    return tuple(ItemEvidence(f"evd_{i.id.replace('-', '')}00", gate, i.id, "PASS", "CURRENT", True,
                              "asmh-verification-controller") for i in CAT.items_of(gate))


def _contexts():
    """The table's rows: every risk class x every change type x compliance regime (profile / organisation) declared
    or not x deployed or not, plus a profile name."""
    for risk in RISK_CLASSES:
        for change in sorted(CHANGE_TYPES):
            for regimes in ((), ("SOC2",)):
                for targets in ((), ("staging",)):
                    for profiles in ((), ("web-saas",)):
                        yield ApplicabilityContext(risk, {change}, profiles=set(profiles), compliance_regimes=set(regimes),
                                                   deploy_targets=set(targets))


# every other input a gate evaluation takes: none of them may produce (or hide) NOT_APPLICABLE
def _other_inputs(gate):
    w = WaiverView("apr_01J00000000000000000000001", gate, tuple(i.id for i in CAT.items_of(gate) if i.waivable)
                   or ("none",), "ACTIVE", LATER, True)
    fail = tuple(ItemEvidence(f"evd_{i.id.replace('-', '')}01", gate, i.id, "FAIL", "CURRENT", True,
                              "asmh-verification-controller") for i in CAT.items_of(gate))
    agent = tuple(ItemEvidence(f"evd_{i.id.replace('-', '')}02", gate, i.id, "PASS", "CURRENT", True,
                               "builder-agent") for i in CAT.items_of(gate))
    return {"all-pass": dict(evidence=_all_pass(gate)), "no-evidence": dict(evidence=()),
            "all-fail": dict(evidence=fail), "agent-evidence": dict(evidence=agent),
            "blocked": dict(evidence=_all_pass(gate), blocked_inputs=("trace report missing",)),
            "stale": dict(evidence=_all_pass(gate), stale_bindings=("policy changed",)),
            "waived": dict(evidence=fail, waivers=(w,))}


def test_at_fr_gt_02_table_not_applicable_comes_only_from_the_gates_applicability_rule():
    """AT-FR-GT-02 table test (component: the pure evaluator and its rule table): for every one of the ten gates, every
    row of the applicability table (risk class x change type x compliance regime x deployment x profile), every release
    state and every other input the evaluation takes (all PASS, no evidence, all FAIL, agent-signed evidence, a blocked
    input, a stale binding, a covering waiver), the gate is NOT_APPLICABLE exactly when the gate's declared rule
    (asmh.gates.applicability.applies over its gates.yaml text) says it does not apply, with that rule's id and the
    rule-table version recorded; no other input ever produces NOT_APPLICABLE or hides a state behind it."""
    rows, na_rows = 0, 0
    produced_na, other_na, rule_ids = [], [], set()
    for gate, spec in CAT.gates.items():
        for ctx in _contexts():
            rule = applies(gate, spec, ctx)
            for state in ("CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_VERIFYING", "DEPLOYED"):
                for name, kw in _other_inputs(gate).items():
                    r = evaluate_gate(CAT, GateRecords(gate, state, ctx, **kw), NOW)
                    rows += 1
                    if r.state == "NOT_APPLICABLE":
                        produced_na.append((gate, ctx, state, name, r.applicability.rule_id))
                    if (r.state == "NOT_APPLICABLE") is rule.applies:
                        other_na.append((gate, ctx.as_record(), state, name, r.state, rule.rule_id))
                    if not rule.applies:
                        na_rows += 1
                        rule_ids.add((gate, r.applicability.rule_id, r.applicability.rules_version))
    assert rows > 10000 and na_rows > 0
    assert other_na == []  # AT-FR-GT-02: NEGATIVE no-other-input-produces-or-hides-not-applicable
    assert len(produced_na) == na_rows and all(rid in ("APP-COMPLIANCE-REGIME", "APP-DATA-CHANGE", "APP-DEPLOYED")
                                               for *_x, rid in produced_na)  # AT-FR-GT-02: POSITIVE not-applicable-exactly-where-the-rule-says
    assert {g for g, *_r in rule_ids} == {"COMPLIANCE", "DATA", "OPERATIONS"}
    assert all(v == "gate-applicability/1" for *_x, v in rule_ids)


def test_at_fr_gt_02_a_gate_without_a_declared_rule_is_refused_not_defaulted():
    """AT-FR-GT-02 negative: a catalogue whose gate applicability text has no rule in the reviewed table is refused at
    evaluation (never treated as applicable or as NOT_APPLICABLE by default)."""
    from asmh.core.api import ValidationError
    from asmh.gates.catalogue import GateCatalogue
    gates = dict(CAT.gates)
    gates["DATA"] = dict(gates["DATA"], applicability="only when the agent says so")
    bad = GateCatalogue(CAT.version, "sha256:" + "1" * 64, gates, CAT.items)
    with pytest.raises(ValidationError, match="without an applicability rule"):  # AT-FR-GT-02: NEGATIVE undeclared-applicability-rule-refused
        evaluate_gate(bad, GateRecords("DATA", "STAGING_VERIFYING", ApplicabilityContext("LOW", {"CODE"})), NOW)


# ====================================================================================== AT-NFR-SE-05 (COMPOSED)
def _routes():
    from tests.dev.test_model_routes import PRIVATE, PUBLIC
    return PUBLIC, PRIVATE


@pytest.fixture
def model_plane(tmp_path):
    ws = IF._workspace(tmp_path)
    store = SqliteStateStore(tmp_path / "state.db")
    p = IF.Platform(store, workspace_of=lambda run: ws)
    _, impl = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400})
    p.tick()
    IF.run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    yield p, impl, run
    store.close()


def _gateway_builder(p, declared):
    """The plane's model port (ControlPlane.model_gateway_for) over the public and the private route, each with a
    scripted (unpaid) transport that records what reaches it; `declared[case]` is the composer's declaration."""
    from asmh.security.api import ScriptedTransport
    from tests.dev.provider_shapes import message_json
    from tests.dev.test_model_routes import LEDGER, RUN as LEDGER_RUN
    reached = {"public": [], "private": []}

    def upstream(name):
        def call(path, headers, body):
            reached[name].append(json.loads(body))
            return 200, "application/json", message_json(body, {
                "input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0})
        return ScriptedTransport(call)
    build = p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=_routes(),
                                   transports={"public": upstream("public"), "private": upstream("private")},
                                   requirements_of=lambda req: declared[req["case"]])
    return build, reached


def _ask(gw, model, text="summarise the expense rules"):
    body = json.dumps({"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": text}]}).encode()
    return gw.handle("/v1/messages", {"content-type": "application/json"}, body)[0]


def test_at_nfr_se_05_the_planes_model_gateway_blocks_disallowed_data_classes_and_routes_privately(model_plane):
    """AT-NFR-SE-05 on the composed control plane (durable SQLite store, a committed build run, the plane's model port
    ControlPlane.model_gateway_for over B's RoutedGateway, a public US route and a private EU route, scripted unpaid
    transports): a run whose prompts carry a data class no provider route allows under its residency is refused
    before anything reaches any provider; a class the run's committed task records (never the caller's declaration)
    is added to the run's terms, so a run the private route served before is then refused; a run whose residency only the private route meets is
    routed to the private model and its call is forwarded there only (private-model routing works in the phase 1
    test environment), and a public model asked on that route is refused; retention above the run's limit and a
    residency no route serves are refused."""
    from asmh.core.api import PolicyDenied
    from asmh.security.api import RunRequirements
    p, impl, run = model_plane
    declared = {
        "eu-spec": RunRequirements(frozenset({"SPEC"}), residency=frozenset({"EU"})),
        "code": RunRequirements(frozenset({"SOURCE_CODE"})),
        "eu-memory": RunRequirements(frozenset({"SPEC", "PROJECT_MEMORY"}), residency=frozenset({"EU"})),
        "short-retention": RunRequirements(frozenset({"PROMPT_TRACE"}), max_retention_days=7),
        "apac": RunRequirements(frozenset({"SOURCE_CODE"}), residency=frozenset({"APAC"})),
        "eu-code": RunRequirements(frozenset({"SOURCE_CODE"}), residency=frozenset({"EU"})),
    }
    build, reached = _gateway_builder(p, declared)

    # private-model routing: SPEC resident in the EU is served only by the private route
    gw = build({"run_id": run, "case": "eu-spec"})
    assert gw.route.name == "private" and _ask(gw, "local-coder-1") == 200
    assert len(reached["private"]) == 1 and reached["public"] == []  # AT-NFR-SE-05: POSITIVE private-route-serves-eu-resident-run
    assert _ask(gw, "claude-haiku-5-5") == 403 and reached["public"] == [] and len(reached["private"]) == 1
    # the ordinary class on the public route (positive control of the same builder)
    pub = build({"run_id": run, "case": "code"})
    assert pub.route.name == "public" and _ask(pub, "claude-haiku-5-5") == 200 and len(reached["public"]) == 1

    # a data class not allowed for any provider that meets the run's residency: blocked at the gateway
    with pytest.raises(PolicyDenied, match="no model route allows data classes"):  # AT-NFR-SE-05: NEGATIVE data-class-not-allowed-for-the-provider-blocked
        build({"run_id": run, "case": "eu-memory"})
    with pytest.raises(PolicyDenied, match="no model route"):            # retention above the run's limit
        build({"run_id": run, "case": "short-retention"})
    with pytest.raises(PolicyDenied, match="no model route"):            # no route resident where the run must be
        build({"run_id": run, "case": "apac"})

    # the run's committed task records PROJECT_MEMORY: the caller's SOURCE_CODE-only EU declaration (routed to the
    # private model while the task records nothing more) does not weaken it, and no EU route allows that class
    assert build({"run_id": run, "case": "eu-code"}).route.name == "private"
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, {"data_classes": ["SOURCE_CODE", "PROJECT_MEMORY"]}, expected_version=t.version,
                      project_id=p.prj, actor=IF.SVC, note="the task's prompts carry project memory")
    before = (len(reached["public"]), len(reached["private"]))
    with pytest.raises(PolicyDenied, match=r"no model route allows data classes \['PROJECT_MEMORY', 'SOURCE_CODE'\]"):  # AT-NFR-SE-05: NEGATIVE committed-task-data-class-blocks-the-call
        build({"run_id": run, "case": "eu-code"})
    assert (len(reached["public"]), len(reached["private"])) == before


# ====================================================================================== AT-NFR-PR-05 (COMPOSED)
CANARY_KEY = "sk-ant-api03-" + "c4n4ry" * 6
CANARY_GH = "ghp_" + "Q" * 36
CANARY_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlLWNhbmFyeQ"
PII = {"email": "dana.canary@example.org", "phone": "+971 50 123 4567", "card": "4111 1111 1111 1111",
       "ssn": "078-05-1120", "iban": "DE89 3704 0044 0532 0130 00"}
CANARIES = [CANARY_KEY, CANARY_GH, CANARY_JWT, *PII.values()]
WORK = "/work/repo"


@pytest.fixture
def telemetry_run(base_registry, tmp_path):
    """A committed build run on the composed plane with its run API exactly as the trial composes it: B's real
    permission decider (ControlPlane.run_permissions over the plane's PolicyEngine), the control plane's loop monitor
    (which records the run's tool-call trajectory), the S1.14.2 trace collector on the telemetry hook and the
    proposal pipeline with the real PolicyEngine."""
    from asmh.api.telemetry import Collector
    from asmh.context.api import RunLoopMonitor
    from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
    store = SqliteStateStore(tmp_path / "state.db")
    p = IF.Platform(store, IF.Clock(), policy_engine=IF._policy_engine(base_registry, store))
    _, impl = IF.to_implementation(p)
    p.tick()
    tok = IF.run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    col = Collector(pricing=lambda model: None, clock=p.clock.ts)
    monitor = RunLoopMonitor(p.eng, checkpoint=lambda r: p.cp.checkpoints.write(
        run_id=r, context_bundle_digest=BUNDLE_DIGEST, bundle_only=True))
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                  "outputs_root": WORK + "/outputs"},
                                                        rejection_limit=50),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids, telemetry=col,
                            pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide), loop_monitor=monitor)
    yield p, impl, run, bearer, b2, col
    store.close()


def _stored(p, col) -> list[str]:
    """Everything the composed plane stored for the run: every event payload and envelope, every projection, and
    every span the trace collector holds (with its OTLP/JSON export)."""
    with p.store.read() as u:
        ev = [json.dumps(thaw(e.payload), default=str) for e in u.events.since(0)]
        env = [json.dumps(thaw(e.envelope), default=str) for e in u.events.since(0)]
        pj = [json.dumps(thaw(x.data), default=str) for x in u.projections.list()]
    spans = [json.dumps(s.attributes, default=str) for s in col.spans]
    return ev + env + pj + spans + [json.dumps(col.otlp_json(), default=str)]


def test_at_nfr_pr_05_canaries_seeded_into_a_composed_run_never_reach_stored_telemetry(telemetry_run):
    """AT-NFR-PR-05 on the composed control plane: canary secrets (API key, GitHub token, JWT) and synthetic PII
    (e-mail, phone, card, SSN, IBAN) are seeded into a committed build run through every channel its run API offers:
    its K1 telemetry batch (span attributes), its tool-call permission requests (shell command, file read path, file
    write content: decided by B's real decider, logged as policy decisions, recorded in the run's trajectory) and a
    project-memory proposal. None of them appears in anything the plane stored (event log, projections, the trace
    collector's spans and OTLP export); what was stored is the redacted telemetry, not nothing."""
    p, impl, run, bearer, b2, col = telemetry_run
    at = "2026-12-12T09:00:01.000Z"
    me = {"asmh.project_id": p.prj, "asmh.task_id": impl, "asmh.run_id": run}
    spans = [{"name": "asmh.run", "span_id": "r1", "start": at, "end": at,
              "attributes": {**me, "asmh.runtime": "pi", "asmh.status": "RUNNING",
                             "note": f"contact {PII['email']} or {PII['phone']}"}},
             {"name": "asmh.tool", "span_id": "t1", "parent_id": "r1", "start": at, "end": at,
              "attributes": {**me, "asmh.tool.name": "shell", "asmh.tool.args_digest": "sha256:" + "0" * 64,
                             "asmh.tool.exit_code": 0, "asmh.tool.output_bytes": 12,
                             "asmh.tool.output_preview": f"export KEY={CANARY_KEY}; card {PII['card']}",
                             "http.request.header.authorization": f"Bearer {CANARY_JWT}"}},
             {"name": "asmh.error", "span_id": "e1", "parent_id": "r1", "start": at, "end": at,
              "attributes": {**me, "asmh.error.class": "ToolError",
                             "message": f"push refused for token {CANARY_GH}; ssn {PII['ssn']} iban {PII['iban']}"}}]
    r = IF._b2_call(p, b2, "events", run, bearer, {"spans": spans})
    assert r.status == 204, r.body
    asks = [("shell", {"argv": ["bash", "-c", f"curl -H 'x-api-key: {CANARY_KEY}' https://api.example.com"]}),
            ("read_file", {"path": f"{WORK}/notes/{PII['email']}.txt"}),
            ("write_file", {"path": f"{WORK}/README.md",
                            "content": f"token {CANARY_GH} jwt {CANARY_JWT} card {PII['card']} ssn {PII['ssn']}"})]
    for tool, params in asks:
        r = IF._b2_call(p, b2, "permission", run, bearer, {"tool": tool, "params": params,
                                                           "params_digest": record_digest(params)})
        assert r.status == 200, r.body
    r = IF._b2_call(p, b2, "proposals", run, bearer, {
        "task_id": impl, "proposal_id": new_id("prp"), "kind": "memory.propose", "target": {"entity": "memory"},
        "body": {"data_class": "SPEC", "entry_kind": "DECISION", "origin_run": run,
                 "text": f"ask {PII['email']} ({PII['phone']}) for the key {CANARY_KEY}"}})
    assert r.status in (200, 202), r.body

    stored = _stored(p, col)
    from asmh.security.telemetry import canary_hits
    assert canary_hits(CANARIES, stored) == []  # AT-NFR-PR-05: NEGATIVE canaries-never-reach-stored-telemetry
    # what was stored is the redacted telemetry: the run's spans, its three policy decisions and its trajectory
    tree = {s.name: s for s in col.trace(impl)}
    decided = [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
               and e.payload.get("action_type") == "tool.call"]
    with p.store.read() as u:
        traj = u.projections.get("record:run_trajectory", run)
    text = json.dumps([tree["asmh.tool"].attributes, tree["asmh.error"].attributes, tree["asmh.run"].attributes,
                       thaw(traj.data)["events"]])
    assert {"asmh.run", "asmh.tool", "asmh.error"} <= set(tree) and len(decided) >= 3 and \
        len(thaw(traj.data)["events"]) == 3 and "[REDACTED_SECRET]" in text and "[REDACTED_EMAIL]" in text and \
        "[REDACTED_CARD]" in text and "curl -H" in text  # AT-NFR-PR-05: POSITIVE run-telemetry-stored-redacted-not-dropped


# ====================================================================================== AT-NFR-SE-02 (COMPOSED)
@pytest.fixture
def two_projects(base_registry, producer, verifier, tmp_path):  # noqa: F811
    """Two projects on ONE composed plane (durable SQLite store, B's signed project evidence stores, the real
    PolicyEngine, the run API with B's lease-bound run identity), each with a committed build run and its run token."""
    from tests.dev.k1_support import POLICY_BUNDLE
    from tests.dev.test_at_project_memory_context import _Plane, _Project
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "state.db")
    p = _Plane(store, IF.Clock(), evidence=ev, policy_engine=IF._policy_engine(base_registry, store))
    ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide))
    a = _Project(p, ids, b2)
    b = _Project(p, ids, b2)
    yield p, ev, ids, b2, a, b
    ev.close()
    store.close()


def _run_span(proj):
    at = "2026-12-12T09:00:01.000Z"
    return [{"name": "asmh.run", "span_id": "r1", "start": at, "end": at,
             "attributes": {"asmh.project_id": proj.prj, "asmh.task_id": proj.impl, "asmh.run_id": proj.run,
                            "asmh.runtime": "pi", "asmh.status": "RUNNING"}}]


def test_at_nfr_se_02_cross_project_access_fails_for_the_planes_identities_and_stores(two_projects, producer):  # noqa: F811
    """AT-NFR-SE-02 on the composed control plane, two projects A and B on one plane: every identity the plane issues
    and every store a run or a human reaches through it refuses the other project, while the same call for the
    caller's own project succeeds.
    Identities: B's run identity never issues A's run a token naming project B; A's run token on B's run endpoints
    (B2) is refused with no effect; a human holding roles only in A reads A's project on the K4 API and is refused B.
    Stores: the state store through the run API (A's token cannot heartbeat, post telemetry or propose for B's run),
    project memory (A's token reads A's accepted entries, never B's), and the signed evidence store (A's store refuses
    a record of B, even signed by the controller)."""
    from asmh.core.api import PolicyDenied
    from asmh.policy.api import HumanToken
    from asmh.thread.api import ProjectMemory
    p, ev, ids, b2, a, b = two_projects
    # identities: run tokens
    tok_a = p.proj("task", a.impl).data["lease_token"]
    with pytest.raises(PolicyDenied):  # AT-NFR-SE-02: NEGATIVE run-identity-never-names-another-project
        ids.issue(run_id=a.run, task_id=a.impl, project_id=b.prj, fencing_token=tok_a,
                  audience="control_plane_run_api")
    assert ids.verify(a.bearer).project_id == a.prj
    own = IF._b2_call(p, b2, "heartbeat", a.run, a.bearer, {"ts": p.clock.iso()})
    assert own.status in (200, 204), own.body
    assert IF._b2_call(p, b2, "events", a.run, a.bearer, {"spans": _run_span(a)}).status == 204
    before = p.proj("execution_run", b.run).version
    for endpoint, body in (("heartbeat", {"ts": p.clock.iso()}), ("events", {"spans": _run_span(b)}),
                           ("proposals", {"task_id": b.impl, "proposal_id": new_id("prp"), "kind": "memory.propose",
                                          "target": {"entity": "memory"},
                                          "body": {"data_class": "SPEC", "entry_kind": "DECISION",
                                                   "origin_run": b.run, "text": "written from project A"}})):
        r = IF._b2_call(p, b2, endpoint, b.run, a.bearer, body)
        assert r.status in (401, 403, 409), (endpoint, r.status, r.body)  # AT-NFR-SE-02: NEGATIVE run-token-refused-on-another-projects-run
    assert p.proj("execution_run", b.run).version == before

    # identities: human tokens on the K4 API
    app = p.cp.api(run_identity=ids, human_tokens={"t-a": HumanToken("olivia", project_roles={
        a.prj: frozenset({"owner"})})}.get)
    assert app.handle("GET", f"/v1/projects/{a.prj}", headers={"Authorization": "Bearer t-a"}).status == 200  # AT-NFR-SE-02: POSITIVE own-project-read-with-own-identity
    assert app.handle("GET", f"/v1/projects/{b.prj}", headers={"Authorization": "Bearer t-a"}).status in (403, 404)  # AT-NFR-SE-02: NEGATIVE human-token-refused-on-another-project

    # stores: project memory
    assert a.propose("expenses above 1000 need a second approver").body["status"] == "ACCEPTED"
    assert b.propose("invoices are archived for seven years").body["status"] == "ACCEPTED"
    mem = ProjectMemory(p.eng, lambda r: None, clock=p.clock.iso)
    token_a = ids.verify(a.bearer)
    assert [e["text"] for e in mem.read(token_a, a.prj)] == ["expenses above 1000 need a second approver"]
    with pytest.raises(PolicyDenied, match="cross-project"):  # AT-NFR-SE-02: NEGATIVE memory-read-of-another-project-refused
        mem.read(token_a, b.prj)

    # stores: B's signed evidence store, one per project
    rec_b = _gate_record(b.prj, "ARCHITECTURE", "ARC-1")
    with pytest.raises(PolicyDenied, match="refused by the store of"):  # AT-NFR-SE-02: NEGATIVE evidence-of-another-project-refused
        ev.store(a.prj).append_evidence(producer.produce(rec_b))
    ev.store(b.prj).append_evidence(producer.produce(rec_b))
    assert [r["id"] for r in ev.store(b.prj).by_subject({"scope": "GATE_ITEM", "subject": {
        "gate_item": {"gate": "ARCHITECTURE", "item": "ARC-1"}}})] == [rec_b["id"]]
    assert ev.store(a.prj).by_subject({"scope": "GATE_ITEM", "subject": {
        "gate_item": {"gate": "ARCHITECTURE", "item": "ARC-1"}}}) == []


def _verified_baseline(p, ev, proj, repo):
    """The project's own product repository with a verified baseline, recorded as its integration controller records it."""
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
    commit = IF._baseline_repo(repo)
    (repo / "owner.txt").write_text(f"product of {proj.prj}\n")
    commit = _git_in(repo, "add", "-A") or _git_in(repo, "commit", "-qm", "own") or _git_in(repo, "rev-parse", "HEAD")
    rid = proj.task()["requirement_refs"][0]["id"]
    ev.current[proj.prj] = {"requirements": {rid: 1}, "commit": commit}
    eid = ev.append(proj.prj, rid, commit, "PASS", IF.CONTROLLER_OBSERVED)
    p.eng.put_record("verified_baseline", new_id("art"), {
        "project_id": proj.prj, "commit": commit, "tree": _git_in(repo, "rev-parse", f"{commit}^{{tree}}"),
        "verified_commit": commit, "target_branch": "main", "merge_request": "mr-1", "intent": "int_1",
        "config_digest": "sha256:" + "1" * 64, "evidence": [eid], "integration": None,
        "build_artifacts": {f"candidate:{commit}": IF.ART}, "capability_register_digest": "sha256:" + "4" * 64, "sequence": 1},
        project_id=proj.prj, actor=INTEGRATION_CONTROLLER, idempotency_key=f"b1-{proj.prj}")
    return commit


def _git_in(cwd, *a):
    import subprocess
    return subprocess.run(["git", "-c", "user.name=b", "-c", "user.email=b@example.invalid", *a], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


def test_at_nfr_se_02_a_run_never_gets_the_working_folder_of_another_project(two_projects, tmp_path):  # noqa: F811
    """AT-NFR-SE-02, workspaces (independent review, 28 December 2026, question 3): two projects A and B on one composed plane, their
    working folders side by side under one root. What a run mounts (k1_workspace_of over the plane's own IncrementWorkspaces, the port
    the sandbox manager reads) is its own task's folder with its own product. A's run does not get B's folder by a path in the
    task id, by a checkout record that names B's folder, by a link its builder left where its own folder was, or by B's folder
    moved into its place; B's folder and record stay as they were."""
    from asmh.adapters.workspaces import ACTOR, RECORD, k1_workspace_of
    from asmh.core.api import PolicyDenied, PreconditionFailed
    p, ev, _ids, _b2, a, b = two_projects
    root = tmp_path / "workspaces"
    commits = {x.prj: _verified_baseline(p, ev, x, tmp_path / f"repo-{n}") for n, x in (("a", a), ("b", b))}
    ports = {x.prj: p.cp.increment_workspaces(repo=tmp_path / f"repo-{n}", root=root) for n, x in (("a", a), ("b", b))}
    mount = k1_workspace_of(p.store, workspace=lambda task: ports[task["project_id"]](task))
    got = {x.prj: mount(x.run) for x in (a, b)}
    assert got == {a.prj: {"ref": f"inc/{a.impl}", "mode": "rw"}, b.prj: {"ref": f"inc/{b.impl}", "mode": "rw"}}  # AT-NFR-SE-02: POSITIVE each-run-gets-its-own-tasks-working-folder
    own, other = root / got[a.prj]["ref"], root / got[b.prj]["ref"]
    assert (own / "owner.txt").read_text() == f"product of {a.prj}\n" and (other / "owner.txt").read_text() == f"product of {b.prj}\n"
    import subprocess
    assert subprocess.run(["git", "cat-file", "-e", commits[b.prj]], cwd=own, capture_output=True).returncode != 0  # AT-NFR-SE-02: NEGATIVE own-folder-holds-no-object-of-the-other-project
    before = {str(f.relative_to(other)): f.read_bytes() for f in other.rglob("*") if f.is_file()}
    # A's project has no baseline of B: B's product cannot be checked out for A's task either
    with pytest.raises(PolicyDenied):  # AT-NFR-SE-02: NEGATIVE path-to-the-other-folder-as-task-id-refused
        ports[a.prj]({**a.task(), "id": f"../inc/{b.impl}"})
    # the builder of A replaces its folder by a link to B's, or by a copy of B's
    kept = root / "kept-a"
    own.rename(kept)
    own.symlink_to(other)
    with pytest.raises(PreconditionFailed, match="gone or not a self-contained"):  # AT-NFR-SE-02: NEGATIVE link-to-the-other-folder-refused
        mount(a.run)
    own.unlink()
    import shutil
    shutil.copytree(other, own)
    with pytest.raises(PreconditionFailed):  # AT-NFR-SE-02: NEGATIVE the-other-projects-tree-in-the-own-place-refused
        mount(a.run)
    shutil.rmtree(own)
    kept.rename(own)
    assert mount(a.run) == got[a.prj]
    # a rewritten checkout record that names B's folder as the folder of A's task
    with p.store.read() as u:
        checkout_version = u.projections.get(f"record:{RECORD}", a.impl).version
    p.eng.put_record(RECORD, a.impl, {"task_id": a.impl, "ref": f"inc/{b.impl}", "staging": ".staging-x", "mode": "rw",
                                      "baseline_digest": "sha256:" + "0" * 64, "workspace_commit": commits[b.prj], "evidence": []},
                     project_id=a.prj, actor=ACTOR, idempotency_key="forged-checkout", expected_version=checkout_version)
    with pytest.raises(PreconditionFailed, match="not handed out"):  # AT-NFR-SE-02: NEGATIVE rewritten-record-that-names-the-other-folder-refused
        mount(a.run)
    assert mount(b.run) == got[b.prj]
    assert {str(f.relative_to(other)): f.read_bytes() for f in other.rglob("*") if f.is_file()} == before


# ====================================================================================== AT-FR-VR-39 (COMPOSED)
def _product_modules():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_at_audit_product as TPA  # noqa: E402
    import test_product_runtime as TPR  # noqa: E402
    return TPA, TPR


_TPA, _TPR = _product_modules()


@pytest.fixture(scope="module")
def product_plane(tmp_path_factory, producer, verifier):  # noqa: F811
    """D's production verification plane (asmh.sched.integration.plane.verification_plane, merges composed) over the
    composed ControlPlane: its ProductValidation validates the sample product's RELEASE_CANDIDATE in the Docker product
    sandbox (never stubbed; ASMH_REQUIRE_GRADER=1 refuses to skip)."""
    from asmh.sched.integration.plane import verification_plane
    from tests.dev.test_verification_plane import _ports
    tmp = tmp_path_factory.mktemp("l2b-plane")
    (tmp / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp / "ev")
    store = SqliteStateStore(tmp / "plane.db")
    p = IF.Platform(store, evidence=ev)
    IF.to_requirements(p)
    plane = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp, services_of=lambda pid: _TPR.SERVICES))
    svc = plane.product.service(p.prj)
    m = _TPA.at_manifest()
    svc.registry.attest_obligations(m["journeys"] + m["checks"], {"kind": "human", "id": "quinn"})
    svc.registry.register(m, _TPA.REQV, produced_by=_TPA.AGENT)
    fc = _TPA.snapshot(tmp_path_factory.mktemp("l2b-snap"), None)
    sess = svc.validate(fc, "RELEASE_CANDIDATE", _TPA.REQV, environment=_TPA.ENV)
    yield p, plane, svc, sess
    store.close()
    ev.close()


@_TPR.needs_grader
def test_at_fr_vr_39_on_the_composed_plane_the_product_sandbox_is_recorded_and_coding_agents_are_refused(product_plane):
    """AT-FR-VR-39 on the composed verification plane (its ProductValidation over the ControlPlane's durable store, the
    real product in the Docker product sandbox): APV-14 the session the plane records (record:product_validation_session
    in the plane's state store) names runtime PRODUCT_SANDBOX, coding_agent_access false and sandbox {fresh,
    DENY_EXCEPT_DECLARED, the committed install script}; the observed separation is the session's own internal network
    only (no route to the signing service or any other network), non-root, all capabilities dropped, no Docker socket,
    no writable mount; a coding agent's attempt to read the session, its evidence or a protected journey, or to plant
    evidence, through the plane's product store is refused and logged in the tamper-evident access log."""
    from asmh.core.api import PolicyDenied
    from asmh.verify.product_runtime import sandbox_isolated
    from asmh.verify.service import CONTROLLER
    p, plane, svc, sess = product_plane
    agent = _TPA.AGENT
    with p.store.read() as u:
        recs = {thaw(x.data)["record"]["session"]: thaw(x.data)["record"]
                for x in u.projections.list("record:product_validation_session") if x.data.get("project_id") == p.prj}
    assert svc.engine is p.cp.engine and sess.id in recs
    r = recs[sess.id]                                  # the plane's durable record, not the in-memory session
    assert r["runtime"] == "PRODUCT_SANDBOX" and r["coding_agent_access"] is False and \
        r["sandbox"] == {"fresh": True, "network": "DENY_EXCEPT_DECLARED", "install_script": "install.sh"}  # AT-FR-VR-39: POSITIVE composed-session-records-the-product-sandbox
    bundle = svc.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    sep = bundle["separation"]
    assert len(sep["networks"]) == 1 and sandbox_isolated(sep, sep["networks"][0][len("asmh-pv-"):]) == [] and \
        sep["network_internal"] and not sep["docker_socket"] and sep["writable_mounts"] == []  # AT-FR-VR-39: POSITIVE product-sandbox-isolated-with-no-route-out
    svc.store.put(CONTROLLER, "protected_journey", "J-l2b", {"steps": "protected"}, purpose="register journey")
    for kind, item in (("session", sess.id), ("evidence", r["evidence_digest"]), ("protected_journey", "J-l2b")):
        with pytest.raises(PolicyDenied):  # AT-FR-VR-39: NEGATIVE coding-agent-read-of-the-product-sandbox-refused
            svc.store.get(agent, kind, item, purpose="read the expected values")
    with pytest.raises(PolicyDenied):  # AT-FR-VR-39: NEGATIVE coding-agent-evidence-write-refused
        svc.store.put(agent, "evidence", "forged", {"verdict": "PASS"}, purpose="plant evidence")
    refused = {(e.principal, e.kind) for e in svc.store.access_log() if not e.allowed}
    assert {(f"agent_role:{agent['id']}", k) for k in ("session", "evidence", "protected_journey")} <= refused and \
        svc.store.verify_log() == []  # AT-FR-VR-39: NEGATIVE coding-agent-refusals-are-logged
