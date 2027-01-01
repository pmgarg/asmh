"""Checkpoint 27, CP26-02 (CR-0025, NFR-PR-06): the phase 1 data restriction is an authoritative admission control.

Owner decision 2026-12-20 (CR-0025): "Maintain the synthetic/public-data-only restriction throughout Phase 1. Do not
claim protection against arbitrary unclassified production data." Checkpoint 26 enforced it only as a side effect of
encryption readiness (ControlPlane._sensitive_prompt_gate): a plane without composed data protection (every
development plane) was not gated at all, and a plane whose protection was proved forwarded a CUSTOMER_DATA prompt to
the private route; nothing bound the run's data to a provenance, and the run's classes were read only when its
gateway was built.

Required (and tested here, on the composed plane, with offline recording transports: zero recorded requests = no
upstream bytes):

* PHASE PROFILE (asmh.core.data_admission, keyed by asmh.core.enablement.RUNTIME_PHASE, raised only by a reviewed code
  change): phase 1 admits only data whose provenance is SYNTHETIC_FIXTURE or PUBLIC and refuses the production class
  CUSTOMER_DATA on every route (development and qualified), whatever the data protection status. No plane field, no
  environment variable and no caller argument selects another profile.
* PROVENANCE BINDING: the project's write-once `record:data_admission`, written only by a human owner of the project
  registered in the plane's trusted directory (ControlPlane.admit_project_data), bound to the project's committed
  request and repository. Checked at every ingress: the runtime start/resume of a run (AdapterManager, before the
  request is built), every model gateway build (model_gateway_for) and EVERY model call (the gateway's admission
  port re-reads the committed state and compares it with what the run was bound to when its gateway was built), the
  dependency controller of a project; the class floor also in B's RoutedGateway itself for every caller.

Trust anchor probes: ABSENT (no admission record), EMPTY (an empty provenance / dataset; an empty record), OLDER COPY
(the project's request changed after admission; a gateway bound to an earlier admission), ALTERED TOGETHER WITH ITS
OWN METADATA (projection data and its binding digest rewritten consistently in the store; a writer that is not a human
owner), ALTERNATE PATH/ROOT (another project's admission copied to this id; provenance declared in the project's or
task's own data; the direct RoutedGateway, the arm-session gateway, the runtime start, the dependency controller).
"""
from __future__ import annotations

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, SqliteStateStore, thaw
from asmh.core.store import projection
from asmh.security.api import RunRequirements
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp25_at_nfr_pr_06 import (MARKER, PRIVATE, PUBLIC, Offline, _body, _gateway_for,
                                              _no_upstream_bytes)
from tests.dev.test_cp26_nfr_pr_06_cr0025 import OK_ENC, _protect

OWNER = IF.OWNER
SRC = RunRequirements(frozenset({"SOURCE_CODE"}))
ADMITTED = ("SYNTHETIC_FIXTURE", "PUBLIC")
FIXTURE = {"description": "expense-approval API synthetic fixture", "source": "tests/dev/test_integration_flow.py"}


def _world(tmp_path, identity_keys, protection):
    """A committed build run (tests/dev/test_integration_flow) on a plane whose data protection is ABSENT (a development
    plane), composed but UNPROVED, or PROVED (the composed encryption check passes)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    ws = IF._workspace(tmp_path)
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), workspace_of=lambda run: ws)
    dp = _protect(p, tmp_path, identity_keys) if protection != "absent" else None
    _, task = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400},
                                   admit=False)       # the flow's project, NOT admitted: each test decides
    p.tick()
    lease = IF.lease_of(p.proj("task", task).data).token
    run = p.proj("task", task).data["current_run_id"]
    if protection == "proved":
        dp.encryption_status = OK_ENC
        assert p.cp.data_protection_problems() == []
    elif protection == "unproved":
        assert p.cp.data_protection_problems()
    return p, task, run, lease


def _store_classes(p, task, classes):
    """The committed task's data classes changed IN THE STORE (bypassing the engine): what a direct alteration, or a
    record written before the engine refused the class, looks like to every later reader."""
    with p.store.transaction() as u:
        t = u.projections.get("task", task)
        u.projections.put(projection("task", task, t.state, t.version, {**thaw(t.data), "data_classes": classes},
                                     t.last_seq))


def _engine_classes(p, task, classes):
    t = p.proj("task", task)
    p.eng.record_data("task", task, {"data_classes": classes}, expected_version=t.version, project_id=p.prj,
                      actor=IF.SVC, note="run data classes")


def _admit(p, provenance="SYNTHETIC_FIXTURE", by=OWNER, dataset=FIXTURE):
    """CR-0029: the attestation of `by` is a statement signed with a SYNTHETIC OWNER_APPROVER key of `by`'s identity
    (registered in the plane's reviewer register for the test); the plane decides whether that signer may admit."""
    from asmh.core.api import sign_data_statement
    from tests.dev.k5_fixtures import trust_synthetic_owner, typed_phrase
    cred = trust_synthetic_owner(p.cp, by["id"])
    packet = p.cp.data_admission_packet(p.prj, provenance=provenance, dataset=dataset)
    return p.cp.admit_project_data(p.prj, sign_data_statement(packet, cred, typed_phrase))


def _call(gw, model="claude-haiku-5-5", **kw):
    return gw.handle("/v1/messages", {}, _body(model, user="refactor the parser", **kw))


# ------------------------------------------------------------------------- protection x provenance x class matrix
@pytest.mark.parametrize("protection", ["absent", "unproved", "proved"])
def test_unclassified_provenance_is_refused_on_every_route_whatever_the_protection(tmp_path, identity_keys,
                                                                                  protection):
    """UNCLASSIFIED (ABSENT probe): the project's data were never admitted. A SOURCE_CODE run gets no model gateway on
    a development plane, an unproved plane or a proved plane; zero upstream requests. Pre-fix: forwarded."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="no data admission"):  # AT-NFR-PR-06: NEGATIVE unadmitted-provenance-refused-on-every-plane
        _call(_gateway_for(p, (PUBLIC, PRIVATE), ups, SRC)({"run_id": run}))
    assert _no_upstream_bytes(ups)


@pytest.mark.parametrize("protection", ["absent", "unproved", "proved"])
@pytest.mark.parametrize("route", ["private", "public"])
def test_customer_data_is_refused_in_phase1_on_every_route_whatever_the_protection(tmp_path, identity_keys,
                                                                                  protection, route):
    """CUSTOMER_DATA (the production class, CR-0025) on a run of an ADMITTED synthetic project: refused on the private
    route that names the class and on the public route, on a development, unproved and PROVED plane; zero upstream
    requests. Pre-fix: the development and the proved plane forwarded the seeded record to the private route."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    _store_classes(p, task, ["CUSTOMER_DATA"])
    routes = (PUBLIC, PRIVATE) if route == "private" else (PUBLIC,)
    ups = {r.name: Offline() for r in routes}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE customer-data-refused-in-phase1-on-every-route
        gw = _gateway_for(p, routes, ups, SRC)({"run_id": run})
        gw.handle("/v1/messages", {}, _body("local-coder-1" if route == "private" else "claude-haiku-5-5"))
    assert _no_upstream_bytes(ups)


@pytest.mark.parametrize("protection", ["absent", "proved"])
def test_customer_data_is_refused_even_on_an_admitted_synthetic_project(tmp_path, identity_keys, protection):
    """The owner admitted the project as SYNTHETIC_FIXTURE; its run's committed task nevertheless carries
    CUSTOMER_DATA (the production class). The provenance attestation does not open the class: refused on the private
    route that names it, zero upstream requests, and the seeded record is in no request."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    _admit(p)
    _store_classes(p, task, ["SOURCE_CODE", "CUSTOMER_DATA"])
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE customer-data-refused-on-admitted-project
        _gateway_for(p, (PUBLIC, PRIVATE), ups, SRC)({"run_id": run}).handle("/v1/messages", {},
                                                                             _body("local-coder-1"))
    assert _no_upstream_bytes(ups)
    assert not any(MARKER.encode() in r[2] for u in ups.values() for r in u.requests)


@pytest.mark.parametrize("protection", ["absent", "unproved", "proved"])
@pytest.mark.parametrize("provenance", ["UNCLASSIFIED", "CUSTOMER_DATA", "PRODUCTION", "", None, "synthetic_fixture"])
def test_a_provenance_outside_the_phase_profile_is_never_admitted(tmp_path, identity_keys, protection, provenance):
    """A provenance outside the phase 1 profile, declared through the project's own data (the API body path) and through
    the owner's attestation: the run gets no gateway (pre-fix: forwarded, provenance never read) and the attestation
    itself is refused, so nothing is admitted."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"data_provenance": provenance}, expected_version=proj.version,
                      project_id=p.prj, actor=IF.SVC, note="requester's declared provenance (not trusted)")
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE provenance-outside-phase-profile-refused
        _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))
    assert _no_upstream_bytes(ups)
    with pytest.raises(PolicyDenied):
        _admit(p, provenance)
    with pytest.raises(PolicyDenied, match="no data admission"):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _no_upstream_bytes(ups)


@pytest.mark.parametrize("protection", ["absent", "unproved", "proved"])
@pytest.mark.parametrize("provenance", ADMITTED)
def test_admitted_synthetic_or_public_data_runs_on_every_plane(tmp_path, identity_keys, protection, provenance):
    """Positive control: a SOURCE_CODE run of a project whose owner admitted it as SYNTHETIC_FIXTURE or PUBLIC runs
    on a development, unproved and proved plane alike (the restriction does not depend on encryption readiness)."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    rec = _admit(p, provenance)
    assert rec["provenance"] == provenance and rec["phase"] == RUNTIME_PHASE
    ups = {"public": Offline()}
    st, _c, _o = _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))
    assert st == 200 and len(ups["public"].requests) == 1  # AT-NFR-PR-06: POSITIVE admitted-synthetic-or-public-run-proceeds-on-every-plane


# ------------------------------------------------------------------------- classification transitions mid-run
def test_customer_data_classification_is_refused_at_the_write(tmp_path, identity_keys):
    """Ingress of the class itself: the engine refuses to record CUSTOMER_DATA as a task's data class in phase 1 (any
    writer, including the control plane's service actor). Pre-fix: recorded."""
    p, task, run, _ = _world(tmp_path, identity_keys, "proved")
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE customer-data-class-refused-at-write
        _engine_classes(p, task, ["SOURCE_CODE", "CUSTOMER_DATA"])
    assert "CUSTOMER_DATA" not in (p.proj("task", task).data.get("data_classes") or ())


@pytest.mark.parametrize("protection", ["absent", "proved"])
def test_a_classification_change_mid_run_stops_the_next_call(tmp_path, identity_keys, protection):
    """The run's gateway was built for SOURCE_CODE; one call is forwarded. The committed task then carries
    CUSTOMER_DATA (store-level change, as the engine refuses the write): the NEXT call on the same gateway is refused
    and nothing more is forwarded. Pre-fix the classes were read only when the gateway was built."""
    p, task, run, _ = _world(tmp_path, identity_keys, protection)
    _engine_classes(p, task, ["SOURCE_CODE"])
    ups = {"public": Offline(), "private": Offline()}
    _admit(p)
    gw = _gateway_for(p, (PUBLIC, PRIVATE), ups, SRC)({"run_id": run})
    assert _call(gw)[0] == 200 and len(ups["public"].requests) == 1
    _store_classes(p, task, ["SOURCE_CODE", "CUSTOMER_DATA"])
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE classification-change-mid-run-refuses-next-call
        _call(gw)
    assert len(ups["public"].requests) == 1 and not ups["private"].requests


def test_a_benign_class_added_mid_run_is_refused_until_a_new_gateway_is_built(tmp_path, identity_keys):
    """A class the route was not chosen for (PROJECT_MEMORY) added to the committed task mid-run: the run's binding no
    longer describes its prompts, so the next call is refused; a gateway built afresh for the new classes runs."""
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    _engine_classes(p, task, ["SOURCE_CODE"])
    _admit(p)
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _call(gw)[0] == 200
    _engine_classes(p, task, ["SOURCE_CODE", "PROJECT_MEMORY"])
    with pytest.raises(PolicyDenied, match="changed"):
        _call(gw)
    assert len(ups["public"].requests) == 1
    assert _call(_gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run}))[0] == 200
    assert len(ups["public"].requests) == 2


# ------------------------------------------------------------------------- alternate routes
def test_direct_routed_gateway_refuses_customer_data_on_its_private_route():
    """ALTERNATE PATH: B's RoutedGateway composed by any caller (no plane: the arm runner, the bench tools, a test):
    the phase 1 class floor is in the gateway itself. Pre-fix: routed to the private route and forwarded."""
    from asmh.security.api import RoutedGateway
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE direct-gateway-refuses-customer-data
        g = RoutedGateway("r-cp27", RunRequirements(frozenset({"CUSTOMER_DATA"})), (PUBLIC, PRIVATE), {}, ups)
        g.handle("/v1/messages", {}, _body("local-coder-1"))
    assert _no_upstream_bytes(ups)


def test_arm_session_gateway_refuses_customer_data():
    """ALTERNATE PATH: the comparison-arm session gateway (asmh.evals SharedControls.gateway) for requirements naming
    CUSTOMER_DATA: refused before anything is forwarded."""
    from asmh.evals.arm_runner import SharedControls, ModelConfiguration
    up = Offline()
    c = SharedControls(engine=None, policy_engine=None, identities=None, routes=(PRIVATE,), ledger={},
                       ledger_run="r-cp27", transports={"private": up},
                       requirements=RunRequirements(frozenset({"CUSTOMER_DATA"})), isolation=None,
                       protected_roots={}, secret_paths=(), model=ModelConfiguration("local-coder-1", 64, "p"),
                       grader=lambda *a: None, candidates=None)
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        c.gateway(0.5).handle("/v1/messages", {}, _body("local-coder-1"))
    assert not up.requests


class _Adapter:
    """A runtime adapter that records whether the control plane ever asked it to start or resume a run."""
    def __init__(self):
        self.calls = []

    def start(self, req):
        self.calls.append(("start", req))
        return {}

    def resume(self, req):
        self.calls.append(("resume", req))
        return {}

    def declare(self):
        # owner decision 3 (CR-0038): the manager reads the runtime's own declaration before any start/resume
        return {"subagents": {"supported": False}, "capabilities": [], "policy_hooks": []}

    def now(self):
        return 0.0


def test_runtime_start_of_an_unadmitted_run_never_reaches_the_adapter(tmp_path, identity_keys):
    """INGRESS: the runtime start of a run whose project was never admitted is refused by the plane's adapter manager
    before the start request (workspace, task, request text) is built or handed to the runtime; the run records a
    POLICY runtime error. Pre-fix: the request was built and the adapter started."""
    p, task, run, lease = _world(tmp_path, identity_keys, "absent")
    ad, built = _Adapter(), []

    def builder(run_id, op, key):
        built.append(op)
        return {"idempotency_key": key, "lease": {"fencing_token": lease}, "new_lease": {"fencing_token": lease}}
    m = p.cp.runtime_path(adapters={"": ad}, probes=None, sandbox=None, request_builder=builder)
    m.handle("runtime.start", run, lease)
    assert not ad.calls and "start" not in built  # AT-NFR-PR-06: NEGATIVE unadmitted-run-start-never-reaches-runtime


def test_runtime_start_of_an_admitted_run_reaches_the_adapter(tmp_path, identity_keys):
    p, task, run, lease = _world(tmp_path, identity_keys, "absent")
    _admit(p, "PUBLIC")
    ad = _Adapter()

    def builder(run_id, op, key):
        return {"idempotency_key": key, "lease": {"fencing_token": lease}}
    m = p.cp.runtime_path(adapters={"": ad}, probes=None, sandbox=None, request_builder=builder)
    m.handle("runtime.start", run, lease)
    assert [c[0] for c in ad.calls] == ["start"]


def test_dependency_controller_refuses_an_unadmitted_project(tmp_path, identity_keys):
    """ALTERNATE PATH: B's dependency path brings packages into the project's workspace; a project whose data were
    never admitted in phase 1 gets none (composition refused)."""
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    from unittest.mock import MagicMock
    p.cp.policy_engine = MagicMock()        # a composed policy engine (never consulted: refused before any policy use)
    with pytest.raises(PolicyDenied, match="no data admission"):  # AT-NFR-PR-06: NEGATIVE unadmitted-project-gets-no-dependency-path
        p.cp.dependency_controller(p.prj, registry=MagicMock(), org=MagicMock(), admission_policy={},
                                   wheelhouse=MagicMock())
    assert not p.cp.policy_engine.mock_calls


# ------------------------------------------------------------------------- trust anchor probes
def test_trust_anchor_absent_and_empty(tmp_path, identity_keys):
    """ABSENT: no record -> refused. EMPTY: an empty dataset is not an attestation; an empty record written straight
    into the store is refused at use."""
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    assert p.cp.data_admission_problems(p.prj)
    with pytest.raises(PolicyDenied):
        _admit(p, dataset={})
    with p.store.transaction() as u:
        u.projections.put(projection("record:data_admission", p.prj, "RECORDED", 1, {}, 1))
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _no_upstream_bytes(ups)


def test_trust_anchor_only_a_human_owner_of_the_project_admits_once(tmp_path, identity_keys):
    """WRITER: an agent principal holding the owner role, a human who is not an owner, the control plane's service
    actor, and an owner of the directory who is not an owner of THIS project: refused. A second attestation (a rewrite
    or a widening) is refused by the engine: the record is written once."""
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    for who in ({"id": "builder-1", "kind": "agent_role"}, IF.PO, IF.SVC, {"id": "builder-1", "kind": "human"}):
        with pytest.raises(PolicyDenied):
            _admit(p, by=who)
    _admit(p)
    with pytest.raises(PolicyDenied):
        _admit(p, "PUBLIC")
    with pytest.raises(PolicyDenied):
        p.eng.put_record("data_admission", p.prj, {"provenance": "PUBLIC"}, project_id=p.prj, actor=OWNER,
                         idempotency_key="rewrite", expected_version=1)


def test_trust_anchor_older_copy(tmp_path, identity_keys):
    """OLDER COPY: the admission is bound to the project's request when it was admitted; after the project's request
    changes, the old admission no longer admits it. A gateway built under one admission stops when the record it was
    bound to is replaced in the store by another (even a well-formed one)."""
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    _admit(p)
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _call(gw)[0] == 200
    proj = p.proj("project", p.prj)
    ref = dict(thaw(proj.data["request_ref"]), digest="sha256:" + "e" * 64)
    p.eng.record_data("project", p.prj, {"request_ref": ref}, expected_version=proj.version, project_id=p.prj,
                      actor=IF.SVC, note="request revised")
    with pytest.raises(PolicyDenied, match="changed"):
        _call(gw)
    with pytest.raises(PolicyDenied, match="changed"):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert len(ups["public"].requests) == 1


def test_trust_anchor_altered_with_its_own_metadata(tmp_path, identity_keys):
    """ALTERED TOGETHER WITH ITS METADATA: the admission projection rewritten in the store to PUBLIC with a binding
    digest recomputed to match: refused, because the record no longer equals the after-state of its own hash-chained
    event (the attested write)."""
    from asmh.core.api import record_digest
    p, task, run, _ = _world(tmp_path, identity_keys, "absent")
    _admit(p)
    with p.store.transaction() as u:
        cur = u.projections.get("record:data_admission", p.prj)
        data = thaw(cur.data)
        data["provenance"] = "PUBLIC"
        body = {k: v for k, v in data.items() if k not in ("binding_digest", "project_id")}
        data["binding_digest"] = record_digest(body)
        u.projections.put(projection("record:data_admission", p.prj, cur.state, cur.version, data, cur.last_seq))
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied, match="event"):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _no_upstream_bytes(ups)


def test_trust_anchor_alternate_root(tmp_path, identity_keys):
    """ALTERNATE ROOT: a valid admission of another project on another plane copied under this project's id (its data
    and its log position): refused (the record is not what this store's event at that position wrote). Provenance
    declared in the task's own data: ignored (not the admission record)."""
    a, _t, _r, _ = _world(tmp_path / "a", identity_keys, "absent")
    _admit(a)
    with a.store.read() as u:
        other = u.projections.get("record:data_admission", a.prj)
    p, task, run, _ = _world(tmp_path / "b", identity_keys, "absent")
    t = p.proj("task", task)
    p.eng.record_data("task", task, {"data_provenance": "SYNTHETIC_FIXTURE"}, expected_version=t.version,
                      project_id=p.prj, actor=IF.SVC, note="task's own claim (not trusted)")
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied, match="no data admission"):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    data = {**thaw(other.data), "project_id": p.prj,
            "subject": {**thaw(other.data)["subject"], "project_id": p.prj}}
    with p.store.transaction() as u:
        u.projections.put(projection("record:data_admission", p.prj, other.state, other.version, data,
                                     other.last_seq))
    with pytest.raises(PolicyDenied, match="not valid"):
        _gateway_for(p, (PUBLIC,), ups, SRC)({"run_id": run})
    assert _no_upstream_bytes(ups)
