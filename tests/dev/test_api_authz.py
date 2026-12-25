"""S1.4.5: per-operation API authorization, run versus human tokens, expected binds digest (FR-POL-10; LLD C04.5; K4;
AT-FR-POL-10). Every operation of the frozen OpenAPI document is exercised."""
from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

import pytest

from asmh.core.interfaces import Conflict, NotFound, ValidationError
from asmh.policy.api import ApiAuthorizer, Forbidden, HumanToken, RunToken, openapi, operations
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from tests.dev.test_approvals import World, H

ROOT = Path(__file__).resolve().parents[2]
PRJ2 = "prj_01J00000000000000000000009"
RUN_A, RUN_B = "run_01J0000000000000000000000A", "run_01J0000000000000000000000B"
OPS = operations()
HUMAN_OPS = [o for o in OPS if o.principal == "human"]
RUN_OPS = [o for o in OPS if o.principal == "run"]
KEY = {"Idempotency-Key": "k-12345678"}
ALL_ROLES = frozenset(openapi()["x-asmh-roles"])


def concrete(op, project="prj_01J00000000000000000000000", run=RUN_A, rid="apr_01J00000000000000000000000"):
    return (op.path.replace("{projectId}", project).replace("{runId}", run).replace("{id}", rid)
            .replace("{version}", "1"))


def authorizer(fencing=None, role="owner"):
    fencing = {RUN_A: 7} if fencing is None else fencing
    return ApiAuthorizer(current_fencing=fencing.get, record_role=lambda p, i, f: role)


def owner_everywhere():
    return HumanToken("olivia", ALL_ROLES, {"prj_01J00000000000000000000000": ALL_ROLES})


def test_packaged_openapi_is_the_frozen_k4_contract():
    packaged = (ROOT / "asmh/policy/contracts/openapi.yaml").read_bytes()
    frozen = (ROOT / "design/baseline/05-contracts/openapi.yaml").read_bytes()
    assert hashlib.sha256(packaged).hexdigest() == hashlib.sha256(frozen).hexdigest()
    assert len(operations(openapi())) == 39 and len(RUN_OPS) == 5     # frozen K4: 38 paths, 39 operations
    # the enforced table is the frozen one plus exactly the two CR-0040 and the six CR-0054 and the one CR-0068 overlay operations
    v1 = "/v1/projects/{projectId}/"
    assert len(OPS) == 48 and {(o.method, o.path) for o in OPS} - {(o.method, o.path) for o in operations(openapi())} \
        == {("POST", v1 + "threat-models"), ("POST", v1 + "threat-models/{id}:review"),
            ("GET", v1 + "research/sources"), ("PUT", v1 + "research/sources"), ("POST", v1 + "tasks/{id}:research-depth"),
            ("PUT", v1 + "environments"), ("GET", v1 + "regression-scenarios"),
            ("POST", v1 + "regression-scenarios/{id}:review"), ("POST", v1 + "regression-scenarios/{id}:withdraw")}


def test_chk03_green_on_the_packaged_document_and_live():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    import validate_contracts as V
    M = V.load_model(str(ROOT / "design/baseline"))
    M["openapi"] = copy.deepcopy(openapi())
    assert V.chk03(M) == []
    # checkpoint 30 (owner decision 5): the document the authorizer ENFORCES (frozen + CR-0040 overlay) passes it too
    from asmh.policy.authz import api_request_schema_files, enforced_openapi
    E = {**M, "openapi": copy.deepcopy(enforced_openapi()),
         "schemas": {**M["schemas"], **copy.deepcopy(api_request_schema_files())}}
    assert V.chk03(E) == []
    M["openapi"]["paths"]["/v1/projects/{projectId}/approvals/{id}:grant"]["post"]["x-asmh-permission"].pop(
        "separation_of_duties")
    assert V.chk03(M)                                                  # the check is live, not vacuous


@pytest.mark.parametrize("op", HUMAN_OPS, ids=lambda o: f"{o.method} {o.path}")
def test_at_fr_pol_10_run_token_refused_on_every_human_endpoint(op):
    """Proves AT-FR-SM-03: an adapter (run) credential is refused on every K4 endpoint that is not run-scoped."""
    with pytest.raises(Forbidden, match="run token"):  # AT-FR-SM-03: NEGATIVE run-token-refused-on-human-endpoint | AT-FR-POL-10: NEGATIVE run-token-refused-on-every-human-endpoint
        authorizer().authorize(op.method, concrete(op), RunToken(RUN_A, "prj_01J00000000000000000000000", 7),
                               headers=KEY, body={})


@pytest.mark.parametrize("op", RUN_OPS, ids=lambda o: f"{o.method} {o.path}")
def test_at_fr_pol_10_human_token_refused_on_run_endpoints(op):
    with pytest.raises(Forbidden, match="human tokens are refused"):  # AT-FR-POL-10: NEGATIVE human-token-refused-on-run-endpoint
        authorizer().authorize(op.method, concrete(op), owner_everywhere(), headers=KEY, body={})


@pytest.mark.parametrize("op", RUN_OPS, ids=lambda o: f"{o.method} {o.path}")
def test_run_token_only_for_its_own_run_with_the_current_fencing_token(op):
    """Proves AT-FR-SM-03: an adapter credential is authorised on the K4 run-scoped endpoints, only for its own run and token."""
    az = authorizer()
    with pytest.raises(Forbidden, match="own run"):  # AT-FR-SM-03: NEGATIVE run-token-refused-for-another-run
        az.authorize(op.method, concrete(op, run=RUN_B), RunToken(RUN_A, "prj_01J00000000000000000000000", 7),
                     headers=KEY, body={})
    for stale in (6, 8, True):
        with pytest.raises(Conflict) as e:
            az.authorize(op.method, concrete(op), RunToken(RUN_A, "prj_01J00000000000000000000000", stale),
                         headers=KEY, body={})
        assert e.value.status == 409
    with pytest.raises(Conflict):                                      # ended or unknown run: no current token
        authorizer(fencing={}).authorize(op.method, concrete(op), RunToken(RUN_A, "p", 7), headers=KEY, body={})
    with pytest.raises(ValidationError, match="Idempotency-Key"):     # authorised; the mutation checks follow | AT-FR-SM-03: POSITIVE run-token-authorised-on-run-scoped-endpoint
        az.authorize(op.method, concrete(op), RunToken(RUN_A, "prj_01J00000000000000000000000", 7), body={})


@pytest.mark.parametrize("op", HUMAN_OPS, ids=lambda o: f"{o.method} {o.path}")
def test_every_human_operation_needs_one_of_its_roles_in_scope(op):
    az = authorizer()
    nobody = HumanToken("eve", frozenset(), {})
    with pytest.raises(Forbidden):
        az.authorize(op.method, concrete(op), nobody, headers=KEY, body={})
    allowed = sorted(op.roles) or ["owner"]                            # role_from_record operations: owner here
    role = allowed[0]
    other_project = HumanToken("pat", frozenset(), {PRJ2: frozenset({role})})
    if "{projectId}" in op.path and op.scope != "org" and role != "org_admin":
        with pytest.raises(Forbidden):                                 # the role is held in ANOTHER project
            az.authorize(op.method, concrete(op), other_project, headers=KEY, body={})
    holder = HumanToken("pat", frozenset({role}), {"prj_01J00000000000000000000000": frozenset({role})})
    try:
        res = az.authorize(op.method, concrete(op), holder, headers=KEY, body={})
        assert role in res.roles_used and res.principal == {"id": "pat", "kind": "human"}
    except ValidationError as e:                                       # passed authorization; body schema follows
        assert "request body" in e.detail and op.mutating


@pytest.mark.parametrize("op", [o for o in HUMAN_OPS if o.mutating], ids=lambda o: f"{o.method} {o.path}")
def test_mutating_human_operations_need_an_idempotency_key(op):
    tok = owner_everywhere()
    for headers in ({}, {"Idempotency-Key": "short"}):
        with pytest.raises(ValidationError, match="Idempotency-Key"):
            authorizer().authorize(op.method, concrete(op), tok, headers=headers, body={})


def test_role_from_record_and_unknown_routes():
    tok = HumanToken("olivia", frozenset(), {"prj_01J00000000000000000000000": frozenset({"owner"})})
    path = "/v1/projects/prj_01J00000000000000000000000/approvals/apr_01J00000000000000000000000:grant"
    body = {"expected_binds_digest": "sha256:" + "a" * 64}
    assert authorizer(role="owner").authorize("POST", path, tok, headers=KEY, body=body).roles_used == {"owner"}
    with pytest.raises(Forbidden, match="security_approver"):
        authorizer(role="security_approver").authorize("POST", path, tok, headers=KEY, body=body)
    with pytest.raises(NotFound):
        authorizer(role=None).authorize("POST", path, tok, headers=KEY, body=body)
    with pytest.raises(ValidationError, match="request body"):        # no expected_binds_digest: refused
        authorizer(role="owner").authorize("POST", path, tok, headers=KEY, body={})
    with pytest.raises(NotFound):
        authorizer().authorize("DELETE", path, tok, headers=KEY)
    with pytest.raises(NotFound):
        authorizer().authorize("GET", "/v1/projects/a/b/c/d", tok)
    with pytest.raises(Forbidden, match="no verified identity"):
        authorizer().authorize("GET", "/v1/projects", None)


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def test_at_fr_pol_10_grant_with_a_stale_binds_digest_is_409(store):
    w = World(store)
    rid, _ = w.ask("SPEC")
    rec = w.svc.record(rid)
    az = ApiAuthorizer(current_fencing=lambda r: None,
                       record_role=lambda p, i, f: w.svc.record(i)[f])
    tok = HumanToken("olivia", frozenset(), {rec["project_id"]: frozenset({"owner"})})
    path = f"/v1/projects/{rec['project_id']}/approvals/{rid}:grant"
    stale = {"expected_binds_digest": "sha256:" + "0" * 64}
    ok = az.authorize("POST", path, tok, headers=KEY, body=stale)
    assert ok.operation.separation_of_duties
    with pytest.raises(Conflict) as e:
        w.svc.grant(rid, H(ok.principal["id"]), stale["expected_binds_digest"])
    assert e.value.status == 409  # AT-FR-POL-10: NEGATIVE grant-with-stale-binds-digest-refused-409
    w.svc.grant(rid, H(ok.principal["id"]), rec["binds_digest"])
    assert w.svc.record(rid)["state"] == "GRANTED"  # AT-FR-POL-10: POSITIVE grant-with-current-binds-digest-commits


def test_project_list_is_open_to_any_project_role_but_not_to_nobody():
    """K4: GET /v1/projects needs "any project role"; a caller holding only project roles is allowed (the handler
    filters to its projects). Project roles never stand in for org-only roles on project-less writes."""
    a = authorizer()
    for role in ("reviewer", "contributor", "auditor"):
        tok = HumanToken("pat", frozenset(), {"prj_01J00000000000000000000000": frozenset({role})})
        assert a.authorize("GET", "/v1/projects", tok).principal["id"] == "pat"
    with pytest.raises(Forbidden):
        a.authorize("GET", "/v1/projects", HumanToken("eve", frozenset(), {}))
    smuggled = HumanToken("mal", frozenset(), {"prj_01J00000000000000000000000": frozenset({"org_admin"})})
    with pytest.raises(Forbidden):
        a.authorize("POST", "/v1/projects", smuggled, headers={"Idempotency-Key": "k" * 12}, body={"name": "x"})
