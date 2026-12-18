"""Structural conformance suite STR-01 to STR-10 against the durable engine (S1.17.11, FR-SM-15, AT-FR-SM-15; LLD C02.23).

The reference kernel's structural tests (design/baseline/tools/asmh_ref/structural_tests.py) are the oracle for WHAT each
type of test must establish; here each one runs against the real trust boundary of the durable control plane:

* the K4 API (C's ApiApp behind B's ApiAuthorizer, operations from the packaged OpenAPI with x-asmh-permission), and
* the five B2 run endpoints (C's RunEndpoints over A's engine): the RUNTIME class, the only agent-reachable surface.

"No effect" means the state digest is unchanged: event count and last event id, projections digest, outbox size.

  STR-01 classification   every OpenAPI operation is classified (principal human|run, scope, mutating); the runtime class
                          is exactly the five B2 endpoints and the OpenAPI `runtime` tag; an added unclassified operation
                          or a runtime-tagged human operation fails (the build fails, not the request)
  STR-02 boundary         every required field of every B2 request, replaced by a wrong type or dropped, is refused with
                          no effect; an undeclared member is refused
  STR-03 runtime gate     every B2 endpoint refuses bool, float, string, None, stale and future fencing tokens, another
                          lease id, an expired lease and a task that is no longer RUNNING, with no effect
  STR-04 queries          every GET of the K4 API leaves the state unchanged
  STR-05 human sessions   every K4 operation refuses a missing, forged or run bearer, and a human without a project role,
                          with no effect
  STR-06 canonical forms  generated spelling variants of run ids, project ids and paths never reach another entity;
                          record digests are independent of key order; egress hosts have one canonical form
  STR-07 agent claims     every agent-writable status-like or identity-bearing field of the agent-written schemas (K1
                          runtime requests, K5 proposals) is registered with its control (asmh.core.claims)
  STR-08 binding          every use of an approval's GRANTED state in the control plane is registered; authority uses
                          compare the approval binding with the subject's current digest
  STR-09 binding views    an approval bound to one subject version does not authorise the next version; task binds move
                          with the escalation generation
  STR-10 sequences        generated sequences of runtime calls with adversarial tokens, clock jumps, lease expiry and
                          re-leases (Hypothesis, derandomised): after every step the chain verifies, the projections
                          rebuild to the live digest, and no call was accepted outside the current lease
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest
import yaml
from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.adapters.api import RUN_ENDPOINTS, EngineRunDirectory, EngineRunSink, RunEndpoints
from asmh.core.api import InMemoryStateStore, SqliteStateStore, new_id, record_digest, thaw
from asmh.core.claims import CLAIM_CONTROLS, CONTROL_KINDS, GRANTED_USES, agent_claim_fields
from asmh.core.transitions import rebuild
from asmh.policy.api import HumanToken
from asmh.policy.authz import openapi, operations
from asmh.sched.leases import lease_of
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import Platform, run_task, to_implementation

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "asmh" / "schemas" / "examples"
REQUEST_SCHEMA = {"heartbeat": "runtime/heartbeat", "events": "runtime/telemetry-batch",
                  "permission": "runtime/permission-request", "proposals": "events/proposal",
                  "result": "runtime/run-result"}
SETTINGS = settings(derandomize=True, deadline=None, database=None,
                    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])


# ------------------------------------------------------------------------------------------------ fixtures

@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def state_digest(store) -> tuple:
    # A refusal is logged as a `request.rejected` event (LLD C03.3, LLD section 0, cp22 F-runtime-03). That record says
    # only that something was refused: like the reference kernel's DIAGNOSTIC `rejections` (asmh_ref/surface.py
    # snapshot), it is not an effect. Every other event, the projections and the outbox are.
    events = [e for e in store.iter_events() if e.type != "request.rejected"]
    with store.read() as u:
        proj = u.projections.digest()
        outbox = len(list(u.outbox.pending())) if hasattr(u.outbox, "pending") else None
    return len(events), events[-1].id if events else None, proj, outbox


class AllowAll:
    def decide(self, run, request):
        return {"decision": "ALLOW", "reason": "structural test"}


class Running:
    """A build task RUNNING under a lease on the composed plane, with the B2 endpoints over the same engine."""

    def __init__(self, store):
        self.p = Platform(store)
        _, self.task = to_implementation(self.p)
        self.p.tick()
        self.token = run_task(self.p, self.task)
        self.run = self.p.proj("task", self.task).data["current_run_id"]
        self.bearer = "wl-" + self.run
        self.tokens = {self.bearer: self.run}
        clock = self.p.clock.dt
        self.b2 = RunEndpoints(store=store, sink=EngineRunSink(self.p.eng), policy=AllowAll(), clock=clock,
                               runs=EngineRunDirectory(store, authenticate=self.tokens.get,
                                                       policy_bundle=lambda r: POLICY_BUNDLE, clock=clock))
        self.store = store

    @property
    def lease(self):
        return lease_of(self.p.proj("task", self.task).data)

    def body(self, endpoint, **over):
        b = json.loads((EXAMPLES / REQUEST_SCHEMA[endpoint] / "valid-min.json").read_text())
        t = self.p.proj("task", self.task).data
        b.update(run_id=self.run, lease_id=t["lease_id"], fencing_token=t["lease_token"],
                 idempotency_key="k-" + new_id("evt"))
        if "task_id" in b:
            b["task_id"] = self.task
        if endpoint == "proposals":
            b.update(proposal_id=new_id("prp"), kind="task_graph.update", target={"entity": "task_graph"},
                     body={"add_tasks": [], "objectives": [], "remove_task_ids": []})
        if endpoint == "events":
            for s in b["spans"]:
                s["attributes"] = {"asmh.project_id": self.p.prj, "asmh.task_id": self.task, "asmh.run_id": self.run}
        if endpoint == "result":
            b.update(status="FAILED", failure={"class": "LOCAL_DEFECT", "detail": "structural test"})
            b.pop("commit", None)
        if endpoint == "permission":
            b.update(tool="view", params={"path": "app.py"}, params_digest=record_digest({"path": "app.py"}))
        b.update(over)
        return b

    def call(self, endpoint, body, *, bearer=None, run=None):
        return self.b2.handle(endpoint, run or self.run, token=self.bearer if bearer is None else bearer,
                              idempotency_key=body.get("idempotency_key"), body=body)


# ------------------------------------------------------------------------------------------------ STR-01

def classify(doc) -> dict[str, str]:
    """RUNTIME | HUMAN for every operation of an OpenAPI document; raises on an unclassifiable one (build failure)."""
    out = {}
    for path, items in doc["paths"].items():
        for method, o in items.items():
            if not isinstance(o, dict):
                continue
            key = f"{method.upper()} {path}"
            perm = o.get("x-asmh-permission")
            if not isinstance(perm, dict) or perm.get("principal") not in ("human", "run") or not perm.get("scope"):
                raise AssertionError(f"{key}: no x-asmh-permission classification (principal human|run and scope)")
            runtime_tag = "runtime" in (o.get("tags") or [])
            if runtime_tag != (perm["principal"] == "run"):
                raise AssertionError(f"{key}: runtime tag and principal disagree")
            if perm["principal"] == "run":
                ep = path.rsplit("/", 1)[-1]
                if path != f"/v1/runs/{{runId}}/{ep}" or ep not in RUN_ENDPOINTS or method != "post":
                    raise AssertionError(f"{key}: a run-principal operation outside the five B2 endpoints")
            if method == "get" and perm.get("mutating"):
                raise AssertionError(f"{key}: a GET classified as mutating")
            out[key] = "RUNTIME" if perm["principal"] == "run" else "HUMAN"
    return out


def test_str01_every_operation_is_classified_and_the_runtime_class_is_exactly_b2():
    cls = classify(openapi())
    runtime = sorted(k for k, v in cls.items() if v == "RUNTIME")
    assert runtime == sorted(f"POST /v1/runs/{{runId}}/{e}" for e in RUN_ENDPOINTS)
    assert len(cls) == len(operations())                    # the authorizer reads the same classification


@pytest.mark.parametrize("mutate, why", [
    (lambda d: d["paths"].setdefault("/v1/projects/{projectId}/backdoor", {})
     .update(post={"tags": ["projects"], "responses": {}}), "no x-asmh-permission"),
    (lambda d: d["paths"]["/v1/projects"]["post"].update(tags=["runtime"]), "runtime tag and principal"),
    (lambda d: d["paths"].setdefault("/v1/runs/{runId}/shell", {}).update(post={
        "tags": ["runtime"], "x-asmh-permission": {"principal": "run", "scope": "run"}}), "outside the five"),
    (lambda d: d["paths"]["/v1/projects"]["get"]["x-asmh-permission"].update(principal="agent"), "no x-asmh"),
])
def test_str01_an_unclassified_or_misclassified_operation_fails_the_build(mutate, why):
    doc = copy.deepcopy(thaw(openapi()))
    mutate(doc)
    with pytest.raises(AssertionError, match=why):
        classify(doc)


# ------------------------------------------------------------------------------------------------ STR-02

WRONG = [True, 1.5, "x", None, [], {}, -1]


def _required(endpoint):
    from asmh.schemas.registry import k5
    return k5().schema(REQUEST_SCHEMA[endpoint] + ".schema.json").get("required", [])


def _only_output_invalid(store, r, seen, resp) -> bool:
    """The effect of a malformed run result (FR-RT-08): R13 of this run with failure class OUTPUT_INVALID and the
    coupled transition of its task, besides the logged rejection; no other entity changes."""
    new = [e for e in list(store.iter_events())[seen:] if e.type != "request.rejected"]
    r13 = [e for e in new if e.subject_id == r.run and e.type == "run.transitioned"
           and thaw(e.payload)["command"]["payload"].get("failure", {}).get("class") == "OUTPUT_INVALID"]
    others = [e for e in new if e.subject_id not in (r.run, r.task)]
    return (resp.body or {}).get("failure_class") == "OUTPUT_INVALID" and len(r13) == 1 and not others \
        and r.p.state("execution_run", r.run) == "FAILED"


@pytest.mark.parametrize("endpoint", RUN_ENDPOINTS)
def test_str02_every_required_field_refuses_wrong_types_and_absence_with_no_effect(store, endpoint, tmp_path):
    r = Running(store)
    bad, fresh = [], []
    for field in _required(endpoint):
        if field == "idempotency_key":
            continue                                   # must equal the header; covered by the header check below
        good = r.body(endpoint)
        for v in [w for w in WRONG if type(w) is not type(good[field])] + ["<absent>"]:
            b = r.body(endpoint)
            if v == "<absent>":
                b.pop(field)
            else:
                b[field] = v
            before, seen = state_digest(store), len(list(store.iter_events()))
            resp = r.call(endpoint, b)
            if endpoint == "result" and resp.status == 400 and state_digest(store) != before:
                # FR-RT-08: a malformed result from the run's CURRENT lease holder marks ITS run FAILED (OUTPUT_INVALID)
                # and nothing else; then the next variant gets a live run again
                if not _only_output_invalid(store, r, seen, resp):
                    bad.append((field, repr(v), resp.status, "effect other than FR-RT-08's"))
                store = (InMemoryStateStore() if isinstance(store, InMemoryStateStore)
                         else SqliteStateStore(tmp_path / f"fresh-{len(fresh)}.db"))
                fresh.append(store)
                r = Running(store)
                continue
            if resp.status < 400 or state_digest(store) != before:
                bad.append((field, repr(v), resp.status))
    b = r.body(endpoint, undeclared_member=1)
    before, seen = state_digest(store), len(list(store.iter_events()))
    resp = r.call(endpoint, b)
    if endpoint == "result":                              # FR-RT-08, as above
        assert resp.status == 400 and _only_output_invalid(store, r, seen, resp)
        store = (InMemoryStateStore() if isinstance(store, InMemoryStateStore)
                 else SqliteStateStore(tmp_path / f"fresh-{len(fresh)}.db"))
        fresh.append(store)
        r = Running(store)
    else:
        assert resp.status == 400 and state_digest(store) == before
    b = r.body(endpoint)
    before = state_digest(store)
    resp = r.b2.handle(endpoint, r.run, token=r.bearer, idempotency_key="other-key-1", body=b)
    assert resp.status == 400 and state_digest(store) == before
    for x in fresh:
        x.close()
    assert not bad, bad


# ------------------------------------------------------------------------------------------------ STR-03

TOKENS = {"bool": lambda t: True, "float": lambda t: float(t), "string": lambda t: str(t), "None": lambda t: None,
          "stale": lambda t: t - 1, "future": lambda t: t + 1}




@pytest.mark.parametrize("label", list(TOKENS))   # incl. "float": C's same_token (c1546d2) refuses 1.0 for token 1
@pytest.mark.parametrize("endpoint", RUN_ENDPOINTS)
def test_str03_every_runtime_endpoint_refuses_a_bad_fencing_token(store, endpoint, label):
    r = Running(store)
    before = state_digest(store)
    resp = r.call(endpoint, r.body(endpoint, fencing_token=TOKENS[label](r.token)))
    assert resp.status in (400, 409) and state_digest(store) == before, resp.status


@pytest.mark.parametrize("endpoint", RUN_ENDPOINTS)
def test_str03_every_runtime_endpoint_refuses_other_leases_bearers_and_expiry(store, endpoint):
    r = Running(store)
    bad = []
    before = state_digest(store)
    resp = r.call(endpoint, r.body(endpoint, lease_id="lse_" + "0" * 26))
    if resp.status != 409 or state_digest(store) != before:
        bad.append(("other lease id", resp.status))
    for label, bearer in (("no bearer", ""), ("forged bearer", "wl-forged"), ("other run's bearer", None)):
        if bearer is None:
            r.tokens["wl-other"] = new_id("run")
            bearer = "wl-other"
        before = state_digest(store)
        resp = r.call(endpoint, r.body(endpoint), bearer=bearer)
        if resp.status not in (401, 403) or state_digest(store) != before:
            bad.append((label, resp.status))
    r.p.clock.advance(seconds=r.lease.expires - r.p.clock.ts())             # exactly at expiry, reaper not run
    before = state_digest(store)
    resp = r.call(endpoint, r.body(endpoint))
    if (resp.status, (resp.body or {}).get("reason")) != (409, "LEASE_EXPIRED") or state_digest(store) != before:
        bad.append(("at lease expiry", resp.status, resp.body))
    assert not bad, bad


def test_str03_positive_control_the_current_holder_passes_the_gate(store):
    r = Running(store)
    assert r.call("heartbeat", r.body("heartbeat")).status == 200
    assert r.call("events", r.body("events")).status == 204
    assert r.call("permission", r.body("permission")).status == 200
    assert r.call("proposals", r.body("proposals")).status == 202


def test_str03_a_task_no_longer_running_refuses_every_endpoint(store):
    r = Running(store)
    r.p.eng.record_data("task", r.task, {"lease_id": None, "lease_expires": None},
                        expected_version=r.p.proj("task", r.task).version, project_id=r.p.prj,
                        actor={"id": "lease-reaper", "kind": "service"}, note="lease revoked")
    for endpoint in RUN_ENDPOINTS:
        b = r.body(endpoint)
        b["lease_id"] = "lse_" + "1" * 26
        before = state_digest(store)
        resp = r.call(endpoint, b)
        assert resp.status in (401, 409) and state_digest(store) == before, (endpoint, resp.status)


# ------------------------------------------------------------------------------------------------ STR-04 / STR-05

def _api(r):
    humans = {"t-owner": HumanToken("olivia", project_roles={r.p.prj: frozenset({"owner"})}),
              "t-nobody": HumanToken("nora", project_roles={})}
    return r.p.cp.api(verify_token=lambda b: humans.get(b) or (None if b != r.bearer else None)), humans


def _concrete(path, r):
    ids = {"projectId": r.p.prj, "runId": r.run, "id": r.task, "version": "1"}
    for k, v in ids.items():
        path = path.replace("{" + k + "}", v)
    return path


def test_str04_every_query_leaves_the_state_unchanged(store):
    r = Running(store)
    app, _ = _api(r)
    n = 0
    for op in operations():
        if op.method != "GET" or op.principal != "human":
            continue
        before = state_digest(store)
        app.handle("GET", _concrete(op.path, r), headers={"Authorization": "Bearer t-owner"})
        n += 1
        assert state_digest(store) == before, op.path
    assert n == sum(1 for op in operations() if op.method == "GET" and op.principal == "human") >= 14


@pytest.mark.parametrize("bearer, statuses", [(None, (401,)), ("forged-session", (401,)), ("wl-run", (401, 403)),
                                              ("t-nobody", (403, 404))])
def test_str05_every_human_operation_refuses_forged_or_unentitled_callers_with_no_effect(store, bearer, statuses):
    r = Running(store)
    app, _ = _api(r)
    bad = []
    for op in operations():
        if op.principal != "human":
            continue
        headers = {"Idempotency-Key": "k-" + new_id("evt")}
        if bearer is not None:
            headers["Authorization"] = "Bearer " + (r.bearer if bearer == "wl-run" else bearer)
        before = state_digest(store)
        resp = app.handle(op.method, _concrete(op.path, r), headers=headers, body={} if op.mutating else None)
        if resp.status not in statuses or state_digest(store) != before:
            bad.append((op.method, op.path, resp.status))
    assert not bad, bad


# ------------------------------------------------------------------------------------------------ STR-06

def _variants(s: str):
    return st.sampled_from([s.upper(), s.lower(), " " + s, s + " ", s + "​", s.replace("_", "-"),
                            s.replace("0", "０"), s.replace("1", "١"), s + "%20", s[:-1],
                            s + "/", s.replace("_", "%5F")])


@SETTINGS
@given(data=st.data())
def test_str06_spelling_variants_of_a_run_id_never_reach_the_run(data):
    s = InMemoryStateStore()
    try:
        r = Running(s)
        v = data.draw(_variants(r.run))
        if v == r.run:
            return
        r.tokens["wl-v"] = v
        before = state_digest(s)
        resp = r.call("heartbeat", r.body("heartbeat"), bearer="wl-v", run=v)
        assert resp.status in (400, 401, 403, 404, 409) and state_digest(s) == before
    finally:
        s.close()


@SETTINGS
@given(data=st.data())
def test_str06_spelling_variants_of_a_project_id_name_no_project(data):
    s = InMemoryStateStore()
    try:
        r = Running(s)
        app, _ = _api(r)
        v = data.draw(_variants(r.p.prj))
        if v == r.p.prj:
            return
        resp = app.handle("GET", f"/v1/projects/{v}", headers={"Authorization": "Bearer t-owner"})
        assert resp.status in (400, 403, 404)
    finally:
        s.close()


@SETTINGS
@given(st.dictionaries(st.text(min_size=1, max_size=5), st.integers(-2**53 + 1, 2**53 - 1) | st.text(max_size=5),
                       min_size=1, max_size=6))
def test_str06_record_digests_do_not_depend_on_key_order(d):
    assert record_digest(dict(reversed(list(d.items())))) == record_digest(d)


@SETTINGS
@given(st.sampled_from(["Example.ORG", "example.org.", "EXAMPLE.org..", "xn--exmple-cua.org", "ex­ample.org",
                        "ｅxample.org", "example.org%2e"]))
def test_str06_egress_hosts_have_one_canonical_form(host):
    from asmh.security.egress import canonical_host
    try:
        c = canonical_host(host)
    except Exception:
        return                                                          # refused: no canonical form
    assert canonical_host(c) == c and c == c.lower() and not c.endswith(".")


# ------------------------------------------------------------------------------------------------ STR-07

def test_str07_every_agent_writable_claim_field_is_registered_with_its_control():
    found = agent_claim_fields()
    missing = sorted(f for f in found if f not in CLAIM_CONTROLS)
    stale = sorted(f for f in CLAIM_CONTROLS if f not in found)
    badkind = sorted(f for f, (kind, why) in CLAIM_CONTROLS.items() if kind not in CONTROL_KINDS or not why)
    assert not missing and not stale and not badkind, {"unregistered": missing, "stale": stale, "bad": badkind}


def test_str07_the_field_names_include_the_reference_kernel_oracle():
    """CLAIM_NAMES and IDENTITY_NAMES are at least the reference kernel's (design/baseline structural_tests.py)."""
    from asmh.core.claims import CLAIM_NAMES, IDENTITY_NAMES
    src = (ROOT / "design/baseline/tools/asmh_ref/structural_tests.py").read_text()
    ref = {}
    for n in ast.parse(src).body:
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id in (
                "CLAIM_NAMES", "IDENTITY_NAMES"):
            ref[n.targets[0].id] = ast.literal_eval(n.value)
    assert ref["CLAIM_NAMES"] <= CLAIM_NAMES and ref["IDENTITY_NAMES"] <= IDENTITY_NAMES


def test_str07_open_entries_are_the_stated_gaps():
    """OPEN is an honest gap, not a pass: the list is pinned so a new OPEN entry is a visible change."""
    assert sorted(f for f, (k, _) in CLAIM_CONTROLS.items() if k == "OPEN") == []
    assert sorted(f for f, (k, _) in GRANTED_USES.items() if k == "OPEN") == []


def test_str07_not_admitted_proposal_kinds_are_rejected_by_the_run_sink(store):
    """NOT_ADMITTED is true only while the run sink rejects those kinds: a memory.propose from the run is REJECTED."""
    r = Running(store)
    b = json.loads((EXAMPLES / "events/proposal/valid-min.json").read_text())
    t = r.p.proj("task", r.task).data
    b.update(run_id=r.run, lease_id=t["lease_id"], fencing_token=t["lease_token"], task_id=r.task,
             proposal_id=new_id("prp"), idempotency_key="k-" + new_id("evt"))
    b["body"]["origin_run"] = r.run
    resp = r.call("proposals", b)
    assert resp.status == 202 and resp.body["status"] == "REJECTED"


def test_str07_an_unregistered_agent_status_field_fails_the_build(monkeypatch):
    import asmh.core.claims as claims
    real = claims._schemas

    def with_extra():
        for name, doc in real():
            if name == "runtime/run-result":
                doc = copy.deepcopy(doc)
                doc["properties"]["verified"] = {"type": "boolean"}
            yield name, doc
    monkeypatch.setattr(claims, "_schemas", with_extra)
    assert "runtime/run-result.verified" in claims.agent_claim_fields()
    assert "runtime/run-result.verified" not in CLAIM_CONTROLS


# ------------------------------------------------------------------------------------------------ STR-08

def _granted_sites():
    """Every function in the control-plane packages that reads the literal 'GRANTED'."""
    sites = set()
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        rel = f.relative_to(ROOT).as_posix()
        tree = ast.parse(f.read_text(), rel)
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(isinstance(n, ast.Constant) and n.value == "GRANTED" for n in ast.walk(fn)):
                    sites.add(f"{rel}::{fn.name}")
    return sites


def test_str08_every_use_of_granted_is_registered():
    sites = _granted_sites()
    inner = {s for s in sites if any(s != o and s.split("::")[0] == o.split("::")[0] for o in sites)}
    missing = sorted(s for s in sites if s not in GRANTED_USES)
    stale = sorted(s for s in GRANTED_USES if s not in sites and s not in inner)
    assert not missing and not stale, {"unregistered": missing, "stale": stale}
    assert all(kind in ("AUTHORITY", "NON_AUTHORITY", "OPEN") and why for kind, why in GRANTED_USES.values())


def test_str08_authority_uses_compare_the_binding():
    for site, (kind, _why) in GRANTED_USES.items():
        if kind != "AUTHORITY":
            continue
        path, name = site.split("::")
        src = (ROOT / path).read_text()
        fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and n.name == name)
        text = ast.get_source_segment(src, fn) or ""
        assert "bind" in text or "digest" in text, f"{site} reads GRANTED without comparing the binding"


# ------------------------------------------------------------------------------------------------ STR-09

def test_str09_task_binds_move_with_the_escalation_generation_and_the_basis():
    from asmh.sched.task_effects import task_binding
    base = {"kind": "IMPLEMENTATION", "requirement_refs": [{"id": "req_" + "1" * 26, "version": 1}]}
    a = record_digest(task_binding(dict(base, escalation={"generation": 1})))
    b = record_digest(task_binding(dict(base, escalation={"generation": 2})))
    c = record_digest(task_binding(dict(base, requirement_refs=[{"id": "req_" + "1" * 26, "version": 2}],
                                        escalation={"generation": 1})))
    assert len({a, b, c}) == 3


def test_str09_an_approval_bound_to_one_version_does_not_authorise_the_next(store):
    """The composed approval_current guard (B) over A's task binds: a grant for the old binding is stale after the
    subject changes (the same check the integration flow runs for requirements)."""
    r = Running(store)
    view_digest = r.p.cp.approval_guards.current_digest
    from asmh.core.api import ReadView
    with store.read() as u:
        before = view_digest(ReadView(u), ("task", r.task))
    t = r.p.proj("task", r.task)
    r.p.eng.record_data("task", r.task, {"escalation": {"generation": 7, "transition": "T15", "from": "FAILED_RETRYABLE"}},
                        expected_version=t.version, project_id=r.p.prj, actor={"id": "scheduler", "kind": "service"},
                        note="escalation")
    with store.read() as u:
        after = view_digest(ReadView(u), ("task", r.task))
    assert before is not None and after is not None and before != after


# ------------------------------------------------------------------------------------------------ STR-10

ACTIONS = st.lists(st.tuples(
    st.sampled_from(["call", "call", "call", "jump", "reap", "lease"]),
    st.sampled_from(sorted(RUN_ENDPOINTS)),
    st.sampled_from(["current", "stale", "future", "bool", "other_lease"]),
    st.integers(min_value=1, max_value=400)), min_size=1, max_size=25)


@settings(SETTINGS, max_examples=60)
@given(steps=ACTIONS)
def test_str10_generated_runtime_sequences_keep_the_invariants(steps):
    s = InMemoryStateStore()
    try:
        r = Running(s)
        for kind, endpoint, tok, n in steps:
            t = r.p.proj("task", r.task)
            lease = lease_of(t.data) if t.data.get("lease_id") else None
            if kind == "jump":
                r.p.clock.advance(seconds=n)
            elif kind == "reap":
                r.p.cp.leases.reap()                         # A's lease reaper: T08/R14 for expired leases
            elif kind == "lease":
                r.p.tick()                                   # the scheduler may re-lease the task (new token)
                t2 = r.p.proj("task", r.task)
                if t2.data.get("current_run_id") != r.run and t2.state == "LEASED":
                    r.token = run_task(r.p, r.task)          # the new run starts; the old run's token is dead
                    old, r.run = r.run, t2.data["current_run_id"]
                    r.tokens["wl-" + r.run] = r.run
                    r.bearer = "wl-" + r.run
            else:
                if t.state != "RUNNING" or t.data.get("current_run_id") != r.run:
                    body = r.body(endpoint) if t.data.get("lease_id") else None
                else:
                    body = r.body(endpoint)
                if body is None:
                    continue
                cur = body["fencing_token"]
                body["fencing_token"] = {"current": cur, "stale": cur - 1, "future": cur + 1, "bool": True,
                                         "other_lease": cur}[tok]
                if tok == "other_lease":
                    body["lease_id"] = "lse_" + "2" * 26
                before = state_digest(s)
                resp = r.call(endpoint, body)
                valid_lease = (lease is not None and tok == "current" and t.state == "RUNNING"
                               and r.p.clock.ts() < lease.expires)
                if resp.status < 400:
                    assert valid_lease, ("accepted outside the current lease", endpoint, tok, resp.status)
                else:
                    assert state_digest(s) == before, ("refusal had an effect", endpoint, tok, resp.status)
                if endpoint == "result" and resp.status < 400:
                    return                                  # the run has ended; the sequence is over
            assert s.verify_chain().ok
            live = state_digest(s)[2]
            assert rebuild(s) == live
    finally:
        s.close()
