"""S1.14.1 (FR-IN-03): K4 API and the asmh CLI.

The API runs over real HTTP (`asmh.api.http`) and the CLI is driven exactly as a user would run it (`main(argv)`),
on one TransitionEngine wired with the REAL guards and effects of A (project lifecycle, scheduler, leases), B
(approval guards and effects, ApprovalService, ApiAuthorizer) and C (requirement guards). Predicates with no owner on
this branch get a recording stand-in, as in the integration checkpoint. The token verifier is a fixed table of
verified identities: issuing and verifying OIDC/run tokens is B's S1.5.2/S1.5.3, not under test here."""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone

import pytest

from asmh.api.cli import COMMANDS, main as cli
from asmh.api.http import serve_in_thread
from asmh.api.compose import build_api
from asmh.api.server import ApiApp, human_operations, phase_refusal
from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, TransitionEngine, new_id, record_digest, thaw
from asmh.core.statemachines import k2
from asmh.policy.api import (ApiAuthorizer, ApprovalGuards, ApprovalService, Directory, HumanToken, RunToken,
                             dispatch_by_machine, make_effects, openapi, operations)
from asmh.req.api import REQUIREMENT_GUARDS
from asmh.sched.api import LeaseManager, ProjectLifecycle, SchedulerGuards
from tests.dev.k5_fixtures import k5_run, k5_task

K2 = k2()
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
NOW = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)

TOKENS = {
    "t-admin": HumanToken("ada", org_roles=frozenset({"org_admin"})),
    "t-owner": None,          # filled per project
    "t-contrib": None,
    "t-audit": None,
    "t-relman": None,
}
DIRECTORY = Directory({"olivia": {"kind": "human", "roles": ["owner"]}, "carl": {"kind": "human", "roles": []},
                       "ada": {"kind": "human", "roles": []}})


class Env:
    def __init__(self, store):
        self.store = store
        self.standins: set[str] = set()
        providers = {"project": lambda view, pid: {"artifact_digests": [record_digest({"project": pid})]},
                     "task": lambda view, tid: {"artifact_digests": [record_digest({"task": tid})]}}
        self.leases = LeaseManager(None, clock=lambda: NOW.timestamp(), ttl=300)
        self.life = ProjectLifecycle()                       # service holders only; build_api chains the API rule
        b = ApprovalGuards(DIRECTORY, providers, clock=lambda: NOW)
        guards: dict = {}
        for part in (self.leases.guards(), SchedulerGuards().predicates(), self.life.predicates(), b.guards(),
                     {n: dispatch_by_machine(n, ps) for n, ps in b.machine_scoped().items()}, REQUIREMENT_GUARDS):
            guards.update(part)
        for name in PREDICATES - set(guards):
            guards[name] = self._standin(name)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(self.leases.effects())
        effects.update(self.life.effects())
        effects.update(make_effects(providers, clock=lambda: NOW))
        self.eng = TransitionEngine(store, guards=guards, effects=effects)
        self.leases.engine = self.life.engine = self.eng
        self.approvals = ApprovalService(self.eng, clock=lambda: NOW)
        self.tokens = dict(TOKENS)
        self.app = build_api(self.eng, verify_token=self.tokens.get, lifecycle=self.life, approvals=self.approvals)
        self.srv, self.url = serve_in_thread(self.app)

    def _standin(self, name):
        def guard(ctx):
            self.standins.add(name)
            return True
        return guard

    def grant_roles(self, pid):
        self.tokens["t-owner"] = HumanToken("olivia", project_roles={pid: frozenset({"owner"})})
        self.tokens["t-contrib"] = HumanToken("carl", project_roles={pid: frozenset({"contributor"})})
        self.tokens["t-audit"] = HumanToken("aud", project_roles={pid: frozenset({"auditor"})})
        self.tokens["t-relman"] = HumanToken("rel", project_roles={pid: frozenset({"release_manager", "owner"})})

    def run(self, token, *argv, key=None):
        out = io.StringIO()
        args = ["--url", self.url, *(["--token", token] if token else []), *argv]
        if key:
            args += ["--idempotency-key", key]
        code = cli(args, out=out)
        return code, json.loads(out.getvalue())

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture(params=["memory", "sqlite"])
def env(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    e = Env(s)
    yield e
    e.close()
    s.close()


PROJECT = {"name": "expenses", "scope": "expense approval API", "kind": "GREENFIELD", "risk_class": "LOW",
           "profile_ids": ["web-saas"], "owners": ["olivia"]}


def new_project(env):
    code, p = env.run("t-admin", "projects", "create", "--body", json.dumps(PROJECT))
    assert code == 0, p
    env.grant_roles(p["id"])
    return p["id"]


# ------------------------------------------------------------------------------------------------------ coverage
def test_every_human_operation_has_a_cli_command_and_every_command_an_operation():
    """Proves AT-FR-IN-03: every human-facing K4 operation has a CLI command (and every command is an operation)."""
    ops = {(o.method.upper(), o.path) for o in human_operations()}
    cmds = set(COMMANDS.values())
    assert ops == cmds  # AT-FR-IN-03: POSITIVE every-human-k4-operation-has-a-cli-command
    # frozen K4: 34 human of 39 operations; plus the two CR-0040 and the six CR-0054 and the one CR-0068 overlay operations
    assert len(ops) == 43 and len(operations()) == 48
    assert len([o for o in operations(openapi()) if o.principal == "human"]) == 34 and len(operations(openapi())) == 39


def test_every_operation_is_handled_or_refused_by_phase():
    app = ApiApp(authorizer=ApiAuthorizer(current_fencing=lambda r: None, record_role=lambda *a: None),
                 verify_token=lambda b: None, components={"engine": object()})
    for op in operations():
        handler = app.routes[f"{op.method.upper()} {op.path}"]
        assert handler.__name__ != "_unwired" or phase_refusal(op), op.path


# ------------------------------------------------------------------------------------------------------ flows
def test_request_to_discovery_through_the_cli(env):
    pid = new_project(env)
    code, req = env.run("t-owner", "requests", "submit", pid, "--body", json.dumps({"text": "approve expenses"}))
    assert code == 0 and req["artifact_type"] == "PROJECT_REQUEST" and req["status"] == "SUBMITTED"
    code, proj = env.run("t-owner", "requests", "accept", pid, req["id"], "--body", "{}")
    assert code == 0, proj
    assert proj["state"] == "DISCOVERY" and proj["request_accepted"] is True and proj["owner"] == "olivia"
    code, tasks = env.run("t-contrib", "tasks", "list", pid)
    (t,) = tasks["items"]
    assert t["kind"] == "DISCOVERY" and t["state"] == "PENDING"
    code, one = env.run("t-contrib", "tasks", "get", pid, t["id"])
    assert code == 0 and one["id"] == t["id"]
    code, art = env.run("t-contrib", "artifacts", "get", pid, req["id"])
    assert code == 0 and art["status"] == "ACCEPTED"
    # batch 22: the project binds the accepted request as a K5 artifactRef (digest of the record's committed data)
    with env.store.read() as u:
        rec = u.projections.get("record:project_request", req["id"])
        ref = thaw(u.projections.get("project", pid).data)["request_ref"]
    assert ref == {"artifact_id": req["id"], "digest": record_digest(thaw(rec.data))}
    code, again = env.run("t-owner", "requests", "accept", pid, req["id"], "--body", "{}")
    assert code == 1 and again["status"] == 409
    code, c = env.run("t-owner", "tasks", "cancel", pid, t["id"], "--body", json.dumps({"reason": "duplicate"}))
    assert code == 0 and c["state"] == "CANCELLED"
    code, evs = env.run("t-audit", "events", "list", pid)
    assert code == 0 and len(evs["items"]) >= 5 and all(e["project_id"] == pid for e in evs["items"])
    code, lst = env.run("t-contrib", "requirements", "list", pid)
    assert code == 0 and lst["items"] == []


def test_hold_and_release_hold(env):
    pid = new_project(env)
    code, p = env.run("t-owner", "projects", "hold", pid, "--body", json.dumps({"reason": "budget review"}))
    # K5 project.hold_reason is the hold's class (FR-DT-01); the holder's text is kept in hold_detail
    assert code == 0 and p["on_hold"] is True and p["hold_reason"] == "BUDGET" and p["hold_detail"] == "budget review"
    code, p = env.run("t-owner", "projects", "release-hold", pid, "--body", json.dumps({"reason": "done"}))
    assert code == 0 and p["on_hold"] is False
    code, prob = env.run("t-contrib", "projects", "hold", pid, "--body", json.dumps({"reason": "x"}))
    assert code == 1 and prob["status"] == 403
    # outside an authorised :hold request a human may not hold, owner or not (the API decision is the permission)
    with env.store.read() as u:
        v = u.projections.get("project", pid).version
    with pytest.raises(PolicyDenied):
        env.life.hold(pid, "direct", actor={"id": "olivia", "kind": "human"}, expected_version=v)
    code, p = env.run("t-contrib", "projects", "get", pid)
    assert p["on_hold"] is False


def test_project_listing_is_scoped_to_the_callers_projects(env):
    pid = new_project(env)
    other = new_project(env)
    env.grant_roles(pid)
    # K4 "any project role": a caller with roles in one project sees only that project
    assert [p["id"] for p in env.run("t-owner", "projects", "list")[1]["items"]] == [pid]
    assert {p["id"] for p in env.run("t-admin", "projects", "list")[1]["items"]} == {pid, other}
    code, prob = env.run("t-owner", "projects", "get", other)
    assert code == 1 and prob["status"] == 403


def test_approval_grant_and_deny_through_the_cli_with_binds_digest(env):
    pid = new_project(env)
    rid = env.approvals.request(project_id=pid, kind="DISCOVERY", scope={"action": "approve.DISCOVERY",
                                "target": f"project/{pid}"}, binds={"artifact_digests": [record_digest({"project": pid})]},
                                subject=("project", pid), requested_by={"id": "planner", "kind": "agent_role"})
    code, lst = env.run("t-contrib", "approvals", "list", pid)
    (a,) = lst["items"]
    code, prob = env.run("t-owner", "approvals", "grant", pid, rid,
                         "--body", json.dumps({"expected_binds_digest": "sha256:" + "0" * 64}))
    assert code == 1 and prob["status"] == 409                         # stale binds digest
    code, prob = env.run("t-contrib", "approvals", "grant", pid, rid,
                         "--body", json.dumps({"expected_binds_digest": a["binds_digest"]}))
    assert code == 1 and prob["status"] == 403                         # role comes from the record
    code, rec = env.run("t-owner", "approvals", "grant", pid, rid,
                        "--body", json.dumps({"expected_binds_digest": a["binds_digest"]}))
    assert code == 0 and rec["state"] == "GRANTED" and rec["approver"]["id"] == "olivia"
    rid2 = env.approvals.request(project_id=pid, kind="DISCOVERY", scope={"action": "approve.DISCOVERY",
                                 "target": f"project/{pid}"}, binds={"artifact_digests": [record_digest({"other": pid})]},
                                 subject=("project", pid), requested_by={"id": "planner", "kind": "agent_role"})
    code, rec = env.run("t-owner", "approvals", "deny", pid, rid2, "--body", json.dumps({"reason": "not ready"}))
    assert code == 0 and rec["state"] == "DENIED"


# ------------------------------------------------------------------------------------------------------ refusals
def test_authentication_authorization_and_body_checks(env):
    pid = new_project(env)
    code, prob = env.run(None, "projects", "get", pid)
    assert code == 1 and prob["status"] == 401
    code, prob = env.run("t-forged", "projects", "get", pid)
    assert code == 1 and prob["status"] == 401
    env.tokens["t-run"] = RunToken(new_id("run"), pid, 1)
    code, prob = env.run("t-run", "projects", "get", pid)
    assert code == 1 and prob["status"] == 403                         # run tokens never reach human endpoints
    code, prob = env.run("t-owner", "projects", "hold", pid, "--body", json.dumps({"why": "x"}))
    assert code == 1 and prob["status"] == 400                         # body schema
    resp = env.app.handle("POST", f"/v1/projects/{pid}:hold", headers={"Authorization": "Bearer t-owner"},
                          body={"reason": "x"})
    assert resp.status == 400 and "Idempotency-Key" in resp.body["detail"]
    assert env.app.handle("GET", "/v1/nothing", headers={"Authorization": "Bearer t-owner"}).status == 404


def test_release_deploy_and_waiver_paths_fail_closed_whatever_the_role(env):
    pid = new_project(env)
    rel = new_id("rel")
    cases = [("releases", "create", [pid], {"build_ref": "x"}), ("releases", "get", [pid, rel], None),
             ("releases", "deploy", [pid, rel], {"environment": "STAGING"}),
             ("releases", "abandon", [pid, rel], {"reason": "x"}),
             ("waivers", "create", [pid], {"release_id": rel}), ("waivers", "grant", [pid, new_id("apr")], {}),
             ("waivers", "deny", [pid, new_id("apr")], {"reason": "x"}),
             ("waivers", "revoke", [pid, new_id("apr")], {"reason": "x"})]
    for group, verb, ids, body in cases:
        token = "t-relman" if group == "releases" else "t-admin"
        for tok in (token, "t-owner"):
            code, prob = env.run(tok, group, verb, *ids, *(["--body", json.dumps(body)] if body is not None else []))
            assert code == 1, (group, verb, prob)
            assert prob["status"] in (503, 403, 400), prob
    # with a caller the operation admits and a valid body, the refusal is the phase rule (503), never a handler
    resp = env.app.handle("GET", f"/v1/projects/{pid}/releases/{rel}", headers={"Authorization": "Bearer t-relman"})
    assert resp.status == 503 and resp.body["disabled"] is True and "phase 4" in resp.body["detail"]
    with env.store.read() as u:
        assert not u.projections.list("release") and not u.projections.list("waiver")


def test_idempotent_replay_and_key_reuse_with_another_body(env):
    pid = new_project(env)
    body = json.dumps({"text": "one"})
    c1, r1 = env.run("t-owner", "requests", "submit", pid, "--body", body, key="key-00000001")
    c2, r2 = env.run("t-owner", "requests", "submit", pid, "--body", body, key="key-00000001")
    assert c1 == c2 == 0 and r1 == r2
    with env.store.read() as u:
        assert len(u.projections.list("record:project_request")) == 1
    code, prob = env.run("t-owner", "requests", "submit", pid, "--body", json.dumps({"text": "two"}),
                         key="key-00000001")
    assert code == 1 and prob["status"] == 409


def test_unwired_components_fail_closed(env):
    pid = new_project(env)
    # HUMAN_REVIEW fallback (FR-SM-14): only a reviewer or the owner may decide a judge item, never a contributor
    code, prob = env.run("t-contrib", "verification", "decide", pid, new_id("tsk"),
                         "--body", json.dumps({"verdict": "PASS", "rationale": "looked"}))
    assert code == 1 and prob["status"] == 403
    code, prob = env.run("t-owner", "verification", "decide", pid, new_id("tsk"),
                         "--body", json.dumps({"verdict": "PASS", "rationale": "looked"}))
    assert code == 1 and prob["status"] in (400, 503)
    code, prob = env.run("t-contrib", "evidence", "get", pid, new_id("evd"))
    assert code == 1 and prob["status"] == 503
    code, prob = env.run("t-contrib", "trace", "query", pid)
    assert code == 1 and prob["status"] == 503


def test_run_endpoints_accept_only_the_runs_own_current_token(env):
    """build_api fences run endpoints by the CURRENT lease token of the run's task (LLD C02.2)."""
    pid = new_project(env)
    task, run = new_id("tsk"), new_id("run")
    env.eng.create("task", task, project_id=pid, actor={"id": "s", "kind": "service"}, idempotency_key="c",
                   data=k5_task(**{"project_id": pid, "lease_token": 2, "current_run_id": run}))
    env.eng.create("execution_run", run, project_id=pid, actor={"id": "s", "kind": "service"}, idempotency_key="c",
                   data=k5_run(task, **{"project_id": pid, "task_id": task, "fencing_token": 2}))
    hb = {"idempotency_key": "hb-00000001"}
    h = {"Idempotency-Key": "hb-00000001"}
    env.tokens["t-run-old"] = RunToken(run, pid, 1)
    env.tokens["t-run-other"] = RunToken(new_id("run"), pid, 2)
    env.tokens["t-run"] = RunToken(run, pid, 2)
    call = lambda tok: env.app.handle("POST", f"/v1/runs/{run}/heartbeat",            # noqa: E731
                                      headers={**h, "Authorization": f"Bearer {tok}"}, body=hb).status
    assert call("t-owner") == 403                    # human token on a run endpoint
    assert call("t-run-other") == 403                # another run's token
    assert call("t-run-old") == 409                  # superseded lease
    r = env.app.handle("POST", f"/v1/runs/{run}/heartbeat", headers={**h, "Authorization": "Bearer t-run"}, body=hb)
    assert r.status == 400 and r.body["type"].endswith(":validation")  # admitted: past auth/fencing, on to K1 schema
