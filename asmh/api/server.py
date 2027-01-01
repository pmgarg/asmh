"""K4 control-plane API application (S1.14.1; FR-IN-03; LLD C12; boundary B1/B2).

`ApiApp.handle(method, path, ...)` is the single entry point that every transport (the HTTP server in `http.py`, the
in-process transport the `asmh` CLI uses in tests) goes through. The order is fixed:

1. identity: the bearer token is verified by the injected verifiers (OIDC for humans, the workload identity issuer
   for runs; S1.5.2/S1.5.3). An unverifiable token is no identity.
2. authorization: `asmh.policy.api.ApiAuthorizer` (S1.4.5) decides from the frozen OpenAPI `x-asmh-permission`
   alone: unknown paths 404, roles and scope 403, run tokens only on their own run with the current fencing token,
   Idempotency-Key and request-body schema for every mutating call.
3. phase enablement (owner review 2026-12-12 item 5): release, deploy and the waivers that bind a release are refused
   with 503 by `asmh.core.api.refusal`, before any handler runs, whatever the caller's roles.
4. idempotency: a mutating call is replayed from its first answer for the same (principal, operation, key, body);
   the same key with another body is 409.
5. the handler, which only translates the request into a call of the owning component (transition engine commands,
   approval service, requirements service, project lifecycle, run endpoints). Components enforce their own guards;
   the API never decides a state change itself. A component that is not wired fails closed with 503.

Errors are RFC 9457 problem details from `AsmhError.problem()`. A success answers with the status and the K5 schema the
frozen contract names for the operation (decision 11, SEC-08): a core entity as its K5 record (`entity_k5_record`, never the
controller's bookkeeping such as lease tokens), a list as a JSON array. An event of the audit log is answered as it was recorded,
bookkeeping numbers (`fencing_token`, `lease_token`) included: its hash covers them, so an auditor can check the chain; they are
counters, not credentials (a run proves who it is with its signed token).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import (AsmhError, Command, Conflict, NotFound, PreconditionFailed, Unavailable, ValidationError, ReadView, project_owners, quotas,
                           entity_k5_record, new_id, refusal, thaw)
from asmh.policy.api import ApiAuthorizer, Authorized, HumanToken, Operation, RunToken, operations
from asmh.req.api import request_ref_for, request_ref_of

PROBLEM_JSON = "application/problem+json"
CANCEL_RUNNING = ("LEASED", "RUNNING", "VERIFYING")        # K2 T19; any other cancellable state is T18
EVENTS_PER_ANSWER = 5000        # one events answer; the caller goes on with afterSeq = the last seq it got
RELEASE_PATHS = re.compile(r"^/v1/projects/\{projectId\}/releases(/|$)")


class Unauthenticated(AsmhError):
    status, title, type_uri = 401, "Unauthenticated", "urn:asmh:problem:unauthenticated"


@dataclass(frozen=True)
class Response:
    status: int
    body: Any
    headers: Mapping[str, str] = field(default_factory=dict)

    @property
    def content_type(self) -> str:
        return PROBLEM_JSON if self.status >= 400 else "application/json"


@dataclass(frozen=True)
class Request:
    auth: Authorized
    params: Mapping[str, str]
    query: Mapping[str, str]
    body: Any
    raw_token: str | None
    idempotency_key: str | None
    if_match: str | None = None

    @property
    def actor(self) -> dict[str, str]:
        return dict(self.auth.principal)

    @property
    def project_id(self) -> str | None:
        return self.params.get("projectId")


class TokenVerifier(Protocol):
    def __call__(self, bearer: str) -> HumanToken | RunToken | None: ...


def operation_key(op: Operation) -> str:
    return f"{op.method.upper()} {op.path}"


def human_operations() -> list[Operation]:
    return [op for op in operations() if op.principal == "human"]


def phase_refusal(op: Operation) -> str | None:
    """Item 5: operations whose effect is a release, a deploy or a release-bound waiver are refused while the
    runtime phase keeps releases disabled. Waivers bind a release (waiver-create requires release_id)."""
    if RELEASE_PATHS.match(op.path):
        return refusal("release", "", {}, None)
    if op.path.startswith("/v1/projects/{projectId}/waivers"):
        why = refusal("release", "", {}, None)
        return None if why is None else f"waivers bind a release candidate; {why}"
    return None


class IdempotencyCache:
    """First answer per (principal, operation, key); thread safe. A persistent store can replace it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str, str], tuple[str, Response]] = {}

    def lookup(self, scope: tuple[str, str, str], digest: str) -> Response | None:
        with self._lock:
            hit = self._seen.get(scope)
        if hit is None:
            return None
        if hit[0] != digest:
            raise Conflict("Idempotency-Key reused with a different request body")
        return hit[1]

    def store(self, scope: tuple[str, str, str], digest: str, resp: Response, *, project_id: str | None = None) -> None:
        if resp.status < 500:                       # a fail-closed 503 may be retried once the component is up
            with self._lock:
                self._seen.setdefault(scope, (digest, resp))


class StoreIdempotencyCache(IdempotencyCache):
    """K4 idempotency in the state store's idempotency repository (cp22 F-runtime-06; S1.14.1, FR-IN-03), scoped by
    (principal, operation and path, key): the first answer survives a control-plane restart, so a retried
    POST /v1/projects after a restart is replayed instead of creating a second project. First answer wins: a
    concurrent writer of the same scope keeps its answer.

    SEC-03 (NFR-PR-04): on a plane with per-project encryption an answer is sealed under the project it is about, so it
    is not replayed once that project's key is revoked or shredded. An answer about no project (a refused request that
    created nothing) has no key to be sealed under: it is kept in this process's memory only."""

    SCOPE = "k4"

    def __init__(self, store: Any) -> None:
        super().__init__()
        self._store = store

    def _scope(self, scope: tuple[str, str, str]) -> tuple[str, str]:
        return f"{self.SCOPE}:{scope[0]}:{scope[1]}", scope[2]

    def lookup(self, scope: tuple[str, str, str], digest: str) -> Response | None:
        s, key = self._scope(scope)
        with self._store.read() as u:
            hit = u.idempotency.get(s, key)
        if hit is None:
            return super().lookup(scope, digest)
        if hit.request_digest != digest:
            raise Conflict("Idempotency-Key reused with a different request body")
        r = thaw(hit.response)
        return Response(int(r["status"]), r.get("body"), dict(r.get("headers") or {}))

    def store(self, scope: tuple[str, str, str], digest: str, resp: Response, *, project_id: str | None = None) -> None:
        if resp.status >= 500:                      # a fail-closed 503 may be retried once the component is up
            return
        cipher = getattr(self._store, "content_cipher", None)
        if cipher is not None and (not project_id or not cipher.readable(project_id)):
            super().store(scope, digest, resp)
            return
        s, key = self._scope(scope)
        body = json.loads(json.dumps(thaw(resp.body), default=str))
        try:
            with self._store.transaction() as u:
                if u.idempotency.get(s, key) is None:
                    u.idempotency.put(s, key, digest, {"status": resp.status, "body": body,
                                                       "headers": dict(resp.headers)}, project_id=project_id)
        except Conflict:                            # another writer stored the first answer: it stays
            pass


def _digest(body: Any) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _created_project(resp: Response) -> str | None:
    """The project a POST /v1/projects created: its answer is that project's content."""
    pid = resp.body.get("project_id") if isinstance(resp.body, Mapping) and resp.status == 201 else None
    return pid if isinstance(pid, str) else None


def _view(p) -> dict[str, Any]:
    """The K5 record of a core entity (FR-DT-01)."""
    return entity_k5_record(p.entity_type, p.entity_id, p.state, p.version, p.data)


@dataclass(frozen=True)
class ArtifactType:
    """A record type a person reads as a K5 artifact (K4 artifacts/{id}): `digest(id, data)` is the digest an artifactRef or
    an approval of it names; a typed record names the K5 schema `$id` of its content."""
    kind: str
    digest: Callable[[str, Mapping[str, Any]], str]
    schema: str | None = None


# what this module writes itself; the plane names the typed records it keeps (component `artifact_types`)
PROJECT_REQUEST = ArtifactType("PROJECT_REQUEST", lambda rid, data: request_ref_for(rid, data)["digest"])


def artifact_record(store: Any, p: Any, kind: ArtifactType, project_id: str) -> dict[str, Any]:
    """The K5 artifact of a stored record: who made it and when is its first committed version."""
    first = store.entity_history(p.entity_type, p.entity_id)[0]
    data = thaw(p.data)
    out = {"id": p.entity_id, "version": p.version, "project_id": project_id, "data_class": data.get("data_class") or "SPEC",
           "created_at": first.ts, "created_by": thaw(first.actor), "kind": kind.kind,
           "artifact_digest": kind.digest(p.entity_id, data),
           "uri": f"asmh:{project_id}/{p.entity_type.removeprefix('record:')}/{p.entity_id}@{p.version}",
           "media_type": "application/json"}
    return {**out, "artifact_schema": kind.schema} if kind.schema else out


class ApiApp:
    """Routes every K4 operation. `components` is a mapping of optional collaborators:

    engine (TransitionEngine, required), lifecycle (asmh.sched.api.ProjectLifecycle), approvals
    (asmh.policy.api.ApprovalService), requirements (asmh.req.api.RequirementsService), run_endpoints
    (asmh.adapters.api.RunEndpoints), verification (callable job_id, verdict, rationale, actor -> dict; WS-D),
    threat_models (asmh.verify threat_model.ThreatModelDesk; CR-0040 overlay operations),
    statements (asmh.sched phase2_statements.Statements; phase 2),
    owner_operations (asmh.sched phase2_owner_ops.OwnerOperations; phase 2, overlay of owner decisions 12 and 13),
    intents (callable intent_id, body, actor -> dict; WS-A), evidence (callable project_id, id -> dict; WS-B),
    feedback (asmh.evals.feedback.FeedbackBook; phase 6, overlay of CR-0141),
    trace (callable project_id, query -> dict), trace_validation (callable project_id -> K5 trace-validation-report; the
    independent validator is story S2.5.2, phase 2), artifact_types (mapping record type -> ArtifactType).
    """

    def __init__(self, *, authorizer: ApiAuthorizer, verify_token: TokenVerifier, components: Mapping[str, Any],
                 idempotency: IdempotencyCache | None = None, telemetry: Any = None) -> None:
        if components.get("engine") is None:
            raise ValueError("the API needs the transition engine")
        self.authorizer, self.verify_token, self.c = authorizer, verify_token, dict(components)
        self.idem = idempotency or IdempotencyCache()
        self._key_guard = threading.Lock()         # one in-flight delivery per idempotency scope (cp22 F-runtime-06)
        self._key_locks: dict[tuple[str, str, str], list] = {}
        self._current = threading.local()          # the request being handled on this thread (authorised)
        self.telemetry = telemetry
        self.routes: dict[str, Callable[[Request], Response]] = {}
        for op in authorizer.ops:
            name = "h_" + re.sub(r"[^a-z0-9]+", "_", f"{op.method} {op.path}".lower().replace("{", "").replace("}", ""))
            self.routes[operation_key(op)] = getattr(self, name.rstrip("_"), self._unwired)

    # ------------------------------------------------------------------ entry point
    def handle(self, method: str, path: str, *, headers: Mapping[str, str] | None = None, body: Any = None,
               query: Mapping[str, str] | None = None) -> Response:
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        span = self.telemetry.start_api_span(method, path, headers) if self.telemetry else None
        try:
            resp = self._handle(method, path, headers, body, dict(query or {}))
        except AsmhError as e:
            resp = Response(e.status, e.problem())
        if span is not None:
            self.telemetry.end_api_span(span, resp.status)
        return resp

    @quotas.one_act
    def _handle(self, method, path, headers, body, query) -> Response:
        raw = headers.get("authorization", "")
        bearer = raw[7:].strip() if raw.lower().startswith("bearer ") else None
        token = self.verify_token(bearer) if bearer else None
        if token is None:
            # an unauthenticated caller learns nothing about which paths exist beyond the contract itself
            self.authorizer.match(method, path)
            raise Unauthenticated("missing or unverifiable bearer token")
        auth = self.authorizer.authorize(method, path, token, headers=headers, body=body)
        unknown = sorted(set(query) - auth.operation.query)
        if unknown:                                 # a misspelt parameter is told, never ignored
            raise ValidationError(f"{operation_key(auth.operation)} has no query parameter {', '.join(unknown)}")
        why = phase_refusal(auth.operation)
        if why is not None:
            raise Unavailable(why, disabled=True)
        req = Request(auth, auth.path_params, query, body, bearer, headers.get("idempotency-key"), headers.get("if-match"))
        handler = self.routes[operation_key(auth.operation)]
        self._current.req = req
        try:
            if auth.principal.get("kind") != "human" or req.project_id is None:
                return self._dispatch(handler, req, auth, path, body)
            who = auth.principal["id"]
            with quotas.acting(who, self.authorizer.withheld(req.project_id, who)):
                return self._dispatch(handler, req, auth, path, body)
        finally:
            self._current.req = None

    def authorised(self, actor: Mapping[str, str], method: str, path_template: str,
                   project_id: str | None = None) -> bool:
        """True only while this thread handles a request that the authorizer admitted for exactly this actor,
        operation and project. A component's own permission hook (e.g. ProjectLifecycle may_hold) uses it so a
        human is allowed only for the operation K4 grants, never for being human."""
        req = getattr(self._current, "req", None)
        if req is None:
            return False
        op = req.auth.operation
        return (req.auth.principal.get("kind") == "human" and dict(actor).get("id") == req.auth.principal.get("id")
                and op.method.upper() == method.upper() and op.path == path_template
                and (project_id is None or req.project_id == project_id))

    def may_hold(self, actor: Mapping[str, str], action: str) -> bool:
        """ProjectLifecycle may_hold for API callers: the authorised :hold or :release-hold request of this actor."""
        suffix = {"hold": ":hold", "release_hold": ":release-hold"}.get(action)
        return suffix is not None and self.authorised(actor, "POST", "/v1/projects/{projectId}" + suffix)

    def _dispatch(self, handler, req: Request, auth: Authorized, path: str, body: Any) -> Response:
        if not auth.operation.mutating:
            return handler(req)
        if auth.operation.principal == "run":
            # checkpoint 29 (review R1): the five B2 run endpoints keep their OWN idempotency record, written in the
            # transaction of their effect and replayed only under the run's current admission (RunEndpoints._replay).
            # This layer's reply cache answered their stored ALLOW before the endpoint ran (no admission re-check)
            return handler(req)
        scope = (f"{auth.principal.get('kind')}:{auth.principal.get('id')}", operation_key(auth.operation) + path,
                 req.idempotency_key or "")
        digest = _digest(body)
        with self._key_guard:
            slot = self._key_locks.setdefault(scope, [threading.Lock(), 0])
            slot[1] += 1
        try:
            with slot[0]:                       # a concurrent duplicate waits for the first answer and replays it
                hit = self.idem.lookup(scope, digest)
                if hit is not None:
                    return Response(hit.status, hit.body, {**hit.headers, "Idempotent-Replay": "true"})
                try:
                    resp = handler(req)
                except AsmhError as e:
                    resp = Response(e.status, e.problem())
                self.idem.store(scope, digest, resp, project_id=req.project_id or _created_project(resp))
                return resp
        finally:
            with self._key_guard:
                slot[1] -= 1
                if slot[1] == 0:
                    self._key_locks.pop(scope, None)

    # ------------------------------------------------------------------ helpers
    def _need(self, name: str):
        comp = self.c.get(name)
        if comp is None:
            raise Unavailable(f"component {name!r} is not available (fail closed)")
        return comp

    def _unwired(self, req: Request) -> Response:
        raise Unavailable(f"{operation_key(req.auth.operation)} has no handler (fail closed)")

    @property
    def engine(self):
        return self.c["engine"]

    @staticmethod
    def _project_of(u, p) -> str | None:
        """The owning project: the record's own project_id, else the project of the event that wrote it."""
        if p.data.get("project_id"):
            return p.data["project_id"]
        evs = u.events.since(p.last_seq - 1, limit=1)
        return evs[0].project_id if evs else None

    def _get(self, machine: str, eid: str, project_id: str | None):
        with self.engine.store.read() as u:
            p = u.projections.get(machine, eid)
            owner = None if p is None else self._project_of(u, p)
        if p is None or (project_id is not None and owner != project_id):
            raise NotFound(f"{machine} {eid} not found in this project")
        return p

    def _list(self, machine: str, project_id: str) -> list:
        with self.engine.store.read() as u:
            items = [p for p in u.projections.list(machine) if self._project_of(u, p) == project_id]
        return sorted(items, key=lambda p: p.entity_id)

    def _fire(self, machine: str, eid: str, tid: str, req: Request, *, guard_inputs: Mapping[str, Any] | None = None,
              payload: Mapping[str, Any] | None = None) -> Response:
        p = self._get(machine, eid, req.project_id)
        self.engine.transition(Command(machine, eid, tid, p.version, req.actor, f"api:{req.idempotency_key}",
                                       req.project_id, guard_inputs=dict(guard_inputs or {}),
                                       payload=dict(payload or {})))
        return Response(202, _view(self._get(machine, eid, req.project_id)))

    # ------------------------------------------------------------------ projects
    def h_post_v1_projects(self, req: Request) -> Response:
        b, pid = dict(req.body), new_id("prj")
        # K5 project (FR-DT-01): the request's owners are the identities of people (K5 principals of kind human)
        b["owners"] = [{"id": str(o), "kind": "human"} for o in b.get("owners") or ()]
        data = {**b, "project_id": pid, "data_class": "SPEC", "created_by": req.actor, "on_hold": False}
        self.engine.create("project", pid, project_id=pid, actor=req.actor, idempotency_key=f"api:{req.idempotency_key}",
                           data=data)
        return Response(201, _view(self._get("project", pid, None)))

    def h_get_v1_projects(self, req: Request) -> Response:
        tok = self.verify_token(req.raw_token)
        with self.engine.store.read() as u:
            items = u.projections.list("project")
        if "org_admin" not in getattr(tok, "org_roles", frozenset()):
            mine = set(getattr(tok, "project_roles", {}) or {})
            items = [p for p in items if p.entity_id in mine]
        items = [p for p in items if self.authorizer.stranger(p.entity_id, req.actor["id"]) is None]      # phase 7: another organisation's
        return Response(200, [_view(p) for p in sorted(items, key=lambda p: p.entity_id)])

    def h_get_v1_projects_projectid(self, req: Request) -> Response:
        return Response(200, _view(self._get("project", req.project_id, None)))

    def h_post_v1_projects_projectid_hold(self, req: Request) -> Response:
        p = self._get("project", req.project_id, None)
        self._need("lifecycle").hold(req.project_id, req.body["reason"], actor=req.actor, expected_version=p.version)
        return Response(200, _view(self._get("project", req.project_id, None)))

    def h_post_v1_projects_projectid_release_hold(self, req: Request) -> Response:
        p = self._get("project", req.project_id, None)
        self._need("lifecycle").release_hold(req.project_id, actor=req.actor, expected_version=p.version,
                                             reason=req.body["reason"])
        return Response(200, _view(self._get("project", req.project_id, None)))

    # ------------------------------------------------------------------ requests
    def h_post_v1_projects_projectid_requests(self, req: Request) -> Response:
        rid = new_id("art")
        data = {"artifact_type": "PROJECT_REQUEST", "project_id": req.project_id, "submitted_by": req.actor,
                "status": "SUBMITTED", **dict(req.body)}
        self.engine.put_record("project_request", rid, data, project_id=req.project_id, actor=req.actor,
                               idempotency_key=f"api:{req.idempotency_key}")
        return Response(202, artifact_record(self.engine.store, self._get("record:project_request", rid, req.project_id),
                                             PROJECT_REQUEST, req.project_id))

    def h_post_v1_projects_projectid_requests_id_accept(self, req: Request) -> Response:
        r = self._get("record:project_request", req.params["id"], req.project_id)
        if r.data.get("status") != "SUBMITTED":
            raise Conflict(f"request {r.entity_id} is {r.data.get('status')}")
        said = self.c.get("statements")                 # phase 2: a statement is applied by the plane, never built
        if said is not None and said.owns(r.data.get("change_of")):
            raise Conflict(f"request {r.entity_id} is a statement about {r.data['change_of']}, not a product request")
        proj = self._get("project", req.project_id, None)
        tid = {"INTAKE": "P01", "OPERATIONS": "P15"}.get(proj.state)
        if tid is None:
            raise ValidationError(f"a request can be accepted only in INTAKE or OPERATIONS, not {proj.state}")
        owners = list(proj.data.get("owners") or [])
        first = owners[0] if owners else None
        owner = proj.data.get("owner") or (first.get("id") if isinstance(first, Mapping) else first) or req.actor["id"]
        with self.engine.store.read() as u:
            view = ReadView(u)
            if quotas.organisation_of(view, req.project_id) is not None:             # P7-IR07: the owner of now, not who created the project
                owner = min(project_owners(view, req.project_id), default=owner)

        def start(ctx: Any) -> None:
            """RUN-11: the project's reference to the request and P01/P15 commit WITH the acceptance, or none of them does:
            before, a crash, a version conflict or a refused P01 after the first write left the request ACCEPTED and the
            project in INTAKE for good (the next accept was 409). Now the request stays SUBMITTED and is accepted again."""
            accepted = ctx.view.projection("record:project_request", r.entity_id)
            change: dict[str, Any] = {}
            if tid == "P15":                       # what its guard reads: which change request a person accepted for the next increment
                change = {"change_request": new_id("art")}
                ctx.put_entity("record:change_request", change["change_request"], "RECORDED", {
                    "project_id": req.project_id, "request_ref": request_ref_of(accepted), "accepted_by": req.actor}, 0)
            ctx.put_entity("project", proj.entity_id, proj.state,
                           {**thaw(proj.data), "request_ref": request_ref_of(accepted),        # K5 artifactRef
                            "request_accepted": True, "owner": owner, **change}, proj.version)
            ctx.transition("project", proj.entity_id, tid,
                           guard_inputs={"request_id": r.entity_id, "accepted_by": req.actor.get("id")})
        self.engine.put_record("project_request", r.entity_id, {**thaw(r.data), "status": "ACCEPTED",
                                                                "accepted_by": req.actor,
                                                                "comment": req.body.get("comment", "")},
                               project_id=req.project_id, actor=req.actor, expected_version=r.version,
                               idempotency_key=f"api:{req.idempotency_key}:record", then=start)
        return Response(200, _view(self._get("project", req.project_id, req.project_id)))

    # ------------------------------------------------------------------ requirements and spec
    def h_get_v1_projects_projectid_requirements(self, req: Request) -> Response:
        items = self._list("requirement", req.project_id)
        superseded = {p.data.get("supersedes") for p in items if p.data.get("supersedes")}
        return Response(200, [_view(p) for p in items if p.entity_id not in superseded])

    def h_get_v1_projects_projectid_requirements_id_versions_version(self, req: Request) -> Response:
        p = self._get("requirement", req.params["id"], req.project_id)
        if str(p.data.get("version")) != req.params["version"]:
            raise NotFound(f"requirement {p.entity_id} has no version {req.params['version']}")
        return Response(200, _view(p))

    def h_post_v1_projects_projectid_spec_submit(self, req: Request) -> Response:
        """Q01 for each named requirement version. The body's `elicitation_report` is an artifactRef: it must be the
        report each requirement links, and the BLOCKING-ambiguity check reads that RECORDED report (resolved by the
        service, as for the evaluation operator), never the reference itself (cp22 F-runtime-01)."""
        svc = self._need("requirements")
        for ref in req.body["requirement_versions"]:
            p = self._get("requirement", ref["id"], req.project_id)
            if p.data.get("version") != ref.get("version"):
                raise Conflict(f"requirement {ref['id']} is at version {p.data.get('version')}, not {ref.get('version')}")
            # the review of the CURRENT content (FR-RQ-07); Q01 runs as the service, the owner may grant
            svc.submit_attached_spec(ref["id"], actor=req.actor, version=ref.get("version"),
                                     report_ref=req.body["elicitation_report"],
                                     idempotency_key=f"api:{req.idempotency_key}:{ref['id']}")
        # K4 answers with ONE approval; each requirement version has its own, the others are in approvals (list)
        first = req.body["requirement_versions"][0]["id"]
        asks = [a for a in self._list("approval", req.project_id) if a.state == "REQUESTED" and a.data.get("kind") == "SPEC"
                and thaw(a.data).get("subject") == {"type": "requirement", "id": first}]
        if not asks:                                            # decided or replaced since: never an invented record
            raise Conflict(f"requirement {first} was submitted; its SPEC approval is no longer open")
        return Response(200, _view(max(asks, key=lambda a: a.last_seq)))

    # ------------------------------------------------------------------ tasks and runs
    def h_get_v1_projects_projectid_tasks(self, req: Request) -> Response:
        return Response(200, [_view(p) for p in self._list("task", req.project_id)])

    def h_get_v1_projects_projectid_tasks_id(self, req: Request) -> Response:
        return Response(200, _view(self._get("task", req.params["id"], req.project_id)))

    def h_post_v1_projects_projectid_tasks_id_cancel(self, req: Request) -> Response:
        """K2: T18 (cancel.request) when no lease is live; for LEASED/RUNNING/VERIFYING the cancel is REQUESTED on the
        task (as tasks.cancel_all does) and T19 fires only on cancel.confirmed from the runtime manager."""
        t = self._get("task", req.params["id"], req.project_id)
        if t.state in CANCEL_RUNNING:
            self.engine.record_data("task", t.entity_id, {"cancel_requested": True, "cancel_reason": req.body["reason"],
                                                          "cancel_requested_by": req.actor},
                                    expected_version=t.version, project_id=req.project_id, actor=req.actor,
                                    note="cancel requested (T19 follows cancel.confirmed)")
            return Response(202, _view(self._get("task", t.entity_id, req.project_id)))
        return self._fire("task", t.entity_id, "T18", req, guard_inputs={"reason": req.body["reason"]},
                          payload={"reason": req.body["reason"]})

    def h_post_v1_projects_projectid_tasks_id_resume(self, req: Request) -> Response:
        """K2 T11/T22 human.resume. The command carries `session` only for the human principal this request was
        authenticated and admitted for (ControlPredicates.suspension_resolved then checks the owner or operator role
        in the directory); the request body can never set it (checkpoint 26, CR-0027: before, no K4 resume could
        resolve a suspension that needs a human resume, e.g. REJECTION_LIMIT_REACHED or LOOP_DETECTED). P0C-03: a
        `budget_increase` is refused with the operation that gives it; before, it was answered 202 and never read."""
        if any((req.body.get("budget_increase") or {}).values()):
            raise Conflict("a task's budget is raised only by a signed decision (CR-0082); nothing was changed. The owner signs an owner "
                           "operation TASK_BUDGET / raise (tools/reviewer_cli.py owner-operation) and then resumes the task")
        t = self._get("task", req.params["id"], req.project_id)
        tid = "T22" if t.data.get("suspended_from") == "VERIFYING" else "T11"
        human = req.auth.principal.get("kind") == "human"
        return self._fire("task", t.entity_id, tid, req,
                          guard_inputs={**dict(req.body), "human_resume": True, "session": human},
                          payload=dict(req.body))

    def h_post_v1_projects_projectid_tasks_id_reopen(self, req: Request) -> Response:
        """K2 T17: attempt.reset applies `max_attempts` and `budget` of the body in the transition's transaction, or refuses it.
        V-VB-03: the plane reopens the task itself soon after the owner's grant. Limits that come later are refused, and the answer says
        so and names those in force; limits that come before the grant are kept and applied with it (412: not reopened yet)."""
        tid = req.params["id"]
        try:
            return self._fire("task", tid, "T17", req, guard_inputs=dict(req.body), payload=dict(req.body))
        except PreconditionFailed as e:
            keep = self.c.get("reopenings")
            ask = keep.keep_limits(req.project_id, tid, req.body, req.actor) if keep is not None else None
            if ask is None:
                raise
            raise PreconditionFailed(f"the task is not reopened: its escalation {ask} is not granted. Your limits (max_attempts and "
                                     f"budget) are kept and apply when it is granted", **e.extensions) from None
        except Conflict as e:
            t = self._get("task", tid, req.project_id)
            if t.state == "FAILED_TERMINAL":
                raise
            now = thaw(t.data)
            raise Conflict(f"your limits were not taken: the task is {t.state}, not FAILED_TERMINAL. In force are max_attempts "
                           f"{now.get('max_attempts')} and budget {now.get('budget')}. A reopening's limits are stated before its "
                           f"escalation is granted, by the same request", **e.extensions) from None

    def h_get_v1_projects_projectid_runs_runid(self, req: Request) -> Response:
        return Response(200, _view(self._get("execution_run", req.params["runId"], req.project_id)))

    # ------------------------------------------------------------------ approvals, verification, intents
    def h_get_v1_projects_projectid_approvals(self, req: Request) -> Response:
        return Response(200, [_view(p) for m in ("approval", "waiver") for p in self._list(m, req.project_id)])

    def h_post_v1_projects_projectid_approvals_id_grant(self, req: Request) -> Response:
        svc = self._need("approvals")
        self._get("approval", req.params["id"], req.project_id)
        svc.grant(req.params["id"], req.actor, req.body["expected_binds_digest"],
                  acknowledged_assumptions=req.body.get("acknowledged_assumptions", ()))
        return Response(200, svc.record(req.params["id"]))

    def h_post_v1_projects_projectid_approvals_id_deny(self, req: Request) -> Response:
        svc = self._need("approvals")
        self._get("approval", req.params["id"], req.project_id)
        svc.deny(req.params["id"], req.actor, notes=req.body["reason"])
        return Response(200, svc.record(req.params["id"]))

    def h_post_v1_projects_projectid_verification_jobs_id_human_decision(self, req: Request) -> Response:
        decide = self._need("verification")                      # unwired: 503 (fail closed)
        self._get("task", req.params["id"], req.project_id)     # the job of THIS project (404 otherwise)
        return Response(200, decide(req.params["id"], req.body["verdict"], req.body["rationale"], req.actor))

    # ------------------------------------------------------------------ threat models (CR-0040 K4 overlay)
    def h_post_v1_projects_projectid_threat_models(self, req: Request) -> Response:
        """Owner decision 5 (FR-VR-28): a human sends in the project's threat model (D's ThreatModelDesk: registered
        human, produced_by is the caller, bound to the CURRENT requirements; not usable until reviewed)."""
        desk = self._need("threat_models")                     # unwired: 503 (fail closed)
        self._get("project", req.project_id, None)
        return Response(201, desk.submit(req.project_id, req.body["threat_model"], req.actor))

    def h_post_v1_projects_projectid_threat_models_id_review(self, req: Request) -> Response:
        """Owner decision 5 (FR-VR-28): a human with a review role who is not the author reviews the model whose digest
        the request names (stale digest, replaced or stale model: 409)."""
        desk = self._need("threat_models")
        self._get("project", req.project_id, None)
        return Response(202, desk.review(req.project_id, req.params["id"], req.body["expected_digest"], req.actor))

    # ------------------------------------------------------------------ owner decisions 12 and 13 (K4 overlay)
    # routed only while the overlay is in force (`operations()`); the component checks the role in the plane's directory
    def _owner_operations(self, req: Request) -> Any:
        ops = self._need("owner_operations")                   # phase 1 or unwired: 503 (fail closed)
        self._get("project", req.project_id, None)
        return ops

    def h_get_v1_projects_projectid_research_sources(self, req: Request) -> Response:
        view = self._owner_operations(req).sources(req.project_id, req.actor)
        return Response(200, view, {"ETag": view["etag"]})

    def h_put_v1_projects_projectid_research_sources(self, req: Request) -> Response:
        """The catalogue the owner decides replaces the one whose ETag the request names in If-Match (412 otherwise)."""
        view = self._owner_operations(req).set_sources(req.project_id, dict(req.body), req.actor, req.if_match)
        return Response(200, view, {"ETag": view["etag"]})

    def h_post_v1_projects_projectid_tasks_id_research_depth(self, req: Request) -> Response:
        ops = self._owner_operations(req)
        self._get("task", req.params["id"], req.project_id)     # a task of THIS project (404 otherwise)
        return Response(202, ops.set_depth(req.params["id"], req.body["level"], req.actor))

    def h_put_v1_projects_projectid_environments(self, req: Request) -> Response:
        return Response(200, self._owner_operations(req).environments(req.project_id, req.body["environments"], req.actor))

    def h_get_v1_projects_projectid_regression_scenarios(self, req: Request) -> Response:
        return Response(200, {"items": self._owner_operations(req).scenarios(req.project_id, req.actor)})

    def h_post_v1_projects_projectid_regression_scenarios_id_review(self, req: Request) -> Response:
        out = self._owner_operations(req).review(req.project_id, req.params["id"], dict(req.body), req.actor)
        if out is None:
            raise NotFound(f"regression scenario {req.params['id']} not found in this project")
        return Response(202, out)

    def h_post_v1_projects_projectid_regression_scenarios_id_withdraw(self, req: Request) -> Response:
        out = self._owner_operations(req).withdraw(req.project_id, req.params["id"], dict(req.body), req.actor)
        if out is None:
            raise NotFound(f"regression scenario {req.params['id']} not found in this project")
        return Response(202, out)

    # ------------------------------------------------------------------ feedback on a run or a release (CR-0141; phase 6)
    def h_post_v1_projects_projectid_feedback(self, req: Request) -> Response:
        """The person is the one who signed in, whatever the body says."""
        fid, backlog = self._need("feedback").give(req.project_id, req.actor["id"], req.body)
        return Response(201, {"feedback_id": fid, "backlog": backlog})

    def h_post_v1_projects_projectid_feedback_feedbackid_review(self, req: Request) -> Response:
        self._need("feedback").review(req.project_id, req.actor["id"], req.params["feedbackId"], req.body["fair"])
        return Response(202, {"feedback_id": req.params["feedbackId"], "fair": req.body["fair"]})

    def h_post_v1_projects_projectid_intents_id_resolve(self, req: Request) -> Response:
        resolve = self._need("intents")                          # unwired: 503 (fail closed)
        self._get("side_effect_intent", req.params["id"], req.project_id)       # an intent of THIS project (404 otherwise)
        ask = resolve(req.params["id"], dict(req.body), req.actor)
        if not ask:                                             # settled earlier, and its approval is no longer in force
            raise Conflict(f"intent {req.params['id']} has no approval in force: it was resolved before")
        return Response(200, _view(self._get("approval", ask["id"], req.project_id)))

    # ------------------------------------------------------------------ evidence, artifacts, trace, events
    def h_get_v1_projects_projectid_evidence_id(self, req: Request) -> Response:
        return Response(200, self._need("evidence")(req.project_id, req.params["id"]))

    def h_get_v1_projects_projectid_artifacts_id(self, req: Request) -> Response:
        aid = req.params["id"]
        types = {"record:project_request": PROJECT_REQUEST, **self.c.get("artifact_types", {})}
        for machine, kind in types.items():
            with self.engine.store.read() as u:
                p = u.projections.get(machine, aid)
                owner = None if p is None else self._project_of(u, p)
            if p is not None and owner == req.project_id:
                return Response(200, artifact_record(self.engine.store, p, kind, req.project_id))
        raise NotFound(f"artifact {aid} not found in this project")

    def h_get_v1_projects_projectid_trace(self, req: Request) -> Response:
        return Response(200, self._need("trace")(req.project_id, dict(req.query)))

    def h_get_v1_projects_projectid_trace_validation(self, req: Request) -> Response:
        report = self.c.get("trace_validation")
        if report is None:
            raise Unavailable("the independent trace validation report comes with story S2.5.2 (FR-DT-05, phase 2); until then "
                              "the P10 guard checks the validated links, and `trace` shows them", disabled=True)
        return Response(200, report(req.project_id))

    def h_get_v1_projects_projectid_events(self, req: Request) -> Response:
        after = req.query.get("afterSeq", "0")
        if not re.fullmatch(r"[0-9]{1,18}", after):
            raise ValidationError("afterSeq is the seq of the last event already read (an integer)")
        with self.engine.store.read() as u:
            evs = u.events.since(int(after), project_id=req.project_id, limit=EVENTS_PER_ANSWER)
        return Response(200, [e.as_dict() for e in evs])

    # ------------------------------------------------------------------ run endpoints (B2)
    def _run(self, req: Request, endpoint: str) -> Response:
        ep = self._need("run_endpoints")
        reply = ep.handle(endpoint, req.params["runId"], token=req.raw_token, idempotency_key=req.idempotency_key,
                          body=req.body)
        return Response(reply.status, reply.body)

    def h_post_v1_runs_runid_heartbeat(self, req: Request) -> Response:
        return self._run(req, "heartbeat")

    def h_post_v1_runs_runid_events(self, req: Request) -> Response:
        return self._run(req, "events")

    def h_post_v1_runs_runid_permission(self, req: Request) -> Response:
        return self._run(req, "permission")

    def h_post_v1_runs_runid_proposals(self, req: Request) -> Response:
        return self._run(req, "proposals")

    def h_post_v1_runs_runid_result(self, req: Request) -> Response:
        return self._run(req, "result")


__all__ = ["ApiApp", "ArtifactType", "IdempotencyCache", "Request", "Response", "StoreIdempotencyCache", "TokenVerifier", "Unauthenticated", "human_operations",
           "operation_key", "phase_refusal"]
