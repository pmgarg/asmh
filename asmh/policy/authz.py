"""Per-operation API authorization (S1.4.5; FR-POL-10, FR-SM-03; LLD C04.5; K4 x-asmh-permission; boundary B1/B2).

The API layer calls `ApiAuthorizer.authorize(...)` before any handler runs. The operation table is read from the
packaged OpenAPI document (`asmh/policy/contracts/openapi.yaml`, byte-identical to the frozen K4 contract; a test checks
it), so every operation is authorised by what the contract declares, never by handler code:

* unknown method or path                                                   -> 404
* run principal operations (`/v1/runs/{runId}/...`): only a run token, only for its own run, and only while its
  fencing token is the run's current one                                   -> 403 / 403 / 409
* human principal operations: never a run token; the caller must hold one of the operation's roles in the scope
  (org roles for `scope: org` and for mutating operations without a project id; for project-less reads such as
  GET /v1/projects, org roles plus the caller's project roles; project roles, plus org_admin, otherwise);
  `role_from_record` takes the role from the approval record being decided                                  -> 403
* mutating operations need an `Idempotency-Key` (min length 8) and a body valid against the declared request schema
  (K5 `api/` or `runtime/`)                                                 -> 400
* `separation_of_duties` operations are marked on the result; the decision itself enforces it (approval guards,
  S1.4.3), and approval and waiver decisions carry `expected_binds_digest` (schema), which the approval service checks
  (stale digest -> 409).

Tokens are the verified claims of the identity provider (OIDC for humans; the run-scoped JWT for runs; issuing and
verifying them is S1.5.2): this module decides what a verified identity may call.

Approved K4 overlays (checkpoint 30, owner decision 5 of 2026-12-23: threat-model submit and review; CR-0040 once the
governance PR merges). The frozen openapi.yaml is never edited and `openapi()` stays exactly it. An overlay's runtime copy
(asmh/core/overlays/<name>, byte-identical to its governance copy) names the frozen document by sha256 and version and
ADDS human-principal operations on new paths, each with its x-asmh-permission and its own request schema.
`enforced_openapi()` (frozen + overlays) is the operation table the authorizer, the API routes and the CLI coverage use,
and the document CHK-03 is run on (with `api_request_schema_files()`). Anything else (another base, an existing or a
run path, a missing permission, an unknown role, a :review/:grant without separation of duties, a request schema that
is not the overlay's own or that clashes with a K5 schema) is refused: ValidationError, fail closed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping

import yaml

from asmh.core.api import AsmhError, Conflict, NotFound, ValidationError

HTTP = ("get", "post", "put", "patch", "delete")
ORG_WIDE = frozenset({"org_admin"})


class Forbidden(AsmhError):
    status, title, type_uri = 403, "Forbidden", "urn:asmh:problem:forbidden"


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    principal: str
    roles: frozenset[str]
    scope: str
    mutating: bool
    separation_of_duties: bool
    role_from_record: str | None
    fencing: bool
    body_schema: str | None
    pattern: re.Pattern[str]
    query: frozenset[str] = frozenset()             # the names of its query parameters


def known_roles() -> frozenset[str]:
    """Every role a K4 operation asks of a person."""
    return ORG_WIDE | frozenset().union(*(o.roles for o in operations() if o.principal == "human"))


@dataclass(frozen=True)
class HumanToken:
    """Verified OIDC claims: subject id, org roles, and roles per project id."""
    subject: str
    org_roles: frozenset[str] = frozenset()
    project_roles: Mapping[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class RunToken:
    """Verified run-scoped token claims: bound to one run and the fencing token it was issued for."""
    run_id: str
    project_id: str
    fencing_token: int


@dataclass(frozen=True)
class Authorized:
    operation: Operation
    path_params: Mapping[str, str]
    principal: Mapping[str, str]
    roles_used: frozenset[str]


@lru_cache(maxsize=1)
def openapi() -> dict[str, Any]:
    return yaml.safe_load(resources.files("asmh.policy").joinpath("contracts", "openapi.yaml").read_text("utf-8"))


def _pattern(path: str) -> re.Pattern[str]:
    out, pos = "", 0
    for m in re.finditer(r"{(\w+)}", path):
        out += re.escape(path[pos:m.start()]) + f"(?P<{m.group(1)}>[^/:]+)"
        pos = m.end()
    return re.compile("^" + out + re.escape(path[pos:]) + r"\Z")


# ------------------------------------------------------------------ approved K4 overlays (CR-0040, CR-0054, CR-0068)
K4_OVERLAYS = ("CR-0040.k4-threat-model-operations.json", "CR-0054.k4-owner-operations.json", "CR-0068.k4-withdraw-regression.json")
# the approved bytes of each runtime copy: an overlay file edited without this pin (and its review) is refused
K4_OVERLAY_SHA256 = {"CR-0040.k4-threat-model-operations.json":
                     "95fba7215d226df3754acddbd7b61ef34b0efb15f3014d48084e084a19803480",
                     "CR-0054.k4-owner-operations.json":
                     "9a25d8271d3450f33375eb9a95b4113f3221ac32bf297a0fb9b8b5148c9ee997",
                     "CR-0068.k4-withdraw-regression.json":
                     "c784527f4fc32af95f188e60329d7c7c889405f9d0a5780949030b47f3b9afb9"}
# proposed, not approved: (enabled phase from which it is applied, file, bytes). Below that phase its operations do not exist, so no deployed plane has them
K4_PROPOSED = ((6, "CR-0141.k4-engineer-feedback.json", "25a4c9d88b48186b0850051b6beaeebe925373ec463813fb095c72bf353b26e0"),)
_K4_OVERLAY_FIELDS = {"cr", "status", "decision", "contract", "base", "base_version", "base_sha256", "add_paths",
                      "add_request_schemas"}


def read_k4_overlay(name: str) -> dict:
    """An approved K4 overlay's runtime copy (asmh/core/overlays/<name>), only with its pinned bytes; absent ->
    FileNotFoundError, other bytes -> ValidationError."""
    raw = resources.files("asmh.core").joinpath("overlays", name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != {**K4_OVERLAY_SHA256, **{n: d for _, n, d in K4_PROPOSED}}.get(name):
        raise ValidationError(f"K4 overlay {name}: not the approved bytes (pinned sha256 differs)")
    return json.loads(raw.decode("utf-8"))


def _frozen_openapi_sha256() -> str:
    return hashlib.sha256(resources.files("asmh.policy").joinpath("contracts", "openapi.yaml").read_bytes()).hexdigest()


def apply_k4_overlay(base: Mapping[str, Any], ov: Any) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """(document, request schemas): the frozen K4 document `base` (never changed) plus the overlay's operations, and
    the overlay's own request schemas keyed as K5 paths. Refused (ValidationError) unless every rule above holds."""
    from asmh.schemas import load_k5_files
    if not isinstance(ov, dict) or set(ov) != _K4_OVERLAY_FIELDS or not isinstance(ov.get("add_paths"), dict) \
            or not ov["add_paths"] or not isinstance(ov.get("add_request_schemas"), dict):
        raise ValidationError(f"K4 overlay {ov.get('cr') if isinstance(ov, dict) else ov!r}: not a K4 overlay "
                              "(exact fields, at least one path)")
    cr = ov["cr"]
    if ov["base"] != "asmh/policy/contracts/openapi.yaml" or ov["base_version"] != base.get("info", {}).get("version") \
            or ov["base_sha256"] != _frozen_openapi_sha256():
        raise ValidationError(f"K4 overlay {cr}: names another K4 document than the frozen one (stale overlay)")
    k5_files = load_k5_files()
    schemas = {}
    for key, sch in ov["add_request_schemas"].items():
        if not (isinstance(key, str) and key.startswith("api/") and key.endswith(f".{cr.lower()}.schema.json")) \
                or key in k5_files or not isinstance(sch, dict) \
                or sch.get("$id") != f"https://schemas.asmh.local/v1/{key}":
            raise ValidationError(f"K4 overlay {cr}: request schema {key!r} is not its own new api/ schema")
        schemas[key] = copy.deepcopy(sch)
    roles = set(base.get("x-asmh-roles") or ())
    doc = copy.deepcopy(dict(base))
    used = set()
    for path, items in ov["add_paths"].items():
        if not isinstance(path, str) or not path.startswith("/v1/projects/{projectId}/") or path in doc["paths"]:
            raise ValidationError(f"K4 overlay {cr}: {path!r} is not a new project path")
        if not isinstance(items, dict) or not items or set(items) - set(HTTP):
            raise ValidationError(f"K4 overlay {cr}: {path} declares no operation")
        for method, o in items.items():
            perm = o.get("x-asmh-permission") if isinstance(o, dict) else None
            if not isinstance(perm, dict) or perm.get("principal") != "human" or perm.get("scope") != "project" \
                    or o.get("security") != [{"humanAuth": []}] or not perm.get("roles") \
                    or set(perm["roles"]) - roles or perm.get("role_from_record") or perm.get("fencing") \
                    or "runtime" in (o.get("tags") or ()):
                raise ValidationError(f"K4 overlay {cr}: {method.upper()} {path} is not a human project operation "
                                      "with known roles")
            if re.search(r":(review|grant|deploy)$", path) and not perm.get("separation_of_duties"):
                raise ValidationError(f"K4 overlay {cr}: decision endpoint {path} without separation_of_duties")
            if perm.get("mutating"):
                ref = (o.get("requestBody") or {}).get("content", {}).get("application/json", {}).get(
                    "schema", {}).get("$ref", "")
                if not ref.startswith("schemas/") or ref.replace("schemas/", "", 1) not in schemas:
                    raise ValidationError(f"K4 overlay {cr}: {method.upper()} {path} must use its own request schema")
                used.add(ref.replace("schemas/", "", 1))
        doc["paths"][path] = copy.deepcopy(items)
    if used != set(schemas):
        raise ValidationError(f"K4 overlay {cr}: request schemas without an operation {sorted(set(schemas) - used)}")
    doc["x-asmh-overlays"] = [*doc.get("x-asmh-overlays", []), cr]
    return doc, schemas


@lru_cache(maxsize=None)
def _enforced(phase: int = 0) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    doc, schemas = openapi(), {}
    for name in (*K4_OVERLAYS, *(n for since, n, _ in K4_PROPOSED if phase >= since)):
        doc, more = apply_k4_overlay(doc, read_k4_overlay(name))
        schemas.update(more)
    return doc, schemas


def enforced_openapi(phase: int = 0) -> dict[str, Any]:
    """The K4 document the authorizer enforces: the frozen openapi.yaml plus the approved overlays, and what K4_PROPOSED adds from `phase` on."""
    return _enforced(phase)[0]


def api_request_schema_files(phase: int = 0) -> dict[str, dict[str, Any]]:
    """The request schemas of the same overlays, keyed like K5 files (api/<name>.<cr>.schema.json)."""
    return _enforced(phase)[1]


def enforced_cache_clear() -> None:
    """Drop the cached overlay application (tests that swap the overlay list)."""
    for f in (_enforced, _request_schemas):
        f.cache_clear()


@lru_cache(maxsize=None)
def _request_schemas(phase: int = 0):
    """The K5 schema set the authorizer validates request bodies against: K5 plus the overlays' request schemas."""
    from asmh.schemas import SchemaSet, load_k5_files
    files = load_k5_files()
    extra = api_request_schema_files(phase)
    clash = set(files) & set(extra)
    if clash:
        raise ValidationError(f"K4 overlay request schemas collide with K5 schemas: {sorted(clash)}")
    return SchemaSet({**files, **extra})


def operations(doc: Mapping[str, Any] | None = None) -> list[Operation]:
    doc = doc or enforced_openapi()
    shared = (doc.get("components") or {}).get("parameters") or {}
    ops = []
    for path, items in doc["paths"].items():
        for method, o in items.items():
            if method not in HTTP:
                continue
            perm = o["x-asmh-permission"]
            ref = (o.get("requestBody") or {}).get("content", {}).get("application/json", {}).get("schema", {})
            ops.append(Operation(method.upper(), path, perm["principal"], frozenset(perm.get("roles", ())),
                                 perm["scope"], bool(perm.get("mutating")), bool(perm.get("separation_of_duties")),
                                 perm.get("role_from_record"), bool(perm.get("fencing")),
                                 ref["$ref"].replace("schemas/", "", 1) if "$ref" in ref else None, _pattern(path),
                                 frozenset(p["name"] for p in (shared[p["$ref"].rsplit("/", 1)[1]] if "$ref" in p else p
                                                               for p in o.get("parameters") or ()) if p["in"] == "query")))
    return ops


class ApiAuthorizer:
    def __init__(self, *, current_fencing: Callable[[str], int | None],
                 record_role: Callable[[str, str, str], str | None], ops: list[Operation] | None = None, phase: int = 0,
                 stranger: Callable[[str, str], str | None] = lambda project_id, subject: None,
                 withheld: Callable[[str, str], frozenset[str]] = lambda project_id, subject: frozenset()):
        """`current_fencing(run_id)`: the run's current fencing token (None for an unknown or ended run).
        `record_role(project_id, record_id, field)`: the role named by the record an operation decides.
        `stranger(project_id, subject)`: why the person is not of the project's organisation (phase 7, NFR-MT-03; None: nothing stands
        against them); then no role counts there, org_admin included, for reading or writing.
        `phase`: the enabled phase of the plane (K4_PROPOSED)."""
        self.ops = ops if ops is not None else operations(enforced_openapi(phase))
        self.current_fencing, self.record_role, self.stranger, self.withheld = current_fencing, record_role, stranger, withheld
        self._k5 = _request_schemas(phase)           # K5 + the approved K4 overlays' own request schemas

    def match(self, method: str, path: str) -> tuple[Operation, dict[str, str]]:
        for op in self.ops:
            if op.method == method.upper():
                m = op.pattern.match(path)
                if m:
                    return op, m.groupdict()
        raise NotFound(f"no operation {method.upper()} {path}")

    def authorize(self, method: str, path: str, token: HumanToken | RunToken | None, *,
                  headers: Mapping[str, str] | None = None, body: Any = None) -> Authorized:
        op, params = self.match(method, path)
        if token is None:
            raise Forbidden("no verified identity")
        if op.principal == "run":
            principal, used = self._run(op, params, token)
        else:
            principal, used = self._human(op, params, token)
        if op.mutating:
            key = {k.lower(): v for k, v in (headers or {}).items()}.get("idempotency-key")
            if not isinstance(key, str) or len(key) < 8:
                raise ValidationError(f"{op.method} {op.path} is mutating and needs an Idempotency-Key")
            if op.body_schema is None:
                raise ValidationError(f"{op.method} {op.path} declares no request schema (fail closed)")
            errors = sorted(e.message for e in self._k5.validator(op.body_schema).iter_errors(body))
            if errors:
                raise ValidationError(f"request body violates {op.body_schema}: {errors[:3]}")
        return Authorized(op, params, principal, used)

    def _run(self, op: Operation, params: Mapping[str, str], token: Any) -> tuple[dict[str, str], frozenset[str]]:
        if not isinstance(token, RunToken):
            raise Forbidden("run endpoints accept only a run-scoped token (human tokens are refused)")
        if params.get("runId") != token.run_id:
            raise Forbidden("a run token is accepted only for its own run")
        if op.fencing:
            current = self.current_fencing(token.run_id)
            if current is None or isinstance(token.fencing_token, bool) or token.fencing_token != current:
                raise Conflict("stale fencing token", run_id=token.run_id)
        return {"id": token.run_id, "kind": "agent_role"}, frozenset({"run_self"})

    def _human(self, op: Operation, params: Mapping[str, str], token: Any) -> tuple[dict[str, str], frozenset[str]]:
        if not isinstance(token, HumanToken):
            raise Forbidden("a run token is refused on every human endpoint")
        project = params.get("projectId")
        if project is not None and (why := self.stranger(project, token.subject)):
            raise Forbidden(why)
        if project is None and not op.mutating:
            # K4: a project-less read such as GET /v1/projects is open to "any project role": the caller's org roles
            # plus every project role it holds anywhere (the handler filters results to the caller's own projects).
            # Project roles never stand in for org-only roles (org_admin).
            held = frozenset(token.org_roles) | (frozenset().union(*token.project_roles.values()) - ORG_WIDE
                                                 if token.project_roles else frozenset())
        elif op.scope == "org" or project is None:
            held = frozenset(token.org_roles)
        else:
            held = frozenset(token.project_roles.get(project, ())) | (frozenset(token.org_roles) & ORG_WIDE)
            held -= self.withheld(project, token.subject)          # phase 7: the owner's role, where the organisation recorded another owner
        need = set(op.roles)
        if op.role_from_record:
            if project is None or "id" not in params:
                raise Forbidden("role_from_record needs a project and a record id")
            role = self.record_role(project, params["id"], op.role_from_record)
            if role is None:
                raise NotFound(f"record {params['id']} not found")
            need = {role}
        used = held & need
        if not used:
            raise Forbidden(f"{op.method} {op.path} needs one of {sorted(need)}; caller holds {sorted(held)}")
        return {"id": token.subject, "kind": "human"}, used
