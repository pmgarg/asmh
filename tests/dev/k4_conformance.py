"""Every successful K4 answer in the tests is checked against the contract the authorizer enforces (decision 11, SEC-08):
the status is one the operation names, and the body conforms to that status's K5 schema. `watch` is on for the whole suite
(conftest.py), so an operation cannot drift from the contract on any composed plane a test builds."""
from __future__ import annotations

import json
from typing import Any

from asmh.api.server import ApiApp
from asmh.core.api import thaw
from asmh.core.entities import ENTITY_OVERLAY_SCHEMAS
from asmh.policy.authz import enforced_openapi
from asmh.schemas.overlays import k5_with_overlays

# an owner-approved overlay schema stands for the frozen one it derives from (CR-0039)
OVERLAYS = {"entities/execution-run.schema.json": ENTITY_OVERLAY_SCHEMAS["execution_run"],
            "entities/approval.schema.json": ENTITY_OVERLAY_SCHEMAS["approval"]}
LATEST = 6                                          # with the operations that a plane of phase 6 has beside the approved ones (CR-0141, proposed)


def expected(method: str, path_template: str) -> dict[str, Any]:
    """{status: response schema or None} of the operation's successes."""
    out = {}
    for code, r in enforced_openapi(LATEST)["paths"][path_template][method.lower()]["responses"].items():
        if str(code).startswith("2"):
            out[str(code)] = ((r.get("content") or {}).get("application/json") or {}).get("schema")
    return out


def problems(method: str, path_template: str, status: int, body: Any) -> list[str]:
    want = expected(method, path_template)
    if str(status) not in want:
        return [f"{method} {path_template} answered {status}; the contract names {sorted(want)}"]
    schema, body = want[str(status)], json.loads(json.dumps(thaw(body)))
    if schema is None:
        return []
    if schema.get("type") == "array":
        if not isinstance(body, list):
            return [f"{method} {path_template} answered no JSON array"]
        items, schema = body, schema["items"]
    else:
        items = [body]
    if "$ref" not in schema:
        return [] if isinstance(body, dict) else [f"{method} {path_template} answered no JSON object"]
    key = schema["$ref"].replace("schemas/", "", 1)
    k5 = k5_with_overlays()
    return [f"{method} {path_template} is no {key}: {i.pointer} {i.message}"
            for x in items for i in k5.issues(OVERLAYS.get(key, key), x)]


def watch() -> None:
    """Every ApiApp of this process refuses, loudly, to answer outside the contract."""
    plain = ApiApp._dispatch
    if getattr(plain, "watched", False):
        return

    def dispatch(self, handler, req, auth, path, body):
        resp = plain(self, handler, req, auth, path, body)
        if 200 <= resp.status < 300:
            found = problems(auth.operation.method, auth.operation.path, resp.status, resp.body)
            assert not found, found[:5]
        return resp
    dispatch.watched = True
    ApiApp._dispatch = dispatch
