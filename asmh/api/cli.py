"""`asmh` command line (S1.14.1; FR-IN-03): every human K4 operation as a command.

    asmh [--url URL] [--token TOKEN] <group> <verb> [path ids...] [--body JSON | --body-file F] [--query k=v ...]
         [--idempotency-key K]

The CLI is a client of the HTTP API only (no direct store access), so it has exactly the caller's permissions.
URL and token default to ASMH_URL and ASMH_TOKEN. Mutating commands send an Idempotency-Key (a fresh one unless
given, so a retried command can reuse it). `spec submit` opens one approval per requirement version and answers with
the first: `approvals list` shows them all. `events list` answers with at most 5000 events: go on with
--query afterSeq=<last seq>. The reason given to `approvals deny` is read by the agent that does the rework: never
quote a hidden test in it. Exit status: 0 for 2xx, 1 for a problem response, 2 for usage errors.
The command table is checked against the enforced OpenAPI (frozen K4 + approved overlays) by the tests: no human
operation without a command. `environments state`, `architecture basis`, `architecture rule` (<project>) and
`regressions review <project> <scenario>` are shorthands
of `requests submit`: they send their body as the statement a phase 2 plane applies (asmh.sched.phase2_statements).
`requests status <project> <request>` reads the project's events and shows how the request stands: a statement is APPLIED or
REFUSED, and why.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Sequence

# (group, verb) -> (method, path); positional arguments fill the {params} of the path in order.
COMMANDS: dict[tuple[str, str], tuple[str, str]] = {
    ("projects", "create"): ("POST", "/v1/projects"),
    ("projects", "list"): ("GET", "/v1/projects"),
    ("projects", "get"): ("GET", "/v1/projects/{projectId}"),
    ("projects", "hold"): ("POST", "/v1/projects/{projectId}:hold"),
    ("projects", "release-hold"): ("POST", "/v1/projects/{projectId}:release-hold"),
    ("requests", "submit"): ("POST", "/v1/projects/{projectId}/requests"),
    ("requests", "accept"): ("POST", "/v1/projects/{projectId}/requests/{id}:accept"),
    ("requirements", "list"): ("GET", "/v1/projects/{projectId}/requirements"),
    ("requirements", "get"): ("GET", "/v1/projects/{projectId}/requirements/{id}/versions/{version}"),
    ("spec", "submit"): ("POST", "/v1/projects/{projectId}/spec/submit"),
    ("tasks", "list"): ("GET", "/v1/projects/{projectId}/tasks"),
    ("tasks", "get"): ("GET", "/v1/projects/{projectId}/tasks/{id}"),
    ("tasks", "cancel"): ("POST", "/v1/projects/{projectId}/tasks/{id}:cancel"),
    ("tasks", "resume"): ("POST", "/v1/projects/{projectId}/tasks/{id}:resume"),
    ("tasks", "reopen"): ("POST", "/v1/projects/{projectId}/tasks/{id}:reopen"),
    ("runs", "get"): ("GET", "/v1/projects/{projectId}/runs/{runId}"),
    ("approvals", "list"): ("GET", "/v1/projects/{projectId}/approvals"),
    ("approvals", "grant"): ("POST", "/v1/projects/{projectId}/approvals/{id}:grant"),
    ("approvals", "deny"): ("POST", "/v1/projects/{projectId}/approvals/{id}:deny"),
    ("verification", "decide"): ("POST", "/v1/projects/{projectId}/verification-jobs/{id}:human-decision"),
    ("intents", "resolve"): ("POST", "/v1/projects/{projectId}/intents/{id}:resolve"),
    # checkpoint 30 (owner decision 5, FR-VR-28): the CR-0040 K4 overlay operations
    ("threat-models", "submit"): ("POST", "/v1/projects/{projectId}/threat-models"),
    ("threat-models", "review"): ("POST", "/v1/projects/{projectId}/threat-models/{id}:review"),
    ("waivers", "create"): ("POST", "/v1/projects/{projectId}/waivers"),
    ("waivers", "grant"): ("POST", "/v1/projects/{projectId}/waivers/{id}:grant"),
    ("waivers", "deny"): ("POST", "/v1/projects/{projectId}/waivers/{id}:deny"),
    ("waivers", "revoke"): ("POST", "/v1/projects/{projectId}/waivers/{id}:revoke"),
    ("releases", "create"): ("POST", "/v1/projects/{projectId}/releases"),
    ("releases", "get"): ("GET", "/v1/projects/{projectId}/releases/{id}"),
    ("releases", "deploy"): ("POST", "/v1/projects/{projectId}/releases/{id}:deploy"),
    ("releases", "abandon"): ("POST", "/v1/projects/{projectId}/releases/{id}:abandon"),
    ("evidence", "get"): ("GET", "/v1/projects/{projectId}/evidence/{id}"),
    ("artifacts", "get"): ("GET", "/v1/projects/{projectId}/artifacts/{id}"),
    ("trace", "query"): ("GET", "/v1/projects/{projectId}/trace"),
    ("trace", "validation"): ("GET", "/v1/projects/{projectId}/trace/validation"),
    ("events", "list"): ("GET", "/v1/projects/{projectId}/events"),
    # the CR-0054 K4 overlay operations (phase 2; a phase 1 plane answers 503). `research set-sources` needs --if-match with
    # the etag that `research sources` shows
    ("research", "sources"): ("GET", "/v1/projects/{projectId}/research/sources"),
    ("research", "set-sources"): ("PUT", "/v1/projects/{projectId}/research/sources"),
    ("research", "depth"): ("POST", "/v1/projects/{projectId}/tasks/{id}:research-depth"),
    ("environments", "set"): ("PUT", "/v1/projects/{projectId}/environments"),
    ("regressions", "list"): ("GET", "/v1/projects/{projectId}/regression-scenarios"),
    ("regressions", "decide"): ("POST", "/v1/projects/{projectId}/regression-scenarios/{id}:review"),
    ("regressions", "withdraw"): ("POST", "/v1/projects/{projectId}/regression-scenarios/{id}:withdraw"),      # CR-0068
}
# operations of overlays that are proposed and not approved: a plane below phase 6 answers that it does not know them
PROPOSED: dict[tuple[str, str], tuple[str, str]] = {
    ("feedback", "give"): ("POST", "/v1/projects/{projectId}/feedback"),                                       # CR-0141
    ("feedback", "review"): ("POST", "/v1/projects/{projectId}/feedback/{feedbackId}:review"),
}
# what a person states to a phase 2 plane, as the request that carries it (asmh.sched.phase2_statements): the body is the
# statement itself, `{id}` in change_of is the last id of the command
STATEMENTS: dict[tuple[str, str], str] = {
    ("environments", "state"): "environment_registry",
    ("architecture", "basis"): "architecture_basis",
    ("architecture", "rule"): "architecture_rule_spec",
    ("regressions", "review"): "regression_scenario/{id}",
    ("vulnerabilities", "test"): "maintenance_item/{id}",
}
OUTCOME = ("requests", "status")                          # no operation of its own: read from `events list`
PARAM = re.compile(r"\{([A-Za-z]+)\}")


def build_request(group: str, verb: str, ids: Sequence[str], body: Any, query: Sequence[str],
                  idempotency_key: str | None, if_match: str | None = None) -> tuple[str, str, Any, dict[str, str]]:
    if (group, verb) in STATEMENTS:
        about, n = STATEMENTS[(group, verb)], 2 if "{id}" in STATEMENTS[(group, verb)] else 1
        if len(ids) != n or body is None or (n == 2 and not re.fullmatch(r"[A-Za-z0-9_.\-]+", ids[1])):
            raise SystemExit(f"{group} {verb} needs {n} id(s) and a body")
        body = {"change_of": about.replace("{id}", ids[-1]), "text": json.dumps(body, sort_keys=True)}
        group, verb, ids = "requests", "submit", ids[:1]
    known = {**COMMANDS, **PROPOSED}
    if (group, verb) not in known:
        raise SystemExit(f"unknown command: {group} {verb}")
    method, template = known[(group, verb)]
    names = PARAM.findall(template)
    if len(ids) != len(names):
        raise SystemExit(f"{group} {verb} needs {len(names)} id(s): {' '.join(names) or '(none)'}")
    path = template
    for n, v in zip(names, ids):
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", v):
            raise SystemExit(f"invalid {n}: {v!r}")
        path = path.replace("{" + n + "}", v)
    if query:
        bad = [q for q in query if not q.partition("=")[1]]
        if bad:
            raise SystemExit(f"--query is name=value, not {bad[0]!r}")
        path += "?" + urllib.parse.urlencode([(k, v) for k, _, v in (q.partition("=") for q in query)])
    headers = {"Accept": "application/json"}
    if method != "GET":
        headers["Idempotency-Key"] = idempotency_key or f"cli-{secrets.token_hex(12)}"
        headers["Content-Type"] = "application/json"
        body = {} if body is None else body
    if if_match:
        headers["If-Match"] = if_match
    return method, path, body, headers


def _tls(url: str) -> ssl.SSLContext | None:
    """TLS 1.3 with the certificate checked (ASMH_CA: the deployment's own CA). A token goes nowhere in clear but to this machine."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        if parts.hostname in ("127.0.0.1", "::1", "localhost"):
            return None
        raise SystemExit("the API is reached over https only")
    ctx = ssl.create_default_context(cafile=os.environ.get("ASMH_CA") or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a: Any, **_kw: Any) -> None:
        return None                                  # the 3xx answer is the result: the API sends none


def _open(req: urllib.request.Request, url: str):
    """V-SB-04: the token goes to the server of --url only. No redirect is followed, and a plain-http address (a server on this
    machine) is never asked through a proxy; an https address passes one only inside its own TLS connection."""
    handlers = [_NoRedirect, urllib.request.HTTPSHandler(context=_tls(url))]
    if not url.lower().startswith("https://"):
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(req, timeout=60)


def call(url: str, token: str | None, method: str, path: str, body: Any, headers: dict[str, str]) -> tuple[int, Any]:
    h = dict(headers)
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None if method == "GET" else json.dumps(body).encode()
    req = urllib.request.Request(url.rstrip("/") + path, data=data, method=method, headers=h)
    try:
        with _open(req, url) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw else None
        except ValueError:
            return e.code, {"detail": raw.decode(errors="replace")}


def outcome(url: str, token: str | None, ids: Sequence[str]) -> tuple[int, Any]:
    """How a request stands, by the newest event about it. (404, problem) when the project has none."""
    if len(ids) != 2:
        raise SystemExit("requests status needs 2 id(s): projectId requestId")
    after, last = 0, None
    while True:
        method, path, body, headers = build_request("events", "list", ids[:1], None, [f"afterSeq={after}"], None)
        status, events = call(url, token, method, path, body, headers)
        if status != 200:
            return status, events
        for e in events:
            if (e.get("subject") or {}).get("type") == "record:project_request" and e["subject"].get("id") == ids[1]:
                last = e
        if not events:
            break
        after = events[-1]["seq"]
    if last is None:
        return 404, {"status": 404, "detail": f"request {ids[1]} not found in this project"}
    data = ((last.get("payload") or {}).get("projection") or {}).get("data") or {}
    return 200, {"id": ids[1], "at": last["ts"], **{k: data.get(k) for k in ("change_of", "status", "result", "submitted_by", "decided_by")}}


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="asmh", description="ASMH control-plane command line (K4 API client)",
                                epilog="The reason of `approvals deny` is read by agents: never quote a hidden test in it.")
    p.add_argument("--url", default=os.environ.get("ASMH_URL"))
    p.add_argument("--token", default=os.environ.get("ASMH_TOKEN"))
    p.add_argument("group", choices=sorted({g for g, _ in [*COMMANDS, *PROPOSED, *STATEMENTS]}))
    p.add_argument("verb")
    p.add_argument("ids", nargs="*")
    p.add_argument("--body")
    p.add_argument("--body-file")
    p.add_argument("--query", action="append", default=[])
    p.add_argument("--idempotency-key")
    p.add_argument("--if-match")
    return p


def main(argv: Sequence[str] | None = None, out=sys.stdout) -> int:
    a = parser().parse_args(argv)
    if not a.url:
        print("asmh: --url or ASMH_URL is required", file=sys.stderr)
        return 2
    try:
        body = json.loads(a.body) if a.body else (json.load(open(a.body_file)) if a.body_file else None)
    except (ValueError, OSError) as e:
        print(f"asmh: bad body: {e}", file=sys.stderr)
        return 2
    if (a.group, a.verb) == OUTCOME:
        try:
            status, resp = outcome(a.url, a.token, a.ids)
        except (SystemExit, urllib.error.URLError) as e:
            print(f"asmh: {e}", file=sys.stderr)
            return 2
        json.dump(resp, out, indent=2, sort_keys=True)
        out.write("\n")
        return 0 if status == 200 else 1
    try:
        method, path, body, headers = build_request(a.group, a.verb, a.ids, body, a.query, a.idempotency_key, a.if_match)
    except SystemExit as e:
        print(f"asmh: {e}", file=sys.stderr)
        return 2
    try:
        status, resp = call(a.url, a.token, method, path, body, headers)
    except (SystemExit, urllib.error.URLError) as e:
        print(f"asmh: {e}", file=sys.stderr)
        return 2
    json.dump(resp, out, indent=2, sort_keys=True)
    out.write("\n")
    return 0 if 200 <= status < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
