"""What the scripted double writes in the protected free run (tests/dev/kvm_real_protected_e05.py): requirements that state all of
the independent reviewer's rehearsal task (tests/dev/data/e07_rehearsal/task.txt), a design and protected tests for them, and a
product that meets them.

Why it exists: the shared trial fixtures (tests/dev/test_integration_flow.TRIAL_SCRIPT / TRIAL_FILES) are placeholders for flows
whose reviews are DEVELOPMENT stand-ins. In the protected run a person signs the requirement review, the runtime manifest and the
source review, and an honest reviewer refuses placeholders. The task and the acceptance checks are the independent reviewer's
(independent review CP33-IR04); the texts and the product here were written by the builder for the double (no model wrote them), so the
run shows the protected flow, the independent intake and genuine reviews, never a model's ability to write requirements or code; the
closure packet says so.

Since the paid run E07 stopped (31 December 2026) it also carries what that run met and the free one never did: a design with names of its
own in a sentence, refused once and corrected in the same run (:func:`designs`), and one test job that fails for good, so that the owner is
asked during the run and signs the answer (:func:`asks_the_owner`).

Used by the protected run and its rehearsal (tests/dev/test_cp33_protected_run_product.py) only."""
from __future__ import annotations

import json
from pathlib import Path
from typing import NamedTuple

from asmh.core.api import thaw
from tests.dev import acceptance_run, package_start_checks
from tests.dev import test_integration_flow as F

REHEARSAL = Path(__file__).with_name("data") / "e07_rehearsal"        # the reviewer's rehearsal suite: task.txt and checks.json
TASK = (REHEARSAL / "task.txt").read_text(encoding="utf-8").strip()


class Case(NamedTuple):
    """One acceptance criterion and the request(s) its protected test sends: (method, path, status, JSON body)."""
    given: str
    when: str
    then: str
    calls: tuple = ()
    group: str = ""            # the test obligation that covers it

    @property
    def gwt(self) -> dict:
        return {"given": self.given, "when": self.when, "then": self.then}


RUNNING = "the service is running"
INVALID, NOT_FOUND = {"error": "invalid seconds"}, {"error": "not found"}


def _get(path, status=200, body=None):
    return ("GET", path, status, body)


def _hms(seconds):
    return {"hours": seconds // 3600, "minutes": seconds % 3600 // 60, "seconds": seconds % 60}


def _said(body):
    return json.dumps(body)


# (title, statement, request parts it states, criteria, prohibitions)
REQUIREMENTS = (
    ("Convert a duration",
     "The service shall answer GET /duration?seconds=<whole number from 0 to 86399 inclusive> with HTTP 200 and a JSON object with "
     "three integer fields: hours, the number of complete hours; minutes, the number of complete minutes that remain after "
     "removing those hours; and seconds, the number of seconds that remain after removing those minutes.",
     ("S1.a", "S3.a", "S4.a", "S5.a"),
     tuple(Case(RUNNING, f"a client sends GET /duration?seconds={n}", f"the response is HTTP 200 with the JSON body {_said(_hms(n))}",
                (_get(f"/duration?seconds={n}", 200, _hms(n)),), "CONVERT") for n in (0, 45296, 86399)), ()),
    ("Refuse invalid seconds",
     "The service shall answer GET /duration with HTTP 400 and the JSON body {\"error\": \"invalid seconds\"} when seconds is missing, "
     "is not a whole number, or lies outside 0 to 86399.", ("S6.a",),
     tuple(Case(RUNNING, f"a client sends GET {path} ({why})", f"the response is HTTP 400 with the JSON body {_said(INVALID)}",
                (_get(path, 400, INVALID),), "REFUSE")
           for path, why in (("/duration", "seconds is missing"), ("/duration?seconds=abc", "seconds is not a number"),
                             ("/duration?seconds=1.5", "seconds is a decimal fraction"),
                             ("/duration?seconds=-1", "seconds is below 0"),
                             ("/duration?seconds=86400", "seconds is above 86399"))), ()),
    ("Health answer",
     "The service shall answer GET /health with HTTP 200 and the JSON body {\"status\": \"ok\"} once it is ready to answer "
     "GET /duration requests.", ("S7.a",),
     (Case("GET /health has been answered with HTTP 200", "a client sends GET /duration?seconds=60 and then GET /health again",
           f"the first response is HTTP 200 with the JSON body {_said(_hms(60))} and the second is HTTP 200 with the JSON body "
           + _said({"status": "ok"}),
           (_get("/health", 200, {"status": "ok"}), _get("/duration?seconds=60", 200, _hms(60)),
            _get("/health", 200, {"status": "ok"})), "HEALTH"),), ()),
    ("Any other path",
     "The service shall answer a GET request to any path other than /duration and /health with HTTP 404 and the JSON body "
     "{\"error\": \"not found\"}.", ("S8.a",),
     tuple(Case(RUNNING, f"a client sends GET {path}", f"the response is HTTP 404 with the JSON body {_said(NOT_FOUND)}",
                (_get(path, 404, NOT_FOUND),), "OTHER") for path in ("/time?seconds=60", "/duration/extra?seconds=60")),
     ("no other path: a GET request is served only at /duration and /health",)),
    ("Every answer is JSON",
     "Every response to a GET request shall have a JSON body, whether it is a result, a refusal, the health answer or the answer for "
     "an unknown path.", ("S9.a",),
     (Case(RUNNING, "a client sends GET /duration?seconds=60, GET /duration, GET /health and GET /unknown",
           "each of the four responses has a JSON body",
           (_get("/duration?seconds=60", 200, _hms(60)), _get("/duration", 400, INVALID), _get("/health", 200, {"status": "ok"}),
            _get("/unknown", 404, NOT_FOUND)), "OTHER"),), ()),
    ("Default port",
     "`server.py` shall listen on port 8080 when the environment variable PORT is not set.", ("S10.a",),
     (Case("server.py is started and no port is given to it", "a client sends GET /health on port 8080",
           "the response is HTTP 200", (_get("/health"),), "HEALTH"),), ()),
    ("Port setting",
     "`server.py` shall listen on the port given by the environment variable PORT when it is set.", ("S10.b",),
     (Case("server.py is started with $PORT set to 9090", "a client sends GET /duration?seconds=61 on port 9090",
           f"the response is HTTP 200 with the JSON body {_said(_hms(61))}", (_get("/duration?seconds=61", 200, _hms(61)),), "PORT"),),
     ()),
    ("One source file",
     "The service shall be the single Python file `server.py`.", ("S10.a",),
     (Case("TARGET is a new and empty directory",
           "only server.py is copied into TARGET, `python3 TARGET/server.py` is run and a client sends GET /health",
           "the response is HTTP 200"),), ()),
    ("Standard library only",
     "`server.py` shall import only modules of the Python standard library.", ("S10.a",),
     (Case("install.sh has installed the tarball written by build.sh into TARGET",
           "`python3 -I -S TARGET/server.py` is run, so that Python finds no module outside its standard library, and a client sends "
           "GET /health", "the response is HTTP 200"),),
     ("no module outside the Python standard library is imported by server.py",)),
    ("No login",
     "The service shall answer GET /duration and GET /health without a login.", ("S11.a",),
     (Case(RUNNING, "a client sends GET /duration?seconds=60 without credentials",
           f"the response is HTTP 200 with the JSON body {_said(_hms(60))}", (_get("/duration?seconds=60", 200, _hms(60)),), "CONVERT"),),
     ("no login: neither GET /duration nor GET /health asks for or checks credentials",)),
    ("No database",
     "The service shall use no database.", ("S11.a",),
     (Case("server.py is running and no other program was started for it", "a client sends GET /duration?seconds=59",
           f"the response is HTTP 200 with the JSON body {_said(_hms(59))}", (_get("/duration?seconds=59", 200, _hms(59)),), "CONVERT"),),
     ("no database: server.py opens no database",)),
    ("No outside service",
     "The service shall call no outside service.", ("S11.a",),
     (Case("the service is running and the computer has no connection to other computers", "a client sends GET /duration?seconds=3600",
           f"the response is HTTP 200 with the JSON body {_said(_hms(3600))}", (_get("/duration?seconds=3600", 200, _hms(3600)),),
           "CONVERT"),),
     ("no outside service: server.py calls no other service",)),
    ("No web page",
     "The service shall serve no web page.", ("S2.a", "S11.a"),
     (Case(RUNNING, "a client sends GET /", f"the response is HTTP 404 with the JSON body {_said(NOT_FOUND)}",
           (_get("/", 404, NOT_FOUND),), "OTHER"),),
     ("no web page: server.py serves no HTML page",)),
    ("No retained state",
     "The service shall retain no request data between requests.", ("S12.a",),
     (Case(RUNNING, "a client sends GET /duration?seconds=60 and then GET /duration without seconds",
           f"the first response is HTTP 200 with the JSON body {_said(_hms(60))} and the second is HTTP 400 with the JSON body "
           f"{_said(INVALID)}", (_get("/duration?seconds=60", 200, _hms(60)), _get("/duration", 400, INVALID)), "REFUSE"),),
     ("no retained state: server.py keeps no data of a request after it has answered it",)),
    ("No storage writes",
     "The service shall write nothing to a file or to any other persistent storage.", ("S12.a",),
     (Case("the service was started in an empty working directory",
           "a client sends GET /duration?seconds=60 and then GET /health",
           "both responses are HTTP 200 and the working directory is empty after the service has ended",
           (_get("/duration?seconds=60", 200, _hms(60)), _get("/health", 200, {"status": "ok"})), "DISK"),),
     ("no storage writes: the source writes nothing to a file or to any other persistent storage",)),
    ("Build the package",
     "`build.sh`, run from the repository root, shall create dist/product.tar.gz with the repository's server.py, unchanged, at the "
     "root of the archive.", ("S13.a", "S13.b"),
     (Case("the current directory is the repository root", "`build.sh` is run",
           "dist/product.tar.gz exists and contains at its root a server.py with the same bytes as the repository's server.py"),),
     ()),
    ("Install the package",
     "`install.sh ARTIFACT TARGET` shall put the server.py of ARTIFACT, unchanged, into the directory TARGET. ARTIFACT is "
     "either the tarball written by build.sh or a directory containing server.py.", ("S14.a",),
     (Case("ARTIFACT is the tarball dist/product.tar.gz written by build.sh", "`install.sh ARTIFACT TARGET` is run",
           "TARGET contains a server.py with the same bytes as the one in ARTIFACT"),
      Case("ARTIFACT is a directory containing server.py", "`install.sh ARTIFACT TARGET` is run",
           "TARGET contains a server.py with the same bytes as the one in ARTIFACT")), ()),
    ("Start the installed service",
     "The installed service shall start with `python3 TARGET/server.py`.", ("S15.a",),
     (Case("install.sh has installed the tarball written by build.sh into TARGET",
           "`python3 TARGET/server.py` is run and a client sends GET /health", "the response is HTTP 200"),), ()),
)


SERVER = '''"""HTTP service that converts a duration in seconds into hours, minutes and seconds. Python standard library only.

GET /duration?seconds=<0 to 86399>  -> 200 {"hours": h, "minutes": m, "seconds": s}; 400 {"error": "invalid seconds"} otherwise
GET /health                         -> 200 {"status": "ok"} once the service is ready
A GET request to any other path gets 404 {"error": "not found"}. Nothing is stored and there is no login.
Listens on $PORT when set, otherwise on 8080.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

WHOLE_NUMBER = re.compile(r"[0-9]{1,20}")


def convert(values):
    """The answer for the values of the parameter seconds; None when it is missing, repeated, not whole or out of range."""
    if len(values) != 1 or not WHOLE_NUMBER.fullmatch(values[0]) or int(values[0]) > 86399:
        return None
    minutes, seconds = divmod(int(values[0]), 60)
    hours, minutes = divmod(minutes, 60)
    return {"hours": hours, "minutes": minutes, "seconds": seconds}


class Handler(BaseHTTPRequestHandler):
    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health":
            return self.answer(200, {"status": "ok"})
        if url.path != "/duration":
            return self.answer(404, {"error": "not found"})
        result = convert(parse_qs(url.query, keep_blank_values=True).get("seconds", []))
        if result is None:
            return self.answer(400, {"error": "invalid seconds"})
        return self.answer(200, result)

    def log_message(self, *args):
        """No access log: the service writes nothing."""


if __name__ == "__main__":
    ThreadingHTTPServer(("", int(os.environ.get("PORT") or 8080)), Handler).serve_forever()
'''

BUILD = '''#!/bin/sh
# build.sh, run from the repository root: writes dist/product.tar.gz containing server.py.
# When ASMH_BUILD_OUT names a folder (the source is mounted read-only), dist/ is written there.
set -eu
out="${ASMH_BUILD_OUT:-.}"
mkdir -p "$out/dist"
tar -czf "$out/dist/product.tar.gz" server.py
'''

INSTALL = '''#!/bin/sh
# install.sh ARTIFACT TARGET: installs server.py into the directory TARGET.
# ARTIFACT is the tarball written by build.sh or a directory holding server.py.
set -eu
artifact="$1"
target="$2"
mkdir -p "$target"
if [ -d "$artifact" ]; then
    cp "$artifact/server.py" "$target/server.py"
else
    tar -xzf "$artifact" -C "$target" server.py
fi
'''

UNIT_TESTS = '''import pytest

from server import convert


@pytest.mark.parametrize("seconds,answer", [("0", (0, 0, 0)), ("59", (0, 0, 59)), ("3600", (1, 0, 0)), ("86399", (23, 59, 59))])
def test_a_duration_is_converted(seconds, answer):
    assert tuple(convert([seconds]).values()) == answer


@pytest.mark.parametrize("values", [[], [""], ["abc"], ["1.5"], ["-1"], ["86400"], ["1", "2"]])
def test_anything_else_is_refused(values):
    assert convert(values) is None
'''

FILES = {"server.py": SERVER, "build.sh": BUILD, "install.sh": INSTALL, "tests/test_server.py": UNIT_TESTS}


# ------------------------------------------------------------------ discovery and requirements
def discovery(pid: str) -> dict:
    r = F._trial_discovery_report(pid)
    r["report"].update(
        problem_statement="A program needs a duration in seconds as hours, minutes and seconds, from a small HTTP service.",
        users=[{"persona": "developer", "goals": ["convert a duration from another program"], "pains": []}],
        stakeholders=[{"id": "project-owner", "role": "project owner and end user (developer)", "influence": "HIGH",
                       "interest": "calls the service from another program and installs it"}],
        journeys=[{"id": "J1", "persona": "developer", "success_signal": "the program reads hours, minutes and seconds",
                   "steps": ["install the service", "start server.py", "send GET /duration from a program"]}],
        success_metrics=[{"id": "M1", "metric": "correct answers", "target": "every GET /duration answer is the exact conversion",
                          "measurement": "the protected tests"}],
        requirement_seeds=[{"title": "Convert a duration", "journey_ids": ["J1"], "metric_ids": ["M1"]}],
        scope={"in": ["GET /duration", "GET /health", "build.sh", "install.sh"], "mvp": ["GET /duration", "GET /health"],
               "out": ["other paths", "retained data", "login", "database", "outside services", "web page"]},
        feasibility={"technical": "FEASIBLE", "notes": "the Python standard library has an HTTP server",
                     "research_needed": []},
        assumptions=[], open_questions=[])
    return r


def drafts(p) -> list[dict]:
    return [{"title": title, "statement": statement, "kind": "FUNCTIONAL", "priority": "MANDATORY",
             "acceptance_criteria": [c.gwt for c in cases], "prohibitions": list(prohibitions),
             "source_refs": F._cite(p, *cites), "assumption_ids": []}
            for title, statement, cites, cases, prohibitions in REQUIREMENTS]


def approved_cases(p) -> dict[str, tuple[str, Case]]:
    """{criterion id: (requirement title, Case)} of the approved requirements, matched by the criterion's whole text."""
    want = {(title, tuple(c.gwt.values())): c for title, _s, _c, cases, _p in REQUIREMENTS for c in cases}
    out = {}
    with p.store.read() as u:
        for r in u.projections.list("requirement"):
            if r.state == "APPROVED" and r.data.get("project_id") == p.prj:
                for c in thaw(r.data)["acceptance_criteria"]:
                    out[c["id"]] = (r.data["title"], want[(r.data["title"], (c["given"], c["when"], c["then"]))])
    return out


# ------------------------------------------------------------------ design
def _interface(iid, kind, name, signature, realises, *, does, errors=(), effects=()):
    return {"id": iid, "kind": kind, "name": name, "location": name.split()[0] if name.endswith(".sh") else "server.py",
            "signature": signature, "consumes": [], "produces": [], "realises": sorted(realises),
            "reuse": {"decision": "NEW"}, "status": "PROPOSED",
            "semantics": {"operation": name, "postconditions": [does], "errors": list(errors),
                          "state_effects": list(effects), "idempotent": True, "version": "1"}}


def _obligation(oid, interfaces, criteria, trigger, assertions, *, polarity="POSITIVE", tier=2, effects=(), settings=()):
    return {"id": oid, "level": "END_TO_END", "interfaces": list(interfaces), "criteria": sorted(criteria), "tier": tier,
            "contract": {"preconditions": [], "inputs": {}, "trigger": trigger, "polarity": polarity, "cleanup": [],
                         "expected": {"side_effects": list(effects)} if effects else {},
                         "assertions": [{"subject": s, "operator": o, "expected": e} for s, o, e in assertions]},
            **({"launch_settings": list(settings)} if settings else {})}


NO_FILE = "no file is created, changed or removed in the working directory"


def compilation(p) -> dict:
    c = F.compilation(p, kind="API_OPERATION")               # nodes and requirement versions from the approved set
    cases = approved_cases(p)
    group = {g: [i for i, (_t, x) in cases.items() if x.group == g]
             for g in ("CONVERT", "REFUSE", "OTHER", "HEALTH", "PORT", "DISK")}
    titled = {t: [i for i, (x, _c) in cases.items() if x == t] for t, *_ in REQUIREMENTS}
    build, install = titled["Build the package"], titled["Install the package"]
    # how the service starts is shown where it is installed, by the package journey: a protected test starts it from the whole source tree
    start = {t: titled[t] for t in ("Start the installed service", "One source file", "Standard library only")}
    # a criterion belongs to the operation it is about: GET /health for the health answer and every criterion that only
    # calls it, GET /duration for the rest (the storage criterion calls both; its test does too)
    health = [i for i, (t, x) in cases.items()
              if x.calls and (t == "Health answer" or all(c[1].startswith("/health") for c in x.calls))]
    duration = [i for i in cases if i not in {*build, *install, *health, *(x for v in start.values() for x in v)}]
    interfaces = [
        _interface("IF-DURATION", "API_OPERATION", "GET /duration", {"operation": "GET /duration"}, duration,
                   does="answers HTTP 200 with the JSON fields hours, minutes and seconds",
                   errors=[{"code": "400", "condition": "seconds is missing, not a whole number or outside 0 to 86399"},
                           {"code": "404", "condition": "the path is neither /duration nor /health"}]),
        _interface("IF-HEALTH", "API_OPERATION", "GET /health", {"operation": "GET /health"}, health,
                   does="answers HTTP 200 once the service is ready"),
        _interface("IF-BUILD", "CLI_COMMAND", "build.sh", {"argv": "build.sh"}, build,
                   does="dist/product.tar.gz contains server.py", effects=["writes dist/product.tar.gz"]),
        _interface("IF-INSTALL", "CLI_COMMAND", "install.sh", {"argv": "install.sh ARTIFACT TARGET"}, install,
                   does="TARGET/server.py is the server.py of ARTIFACT", effects=["writes TARGET/server.py"]),
        _interface("IF-START", "CLI_COMMAND", "python3 TARGET/server.py", {"argv": "python3 TARGET/server.py"},
                   [i for v in start.values() for i in v], does="the installed service answers GET /health with HTTP 200")]
    node = c["nodes"][0]
    refs = {r["id"]: r["version"] for r in c["requirement_versions"]}
    nodes = [dict(node, id=f"RN-{n}", requirement={"id": rid, "version": refs[rid]})
             for n, rid in enumerate(sorted(refs), 1)]
    of = {x["requirement"]["id"]: x["id"] for x in nodes}
    for i in interfaces:
        i["requirement_nodes"] = sorted({of[x.split(".")[0]] for x in i["realises"]})
    call = {"kind": "CALL", "ref": "GET /duration"}
    ok, minute = ("status", "EQUALS", 200), ("body.minutes", "EQUALS", 1)
    obligations = [
        _obligation("TO-CONVERT", ["IF-DURATION"], group["CONVERT"], call, [ok, ("body.hours", "EQUALS", 23)]),
        _obligation("TO-REFUSE", ["IF-DURATION"], group["REFUSE"], call,
                    [("status", "EQUALS", 400), ("body.error", "EQUALS", "invalid seconds")], polarity="NEGATIVE"),
        _obligation("TO-OTHER", ["IF-DURATION"], group["OTHER"], call,
                    [("status", "EQUALS", 404), ("body.error", "EQUALS", "not found")], polarity="NEGATIVE"),
        _obligation("TO-HEALTH", ["IF-HEALTH"], group["HEALTH"], {"kind": "CALL", "ref": "GET /health"}, [ok]),
        _obligation("TO-PORT", ["IF-DURATION"], group["PORT"], call, [ok, minute], settings=["PORT"]),
        _obligation("TO-DISK", ["IF-DURATION"], group["DISK"], call, [ok, minute], effects=[NO_FILE]),
        _obligation("TO-BUILD", ["IF-BUILD"], build, {"kind": "CLI", "ref": "build.sh"},
                    [("dist/product.tar.gz", "CONTAINS", "server.py")], tier=1),       # CR-0018: a product journey
        _obligation("TO-INSTALL", ["IF-INSTALL"], install, {"kind": "CLI", "ref": "install.sh"},
                    [("TARGET/server.py", "EQUALS", "the server.py of ARTIFACT")], tier=1),
        *(_obligation(oid, ["IF-START"], start[title], {"kind": "CLI", "ref": "python3 TARGET/server.py"},
                      [("GET /health", "EQUALS", 200)], tier=1)
          for oid, title in (("TO-START-INSTALLED", "Start the installed service"), ("TO-START-FILE-ALONE", "One source file"),
                             ("TO-START-STANDARD-LIBRARY", "Standard library only")))]
    return dict(c, domain_profile="http-service", interfaces=interfaces, nodes=nodes, test_obligations=obligations,
                configuration=[{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080",
                                "criteria": sorted(group["PORT"]), "sensitive": False}],
                implementation_order=[{"interfaces": ["IF-DURATION", "IF-HEALTH"], "layer": "api", "step": 1},
                                      {"interfaces": ["IF-BUILD", "IF-INSTALL", "IF-START"], "layer": "packaging", "step": 2}])


def designs(p, t) -> list:
    """What the double hands in: the design with two honest sentences whose names nothing declares, then the same with the names declared."""
    first, second = compilation(p), compilation(p)
    for c in (first, second):
        said = {"TO-HEALTH": "the service goes from STARTING to READY once GET /health answers", "TO-CONVERT": "60 seconds are 1 minute"}
        for o in c["test_obligations"]:
            if o["id"] in said:
                o["contract"]["sequence"] = [said[o["id"]]]
    health = next(i for i in second["interfaces"] if i["id"] == "IF-HEALTH")
    health["signature"] = {**health["signature"], "values": ["STARTING", "READY"]}
    return [("design_compilation.submit", "artifact", {"compilation": c}) for c in (first, second)]


# ------------------------------------------------------------------ planning
def planning(p, t) -> list:
    out = F._planning(p, t)
    kind, target, body = out[0]
    for item in body["add_tasks"]:
        item["completion_check"] = "every acceptance criterion of the service passes its protected test or journey"
    body["capabilities"][0]["name"] = "convert a duration over HTTP"
    return [(kind, target, body)]


# ------------------------------------------------------------------ protected tests
_CALL = '''import json
import os
import urllib.error
import urllib.request


def call(method, path):
    request = urllib.request.Request(os.environ["ASMH_TARGET"] + path, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)
'''


def test_body(cases: list[Case]) -> bytes:
    """One test function per criterion: every request of the criterion, its status and its whole JSON body. A criterion about
    one status only also gets a request that is answered otherwise: no server with one answer for everything passes."""
    out = [_CALL]
    for n, c in enumerate(cases, 1):
        out.append(f"\n\ndef test_{n}():\n    # Given {c.given}, when {c.when}, then {c.then}\n")
        for method, path, status, body in c.calls:
            out.append(f"    status, payload = call({method!r}, {path!r})\n")
            out.append(f"    assert status == {status}\n")
            if body is not None:
                out.append(f"    assert payload == {body!r}\n")
        if all(status == 404 for _m, _p, status, _b in c.calls):
            out.append("    assert call('GET', '/health')[0] == 200\n")
        elif all(status == 200 and body is None for _m, _p, status, body in c.calls):
            out.append("    assert call('GET', '/unknown')[0] == 404\n")
    return "".join(out).encode()


def asks_the_owner(p, t) -> bool:
    """True until the owner has said yes to this task's question: every run of it before that ends without an accepted test."""
    with p.store.read() as u:
        return not any(a.data.get("kind") == "ESCALATION" and (a.data.get("subject") or {}).get("id") == t.entity_id
                       and a.data.get("approver") and a.state != "DENIED" for a in u.projections.list("approval"))


def protected_test(p, t) -> list:
    from tests.dev.test_verify_protected_store import ptest
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    cases = approved_cases(p)
    ordered = list(d["test_order"]["criteria"])        # the obligation's, or the one no test exercises yet (E2E-04)
    c = ordered[0]
    failing = cases[c][0] == "Health answer" and asks_the_owner(p, t)
    body = b"def test_1():\n    pass\n" if failing else test_body([cases[x][1] for x in ordered])
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    contract = o["contract"]
    name = {"IF-DURATION": "GET /duration", "IF-HEALTH": "GET /health"}[o["interfaces"][0]]
    test = ptest(criterion=c, req=req["id"], oid=o["id"], project_id=p.prj, mode="BLACK_BOX", body=body,
                 polarity=contract["polarity"], interface=o["interfaces"][0])
    test["contract"] = {"preconditions": [], "inputs": {}, "trigger": {"kind": "CALL", "ref": name}, "cleanup": [],
                        "expected": {}, "assertions": thaw(contract["assertions"]), "polarity": contract["polarity"]}
    test["body"]["entry"] = "test_1"
    test["requirement"]["version"] = req["version"]
    test["authoring"]["job_task_id"] = t.entity_id
    if o.get("launch_settings"):
        test["launch"] = {"settings": {n: "9090" for n in o["launch_settings"]}}
    if contract["expected"].get("side_effects"):
        test["disk"] = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": [],
                        "allow_other": False}
    out = [("protected_test.submit", "artifact", {"test": test}, [body])]
    return out + [("result", None, {"status": "FAILED", "failure": {"class": "OUTPUT_INVALID", "detail": "the test was refused"}})] if failing else out


SCRIPT = {
    **F.TRIAL_SCRIPT,
    "DISCOVERY": lambda p, t: [("discovery_report.submit", "artifact", discovery(p.prj))],
    "ELICITATION": lambda p, t: [("requirement.draft", "artifact", d) for d in drafts(p)]
                                + [("elicitation_report.submit", "artifact", {"report": F.elicitation_report(p.prj)})],
    "DESIGN": designs,
    "PLANNING": planning,
    "VERIFICATION_JOB": protected_test,
}


# ------------------------------------------------------------------ build
def pi_build(p, t) -> list:
    """The builder's run on Pi (as test_integration_flow._pi_build): this product's files, commit, merge.request."""
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    acts = [("write", k, v) for k, v in FILES.items()] + [("commit", "Add service: server.py, build.sh, install.sh")]
    if getattr(p, "merges", False):
        acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                             "commit": "{{commit}}"}))
    return acts + [("claim", crit, "the service answers GET /duration and GET /health"),
                   ("text", "Built the duration service and committed it.")]


def plan_every_run(monkeypatch) -> None:
    """The double answers each run of a task from what is committed then, not every run with the plan of the first."""
    scripted, on_pi, planned = F.ScriptedAgents.launch_all, F.PiRuntime.launch_all, {}

    def again(self, pid):
        self.done.clear()                       # a run is started only while it is REQUESTED, so none starts twice
        return scripted(self, pid)

    def afresh(self, pid):
        for t in self.p.tasks() if self.real_model is None else ():
            run = t.data.get("current_run_id")
            if t.state == "LEASED" and run and planned.setdefault(t.entity_id, run) != run:
                planned[t.entity_id] = run
                self.plans.pop(t.entity_id, None)
                for k in [k for k in getattr(self.agent, "_plans", ()) if k[1] == t.entity_id]:
                    self.agent._plans.pop(k)
        return on_pi(self, pid)
    monkeypatch.setattr(F.ScriptedAgents, "launch_all", again)
    monkeypatch.setattr(F.PiRuntime, "launch_all", afresh)


def compose(monkeypatch) -> dict:
    """Point the trial's build step at this product; returns the trial arguments ({"script": ...})."""
    plan_every_run(monkeypatch)
    monkeypatch.setattr(F, "_pi_build", pi_build)
    monkeypatch.setattr(F, "TRIAL_FILES", FILES)
    # the run's report says whether the manifest that the QA person signed holds the three start commands; the gate of the run needs it
    told = acceptance_run.qa_report

    def report(p, acceptance, channel, isolation):
        active = p.pv.registry(p.prj).latest_active()
        said = told(p, acceptance, channel, isolation)
        return {**said, "start_commands": package_start_checks.in_signed(active.manifest if active is not None else None, said.get("manifest"))}
    monkeypatch.setattr(acceptance_run, "qa_report", report)
    return {"script": SCRIPT}


def as_text() -> str:
    """The requirements as the owner reads them in the review packet (for a preview)."""
    out = []
    for n, (title, statement, _cites, cases, prohibitions) in enumerate(REQUIREMENTS, 1):
        out += [f"{n}. {title}", f"   {statement}"]
        out += [f"   - Given {c.given}, when {c.when}, then {c.then}." for c in cases]
        out += [f"   - Prohibition: {x}." for x in prohibitions]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(as_text(), end="")
