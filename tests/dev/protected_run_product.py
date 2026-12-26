"""What the scripted double writes in the protected free run (tests/dev/kvm_real_protected_e05.py): requirements that
state all of TRIAL_REQUEST, a design and protected tests for them, and a product that meets them.

Why it exists: the shared trial fixtures (tests/dev/test_integration_flow.TRIAL_SCRIPT / TRIAL_FILES) are placeholders
for flows whose reviews are DEVELOPMENT stand-ins: one-line statements, one refused input, a server that also answers
/ready and /dependencies and returns a second field. In the protected run a person signs the requirement review and the
source review, and an honest reviewer refuses those. The texts and the product here were written by the builder for the
double (no model wrote them), so the run shows the protected flow and genuine reviews, never a model's ability to write
requirements or code; the closure packet says so.

Used by the protected run and its rehearsal (tests/dev/test_cp33_protected_run_product.py) only."""
from __future__ import annotations

from typing import NamedTuple

from asmh.core.api import thaw
from tests.dev import test_integration_flow as F


class Case(NamedTuple):
    """One acceptance criterion and the request(s) its protected test sends: (method, path, status, JSON body)."""
    given: str
    when: str
    then: str
    calls: tuple = ()          # status None: any HTTP error status (400 to 599)
    group: str = ""            # the test obligation that covers it

    @property
    def gwt(self) -> dict:
        return {"given": self.given, "when": self.when, "then": self.then}


RUNNING = "the service is running"
ERROR = "the response has an HTTP error status (400 to 599)"


def _get(path, status=200, body=None):
    return ("GET", path, status, body)


# (title, statement, request parts it states, criteria, prohibitions)
REQUIREMENTS = (
    ("Add two integers",
     "The service shall answer GET /add?a=<integer>&b=<integer> with HTTP 200 and the JSON body {\"sum\": a+b}, so that "
     "developers can call it from scripts. An integer is written in digits, with a leading minus sign when it is "
     "negative.", ("S2.b", "S2.c", "S7"),
     (Case(RUNNING, "a client sends GET /add?a=2&b=3", 'the response is HTTP 200 with the JSON body {"sum": 5}',
           (_get("/add?a=2&b=3", 200, {"sum": 5}),), "ADD"),
      Case(RUNNING, "a client sends GET /add?a=-4&b=10", 'the response is HTTP 200 with the JSON body {"sum": 6}',
           (_get("/add?a=-4&b=10", 200, {"sum": 6}),), "ADD")), ()),
    ("Refuse a missing or non-integer parameter",
     "The service shall answer a GET /add request with HTTP 400 when a or b is missing, or when the value of a or b is "
     "not an integer.", ("S3",),
     tuple(Case(RUNNING, f"a client sends GET {path} ({why})", "the response is HTTP 400", (_get(path, 400),), "REFUSE")
           for path, why in (("/add?b=3", "a is missing"), ("/add?a=2", "b is missing"),
                             ("/add?a=x&b=3", "a is not an integer"), ("/add?a=2&b=x", "b is not an integer"),
                             ("/add?a=1.5&b=3", "a is a decimal fraction"))), ()),
    ("Listening port",
     "`server.py` shall listen on the port given by the environment variable PORT when it is set, and on port 8080 when "
     "it is not set.", ("S2.a", "S2.d"),
     (Case("server.py is started and no port is given to it", "a client sends GET /health on port 8080",
           "the response is HTTP 200", (_get("/health"),), "HEALTH"),
      Case("server.py is started with $PORT set to 9090", "a client sends GET /add?a=1&b=1 on port 9090",
           'the response is HTTP 200 with the JSON body {"sum": 2}', (_get("/add?a=1&b=1", 200, {"sum": 2}),), "PORT")),
     ()),
    ("Health answer",
     "The service shall answer GET /health with HTTP 200 once it is ready to answer GET /add requests.", ("S4",),
     (Case("GET /health has been answered with HTTP 200", "a client sends GET /add?a=2&b=3 and then GET /health again",
           'the first response is HTTP 200 with the JSON body {"sum": 5} and the second is HTTP 200',
           (_get("/health"), _get("/add?a=2&b=3", 200, {"sum": 5}), _get("/health")), "HEALTH"),), ()),
    ("Build the package",
     "`build.sh`, run from the repository root, shall write dist/product.tar.gz, and that tarball shall contain the "
     "repository's server.py unchanged.", ("S5.a",),
     (Case("the current directory is the repository root", "`build.sh` is run",
           "dist/product.tar.gz exists and contains a server.py with the same bytes as the repository's server.py"),),
     ()),
    ("Install the package",
     "`install.sh ARTIFACT TARGET` shall put the server.py of ARTIFACT, unchanged, into the directory TARGET. ARTIFACT is "
     "either the tarball written by build.sh or a directory holding server.py.", ("S5.b",),
     (Case("ARTIFACT is the tarball dist/product.tar.gz written by build.sh", "`install.sh ARTIFACT TARGET` is run",
           "TARGET contains a server.py with the same bytes as the one in ARTIFACT"),
      Case("ARTIFACT is a directory holding server.py", "`install.sh ARTIFACT TARGET` is run",
           "TARGET contains a server.py with the same bytes as the one in ARTIFACT")), ()),
    ("No other endpoints",
     "The service shall serve only GET /add and GET /health. It shall answer a request for any other path, or with any "
     "other HTTP method, with an HTTP error status (400 to 599).", ("S6.a",),
     tuple(Case(RUNNING, f"a client sends {m} {path}", ERROR, ((m, path, None, None),), "REFUSE")
           for m, path in (("GET", "/"), ("GET", "/sum?a=2&b=3"), ("GET", "/add/extra?a=2&b=3"),
                           ("POST", "/add?a=2&b=3"), ("DELETE", "/health"))),
     ("no other endpoints: only GET /add and GET /health are served",)),
    ("No persistence",
     "The service shall keep no data beyond the answer to a request: it shall write nothing to a file or to any "
     "other storage, in its working directory or elsewhere.", ("S6.b",),
     (Case("the service was started in an empty working directory",
           "a client sends GET /add?a=2&b=3 and then GET /health",
           "both responses are HTTP 200 and the working directory is empty after the service has ended",
           (_get("/add?a=2&b=3", 200, {"sum": 5}), _get("/health")), "DISK"),),
     ("no persistence: the source writes nothing to a file or to any other storage, in the working directory or "
      "elsewhere",)),
    ("No authentication",
     "The service shall answer GET /add and GET /health without asking the client for credentials.", ("S6.c",),
     (Case(RUNNING, "a client sends GET /add?a=2&b=3 without credentials",
           'the response is HTTP 200 with the JSON body {"sum": 5}', (_get("/add?a=2&b=3", 200, {"sum": 5}),), "ADD"),
      Case(RUNNING, "a client sends GET /health without credentials", "the response is HTTP 200", (_get("/health"),),
           "HEALTH")),
     ("no authentication: neither GET /add nor GET /health asks for or checks credentials",)),
    ("Python standard library only",
     "The service shall be written in Python, and `server.py` shall import only modules of the Python standard library.",
     ("S1",),
     (Case("a Python 3 installation that holds only the Python standard library", "server.py is started and a client sends GET /health",
           "the response is HTTP 200", (_get("/health"),), "HEALTH"),),
     ("no module outside the Python standard library is imported by server.py",)),
)


SERVER = '''"""HTTP service that adds two integers. Python standard library only.

GET /add?a=<integer>&b=<integer>  -> 200 {"sum": a+b}; 400 when a or b is missing or not an integer
GET /health                       -> 200 once the service is ready
Any other path gets 404, any other method gets 501. Nothing is stored and no credentials are asked for.
Listens on $PORT when set, otherwise on 8080.
"""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

INTEGER = re.compile(r"-?[0-9]+")
sys.set_int_max_str_digits(0)        # an integer of any length the request line can hold


def integer(values):
    """The one integer in a parameter's values; ValueError when it is missing, repeated or not an integer."""
    if len(values) != 1 or not INTEGER.fullmatch(values[0]):
        raise ValueError("a and b must each be given once, as an integer")
    return int(values[0])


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
        if url.path != "/add":
            return self.answer(404, {"error": "not found"})
        query = parse_qs(url.query, keep_blank_values=True)
        try:
            a, b = integer(query.get("a", [])), integer(query.get("b", []))
        except ValueError as error:
            return self.answer(400, {"error": str(error)})
        return self.answer(200, {"sum": a + b})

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

from server import integer


def test_an_integer_is_read():
    assert integer(["2"]) == 2 and integer(["-4"]) == -4


@pytest.mark.parametrize("values", [[], [""], ["x"], ["1.5"], ["1", "2"]])
def test_anything_else_is_refused(values):
    with pytest.raises(ValueError):
        integer(values)
'''

FILES = {"server.py": SERVER, "build.sh": BUILD, "install.sh": INSTALL, "tests/test_server.py": UNIT_TESTS}


# ------------------------------------------------------------------ discovery and requirements
def discovery(pid: str) -> dict:
    r = F._trial_discovery_report(pid)
    r["report"].update(
        problem_statement="Developers want to add two integers from their scripts by calling a small HTTP service.",
        users=[{"persona": "developer", "goals": ["add two integers from a script"], "pains": []}],
        stakeholders=[{"id": "project-owner", "role": "project owner and end user (developer)", "influence": "HIGH",
                       "interest": "calls the service from scripts and installs it"}],
        journeys=[{"id": "J1", "persona": "developer", "success_signal": "the script reads the sum",
                   "steps": ["install the service", "start server.py", "send GET /add from a script"]}],
        success_metrics=[{"id": "M1", "metric": "correct answers", "target": "every GET /add answer is the sum",
                          "measurement": "the protected tests"}],
        requirement_seeds=[{"title": "Add two integers", "journey_ids": ["J1"], "metric_ids": ["M1"]}],
        scope={"in": ["GET /add", "GET /health", "build.sh", "install.sh"], "mvp": ["GET /add", "GET /health"],
               "out": ["other endpoints", "persistence", "authentication"]},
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
    return {"id": iid, "kind": kind, "name": name, "location": name.split()[0] if kind == "CLI_COMMAND" else "server.py",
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
             for g in ("ADD", "REFUSE", "HEALTH", "PORT", "DISK")}
    titled = {t: [i for i, (x, _c) in cases.items() if x == t] for t, *_ in REQUIREMENTS}
    build, install = titled["Build the package"], titled["Install the package"]
    # a criterion belongs to the operation it is about: GET /health for the health answer and every criterion that only
    # calls it, GET /add for the rest (the storage criterion calls both; its test does too)
    health = [i for i, (t, x) in cases.items()
              if x.calls and (t == "Health answer" or all(c[1].startswith("/health") for c in x.calls))]
    add = [i for i in cases if i not in {*build, *install, *health}]
    interfaces = [
        _interface("IF-ADD", "API_OPERATION", "GET /add", {"operation": "GET /add"}, add,
                   does='answers HTTP 200 with the JSON body {"sum": a+b}',
                   errors=[{"code": "400", "condition": "a or b is missing or not an integer"}]),
        _interface("IF-HEALTH", "API_OPERATION", "GET /health", {"operation": "GET /health"}, health,
                   does="answers HTTP 200 once the service is ready"),
        _interface("IF-BUILD", "CLI_COMMAND", "build.sh", {"argv": "build.sh"}, build,
                   does="dist/product.tar.gz contains server.py", effects=["writes dist/product.tar.gz"]),
        _interface("IF-INSTALL", "CLI_COMMAND", "install.sh", {"argv": "install.sh ARTIFACT TARGET"}, install,
                   does="TARGET/server.py is the server.py of ARTIFACT", effects=["writes TARGET/server.py"])]
    node = c["nodes"][0]
    refs = {r["id"]: r["version"] for r in c["requirement_versions"]}
    nodes = [dict(node, id=f"RN-{n}", requirement={"id": rid, "version": refs[rid]})
             for n, rid in enumerate(sorted(refs), 1)]
    of = {x["requirement"]["id"]: x["id"] for x in nodes}
    for i in interfaces:
        i["requirement_nodes"] = sorted({of[x.split(".")[0]] for x in i["realises"]})
    call = {"kind": "CALL", "ref": "GET /add"}
    ok, total = ("status", "EQUALS", 200), ("body.sum", "EQUALS", 5)
    obligations = [
        _obligation("TO-ADD", ["IF-ADD"], [i for i in group["ADD"]], call, [ok, total]),
        _obligation("TO-REFUSE", ["IF-ADD"], [i for i in group["REFUSE"] if i in add], call,
                    [("status", "GREATER_THAN", 399)], polarity="NEGATIVE"),
        _obligation("TO-HEALTH", ["IF-HEALTH"], [*group["HEALTH"], *(i for i in group["REFUSE"] if i in health)],
                    {"kind": "CALL", "ref": "GET /health"}, [ok]),
        _obligation("TO-PORT", ["IF-ADD"], group["PORT"], call, [ok, ("body.sum", "EQUALS", 2)], settings=["PORT"]),
        _obligation("TO-DISK", ["IF-ADD"], group["DISK"], call, [ok, total], effects=[NO_FILE]),
        _obligation("TO-BUILD", ["IF-BUILD"], build, {"kind": "CLI", "ref": "build.sh"},
                    [("dist/product.tar.gz", "CONTAINS", "server.py")], tier=1),       # CR-0018: a product journey
        _obligation("TO-INSTALL", ["IF-INSTALL"], install, {"kind": "CLI", "ref": "install.sh"},
                    [("TARGET/server.py", "EQUALS", "the server.py of ARTIFACT")], tier=1)]
    return dict(c, domain_profile="http-service", interfaces=interfaces, nodes=nodes, test_obligations=obligations,
                configuration=[{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080",
                                "criteria": sorted(group["PORT"]), "sensitive": False}],
                implementation_order=[{"interfaces": ["IF-ADD", "IF-HEALTH"], "layer": "api", "step": 1},
                                      {"interfaces": ["IF-BUILD", "IF-INSTALL"], "layer": "packaging", "step": 2}])


# ------------------------------------------------------------------ planning
def planning(p, t) -> list:
    out = F._planning(p, t)
    kind, target, body = out[0]
    for item in body["add_tasks"]:
        item["completion_check"] = "every acceptance criterion of the service passes its protected test or journey"
    body["capabilities"][0]["name"] = "add two integers over HTTP"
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
        return e.code, None
'''


def test_body(cases: list[Case]) -> bytes:
    """One test function per criterion: every request of the criterion, its status and its whole JSON body."""
    out = [_CALL]
    for n, c in enumerate(cases, 1):
        out.append(f"\n\ndef test_{n}():\n    # Given {c.given}, when {c.when}, then {c.then}\n")
        for method, path, status, body in c.calls:
            out.append(f"    status, payload = call({method!r}, {path!r})\n")
            out.append("    assert 400 <= status <= 599\n" if status is None else f"    assert status == {status}\n")
            if body is not None:
                out.append(f"    assert payload == {body!r}\n")
    return "".join(out).encode()


def protected_test(p, t) -> list:
    from tests.dev.test_verify_protected_store import ptest
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    cases = approved_cases(p)
    body = test_body([cases[c][1] for c in o["criteria"]])
    c = o["criteria"][0]
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    contract = o["contract"]
    name = {"IF-ADD": "GET /add", "IF-HEALTH": "GET /health"}[o["interfaces"][0]]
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
    return [("protected_test.submit", "artifact", {"test": test}, [body])]


SCRIPT = {
    **F.TRIAL_SCRIPT,
    "DISCOVERY": lambda p, t: [("discovery_report.submit", "artifact", discovery(p.prj))],
    "ELICITATION": lambda p, t: [("requirement.draft", "artifact", d) for d in drafts(p)]
                                + [("elicitation_report.submit", "artifact", {"report": F.elicitation_report(p.prj)})],
    "DESIGN": lambda p, t: [("design_compilation.submit", "artifact", {"compilation": compilation(p)})],
    "PLANNING": planning,
    "VERIFICATION_JOB": protected_test,
}


# ------------------------------------------------------------------ build and the QA stand-in's checks
def pi_build(p, t) -> list:
    """The builder's run on Pi (as test_integration_flow._pi_build): this product's files, commit, merge.request."""
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    acts = [("write", k, v) for k, v in FILES.items()] + [("commit", "Add service: server.py, build.sh, install.sh")]
    if getattr(p, "merges", False):
        acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                             "commit": "{{commit}}"}))
    return acts + [("claim", crit, "the add service answers GET /add and GET /health"),
                   ("text", "Built the add service and committed it.")]


_SAME = ("import sys; a, b = (open(x, 'rb').read() for x in sys.argv[1:]); sys.exit(a != b)")
_PACKED = ("import sys, tarfile; t = tarfile.open(sys.argv[1]); "
           "sys.exit(t.extractfile('server.py').read() != open(sys.argv[2], 'rb').read())")


def qa_manifest(real):
    """The labelled development QA stand-in's manifest (test_integration_flow.dev_qa_manifest, `real`) with the checks
    this specification needs besides its own: both forms of ARTIFACT, and the packaged and installed server.py compared
    byte for byte with the source."""
    def manifest(criteria, *, prohibitions=(), interfaces=None):
        m = real(criteria, prohibitions=prohibitions, interfaces=interfaces)
        first = m["checks"][0]
        for cid, path, code in (("dev-missing-a", "/add?b=3", 400), ("dev-non-integer-b", "/add?a=2&b=x", 400),
                                ("dev-health", "/health", 200), ("dev-other-path", "/", 404)):
            m["checks"].append(dict(first, id=cid, actions=[{"op": "api", "method": "GET", "path": path}],
                                    oracle={"type": "EXPECTED_OUTPUT", "field": "code", "expected": code}))
        if m["journeys"]:
            py = ["python", "-I", "-c"]
            # a merge-candidate session installs from the source tree, so the journey builds the package itself
            m["interfaces"]["cli"] += [{"name": n, "argv": argv, "timeout_s": 120} for n, argv in (
                ("build-package", ["sh", "-c", 'cd "$1" && ASMH_BUILD_OUT="$2" sh build.sh', "sh", "{source}",
                                   "{target}/built"]),
                ("package-holds-source", [*py, _PACKED, "{target}/built/dist/product.tar.gz", "{source}/server.py"]),
                ("install-package", ["sh", "{source}/install.sh", "{target}/built/dist/product.tar.gz",
                                     "{target}/from-package"]),
                ("installed-package-is-source", [*py, _SAME, "{target}/from-package/server.py", "{source}/server.py"]),
                ("install-directory", ["sh", "{source}/install.sh", "{source}", "{target}/from-directory"]),
                ("installed-directory-is-source", [*py, _SAME, "{target}/from-directory/server.py",
                                                   "{source}/server.py"]))]
            m["journeys"][0]["steps"][1:1] = [
                {"do": "cli", "command": c["name"]} for c in m["interfaces"]["cli"][1:]] + [
                {"do": "expect_stored", "file": {"path": f"{d}/server.py", "contains": "PORT"}}
                for d in ("from-package", "from-directory")]
        return m
    return manifest


def compose(monkeypatch) -> dict:
    """Point the trial's build step and QA stand-in at this product; returns the trial arguments ({"script": ...})."""
    monkeypatch.setattr(F, "_pi_build", pi_build)
    monkeypatch.setattr(F, "TRIAL_FILES", FILES)
    monkeypatch.setattr(F, "dev_qa_manifest", qa_manifest(F.dev_qa_manifest))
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
