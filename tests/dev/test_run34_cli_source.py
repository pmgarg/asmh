"""Real-model run 34 (actions run 49774162262): the merge-tree session failed the QA install journey with "step cli
install: exit 2" and nothing else. Reproduced in the Docker product sandbox with a request-conformant product: the
declared command was ``sh install.sh {artifact} {target}`` and a CLI command runs in the install target, where no
install.sh is ("sh: 0: cannot open install.sh"). The product was not at fault.

* ``{source}`` in a declared argv is the frozen source tree (read-only, the repository the scripts are committed in), so
  a repository script is named ``{source}/install.sh``; the command still runs as the product's runtime user in the
  install target (CR-0017 part 1), and the file check reads the target.
* A failed cli step's reason carries the command's output, so the session reasons and the defect say why.
* With the STATE_MODEL oracle the install journey brings, the explorer called GET /add (kind calculate, no entity)
  "unclassified" and the session would be UNVERIFIABLE; a pure computation on no entity is a read, as in
  manifest.is_write_op."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from asmh.verify import journeys as J
from asmh.verify.journeys import ShadowModel, derive_product_verdict, effect_of, run_journeys
from asmh.verify.product_runtime import ProductSandbox
from asmh.verify.service import freeze
from tests.dev import test_installer_state as IS

C1 = IS.C1
SERVER = '''import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/add":
            try:
                code, body = 200, {"sum": int(q["a"][0]) + int(q["b"][0])}
            except (KeyError, ValueError):
                code, body = 400, {"error": "a and b must be integers"}
        else:
            code, body = 200, {"status": "ok"}
        d = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
'''
BUILD = "set -eu\nmkdir -p \"$ASMH_BUILD_OUT/dist\"\ntar -czf \"$ASMH_BUILD_OUT/dist/product.tar.gz\" server.py\n"   # decision 8
INSTALL = ('set -eu\nmkdir -p "$2"\nif [ -d "$1" ]; then cp "$1/server.py" "$2/server.py"; '
           'else tar -xzf "$1" -C "$2" server.py; fi\n')


def product(tmp: Path):
    """The trial request's product: build.sh writes dist/product.tar.gz; install.sh ARTIFACT TARGET (tarball or dir)."""
    repo = tmp / "repo"
    repo.mkdir(parents=True)
    for name, text in (("server.py", SERVER), ("build.sh", BUILD), ("install.sh", INSTALL)):
        (repo / name).write_text(text)
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()  # noqa: E731
    g("init", "-q")
    g("add", "-A")
    g("-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "product")
    return freeze(repo, g("rev-parse", "HEAD"), tmp / "snap")


def manifest(argv):
    """The development QA stand-in's install journey (cli install, restart, the installed server.py reads $PORT)."""
    m = IS.manifest(cli=[{"name": "install", "argv": argv, "timeout_s": 120}],
                    journeys=[{"id": "dev-install-restart", "criteria": [C1], "mandatory": True,
                               "steps": [{"do": "cli", "command": "install"}, {"do": "restart"},
                                         {"do": "expect_stored", "file": {"path": "server.py", "contains": "PORT"}}]}])
    m["build"] = {"command": ["sh", "build.sh"], "artifact": "dist/product.tar.gz"}
    m["readiness"] = dict(m["readiness"], ready_path="/health", dependencies_path="/health")
    return m


def run(tmp: Path, argv, packaged=False):
    m = manifest(argv)
    with ProductSandbox(product(tmp), m, {}, packaged=packaged) as sb:
        for op in ("build", "install", "start"):
            o = sb.act({"op": op})
            assert o.get("status") == "PASS", (op, o)
        return run_journeys(sb.act, m, ShadowModel([])), m


@IS.needs_grader
@pytest.mark.parametrize("packaged", [False, True])
def test_a_repository_install_script_runs_through_source(tmp_path, packaged):
    js, _m = run(tmp_path, ["sh", "{source}/install.sh", "{artifact}", "{target}"], packaged=packaged)
    (j,) = js
    assert j["verdict"] == "PASS", j


@IS.needs_grader
def test_a_relative_script_runs_in_the_install_target_and_the_reason_says_why(tmp_path):
    js, m = run(tmp_path, ["sh", "install.sh", "{artifact}", "{target}"])
    (j,) = js
    assert j["verdict"] == "FAIL" and "exit 2" in j["reason"] and "install.sh" in j["reason"], j
    obs = {"phases": {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES", "SHUTDOWN")},
           "journeys": js, "checks": [], "exploration": {"completed": True, "trajectory": []}}
    assert any("cannot open install.sh" in r for r in derive_product_verdict(obs, m)["reasons"])


def test_a_pure_computation_on_no_entity_is_not_a_write():
    assert effect_of({"name": "add", "kind": "calculate"}) == "pure"
    assert effect_of({"name": "add", "kind": "calculate", "entity": "sum"}) is None     # names an entity: unclassified
    assert effect_of({"name": "x", "kind": "frobnicate"}) is None


@IS.needs_grader
def test_the_stand_in_shaped_session_passes_on_a_conformant_product(tmp_path):
    """The development QA stand-in's manifest shape (API checks on GET /add, calculate op, STATE_MODEL, install journey)."""
    m = manifest(["sh", "{source}/install.sh", "{artifact}", "{target}"])
    m["interfaces"]["api"] = [{"name": "add", "kind": "calculate"}]
    m["checks"] = [{"id": "dev-sum", "criteria": [C1], "channel": "API", "mandatory": True,
                    "actions": [{"op": "api", "method": "GET", "path": "/add?a=2&b=3"}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "body.sum", "expected": 5}},
                   {"id": "dev-missing", "criteria": [C1], "channel": "API", "mandatory": True,
                    "actions": [{"op": "api", "method": "GET", "path": "/add?a=2"}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 400}}]
    m["profile"] = dict(m["profile"], category="SERVICE", oracles=["EXPECTED_OUTPUT", "STATE_MODEL"])
    with ProductSandbox(product(tmp_path), m, {}, packaged=False) as sb:
        obs = J.validate(m, sb.act, None)
    v = derive_product_verdict(obs, m)
    assert v["verdict"] == "PASS", (v, obs["journeys"], obs.get("checks"))
