"""CR-0017 part 1 (K07, owner decision 2026-12-15 09:04 UTC): a journey may run a CLI command that the APPROVED manifest
declares (``interfaces.cli``) in the product sandbox and then check the files it wrote under the install target
(the CR's ``expect_file``: K5 closes the journey step list and the CR adds no overlay, so it is written as
``{"do": "expect_stored", "file": {"path", "digest" | "contains"}}``). The negative cases are the CR's: an installer that writes nothing, writes the wrong content, writes
outside the target (directly or through a symlink) or loses the file on restart fails; a command the manifest does not
declare is refused at registration and never runs.

The Docker tests run a real product (a tiny HTTP server and an installer script) in the real product sandbox."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify.journeys import ShadowModel, run_journeys
from asmh.verify.manifest import (RequirementsView, RuntimeManifestRegistry, cli_command_errors, cli_step_errors,
                                  file_expectation)
from asmh.verify.product_runtime import ProductSandbox
from asmh.verify.service import DockerExecutor, freeze

PROJECT = "prj_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
C1 = f"{REQ}.AC1"
QA = {"kind": "human", "id": "qa-1"}
AGENT = {"kind": "agent_role", "id": "builder"}
CLOCK = lambda: "2026-12-15T10:00:00Z"  # noqa: E731
GOOD = "configured=yes\n"
GOOD_DIGEST = "sha256:" + hashlib.sha256(GOOD.encode()).hexdigest()


def _grader_ready() -> bool:
    try:
        DockerExecutor().identity()
        return True
    except Exception:
        return False


needs_grader = pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the runner image (required in CI)")

SERVER = r'''
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
if os.environ.get("FORGET") == "1" and os.path.exists("state.txt"):
    os.remove("state.txt")                      # seeded defect: the product drops the installer's file when it starts
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"dependencies": {}} if self.path == "/dependencies" else {"ok": True}
        b = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a):
        pass
HTTPServer(("0.0.0.0", int(os.environ["PORT"])), H).serve_forever()
'''
INSTALL = 'set -eu\nmkdir -p "$2"\ncp "$1/server.py" "$1/setup.sh" "$2/"\n'
SETUP = {
    "correct": 'printf "configured=yes\\n" > "$1/state.txt"\n',
    "writes_nothing": "exit 0\n",
    "wrong_content": 'printf "configured=no\\n" > "$1/state.txt"\n',
    "writes_outside": 'printf "configured=yes\\n" > /tmp/state.txt\n',
    "symlink_outside": 'mkdir -p /tmp/elsewhere\nprintf "configured=yes\\n" > /tmp/elsewhere/state.txt\n'
                       'ln -s /tmp/elsewhere/state.txt "$1/state.txt"\n',
    "fails": 'printf "configured=yes\\n" > "$1/state.txt"\nexit 3\n',
}


def product(tmp: Path, setup: str = "correct"):
    repo = tmp / "repo"
    repo.mkdir(parents=True)
    (repo / "server.py").write_text(SERVER)
    (repo / "install.sh").write_text(INSTALL)
    (repo / "setup.sh").write_text("set -eu\n" + SETUP[setup])
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()  # noqa: E731
    g("init", "-q")
    g("add", "-A")
    g("-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", setup)
    return freeze(repo, g("rev-parse", "HEAD"), tmp / "snap")


def journey(**expect):
    exp = expect or {"contains": "configured=yes"}
    return {"id": "configure", "criteria": [C1], "mandatory": True,
            "steps": [{"do": "cli", "command": "configure"}, {"do": "restart"}, fexp(**exp)]}


def fexp(path="state.txt", **exp):
    return {"do": "expect_stored", "file": {"path": path, **exp}}


def manifest(journeys=None, forget=False, cli=None):
    env = {"PORT": "8080"}
    if forget:
        env["FORGET"] = "1"
    return {"build": {"command": ["true"], "artifact": "server.py"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "server.py"], "env": env},
            "dependencies": [],
            "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health", "dependencies_path": "/dependencies",
                          "timeout_s": 20},
            "interfaces": {"pages": {}, "api": [], "page_views": {}, "devices": [],
                           "cli": cli if cli is not None else [{"name": "configure", "argv": ["sh", "setup.sh", "{target}"],
                                                                "timeout_s": 60}]},
            "journeys": journeys if journeys is not None else [journey()], "checks": [], "resource_budgets": {},
            "monitoring": {}, "cleanup": {}, "environment": {"network": "DENY_EXCEPT_DECLARED"},
            "profile": {"category": "WEB_APPLICATION", "adapters": ["API"], "oracles": ["STATE_MODEL"]}}


def run(tmp: Path, setup="correct", m=None):
    m = m or manifest()
    with ProductSandbox(product(tmp, setup), m, {}, packaged=False) as sb:
        for op in ("build", "install", "start"):
            o = sb.act({"op": op})
            assert o.get("status") == "PASS", (op, o)
        return run_journeys(sb.act, m, ShadowModel([])), sb


# ------------------------------------------------------------------ the product sandbox runs the installer (Docker)
@needs_grader
def test_installer_that_writes_the_declared_file_passes(tmp_path):
    [r], _ = run(tmp_path)
    assert r["verdict"] == "PASS", r
    assert ("cli", "configure", 0) in r["trace"] and ("file", "state.txt", "PASS") in r["trace"]
    [r], _ = run(tmp_path / "d", m=manifest([journey(digest=GOOD_DIGEST)]))
    assert r["verdict"] == "PASS", r


@needs_grader
@pytest.mark.parametrize("setup,why", [
    ("writes_nothing", "no such file"),
    ("wrong_content", "required content is missing"),
    ("writes_outside", "no such file"),
    ("symlink_outside", "outside the install target"),
    ("fails", "exit 3"),
])
def test_installer_defects_fail(tmp_path, setup, why):
    [r], _ = run(tmp_path, setup)
    assert r["verdict"] == "FAIL" and why in r["reason"], r


@needs_grader
def test_wrong_digest_fails(tmp_path):
    [r], _ = run(tmp_path, "wrong_content", manifest([journey(digest=GOOD_DIGEST)]))
    assert r["verdict"] == "FAIL" and "content digest" in r["reason"], r


@needs_grader
def test_file_lost_on_restart_fails(tmp_path):
    [r], _ = run(tmp_path, m=manifest(forget=True))
    assert r["verdict"] == "FAIL" and "no such file" in r["reason"], r
    assert ("restart", "PASS") in r["trace"]


@needs_grader
def test_undeclared_command_never_runs(tmp_path):
    m = manifest([journey()])
    with ProductSandbox(product(tmp_path), m, {}, packaged=False) as sb:
        for op in ("build", "install", "start"):
            assert sb.act({"op": op}).get("status") == "PASS"
        # a step may name a command, never supply argv: anything not declared by name is refused
        o = sb.act({"op": "cli", "name": "wipe", "argv": ["sh", "-c", "echo pwned > /tmp/product/state.txt"]})
        assert o["status"] == "FAIL" and "not declared" in o["error"]
        assert sb.act({"op": "file", "path": "state.txt"})["status"] == "FAIL"
        # the declared command runs its declared argv even when the action carries other argv
        assert sb.act({"op": "cli", "name": "configure", "argv": ["sh", "-c", "exit 0"]})["status"] == "PASS"
        f = sb.act({"op": "file", "path": "state.txt"})
        assert f["status"] == "PASS" and f["digest"] == GOOD_DIGEST
        # paths outside the target are refused before anything runs in the container
        for p in ("/etc/passwd", "../product.log", "a/../../x"):
            assert sb.act({"op": "file", "path": p})["status"] == "FAIL"
        [r] = run_journeys(sb.act, dict(m, journeys=[dict(journey(), steps=[{"do": "cli", "command": "wipe"},
                                                                             fexp(contains="pwned")])]),
                         ShadowModel([]))
        assert r["verdict"] == "FAIL" and "not declared" in r["reason"]


def test_file_expectation_without_state_model_is_unverifiable():
    calls = []
    [r] = run_journeys(lambda a: calls.append(a) or {"status": "PASS", "exit": 0},
                       manifest([dict(journey(), steps=[{"do": "cli", "command": "configure"},
                                                        fexp(contains="x")])]), None)
    assert r["verdict"] == "UNVERIFIABLE" and [a["op"] for a in calls] == ["cli"]


# ------------------------------------------------------------------ registration (FR-VR-36, CR-0017)
def registry():
    return RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: {"qa-1": {"qa"}}.get(i, ()))


def register(m):
    r = registry()
    r.attest_obligations(m["checks"] + m["journeys"], QA)
    return r.register(m, RequirementsView("sha256:" + "1" * 64, (C1,), frozenset({C1}), (), None), produced_by=AGENT)


def test_cli_journey_registers():
    assert register(manifest()).status == "ACTIVE"
    assert register(manifest([journey(digest=GOOD_DIGEST)])).status == "ACTIVE"


@pytest.mark.parametrize("m,match", [
    (manifest([dict(journey(), steps=[{"do": "cli", "command": "wipe"}, {"do": "restart"},
                                      fexp(contains="x")])]), "does not declare"),
    (manifest(cli=[]), "does not declare"),
    (manifest(cli=[{"name": "configure", "argv": "sh setup.sh"}]), "argv"),
    (manifest(cli=[{"name": "configure", "argv": []}]), "argv"),
    (manifest(cli=[{"name": "configure", "argv": ["sh"], "timeout_s": 0}]), "timeout_s"),
    (manifest(cli=[{"name": "configure", "argv": ["sh"], "timeout_s": 601}]), "timeout_s"),
    (manifest(cli=[{"name": "configure", "argv": ["sh"]}, {"name": "configure", "argv": ["sh"]}]), "unique"),
    (manifest(cli=[{"argv": ["sh"]}]), "needs a name"),
    (manifest([journey(path="/etc/passwd")]), "relative"),
    (manifest([journey(path="../x")]), "relative"),
    (manifest([journey(contains="")]), "exactly one"),
    (manifest([journey(digest="sha256:abc")]), "exactly one"),
    (manifest([journey(digest=GOOD_DIGEST, contains="configured")]), "exactly one"),
    (manifest([journey()], cli=[{"name": "configure", "argv": ["sh"]}]) | {"journeys": [dict(journey(), steps=[
        {"do": "cli", "command": "configure"}, {"do": "restart"}, dict(fexp(contains="x"), entity="expense")])]}, "two steps"),
    (manifest([dict(journey(), steps=[{"do": "cli", "command": "configure"}, {"do": "restart"},
                                      {"do": "expect_stored", "file": "state.txt"}])]), "relative"),
    (manifest([dict(journey(), steps=[{"do": "device", "op": "tap"}, {"do": "restart"}, fexp(contains="x")])]), "device"),
    (dict(manifest(), profile={"category": "WEB_APPLICATION", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]}),
     "STATE_MODEL"),
])
def test_cli_and_file_expectation_rules(m, match):
    with pytest.raises(ValidationError, match=match):
        register(m)


def test_rule_helpers_agree():
    assert cli_command_errors(manifest()) == [] and cli_step_errors(journey(), manifest()) == []
    assert cli_step_errors({"id": "j", "steps": [fexp("s", digest=GOOD_DIGEST)]}, manifest()) == []
    assert file_expectation({"do": "expect_stored", "entity": "expense"}) is None


def test_installer_state_design_registers_only_with_the_cli_restart_file_journey():
    """Run 11's shape: the approved design's only state effect is an installer (K07 STATEFUL, classification unchanged).
    The cli -> restart -> file journey satisfies the STATE_MODEL restart rule; a journey without the restart does not."""
    design = ({"kind": "CLI_COMMAND", "semantics": {"operation": "install", "state_effects": ["writes TARGET/server.py"]}},)
    view = RequirementsView("sha256:" + "1" * 64, (C1,), frozenset({C1}), (), design)
    r = registry()
    m = manifest()
    r.attest_obligations(m["journeys"], QA)
    assert r.register(m, view, produced_by=AGENT).status == "ACTIVE"
    bad = manifest([dict(journey(), steps=[{"do": "cli", "command": "configure"}, fexp(contains="configured=yes")])])
    r = registry()
    r.attest_obligations(bad["journeys"], QA)
    with pytest.raises(ValidationError, match="STATE_MODEL"):
        r.register(bad, view, produced_by=AGENT)
