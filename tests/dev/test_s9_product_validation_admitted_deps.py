"""B's section 9 scenario, product validation side: the product starts with its ADMITTED dependencies.

Before: product validation (ProductSandbox) installed and started the product with no path to the admitted packages,
so a product importing one failed START (B's run: pvs-1 BUILD PASS, INSTALL PASS, START FAIL, START_FAILURE) and the
merge was refused although verification had passed.

Now: at INSTALL the sandbox asks the same controller install port the verifier uses (B's DependencyController.install,
subject INSTALL_SUBJECT + the session, purpose "product") for every admission the candidate's asmh.deps.json names,
mounts the installs read-only into the product container and runs the startup command (and declared CLI commands)
through product_deps.with_dependencies. Fail closed as in the verifier: a declaration with no installer composed or a
refused install fails INSTALL (class INSTALL_FAILED); a product that declares nothing is unchanged. The verification
plane passes its ``dependencies`` port to product validation."""
from __future__ import annotations

from asmh.verify import product_deps as PD
from asmh.verify.product_runtime import ProductSandbox, run_lifecycle, sandbox_isolated
from asmh.verify.service import freeze
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_product_deps import AID, DECL, Installer
from tests.dev.test_verify_service import needs_grader

SERVER = '''import http.server, json
from admitted_pkg import plus


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"ready": True, "status": "UP", "value": plus(2, 3), "dependencies": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
CLI = "from admitted_pkg import plus\nprint(plus(40, 2))\n"
INSTALL = 'set -e\ncp -R "$1"/. "$2"/\n'
MANIFEST = {"build": {"command": ["true"], "artifact": "x"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "-I", "server.py"], "env": {}},
            "dependencies": [],
            "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health",
                          "dependencies_path": "/dependencies", "timeout_s": 20},
            "interfaces": {"cli": [{"name": "plus", "argv": ["python", "-I", "cli.py"], "timeout_s": 30}]}}


def _snapshot(tmp_path, *, declare=True):
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": SERVER, "cli.py": CLI, "install.sh": INSTALL,
                                                   **({PD.DEPS_FILE: DECL} if declare else {})})
    return freeze(repo, sha, tmp_path / "frozen")


def _run(snap, installer):
    with ProductSandbox(snap, MANIFEST, {}, packaged=False, browser_image=None, dependencies=installer) as sb:
        phases = run_lifecycle(sb.act, MANIFEST)
        cli = sb.act({"op": "cli", "name": "plus"}) if phases["START"] == "PASS" else None
        install = next(e["observation"] for e in sb.log if e["action"]["op"] == "install")
        return phases, cli, install, sandbox_isolated(sb.separation(), sb.session)


@needs_grader
def test_the_product_starts_and_its_cli_runs_with_the_admitted_dependency(tmp_path):
    ins = Installer()
    phases, cli, _install, isolation = _run(_snapshot(tmp_path), ins)
    assert phases == {"BUILD": "PASS", "INSTALL": "PASS", "START": "PASS", "READY": "PASS", "HEALTH": "PASS",
                      "DEPENDENCIES": "PASS"}, phases
    assert cli["status"] == "PASS" and "42" in cli["tail"]
    assert [(c[0], c[3]) for c in ins.calls] == [(AID, "product")]
    assert {k: v for k, v in ins.calls[0][2].items() if k != "product_validation_session"} == PD.INSTALL_SUBJECT
    assert isolation == []                                          # the install is mounted read-only: still isolated


@needs_grader
def test_without_an_installer_or_with_a_refused_install_install_fails_and_nothing_starts(tmp_path):
    for n, installer in enumerate((None, Installer(refuse="admission revoked"))):
        phases, _cli, install, _iso = _run(_snapshot(tmp_path / str(n)), installer)
        assert (phases["INSTALL"], phases["START"]) == ("FAIL", "NOT_RUN"), phases
        assert install["class"] == PD.FAILURE


@needs_grader
def test_a_product_that_declares_nothing_never_calls_the_installer(tmp_path):
    ins = Installer()
    snap = _snapshot(tmp_path, declare=False)
    with ProductSandbox(snap, MANIFEST, {}, packaged=False, browser_image=None, dependencies=ins) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"
        assert sb.act({"op": "start"})["status"] == "FAIL"       # it imports a package it never declared
    assert ins.calls == []
