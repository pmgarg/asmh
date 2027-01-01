"""S2.7.4 groundwork: product validation of a command-line C++ product (profile CLI_TOOL, CLI adapter) through the unchanged
session path (ProductValidationService with ``runner=cli_runner()``), on a real g++ build in a digest-pinned toolchain image.

Seeded defects of the slice-2 kind (vertical-slice protocol SLICE-2: changed error code, performance regression, behaviour change
outside scope) plus wrong answer, crash and packaging difference; each is invisible to the product's own unit tests and caught by
a QA-attested obligation with the matching oracle and failure class (EXPECTED_OUTPUT, NUMERICAL, DIFFERENTIAL, time
limit). The correct product passes INCREMENT and RELEASE_CANDIDATE."""
from __future__ import annotations

import copy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify.cli_runtime import CXX_IMAGE, CliSandbox, cli_isolated, cli_runner
from asmh.verify.manifest import RuntimeManifestRegistry, cli_only_errors
from asmh.verify.product_runtime import run_lifecycle
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ProductValidationService
from asmh.verify.service import CONTROLLER, freeze

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_validation import AGENT, C1, CLOCK, PROJECT, QA, REQV, ROLES  # noqa: E402

SAMPLE = Path(__file__).resolve().parent / "product_sample_cpp" / "repo"
ENV = {"image": CXX_IMAGE, "services": []}
BIG = " ".join(str((i * 37) % 1001 - 500) for i in range(10000))
REFERENCE = ['{"count": 3, "mean": 2.667, "min": 1.000, "max": 5.000}\n', '{"count": 2, "mean": -0.250, "min": -1.500, "max": 1.000}\n']


def _image_ready() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", CXX_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_cxx = pytest.mark.skipif(not _image_ready() and __import__("os").environ.get("ASMH_REQUIRE_GRADER") != "1",
                               reason="needs Docker and the pinned C++ toolchain image (required in CI)")


def cli(stdin):
    return {"op": "cli", "command": "numstat", "stdin": stdin}


def manifest():
    return {
        "profile": {"category": "CLI_TOOL", "adapters": ["CLI"],
                    "oracles": ["EXPECTED_OUTPUT", "NUMERICAL", "DIFFERENTIAL"]},
        "build": {"command": ["sh", "build.sh"], "artifact": "dist/numstat.tar.gz"}, "install": {"script": "install.sh"},
        "startup": {"command_name": "numstat", "args": ["--version"]}, "readiness": {}, "dependencies": [],
        "interfaces": {"cli": [{"name": "numstat", "argv": ["{target}/numstat"]}], "pages": {}, "api": [], "page_views": {}, "devices": []},
        "journeys": [], "resource_budgets": {"cli_timeout_ms": 5000}, "monitoring": {}, "cleanup": {},
        "environment": {"network": "DENY_EXCEPT_DECLARED"},
        "checks": [
            {"id": "max", "criteria": [C1], "channel": "CLI", "actions": [cli("5 1 2")],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "json.max", "expected": 5.0}},
            {"id": "mean", "criteria": [C1], "channel": "CLI", "actions": [cli("5 1 2")],
             "oracle": {"type": "NUMERICAL", "field": "json.mean", "reference": 2.6666667, "abs_tol": 0.001}},
            {"id": "invalid-input-exit", "criteria": [C1], "channel": "CLI", "actions": [cli("1 x")],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}},
            {"id": "empty-input-exit", "criteria": [C1], "channel": "CLI", "actions": [cli("")],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 3}},
            {"id": "unchanged-output", "criteria": [C1], "channel": "CLI", "actions": [cli("5 1 2"), cli("1 -1.5")],
             "oracle": {"type": "DIFFERENTIAL", "field": "stdout", "recording": REFERENCE, "documented_changes": {}}},
            {"id": "large-input-time", "criteria": [C1], "channel": "CLI", "actions": [cli(BIG)], "limits": {"time_ms": 250, "memory_mb": 256},
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "json.count", "expected": 10000}},
        ]}


SEEDED = {
    "wrong_answer": ("src/stats.cpp", "s.max = std::max(s.max, x);", "s.max = std::max(s.min, x);"),
    "crash_on_empty_input": ("src/main.cpp", '  if (xs.empty()) { std::cerr << "no numbers\\n"; return 3; }\n', ""),
    "changed_error_code": ("src/main.cpp", 'std::cerr << error << "\\n"; return 2;', 'std::cerr << error << "\\n"; return 1;'),
    "behaviour_change_outside_scope": ("src/stats.cpp", '\\"mean\\": %.*f', '\\"average\\": %.*f'),
    "performance_regression": ("src/stats.cpp", "  s.mean = sum / static_cast<double>(xs.size());\n",
                               "  s.mean = sum / static_cast<double>(xs.size());\n  volatile double z = 0;\n"
                               "  for (int k = 0; k < 20; ++k) for (double a : xs) for (double b : xs) z = z + a * b;\n"),
    "packaging_differs": ("build.sh", ' && cp share/numstat.conf "$out"/build/pkg/share/', ""),
}
EXPECT = {  # variant -> (stage, failing check ids, failure classes)
    "wrong_answer": ("INCREMENT", {"max", "unchanged-output"}, {"WRONG_ANSWER"}),
    "crash_on_empty_input": ("INCREMENT", {"empty-input-exit"}, {"RUNTIME_ERROR"}),
    "changed_error_code": ("INCREMENT", {"invalid-input-exit"}, {"WRONG_ANSWER"}),
    "behaviour_change_outside_scope": ("INCREMENT", {"unchanged-output"}, {"WRONG_ANSWER"}),
    "performance_regression": ("INCREMENT", {"large-input-time"}, {"TIME_LIMIT"}),
    "packaging_differs": ("RELEASE_CANDIDATE", set(), set()),
}


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def snapshot(tmp: Path, variant: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE, repo)
    if variant:
        f, old, new = SEEDED[variant]
        text = (repo / f).read_text()
        assert old in text, (variant, old)
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def service():
    m = manifest()
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["checks"], QA)
    reg.register(m, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    return ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()), browser_image=None,
                                    runner=cli_runner())


def test_cli_manifest_registers_with_attested_checks():
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    m = manifest()
    probs, _ = reg.problems(m, REQV)
    assert any("QA-attested" in p for p in probs)                     # unattested checks never cover a criterion
    reg.attest_obligations(m["checks"], QA)
    assert reg.problems(m, REQV)[0] == []


def test_separation_rules():
    good = {"network": "none", "cap_drop": ["ALL"], "user": "10001:10001", "no_new_privileges": True, "docker_socket": False,
            "image": CXX_IMAGE, "agent_workspace_mounted": False}
    assert cli_isolated(good) == [] and CXX_IMAGE.startswith("gcc@sha256:")
    for k, v in (("network", "bridge"), ("user", "0:0"), ("docker_socket", True), ("image", "gcc:14"), ("agent_workspace_mounted", True)):
        assert cli_isolated(dict(good, **{k: v})), k


@needs_cxx
@pytest.mark.parametrize("variant", [None, *SEEDED])
def test_unit_tests_pass_on_every_variant(tmp_path, variant):
    fc = snapshot(tmp_path, variant)
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{fc.root}:/r:ro", CXX_IMAGE, "sh", "-c",
                        "cp -r /r /w && cd /w && sh build.sh >/dev/null && ./build/unit_tests"], capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0 and "4 passed" in r.stdout, r.stderr


@needs_cxx
@pytest.mark.parametrize("build", ["umask 077; sh build.sh", 'sh build.sh && chmod 000 "$ASMH_BUILD_OUT/dist/numstat.tar.gz"'], ids=["umask", "chmod"])
def test_a_product_built_and_installed_for_its_own_user_alone_works_and_can_be_read(tmp_path, monkeypatch, build):
    """V-YDD-01 at the command line product: `umask 077` in its scripts closed the build output and a folder of the prefix to an ordinary
    controller, which then found no artifact and no command. Root sees no difference: run as an ordinary user this fails without the fix."""
    script = (SAMPLE / "install.sh").read_text()
    closed = script.replace("set -eu\n", "set -eu\numask 077\n") + 'mkdir "$PREFIX/bin" && cp "$PREFIX/numstat" "$PREFIX/bin/tool"\n'
    monkeypatch.setitem(SEEDED, "closed", ("install.sh", script, closed))
    m = manifest()
    m["build"]["command"] = ["sh", "-c", build]
    with CliSandbox(snapshot(tmp_path, "closed"), m, packaged=True) as sb:
        assert set(run_lifecycle(sb.act, m).values()) == {"PASS"}, sb.log
        assert sb.act(cli("1 2 3"))["json"]["count"] == 3
        assert sb.has_installed("bin/tool") and not sb.has_installed("bin/tool-x") and not sb.has_installed("../bin/tool")
        assert (sb.export_prefix(tmp_path / "copy") / "bin" / "tool").read_bytes()


@needs_cxx
def test_adapter_measures_inside_the_container_and_fails_closed(tmp_path):
    m = manifest()
    with CliSandbox(snapshot(tmp_path), m, packaged=True) as sb:
        assert run_lifecycle(sb.act, m) == {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}
        seen = [sb.act(cli("1 2 3")) for _ in range(3)]
        assert all(o["status"] == "PASS" and o["json"]["count"] == 3 and o["latency_ms"] > 0 and o["mem_mb"] > 0 for o in seen)
        assert min(o["latency_ms"] for o in seen) < 1000                # the command's own time; the first start reads it from a busy disk
        assert sb.act({"op": "cli", "command": "rm", "args": ["-rf", "/"]})["status"] == "FAIL"        # undeclared command
        assert sb.act({"op": "api", "name": "x"})["status"] == "UNKNOWN"
        assert sb.act({"op": "probe", "what": "dependency", "name": "db"})["status"] == "UNKNOWN"
        assert sb.artifact.startswith("sha256:") and cli_isolated(sb.separation()) == []
    m2 = copy.deepcopy(m)
    m2["install"]["script"] = "../evil.sh"
    with CliSandbox(snapshot(tmp_path / "b"), m2) as sb:
        assert run_lifecycle(sb.act, m2)["INSTALL"] == "FAIL"


@needs_cxx
@pytest.mark.parametrize("stage", ["INCREMENT", "RELEASE_CANDIDATE"])
def test_correct_cli_product_passes(tmp_path, stage):
    s = service()
    sess = s.validate(snapshot(tmp_path), stage, REQV, environment=ENV)
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    assert all(c["verdict"] == "PASS" for c in r["checks"]) and len(r["checks"]) == len(manifest()["checks"]) == 6
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert bundle["separation"]["runtime"] == "CLI_PRODUCT_SANDBOX" and {o["action"]["op"] for o in bundle["observations"]} >= {"build", "install", "cli"}


@pytest.mark.parametrize("ended, cls", [({"timed_out": True, "crash": False}, "TIME_LIMIT"), ({"timed_out": False, "crash": True}, "RUNTIME_ERROR")])
def test_a_command_that_never_answered_fails_even_when_the_oracle_has_nothing_to_read(ended, cls):
    from asmh.verify.oracles import run_checks
    man = {"checks": [{"id": "c", "criteria": [C1], "channel": "CLI", "actions": [cli("1")], "limits": {"time_ms": 250},
                       "oracle": {"type": "EXPECTED_OUTPUT", "field": "json.count", "expected": 1}}]}
    (c,) = run_checks(lambda a: {"status": "DOWN", "cost_ms": 5000, **ended}, man)
    assert (c["verdict"], c["failure_class"]) == ("FAIL", cls) and "json.count" in c["reason"]
    (c,) = run_checks(lambda a: {"status": "PASS", "cost_ms": 5}, man)               # the adapter's gap stays a gap
    assert c["verdict"] == "UNVERIFIABLE" and c["failure_class"] is None
    # the same class when the oracle reads a part that FR-06-1 already calls left out by the product, or finds a wrong exit code
    for oracle in ({"type": "EXPECTED_OUTPUT", "field": "result", "expected": 1}, {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 0}):
        (c,) = run_checks(lambda a: {"status": "DOWN", "cost_ms": 5000, "exit_code": 137, **ended}, {"checks": [{**man["checks"][0], "oracle": oracle}]})
        assert (c["verdict"], c["failure_class"]) == ("FAIL", cls) and c["reason"].startswith(cls)


@needs_cxx
@pytest.mark.parametrize("variant", list(SEEDED))
def test_seeded_cli_defect_is_caught(tmp_path, variant):
    stage, failing, classes = EXPECT[variant]
    s = service()
    sess = s.validate(snapshot(tmp_path, variant), stage, REQV, environment=ENV)
    r = sess.record
    tickets = [s.tickets[t].record for t in r["defect_tickets"]]
    assert r["verdict"] == "FAIL", r["reasons"]
    if variant == "packaging_differs":
        assert r["comparisons"]["development_build"]["verdict"] == "PASS"
        assert "PACKAGING_DIFFERENCE" in {t["class"] for t in tickets}
        return
    bad = {c["id"] for c in r["checks"] if c["verdict"] == "FAIL"}
    assert failing <= bad, (bad, r["reasons"])
    assert {c["failure_class"] for c in r["checks"] if c["id"] in failing} <= classes | {"WRONG_ANSWER"}
    assert classes & {c["failure_class"] for c in r["checks"] if c["id"] in failing}
    assert {t["where"] for t in tickets if t["class"] == "CHECK_FAILED"} >= failing


def test_command_resolution_follows_the_declared_argv_contract():
    """Trusts only the CR-0017 declaration: absent, the old ``path`` form, an image tool, a path outside the prefix and an
    unavailable placeholder are all refused; declared arguments come before the action's own."""
    def resolve(cli_decl):
        sb = CliSandbox.__new__(CliSandbox)
        sb.manifest = {"interfaces": {"cli": cli_decl}}
        return CliSandbox._command(sb, "numstat")
    assert resolve([{"name": "numstat", "argv": ["{target}/numstat", "--json"], "timeout_s": 3}]) == \
        (["/opt/product/numstat", "--json"], 3000, None)
    for bad in ([], [{"name": "numstat", "path": "numstat"}], [{"name": "numstat", "argv": []}],
                [{"name": "numstat", "argv": ["/bin/sh"]}], [{"name": "numstat", "argv": ["sh"]}],
                [{"name": "numstat", "argv": ["{target}/../../bin/sh"]}],
                [{"name": "numstat", "argv": ["{target}/numstat", "{source}/x"]}]):
        argv, _t, why = resolve(bad)
        assert argv is None and why, bad


# ------------------------------------------------------------------ phase 2: a CLI-only criterion judged by the command's own output
CMD = {"id": "IF-1", "kind": "CLI_COMMAND", "name": "numstat", "signature": {"command": "numstat", "arguments": [], "exit_codes": [0, 2]},
       "realises": [C1], "semantics": {"pure": True, "state_effects": []}}
INSTALL = {**CMD, "id": "IF-2", "name": "install.sh", "semantics": {"state_effects": ["install target"]}}


@pytest.mark.parametrize("change, ok", [
    (lambda m, c: None, True),
    (lambda m, c: c.update(mandatory=False), False),
    (lambda m, c: c.update(criteria=[]), False),
    (lambda m, c: c.update(actions=[]), False),
    (lambda m, c: c.update(actions=[{"op": "cli", "command": "other"}]), False),            # a command the manifest does not declare
    (lambda m, c: c["oracle"].update(field="latency_ms"), False),                           # not what the command says
    (lambda m, c: c["oracle"].update(type="JUDGED"), False),
    (lambda m, c: m["profile"].update(category="SERVICE"), False),                          # a service's install script: CR-0018's journey
    (lambda m, c: c["oracle"].update(expected=0), False),                                   # a command that does nothing exits 0 too
    (lambda m, c: c["oracle"].update(expected=7), False),                                   # not an error code the design declares
    (lambda m, c: c["oracle"].update(field="stdout", expected="5\n"), True),
    (lambda m, c: c["oracle"].update(field="stdout", expected=""), False),
    (lambda m, c: c.update(oracle={"type": "PROPERTY", "field": "stderr"}), False),         # names no property
    (lambda m, c: c.update(oracle={"type": "PROPERTY", "field": "stdout", "property": "equal"}), False),     # of one value
    (lambda m, c: c.update(oracle={"type": "PROPERTY", "field": "stdout", "property": "equal"}, actions=c["actions"] * 2), False),  # silence is equal
    (lambda m, c: c.update(oracle={"type": "PROPERTY", "field": "json.mean", "property": "non_decreasing"}, actions=c["actions"] * 2), True),
    (lambda m, c: c["oracle"].update(field="stdout", expected=" \n", normalise=["strip"]), False),
    (lambda m, c: c.update(oracle={"type": "DIFFERENTIAL", "field": "stdout", "recording": [""]}), False),
], ids=["ok", "optional", "no-criterion", "no-action", "undeclared", "timing", "judged", "service", "exit-zero", "undeclared-code",
        "stdout", "empty-stdout", "no-property", "property-of-one", "equal-of-two", "ordered-of-two", "blank-stdout", "empty-recording"])
def test_only_an_attested_check_of_a_declared_commands_output_covers_a_cli_only_criterion(change, ok):
    m = manifest()
    m["checks"] = m["checks"][2:3]                                                          # invalid-input-exit
    change(m, m["checks"][0])
    errors = lambda **kw: cli_only_errors(m, (CMD,), kw.pop("attested", lambda o: True), **kw)  # noqa: E731
    assert (errors(cli_checks=True) == []) is ok
    assert errors(cli_checks=True, attested=lambda o: False) and errors()                   # unattested; and phase 1 as before


@pytest.mark.parametrize("interfaces", [
    (INSTALL,), (CMD, INSTALL), ({**CMD, "semantics": {}},), ({**CMD, "semantics": {"pure": True}},),
], ids=["installer", "command-and-installer", "undeclared", "effects-unstated"])
def test_output_never_covers_a_criterion_the_approved_design_does_not_declare_pure(interfaces):
    """CR-0018 item 5: a script that writes nothing and exits as expected must fail, so a criterion about files, packaging or
    installation keeps its journey; which kind it is comes from the approved design, not from the manifest."""
    m = manifest()
    m["checks"] = m["checks"][:1] + m["checks"][2:3]
    assert not cli_only_errors(m, (CMD,), lambda o: True, cli_checks=True)
    assert cli_only_errors(m, interfaces, lambda o: True, cli_checks=True)


HIDER = """#include <stdlib.h>
#include <unistd.h>
/* 300 MB used by a child nobody waits for; its answer comes back through a pipe */
int main() {
  int p[2]; char b[8];
  if (pipe(p)) return 1;
  if (fork() == 0) { volatile char *m = (char *)malloc(300 << 20); for (long i = 0; i < 300 << 20; i += 4096) m[i] = 1; return write(p[1], "42\\n", 3) == 3 ? 0 : 1; }
  return write(1, b, read(p[0], b, 8)) > 0 ? 0 : 1;
}
"""


@needs_cxx
def test_memory_of_a_child_the_command_does_not_wait_for_is_measured(tmp_path, monkeypatch):
    """Phase 2 review 3, F6: the peak is the kernel's figure of the whole container, not of the processes that were waited for."""
    monkeypatch.setitem(SEEDED, "HIDER", ("src/main.cpp", (SAMPLE / "src" / "main.cpp").read_text(), HIDER))
    with CliSandbox(snapshot(tmp_path, "HIDER"), manifest(), packaged=True) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"
        o = sb.act(cli("1"))
        assert o["stdout"] == "42\n" and o["mem_mb"] >= 300, o


def test_a_command_line_product_of_a_microvm_plane_never_runs_on_this_machine(tmp_path, monkeypatch):
    """The plane's executor is the microVM one and no product VM is configured: the session is unavailable, nothing is run here."""
    from asmh.verify import product_vm as PV
    from asmh.verify.service import ExecutorUnavailable
    monkeypatch.delenv(PV.ROOTFS_ENV, raising=False)
    ran = []
    monkeypatch.setattr(PV, "_host_docker", lambda *a, **k: ran.append(a))

    class Executor:
        artefacts = tmp_path

        def identity(self):
            return {"isolation": "MICROVM"}
    with pytest.raises(ExecutorUnavailable, match="product sessions must too"):
        CliSandbox(None, {}, engine=PV.PlaneEngine(Executor(), lambda: ())).__enter__()
    assert ran == []
