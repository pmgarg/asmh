"""Owner decision 8 (approved 2026-12-23, FR-VR-14 "test a frozen, read-only snapshot of the candidate ... never edit
the candidate"; AT-FR-VR-14 "Verifier sandboxes mount the candidate read-only; evidence records list unsupported claims
under gaps"): the candidate code is mounted READ-ONLY in every verifier container (build, the candidate's own tests,
in-process protected tests, black-box service, mutation runs, product build/install) and a build writes only into a
SEPARATE writable output folder. Before: build, own-test and in-process containers mounted a writable throwaway copy at
/ws (the frozen original was never touched, but a verifier step could write into the copy it tested); the product build
wrote its artifact into a writable copy.

What is proven here, with the real Docker executor:
* a verifier step that writes into the candidate fails with EROFS and is reported (build: BUILD_ERROR with the
  "Read-only file system" log; own test: a level 1 failure; in-process / black-box candidate code: the write is refused);
* the build output appears only in the output folder (its digests are recorded on the build result); the candidate
  digest is unchanged after every verifier job (the controller re-hashes the exact tree it mounted after each job, and a
  job that changed it is refused, FR-VR-14);
* every `docker run` launch site in asmh/verify and asmh/adapters is enumerated FROM THE CODE (AST) and each one is
  either observed in a real run below (every mount that holds candidate content is read-only, no writable mount holds
  candidate content) or is not a verifier (named, with the reason);
* the composed control plane (asmh.sched.composition.ControlPlane through the build-job port) reports the EROFS build
  failure and records unsupported claims under gaps.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.core.api import bounded as BOUNDED
from asmh.verify import isolation as ISO
from asmh.verify import service as SV
from asmh.verify.service import DockerExecutor, VerifierService, freeze, snapshot_problems
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import PRODUCT, Build
from tests.dev.test_verify_service import needs_grader

ROOT = Path(__file__).resolve().parents[2]
SCOPE = (ROOT / "asmh" / "verify", ROOT / "asmh" / "adapters")
# launch sites that are NOT verifier containers (the code cannot tell what a container is for; each reason is checked
# against the code below where possible)
NOT_VERIFIER = {
    "asmh.adapters.container.compat:run_once": "the BUILDER agent's own sandbox (container adapter of the coding "
                                               "agent), never a verifier and never given a frozen candidate",
    "asmh.adapters.container.compat:start_detached": "as above (the builder agent's long-running sandbox)",
    "asmh.verify.controller_source:_held": "reads the member `run` of its own log; it starts nothing",
}


# ------------------------------------------------------------------ helpers
def _sha(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def _files_of(repo: Path, sha: str, tmp: Path) -> dict[str, str]:
    """The candidate's file digests, from an independent freeze of the commit (never the verifier's own tree)."""
    return dict(freeze(repo, sha, tmp).files)


def holds_candidate(src: str, files: dict[str, str]) -> bool:
    """A host directory holds candidate content: any candidate file at its path with the candidate's digest."""
    p = Path(src)
    if not p.is_absolute() or not p.is_dir():
        return False
    for rel, d in files.items():
        q = p / rel
        if q.is_file() and not q.is_symlink() and _sha(q) == d:
            return True
    return False


def mounts_of(argv: list[str]) -> list[tuple[str, str, str]]:
    out, i = [], 0
    while i < len(argv):
        if argv[i] in ("-v", "--volume") and i + 1 < len(argv):
            parts = argv[i + 1].split(":")
            out.append((parts[0], parts[1], parts[2] if len(parts) > 2 else "rw"))
            i += 2
            continue
        i += 1
    return out


class Launches:
    """Every `docker run` started during a test: its argv, each mount classified when the container starts (holds
    candidate content or not), and the asmh functions on the stack that started it."""

    def __init__(self, monkeypatch, files: dict[str, str] | None = None):
        self.runs: list[dict] = []
        self.files = dict(files or {})
        for module in (subprocess, BOUNDED):            # the second runs what candidate code writes the output of
            monkeypatch.setattr(module, "run", self._recorder(module.run))

    def _recorder(self, real):
        def rec(cmd, *a, **kw):
            argv = [str(x) for x in cmd] if isinstance(cmd, (list, tuple)) else None
            if argv and argv[:2] == ["docker", "run"]:
                self.runs.append({"argv": argv, "sites": self._sites(),
                                  "mounts": [(s, d, m, holds_candidate(s, self.files)) for s, d, m in mounts_of(argv)]})
            return real(cmd, *a, **kw)
        return rec

    @staticmethod
    def _sites() -> set[str]:
        out, f = set(), sys._getframe(2)
        while f is not None:
            fn = Path(f.f_code.co_filename)
            if fn.is_relative_to(ROOT / "asmh"):
                mod = ".".join(fn.relative_to(ROOT).with_suffix("").parts)
                out.add(f"{mod}:{f.f_code.co_qualname}")
            f = f.f_back
        return out

    def problems(self) -> list[str]:
        """Every launch that mounts candidate content writable, or mounts a writable named volume anywhere but the
        CR-0022 per-test working directory /work."""
        bad = []
        for r in self.runs:
            for src, dst, mode, cand in r["mounts"]:
                ro = mode.split(",")[0] == "ro"
                if cand and not ro:
                    bad.append(f"{sorted(r['sites'])[:2]}: candidate content mounted writable at {dst} ({src})")
                if not src.startswith("/") and not ro and dst != "/work":
                    bad.append(f"{sorted(r['sites'])[:2]}: writable volume {src} at {dst}")
        return bad


def _qualified(tree: ast.Module):
    """(function node, co_qualname-style name) for every function, nested ones as outer.<locals>.inner."""
    def walk(body, prefix):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = f"{prefix}{n.name}"
                yield n, q
                yield from walk(n.body, f"{q}.<locals>.")
            elif isinstance(n, ast.ClassDef):
                yield from walk(n.body, f"{prefix}{n.name}.")
    yield from walk(tree.body, "")


def _is_docker_run(n: ast.AST) -> bool:
    if isinstance(n, (ast.List, ast.Tuple)) and n.elts and isinstance(n.elts[0], ast.Constant):
        if n.elts[0].value == "docker" and len(n.elts) > 1 and getattr(n.elts[1], "value", None) == "run":
            return True
        if n.elts[0].value == "run" and len(n.elts) > 1:          # ["run", ...] handed to a docker helper
            return True
    if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == "run":
        name = n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
        return "docker" in name
    return False


def launch_sites() -> dict[str, str]:
    """Every function in asmh/verify and asmh/adapters that starts a container ("docker run") or a verification
    microVM (firecracker), enumerated from the source."""
    sites: dict[str, str] = {}
    for d in SCOPE:
        for path in sorted(d.rglob("*.py")):
            if "guest" in path.parts:                 # runs INSIDE the microVM (no container launch)
                continue
            tree = ast.parse(path.read_text())
            mod = ".".join(path.relative_to(ROOT).with_suffix("").parts)
            inner = {}
            for fn, q in _qualified(tree):
                for n in ast.walk(fn):
                    inner[id(n)] = q                  # innermost function wins (nested walk comes later)
            compared = {id(x) for c in ast.walk(tree) if isinstance(c, ast.Compare) for x in [c.left, *c.comparators]}
            for n in ast.walk(tree):
                if id(n) not in inner or id(n) in compared:           # a comparison with an argv starts nothing
                    continue
                if _is_docker_run(n):
                    sites[f"{mod}:{inner[id(n)]}"] = "docker"
                elif isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "Popen" and \
                        "firecracker" in (ast.get_source_segment(path.read_text(), n) or ""):
                    sites[f"{mod}:{inner[id(n)]}"] = "firecracker"
    return sites


# ------------------------------------------------------------------ static: the profiles and the launch sites
@pytest.mark.parametrize("profile,argv", [
    ("candidate_build", TVI.build_argv(mounts=("-v", f"{TVI.WS}:/ws", "-v", f"{TVI.OUT}:/out"))),
    ("candidate_own_tests", TVI.build_argv(mounts=("-v", f"{TVI.WS}:/ws", "-v", f"{TVI.OUT}:/out"))),
    ("candidate_in_process", TVI.inproc_argv(mounts=["-v", f"{TVI.WS}:/ws", "-v", f"{TVI.OUT}:/out",
                                                     "-v", f"{TVI.PROT}:/protected:ro",
                                                     "-v", "/x/inproc_runner.py:/runner/inproc_runner.py:ro"])),
    ("candidate_blackbox", TVI.bb_argv(mounts=("-v", f"{TVI.WS}:/ws"))),
], ids=["build", "own_tests", "in_process", "blackbox"])
def test_a_writable_candidate_mount_is_refused_before_any_container_runs(profile, argv):
    p = ISO.problems(argv, profile, internal_networks={"asmh-vb-1"})
    assert any("/ws must be read-only" in x for x in p), p  # AT-FR-VR-14: NEGATIVE writable-candidate-mount-refused
    with pytest.raises(PolicyDenied):
        ISO.enforce(argv, profile, internal_networks={"asmh-vb-1"})


def test_every_profile_that_runs_candidate_code_mounts_it_read_only_and_only_the_build_has_an_output_folder():
    for prof in ISO.UNTRUSTED:
        assert ISO.MOUNTS[prof]["/ws"] == "ro" and "/ws" in ISO.REQUIRED_MOUNTS[prof], prof
    assert ISO.MOUNTS["candidate_build"]["/out"] == "rw" and "/out" in ISO.REQUIRED_MOUNTS["candidate_build"]
    assert "ASMH_BUILD_OUT" in ISO.BUILD_ONLY_ENV and "PYTHONPYCACHEPREFIX" in ISO.BUILD_ONLY_ENV
    own = TVI.build_argv(flags=SV.ISOLATION_FLAGS + ("-e", "ASMH_BUILD_OUT=/out"),
                         mounts=("-v", f"{TVI.WS}:/ws:ro", "-v", f"{TVI.OUT}:/out"))
    assert any("ASMH_BUILD_OUT" in x for x in ISO.problems(own, "candidate_own_tests"))


def test_the_launch_sites_are_enumerated_from_the_code():
    sites = launch_sites()
    # the enumeration finds the known executors (a guard against a scanner that silently finds nothing)
    for must in ("asmh.verify.service:DockerExecutor._run", "asmh.verify.service:DockerExecutor.blackbox",
                 "asmh.verify.product_runtime:ProductSandbox._build", "asmh.verify.microvm:FirecrackerExecutor._boot"):
        assert must in sites, sorted(sites)
    for s in NOT_VERIFIER:
        assert s in sites, f"{s} is no longer a launch site: drop it from NOT_VERIFIER"
    compat = (ROOT / "asmh/adapters/container/compat.py").read_text()
    assert "frozen" not in compat and "candidate" not in compat.lower()      # never handed a verifier's candidate


def test_the_microvm_candidate_drive_is_read_only_and_the_guest_remounts_the_workspace_read_only():
    from asmh.verify import microvm as MV
    for mode in ("build", "own_tests", "in_process", "service"):
        def cfg(cand_ro):
            drives = [("job", "/j", False), ("frozen_candidate", "/c", cand_ro)] + \
                ([("protected", "/p", True)] if mode == "in_process" else [])
            return MV.vm_config(kernel="/k", rootfs="/r", drives=drives,
                                vsock_uds="/v.sock" if mode == "service" else None)
        assert MV.vm_config_problems(cfg(True), mode) == [], mode
        assert any("only writable drive" in x for x in MV.vm_config_problems(cfg(False), mode)), mode  # AT-FR-VR-14: NEGATIVE microvm-writable-candidate-drive-refused
    spec = importlib.util.spec_from_file_location("asmh_verify_agent_vr14", ROOT / "asmh/verify/guest/verify_agent.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    tree = ast.parse((ROOT / "asmh/verify/guest/verify_agent.py").read_text())
    mounts = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "mounts")
    calls = [[getattr(a, "value", None) for a in c.args] for c in ast.walk(mounts)
             if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "run"]
    # every mode: the workspace copy belongs to root and is remounted read-only before any candidate process runs
    assert ["mount", "-o", "remount,ro", "/ws"] in calls, calls
    assert ["chown", "-R", "-h", "0:0", "/ws"] in calls and not any(
        c[0] == "chown" and c[-1] == "/ws" and c[-2] != "0:0" for c in calls), calls     # never the candidate uid
    assert agent.BUILD_ENV == {"ASMH_BUILD_OUT": "/out/build", "PYTHONPYCACHEPREFIX": "/out/build/pycache"}


# ------------------------------------------------------------------ real Docker executor: each job kind
WRITE_CALC = TVS.GOOD + ("import errno, os\n\n\n"
                         "def try_write():\n"
                         "    try:\n"
                         "        open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'w.txt'), 'w').close()\n"
                         "        return 'WROTE'\n"
                         "    except OSError as e:\n"
                         "        return errno.errorcode.get(e.errno, str(e.errno))\n")
OWN_WRITE = ("import errno, os\n\nimport pytest\n\n\n"
             "def test_writing_into_its_own_tree_is_refused_read_only():\n"
             "    with pytest.raises(OSError) as e:\n"
             "        open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'w.txt'), 'w')\n"
             "    assert e.value.errno == errno.EROFS\n\n\n"
             "def test_writes_into_its_own_tree():\n"
             "    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'w.txt'), 'w').close()\n")
PROT_EROFS = b"from calc import try_write\n\n\ndef test_candidate_write_is_refused_read_only():\n    assert try_write() == 'EROFS'\n"


@needs_grader
def test_a_build_that_writes_into_the_candidate_fails_read_only_and_is_reported(tmp_path):
    r = TVS.run(tmp_path, build_command=("python", "-c", "open('built.txt', 'w').write('x')"))
    build = r.results[0]
    assert build.check == "build" and (build.outcome, build.failure_class) == ("FAIL", "BUILD_ERROR")  # AT-FR-VR-14: NEGATIVE build-write-erofs
    assert "Read-only file system" in build.detail, build.detail
    assert snapshot_problems(r.candidate) == [] and "built.txt" not in r.candidate.files


@needs_grader
def test_own_tests_and_in_process_candidate_code_cannot_write_into_the_candidate(tmp_path):
    st = TVI._store([(TVS.C1, PROT_EROFS, "TO-W", "IN_PROCESS")])
    r = TVI._verify(tmp_path, WRITE_CALC, st, extra={"tests/test_write.py": OWN_WRITE}, criteria=(TVS.C1,))
    own = {x.check: (x.outcome, x.detail) for x in r.results if x.level == 1}
    # the probe that the write fails with EROFS passed; the test that writes failed and is reported as a level 1 failure
    assert own["tests/test_write.py"] == ("FAIL", "test_writes_into_its_own_tree failed"), own  # AT-FR-VR-14: NEGATIVE own-test-write-erofs
    assert {"check": "tests/test_write.py", "level": 1, "outcome": "FAIL", "failure_class": "TEST_FAILED"} in \
        SV.own_test_failures(r.results)
    (l2,) = [x for x in r.results if x.level == 2]
    assert (l2.outcome, l2.profile) == ("PASS", "candidate_in_process"), l2  # AT-FR-VR-14: POSITIVE in-process-candidate-write-erofs
    assert snapshot_problems(r.candidate) == []


@needs_grader
def test_a_job_that_changed_the_tree_it_was_given_is_refused(tmp_path):
    """The controller re-hashes the exact tree it mounted after every job. A job whose tree changed (here: an executor
    whose build leaves a file in the workspace, as a writable mount would) ends the verification: FR-VR-14."""
    class Leaky(DockerExecutor):
        def build(self, workspace, command, timeout_s, out=None):
            res = super().build(workspace, command, timeout_s, out=out) if out is not None else \
                super().build(workspace, command, timeout_s)
            os.chmod(workspace, 0o755)
            (Path(workspace) / "leak.txt").write_text("x")
            return res
    repo, sha = TVS.make_repo(tmp_path)
    (tmp_path / "work").mkdir()
    svc = VerifierService(Leaky(), TVS.store(), tmp_path / "work")
    with pytest.raises(ValidationError, match="FR-VR-14"):  # AT-FR-VR-14: NEGATIVE changed-tree-after-job-refused
        svc.verify(repo=repo, commit=sha, plan=TVS.plan(), builder=TVS.BUILDER, candidate_run="run_a",
                   verifying_run="run_v")


# ------------------------------------------------------------------ every launch site, observed in real runs
PRODUCT_SERVER = ("import http.server, os\n\n\nclass H(http.server.BaseHTTPRequestHandler):\n"
                  "    def do_GET(self):\n        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n\n\n"
                  "http.server.HTTPServer(('0.0.0.0', int(os.environ.get('PORT', '8080'))), H).serve_forever()\n")
BUILD_TO_OUT = "set -eu\nmkdir -p \"$ASMH_BUILD_OUT/dist\"\ntar -czf \"$ASMH_BUILD_OUT/dist/product.tar.gz\" server.py\n"
BUILD_IN_TREE = "set -eu\nmkdir -p dist\ntar -czf dist/product.tar.gz server.py\n"
INSTALL = ("set -eu\nmkdir -p \"$2\"\nif [ -d \"$1\" ]; then cp \"$1/server.py\" \"$2/\"; "
           "else tar -xzf \"$1\" -C \"$2\"; fi\n")
PRODUCT_MANIFEST = {"build": {"command": ["sh", "build.sh"], "artifact": "dist/product.tar.gz", "timeout_s": 60},
                    "install": {"script": "install.sh"}, "dependencies": []}


def _product(tmp_path, build_sh):
    repo = tmp_path / "prod"
    repo.mkdir()
    for name, text in (("server.py", PRODUCT_SERVER), ("build.sh", build_sh), ("install.sh", INSTALL)):
        (repo / name).write_text(text)
    TVS.git(repo, "init", "-q")
    TVS.git(repo, "add", "-A")
    TVS.git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "p")
    return repo, TVS.git(repo, "rev-parse", "HEAD")


@needs_grader
def test_the_product_build_writes_only_into_its_output_folder(tmp_path, monkeypatch):
    from asmh.verify.product_runtime import ProductSandbox
    repo, sha = _product(tmp_path, BUILD_TO_OUT)
    snap = freeze(repo, sha, tmp_path / "snap")
    seen = Launches(monkeypatch, dict(snap.files))
    with ProductSandbox(snap, PRODUCT_MANIFEST, {}) as sb:
        b = sb.act({"op": "build"})
        art = sb.artifact_path
        i = sb.act({"op": "install"})
        # beside the build only our own container that hands the output back to this user (asmh/core/handback.py) runs there
        (build,) = [r for r in seen.runs if "asmh.verify.product_runtime:ProductSandbox._build" in r["sites"]
                    and "asmh.core.handback:hand_back" not in r["sites"]]
        outs = [s for s, d, m, _c in build["mounts"] if d == "/out"]
        assert b["status"] == "PASS" and i["status"] == "PASS", (b, i)  # AT-FR-VR-14: POSITIVE product-build-output-folder
        assert art.name == "product.tar.gz" and not Path(art).is_relative_to(snap.root)
        assert [(d, m) for s, d, m, _c in build["mounts"] if d == "/ws"] == [("/ws", "ro")] and len(outs) == 1
    assert seen.problems() == [] and snapshot_problems(snap) == [] and not (snap.root / "dist").exists()


@needs_grader
def test_a_product_build_that_writes_into_the_candidate_fails_read_only(tmp_path):
    from asmh.verify.product_runtime import ProductSandbox
    repo, sha = _product(tmp_path, BUILD_IN_TREE)
    snap = freeze(repo, sha, tmp_path / "snap")
    with ProductSandbox(snap, PRODUCT_MANIFEST, {}) as sb:
        b = sb.act({"op": "build"})
    assert b["status"] == "FAIL" and "Read-only file system" in b.get("tail", ""), b  # AT-FR-VR-14: NEGATIVE product-build-write-erofs
    assert snapshot_problems(snap) == []


@needs_grader
def test_every_verifier_launch_site_is_observed_mounting_the_candidate_read_only(tmp_path, monkeypatch):
    """One run of each job kind with the real executors: build, own tests, in-process (levels 2 and 3 with mutants),
    black-box with a CR-0022 working directory that starts as a copy of the candidate (holder, populate, listing,
    candidate, driver), the controller's release of sandbox-written files, and the product build and install. Every
    launch site the code has is either observed here or is not a verifier (NOT_VERIFIER)."""
    from tests.dev import test_cr0022_disk_view as CR22
    from asmh.verify.product_runtime import ProductSandbox
    repo, sha = TVS.make_repo(tmp_path / "a", TVS.GOOD, {"server.py": CR22.SERVER % {"mode": "none"}})
    files = _files_of(repo, sha, tmp_path / "indep")
    seen = Launches(monkeypatch, files)
    (tmp_path / "a" / "work").mkdir()
    svc = VerifierService(DockerExecutor(), TVS.store(), tmp_path / "a" / "work")
    run = svc.verify(repo=repo, commit=sha, plan=TVS.plan(risk_class="HIGH", max_mutants=1), builder=TVS.BUILDER,
                     candidate_run="run_a", verifying_run="run_v")
    assert {x.level for x in run.results} >= {1, 2, 3} and snapshot_problems(run.candidate) == []
    (tmp_path / "b").mkdir()
    bb, _run2 = CR22._run(tmp_path / "b", "none", disk=dict(CR22.NONE_NEW, start="candidate"))
    assert bb.outcome == "PASS", bb.detail
    DockerExecutor().release(tmp_path / "a" / "work")
    prepo, psha = _product(tmp_path, BUILD_TO_OUT)
    snap = freeze(prepo, psha, tmp_path / "snap")
    seen.files.update(snap.files)
    with ProductSandbox(snap, PRODUCT_MANIFEST, {}) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS" and sb.act({"op": "install"})["status"] == "PASS"
    # phase 2: the native product sandbox (packaged and development build) and the ABI analyzer
    from tests.dev import test_abi_analyzer as ABI
    from tests.dev import test_cli_product as CLI
    from asmh.verify.abi_analyzer import AbiAnalyzer
    from asmh.verify.cli_runtime import CliSandbox
    csnap = CLI.snapshot(tmp_path / "cli")
    seen.files.update(csnap.files)
    for packaged in (True, False):
        with CliSandbox(csnap, CLI.manifest(), packaged=packaged) as sb:
            sb._require_running()                        # asked after a time limit (VM-01); it mounts nothing
            assert [sb.act({"op": op})["status"] for op in ("build", "install", "start")] == ["PASS"] * 3
    lib = ABI.snapshot(tmp_path / "lib")
    seen.files.update(lib.files)
    AbiAnalyzer().inventory(Path(lib.root), Path(lib.root))
    observed = set().union(*(r["sites"] for r in seen.runs))
    sites = launch_sites()
    unobserved = sorted(s for s, kind in sites.items() if kind == "docker" and s not in observed and s not in NOT_VERIFIER)
    assert unobserved == [], unobserved
    cand_mounts = [(sorted(r["sites"])[0], d, m) for r in seen.runs for s, d, m, c in r["mounts"] if c]
    assert cand_mounts and all(m.split(",")[0] == "ro" for _s, _d, m in cand_mounts), cand_mounts
    assert seen.problems() == []  # AT-FR-VR-14: POSITIVE every-launch-site-read-only


# ------------------------------------------------------------------ composed: ControlPlane through the build-job port
@pytest.fixture
def cb(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _spy(b, monkeypatch):
    runs = []
    real = b.verifier.verify

    def spy(**kw):
        r = real(**kw)
        runs.append(r)
        return r
    monkeypatch.setattr(b.verifier, "verify", spy)
    return runs


@needs_grader
def test_composed_a_build_that_writes_into_the_candidate_is_reported_and_t12_refused(cb, monkeypatch):
    cb.design()
    runs = _spy(cb, monkeypatch)
    product = dict(PRODUCT, build_command=("python", "-c", "open('built.txt', 'w').write('x')"))
    (act,) = cb.vc.work(cb.p.prj, build_job=cb.jobs(product_of=lambda pid: product))
    obs = thaw(cb.p.proj("task", cb.task).data["obligation_set"])
    (run,) = runs
    assert act["action"] != "T12" and cb.p.state("task", cb.task) != "SUCCEEDED", act
    assert {"level": 1, "check": "build", "outcome": "FAIL", "failure_class": "BUILD_ERROR"} in obs["own_test_failures"]  # AT-FR-VR-14: NEGATIVE composed-build-write-erofs
    assert "Read-only file system" in run.results[0].detail and snapshot_problems(run.candidate) == []


@needs_grader
def test_composed_build_output_only_in_the_output_folder_candidate_unchanged_after_every_job(cb, monkeypatch, tmp_path):
    cb.design()
    runs = _spy(cb, monkeypatch)
    files = _files_of(cb.repo, cb.sha, tmp_path / "indep")
    seen = Launches(monkeypatch, files)
    after: list[tuple[str, bool]] = []
    for name in ("build", "pytest", "blackbox"):
        real = getattr(DockerExecutor, name)

        def wrapped(self, workspace, *a, _real=real, _name=name, **kw):
            res = _real(self, workspace, *a, **kw)
            now = SV._hash_tree(Path(workspace))
            after.append((_name, {k: v for k, v in now.items() if not k.startswith(".asmh-deps/")} == files))
            return res
        monkeypatch.setattr(DockerExecutor, name, wrapped)
    (act,) = cb.vc.work(cb.p.prj, build_job=cb.jobs())
    (run,) = runs
    build = run.results[0]
    out = dict((build.facts or {}).get("build_output") or {})
    obs = thaw(cb.p.proj("task", cb.task).data["obligation_set"])
    assert act["action"] == "T12" and build.outcome == "PASS" and not obs["gaps"], act  # AT-FR-VR-14: POSITIVE composed-read-only-candidate-passes
    assert any(k.endswith(".pyc") and "/ws/" in k for k in out), out
    assert not any("__pycache__" in k for k in run.candidate.files) and snapshot_problems(run.candidate) == []
    assert after and all(ok for _n, ok in after), after
    assert {n for n, _ok in after} >= {"build", "blackbox"} and seen.problems() == []


@needs_grader
def test_composed_unsupported_claims_are_recorded_under_gaps(cb):
    cb.design()
    cb.result = dict(cb.result, claims=[f"{cb.crit}: a manager can approve a pending expense", "everything works"])
    (act,) = cb.vc.work(cb.p.prj, build_job=cb.jobs())
    obs = thaw(cb.p.proj("task", cb.task).data["obligation_set"])
    assert obs["gaps"] == ["unsupported claim: everything works"], obs["gaps"]  # AT-FR-VR-14: NEGATIVE composed-unsupported-claim-gap
    assert act["action"] == "T12_REFUSED" and any("no_unresolved_gap" in f for f in act["failed"]), act


# ------------------------------------------------------------------ trust anchor of the after-job check (5 probes)
class _Inner:
    """Stands in for the isolated executor ONLY to inject what a job could do to the tree it was given; the check under
    test is the production _ReadOnlyJobs with trees made by the production candidate_view."""

    def __init__(self, act):
        self.act = act

    def identity(self):
        return {"probe": True}

    def build(self, workspace, command, timeout_s, out=None):
        self.act(Path(workspace))
        return SV.ExecResult(0, False, None, "")


def _chmod_w(root: Path):
    for p in [root, *root.rglob("*")]:
        if not p.is_symlink():
            p.chmod(0o755 if p.is_dir() else 0o644)


def _older(ws: Path, old_text: str):
    _chmod_w(ws)
    (ws / "calc" / "__init__.py").write_text(old_text)


@pytest.mark.parametrize("probe", ["absent", "empty", "older_copy", "altered_with_metadata", "alternate_root"])
def test_the_after_job_tree_check_holds_against_the_five_trust_anchor_probes(tmp_path, probe):
    """The check trusts the digests the controller computed from the tree it made (held in controller memory, never in
    the tree) after matching them to the frozen candidate (fc.files, from the commit's exported tree); only the
    verification controller's process writes them."""
    repo, sha = TVS.make_repo(tmp_path)
    old = (repo / "calc" / "__init__.py").read_text()
    (repo / "calc" / "__init__.py").write_text(TVS.GOOD + "\n# v2\n")
    TVS.git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-qam", "v2")
    sha2 = TVS.git(repo, "rev-parse", "HEAD")
    fc = freeze(repo, sha2, tmp_path / "snap")
    acts = {"absent": lambda ws: None,
            "empty": lambda ws: (_chmod_w(ws), [p.unlink() for p in ws.rglob("*") if p.is_file()]),
            "older_copy": lambda ws: _older(ws, old),                                   # the parent commit's file
            "altered_with_metadata": lambda ws: (_older(ws, "x = 1\n"),                 # + a forged digest record
                                                 (ws / "digests.json").write_text('{"calc/__init__.py": "x"}')),
            "alternate_root": lambda ws: None}
    guard = SV._ReadOnlyJobs(_Inner(acts[probe]), fc)
    ws, got = SV.candidate_view(fc, tmp_path / "view")
    assert SV.tree_view_problems(ws, got) == [] and sha != sha2
    if probe == "absent":                       # a tree the controller never recorded is refused before the job
        with pytest.raises(PolicyDenied):
            guard.build(ws, ["true"], 5)
        return
    guard.trees[str(ws)] = got
    if probe == "alternate_root":               # the same tree under another path (alias) is not a recorded tree
        alias = tmp_path / "alias"
        alias.symlink_to(ws)
        with pytest.raises(PolicyDenied):
            guard.build(alias, ["true"], 5)
        other, _ = SV.candidate_view(fc, tmp_path / "other")     # an identical tree the controller did not record
        with pytest.raises(PolicyDenied):
            guard.build(other, ["true"], 5)
        return
    with pytest.raises(ValidationError, match="FR-VR-14"):  # AT-FR-VR-14: NEGATIVE changed-tree-after-job-refused
        guard.build(ws, ["true"], 5)
    assert snapshot_problems(fc) == []
