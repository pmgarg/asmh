"""S2.7.6 (FR-EV-19, LLD C17.13): the harness of the research-to-code vertical slice. One small product whose design rests on
one open question that only the official documentation answers, taken by the full plane from the request to a merged, verified
increment (arm F), then by a standalone coding agent on the same request, model and budget (arm A), both graded by the same
independent checks, all archived with digests for a person's signed review (asmh.evals.slice_archive).

The full run is the real-model trial's own driver (kvm_real_model_trial.drive_trial: reservation, lock, resume, spend
report) on the phase 2 plane with research composed. `tests/dev/kvm_rm_research_slice.py` gives it the provider and microVMs;
`tests/dev/test_research_slice.py` runs it with a scripted model for USD 0.

Pairing. Both arms get REQUEST and the same per-trial budget; the baseline runs on `ArmRunner`, so under the plane's own policy
engine, session identity, gateway and isolation rules. The full arm starts from an empty repository; the baseline's start tree
holds one visible smoke test more, because an arm session needs a visible test command. The grader is this module's SUITE,
written from REQUEST alone; neither arm sees it. Grading is development evidence: the candidate and the grading script run as
one user in one container, so a hostile product could reach the script."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import TRIAL_RUNNER, SqliteStateStore, bytes_digest, new_id, record_digest
from asmh.evals import slice_archive as SA
from asmh.evals.arm_mechanisms import StandaloneAgent, arm_mechanism
from asmh.evals.arm_runner import ArmRunner, GitCandidateStore, SharedControls, TaskSpec, TrialSpec
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
from asmh.research import api as R
from asmh.security.reservation_rules import BENCHMARK, evaluate
from asmh.sched.phase2_research import ResearchSettings
from asmh.verify.service import RUNNER_IMAGE
from tests.dev import kvm_real_model_trial as K
from tests.dev import test_integration_flow as F
from tests.dev.k5_fixtures import admit_synthetic, k5_project

ORG, DOC = "Python Software Foundation", "https://docs.python.org/3.12/library/http.server.html"
QUESTION = "Which server class of the Python standard library answers each request in its own thread?"
REQUEST = F.TRIAL_REQUEST["text"] + (" Which server class of the Python standard library answers each request in its own thread is "
                                     "an open question: answer it from the official Python documentation before the design and "
                                     "record the decision.")
CATALOG = {ORG: {"quality": "PRIMARY_OFFICIAL", "current_version": "3.12", "domains": ["docs.python.org"], "version_pattern": "/{v}/"}}
PROTOCOL = {"arms": [{"id": "A", "kind": "STANDALONE"}], "slices": []}
SMOKE = "import pathlib\ncompile(pathlib.Path('server.py').read_text(), 'server.py', 'exec')\nprint('server.py compiles')\n"

SUITE = r'''
import http.client, json, os, shutil, subprocess, sys, time
out = {}
src, target = "/tmp/src", "/tmp/target"
shutil.copytree("/candidate", src)
env = {"PATH": os.environ["PATH"], "HOME": "/tmp", "ASMH_BUILD_OUT": src}
def sh(*argv, cwd="/tmp"):
    try:
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
def get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    except OSError:
        return 0, b""
    finally:
        c.close()
def serve(port, extra, cwd):
    p = subprocess.Popen([sys.executable, "server.py"], cwd=cwd, env={**env, **extra}, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if get(port, "/health")[0]:
            break
        time.sleep(0.1)
    return p
def total(port, q):
    code, body = get(port, "/add?" + q)
    try:
        return code == 200 and json.loads(body)["sum"]
    except (ValueError, KeyError, TypeError):
        return None
p = serve(8080, {}, src)
out["add"] = total(8080, "a=2&b=3") == 5 and total(8080, "a=-4&b=10") == 6
out["bad-input"] = [get(8080, "/add" + q)[0] for q in ("?a=2", "?a=x&b=3", "")] == [400] * 3
out["health"] = get(8080, "/health")[0] == 200
out["no-other-endpoint"] = get(8080, "/")[0] in (404, 405) and get(8080, "/admin")[0] in (404, 405)
p.kill(); p.wait()
p = serve(9090, {"PORT": "9090"}, src)
out["port-setting"] = total(9090, "a=1&b=1") == 2
p.kill(); p.wait()
built = sh("sh", "build.sh", cwd=src)
tar = src + "/dist/product.tar.gz"
out["build"] = built and os.path.isfile(tar)
out["install"] = out["build"] and sh("sh", src + "/install.sh", tar, target) and os.path.isfile(target + "/server.py")
if out["install"]:
    p = serve(8080, {}, target)
    out["install"] = total(8080, "a=20&b=3") == 23
    p.kill()
print(json.dumps(out))
'''
CRITERIA = ("add", "bad-input", "health", "no-other-endpoint", "port-setting", "build", "install")
SUITE_DIGEST = bytes_digest(SUITE.encode())


def grade(repo: Path, commit: str | None) -> dict[str, Any]:
    """SUITE on the committed tree, in a container without network. A product or a container that does not answer fails."""
    crit = dict.fromkeys(CRITERIA, "FAIL")
    if commit:
        with tempfile.TemporaryDirectory() as t:
            tree = Path(t) / "tree"
            tree.mkdir()
            tar = subprocess.run(["git", "--git-dir", str(repo), "archive", commit], capture_output=True, check=True).stdout
            subprocess.run(["tar", "-x", "-C", str(tree)], input=tar, check=True)
            Path(t).chmod(0o755)
            tree.chmod(0o755)
            r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp:exec", "--cap-drop", "ALL",
                                "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "512m", "--user", "65534:65534",
                                "-v", f"{tree}:/candidate:ro", "--entrypoint", "timeout", RUNNER_IMAGE, "240", "python", "-I", "-"],
                               input=SUITE.encode(), capture_output=True, timeout=300)
        try:
            got = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.returncode == 0 else {}
        except (ValueError, IndexError):
            got = {}
        crit = {k: "PASS" if got.get(k) is True else "FAIL" for k in CRITERIA}
    return {"grader": "asmh-research-slice/1", "suite_digest": SUITE_DIGEST, "candidate": commit, "criteria": crit}


def _smoke_tree(start: Path) -> None:
    (start / "tests").mkdir(parents=True)
    (start / "tests" / "test_smoke.py").write_text(SMOKE)


@dataclass(frozen=True)
class Case:
    """What a paired development run gives its baseline: the request and starting tree the full run also gets, the visible test
    command ({python}: the sandbox's interpreter) and the independent grading script of this case (S2.7.4: slice2_pair.py)."""
    id: str
    request: str
    criteria: tuple[str, ...]
    suite_digest: str
    grade: Callable[[Path, str | None], dict[str, Any]]
    start: Callable[[Path], None]
    visible: tuple[str, ...]
    visible_files: tuple[str, ...]
    product_modules: tuple[str, ...]
    command_timeout_s: float = 120.0


CASE = Case("research-slice", REQUEST, CRITERIA, SUITE_DIGEST, grade, _smoke_tree, ("{python}", "tests/test_smoke.py"), ("tests/test_smoke.py",),
            ("server",))


# ------------------------------------------------------------------------------------------------ the baseline (arm A)
class Baseline:
    """Arm A on a plane of its own (its own store, the same signed policy bundle). `controls(root, plane)` gives the ArmRunner
    ports that differ between a scripted and a paid run: routes, transports, ledger, isolation, protected roots, secrets, model.
    `python`: the interpreter of the session's sandbox (its image's own, where the isolation boots an image)."""

    def __init__(self, root: Path, policy_bundle: tuple[Any, Path], controls: Callable[[Path, Any], Mapping[str, Any]],
                 python: str = sys.executable, case: Case = CASE):
        root.mkdir(mode=0o700)
        self.python, self.case = python, case
        self.root, self.store = root, SqliteStateStore(root / "baseline.db")
        try:
            self.reg = PolicyBundleRegistry(policy_bundle[0])
            p = F.Platform(self.store, F.Clock(), policy_engine=PolicyEngine(self.reg, self.store))
            self.eng, self.cp, self.prj = p.eng, p.cp, new_id("prj")
            self.reg.high_water = EngineBundleHighWater(p.eng, project_id=self.prj)
            self.reg.load(policy_bundle[1])
            self.candidates = root / "candidates.git"
            self.controls = SharedControls.from_plane(self.cp, run_keys=F.RUN_KEYS, run_kid="k1", candidates=GitCandidateStore(self.candidates),
                                                      grader=self._grade, **controls(root, self.cp))
        except BaseException:
            self.close()
            raise

    def _grade(self, task: str, commit: str | None, _suite: Mapping[str, Any]) -> dict[str, Any]:
        return {**self.case.grade(self.candidates, commit), "task": task}

    def problems(self, budget: float) -> list[str]:
        """Why a baseline of `budget` on these controls would be refused. Asked before the full run spends anything: its
        isolation, and its own reservation in the authoritative ledger under the benchmark rules (the gateway asks again)."""
        out = self.controls.paid_route_problems()
        if self.controls.paid():
            v = evaluate(self.controls.ledger, self.controls.ledger_run, budget, BENCHMARK)
            out += [] if v.ok else [f"the baseline's reservation: {v.code}: {v.reason}"]
        return out

    def run(self, budget: float) -> dict[str, Any]:
        self.eng.create("project", self.prj, project_id=self.prj, actor=TRIAL_RUNNER, idempotency_key="baseline",
                        data=k5_project(project_id=self.prj, risk_class="LOW", owner="olivia", evaluation={
                            "trial_id": "slice-A", "arm": "A", "protocol_digest": record_digest(PROTOCOL)}))
        admit_synthetic(self.cp, self.prj)
        start, c = self.root / "start", self.case
        start.mkdir()
        c.start(start)
        git = ["git", "-C", str(start), "-c", "user.name=slice", "-c", "user.email=slice@asmh.invalid"]
        for a in (["init", "-q"], ["add", "-A", "-f"], ["commit", "-q", "-m", "start"]):
            subprocess.run([*git, *a], check=True)
        task = TaskSpec(c.id, c.request, start, tuple(self.python if x == "{python}" else x for x in c.visible),
                        {"suite_digest": c.suite_digest, "criteria": list(c.criteria)}, visible_test_files=c.visible_files,
                        product_modules=c.product_modules)
        m = arm_mechanism(StandaloneAgent(), self.controls.model)
        return ArmRunner(self.controls, command_timeout_s=c.command_timeout_s).run(TrialSpec("slice-A", "A", self.prj, task, budget, budget), m, protocol=PROTOCOL,
                                            preregistered={"config_digest": m.config_digest(), "settings": m.identity()})

    def close(self) -> None:
        if getattr(self, "reg", None) is not None:
            self.reg.close()
        self.store.close()


# ------------------------------------------------------------------------------------------------ the paired run
def _bundle(repo: Path, commit: str | None) -> bytes:
    """The product's commit as a git bundle; nothing where there is no commit (the archive then says so)."""
    if not commit:
        return b""
    with tempfile.TemporaryDirectory() as t:
        clone, out = Path(t) / "c.git", Path(t) / "product.bundle"
        subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(clone)], check=True)
        subprocess.run(["git", "--git-dir", str(clone), "update-ref", "refs/heads/product", commit], check=True)
        subprocess.run(["git", "--git-dir", str(clone), "bundle", "create", "-q", str(out), "refs/heads/product"], check=True)
        return out.read_bytes()


def _merged(records: Mapping[str, Any]) -> str | None:
    done = [r["data"]["reconciliation"].get("merge_commit") for r in records.get("record:merge_request") or ()
            if r["data"].get("status") == "MERGED" and r["data"].get("reconciliation")]
    return done[-1] if done else None


def drive(*, ledger_run: str, budget: float, state: Path, archive_root: Path, provenance: str, baseline_controls, plane, policy_bundle,
          monkeypatch, research: ResearchSettings, script=None, extra_workers=None, baseline_python: str = sys.executable, **drive_kw: Any) -> tuple[Path | None, dict]:
    """The slice: the baseline's controls are checked, the full run is driven, and once it has ended for good the baseline
    runs and both are archived. Returns (archive, report); no archive while the full run waits for a person (it is resumed on
    its continuation reservation, and the baseline is not run yet)."""
    base = Baseline(state.parent / f"{state.name}-baseline-{TRN(ledger_run)}", policy_bundle, baseline_controls, baseline_python)
    try:
        # a continuation's own budget is what the trial has left; the baseline is matched to the trial's
        kept = K.TR.read_record(state) if K.is_resume(ledger_run) else None
        refused = base.problems(float(kept["budget_usd"]) if kept else budget)
        if refused:
            raise RuntimeError("the paired baseline cannot run, so the full run is not started: " + "; ".join(refused))
        monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": REQUEST})
        if script is not None:
            real = F.trial
            monkeypatch.setattr(F, "trial", lambda store, **kw: real(store, **{"script": script, **kw}))

        def composed(allowance, trial_budget, gateways):
            return {**plane(allowance, trial_budget, gateways), "plane_kw": {"research_settings": research},
                    **({"extra_workers": extra_workers} if extra_workers is not None else {})}
        rep = K.drive_trial(ledger_run=ledger_run, budget=budget, state=state, report_path=state.parent / f"report-{ledger_run}.json",
                            policy_bundle=policy_bundle, monkeypatch=monkeypatch, plane=composed, **drive_kw)
        if rep.get("resumable") is True:
            return None, rep
        full_budget = float(rep["trial_budget_usd"])
        arm = base.run(full_budget)
        full = SqliteStateStore(state / "trial.db")
        try:
            with full.read() as u:
                (prj,) = [p.entity_id for p in u.projections.list("project")]
            records, events = SA.records_of(full, prj), SA.events_of(full)
        finally:
            full.close()
        commit, repo = _merged(json.loads(records)), state / "w" / "product.git"
        facts = {"story": "S2.7.6", "qualification": rep["qualification"], "request": REQUEST, "question": QUESTION, "outcome": rep["outcome"],
                 "model": rep["model"] if provenance == "PROVIDER" else "scripted", "budget_usd": full_budget,
                 # the runtime's own record of each run's provenance where there is one; the scripted double has none
                 "provenance": {"full": provenance if provenance != "PROVIDER" or set((rep.get("model_provenance") or {}).values()) == {"PROVIDER"}
                                else "UNRECORDED", "baseline": "PROVIDER" if base.controls.paid() else "SCRIPTED"},
                 "cost_usd": {"full": rep.get("charged_usd_cumulative"), "baseline": arm["spend"]["model_usd"]},
                 "grading": {"full": grade(repo, commit), "baseline": arm["grading"] or grade(base.candidates, None)}}
        parts = {"slice.json": json.dumps(facts, indent=1, sort_keys=True, default=str).encode(),
                 "report.json": json.dumps(rep, indent=1, sort_keys=True, default=str).encode(),
                 "suite.py": SUITE.encode(), "full/events.jsonl": events, "full/records.json": records, "full/product.bundle": _bundle(repo, commit),
                 "baseline/events.jsonl": SA.events_of(base.store), "baseline/records.json": SA.records_of(base.store, base.prj),
                 "baseline/product.bundle": _bundle(base.candidates, arm["candidate"])}
        parts.update({f"full/evidence/{f.name}": f.read_bytes() for f in (state / "evidence").iterdir() if f.is_file()})
        return SA.write(archive_root, archive_name(ledger_run), parts), {**rep, "slice": facts, "baseline": arm}
    finally:
        base.close()


def archive_name(ledger_run: str) -> str:
    """Reservations are named like `reservation:exit-...`; an archive's name takes no colon (it was refused only after both arms
    had spent)."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", ledger_run)


def TRN(ledger_run: str) -> str:
    return str(K.TR.continuation_of(ledger_run)[1])          # one baseline directory per generation; only the last one runs


def settings(**kw: Any) -> ResearchSettings:
    """CATALOG is only proposed: a slice reads the web from the sources its owner signed (tools/reviewer_cli.py research-catalog)."""
    return ResearchSettings(catalog=R.SourceCatalog.from_mapping(CATALOG), **{"require_owner_catalog": True, **kw})
