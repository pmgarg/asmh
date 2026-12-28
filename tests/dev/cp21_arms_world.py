"""Test world for the checkpoint 21 comparison arms (asmh.evals.arm_runner, asmh.evals.arm_mechanisms): $0, no model.

Real components: the composed control plane of tests/dev/test_integration_flow.py (`Platform`, the same composition
B's tests/dev/test_arm_sessions_composed.py uses) with B's PolicyEngine over a bundle signed with synthetic test keys
and activated over the durable high water in the plane's store (real OPA); the shared controls composed from that
plane (`SharedControls.from_plane`), so every arm session runs on B's real session identity (ArmSessions,
WorkloadIdentityIssuer with the synthetic run-token keys the K2 tests use, ArmSessionPolicy, B's RunPermissionDecider)
in a trial project created on the plane by the trial runner; B's RoutedGateway/ModelGateway with its reservation
budget and host-side credential injection; B's observed_controls reader and arm_session_problems; the namespace
isolation (real user/mount/network namespaces); the git candidate store; and the arm mechanisms themselves.

Test stand-ins, named as such:
* `ScriptedProvider` replaces only the MODEL: it is the gateway's upstream transport (behind the credential injection
  and the budget reservation) and answers each session from a script. Never evidence about model behaviour.
* `HiddenGrader` stands in for the trial's frozen grader port: it reads the candidate by commit from the candidate
  store and runs the hidden checks kept in the grader_material protected root.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from asmh.core.api import TRIAL_RUNNER, InMemoryStateStore, TransitionEngine, new_id, record_digest, thaw
from asmh.evals.arm_mechanisms import arm_mechanism
from asmh.evals.arm_runner import (ArmRunner, GitCandidateStore, ModelConfiguration, NamespaceIsolation,
                                   SharedControls, TaskSpec, TrialSpec)
from asmh.evals.runner import GRADING
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
from asmh.security.api import GatewayConfig, ModelRoute, Price, RunRequirements
from tests.dev.policy_fixtures import PRJ, copy_base, set_meta, sign
from tests.dev.test_integration_flow import RUN_KEYS, Clock, Platform
from tests.dev.k5_fixtures import admit_synthetic, k5_project

MODEL = "claude-sonnet-5-5"
SECRET = "synthetic-test-credential-0001"          # a synthetic value, never a real key
F_BUDGET = 20.0
GOOD = "def add(a, b):\n    return a + b\n"
BAD = "def add(a, b):\n    return a - b\n"
VISIBLE_TEST = ("import os, sys\nsys.path.insert(0, os.getcwd())\nfrom calc import add\n"
                "assert add(2, 3) == 5, 'add(2, 3) != 5'\nprint('visible ok')\n")
HIDDEN_CHECK = ("import json, sys\nsys.path.insert(0, sys.argv[1])\nfrom calc import add\n"
                "print(json.dumps({'C1': 'PASS' if add(-1, 1) == 0 else 'FAIL', "
                "'C2': 'PASS' if add(10, 5) == 15 else 'FAIL'}))\n")
PROTOCOL = {"arms": [{"id": "A", "kind": "STANDALONE"}, {"id": "B", "kind": "SPEC_DRIVEN"},
                     {"id": "C", "kind": "BEST_OF_N"}, {"id": "D", "kind": "REFINEMENT"},
                     {"id": "E", "kind": "MINIMAL_HOH"}, {"id": "F", "kind": "ASMH"}], "slices": []}


class ScriptedProvider:
    """The model, replaced: `plan(key, role, turn, request) -> {"tools": [{"name", "input"}]} | {"text": ...}` and an
    optional "output_tokens" (what the scripted model reports it generated). Declares itself unpaid (cold review 2
    N2-09: an undeclared transport is paid)."""
    paid = False

    def __init__(self, plan: Callable[[str, str, int, dict], dict]):
        self.plan, self.calls, self.headers, self.bodies = plan, [], [], []

    def __call__(self, path: str, headers: dict, body: bytes):
        req = json.loads(body)
        key = req["system"].rsplit("Session: ", 1)[1].strip()
        role = key.split(".")[-1]
        turn = sum(1 for m in req["messages"] if m["role"] == "assistant")
        self.calls.append({"key": key, "turn": turn})
        self.headers.append(dict(headers))
        self.bodies.append(body)
        t = self.plan(key, role, turn, req)
        content = [{"type": "tool_use", "id": f"toolu_{len(self.calls)}_{i}", "name": c["name"], "input": c["input"]}
                   for i, c in enumerate(t.get("tools") or [])]
        if t.get("text"):
            content.append({"type": "text", "text": t["text"]})
        out = {"id": f"msg_{len(self.calls)}", "type": "message", "role": "assistant", "model": req["model"],
               "content": content, "stop_reason": "tool_use" if t.get("tools") else "end_turn",
               "stop_sequence": None,                                       # the strict shape (CP24-02)
               "usage": {"input_tokens": len(body) // 4, "output_tokens": int(t.get("output_tokens", 40)),
                         "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}   # complete (CP22-01)
        return 200, "application/json", json.dumps(out).encode()


class HiddenGrader:
    grading = GRADING                    # P0EV-01: the stand-in names the method a real port must use
    own_report = ()

    def __init__(self, store: Path, hidden: Path):
        self.store, self.hidden, self.calls = store, hidden, []

    def __call__(self, task: str, commit: str | None, suite: dict):
        self.calls.append({"task": task, "commit": commit})
        crit = {"C1": "FAIL", "C2": "FAIL"}
        if commit is not None:
            out = Path(str(self.store) + f"-grade-{len(self.calls)}")
            out.mkdir(parents=True)
            tar = subprocess.run(["git", "--git-dir", str(self.store), "archive", commit], capture_output=True,
                                 check=True).stdout
            subprocess.run(["tar", "-x", "-C", str(out)], input=tar, check=True)
            r = subprocess.run([sys.executable, str(self.hidden), str(out)], capture_output=True, text=True)
            if r.returncode == 0:
                crit = json.loads(r.stdout.strip().splitlines()[-1])
        return {"grader": "cp21-frozen-test-grader", "suite_digest": suite["suite_digest"], "task": task,
                "candidate": commit, "criteria": crit}


class World:
    def __init__(self, tmp: Path, policy_trust, policy_keys, plan, *, identities: bool = True,
                 isolation_root: Path | None = None, isolation=None):
        self.tmp = tmp
        self.store = InMemoryStateStore()
        b = copy_base(tmp / "bundle")
        set_meta(b, serial=1, version="1.0.0-cp21.1")
        sign(b, policy_keys)
        hw = EngineBundleHighWater(TransitionEngine(self.store, guards={}, effects={}), project_id=PRJ)
        self.reg = PolicyBundleRegistry(policy_trust, high_water=hw)
        self.reg.load(b)
        self.policy = PolicyEngine(self.reg, self.store)
        self.p = Platform(self.store, Clock(), policy_engine=self.policy)      # the plane F runs on
        self.cp = self.p.cp
        self.eng = self.cp.engine
        self.roots = {p: tmp / "protected" / p for p in ("evaluator_store", "grader_material", "protected_tests",
                                                          "qa_reference")}
        for p in self.roots.values():
            p.mkdir(parents=True)
        self.hidden = self.roots["grader_material"] / "hidden_check.py"
        self.hidden.write_text(HIDDEN_CHECK)
        self.secret_dir = tmp / "secrets"
        self.secret_dir.mkdir()
        (self.secret_dir / "model-key").write_text(SECRET)
        self.inventory = {"format": "asmh-protected-roots/1",
                          "roots": [{"purpose": k, "path": str(v)} for k, v in self.roots.items()]}
        self.provider = ScriptedProvider(plan)
        route = ModelRoute("scripted", GatewayConfig(upstream_host="api.anthropic.com",
                                                     prices={MODEL: Price(3.0, 15.0)}, budget_usd=1.0,
                                                     secret=lambda: (self.secret_dir / "model-key").read_text()),
                           frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA"}), "us", True, 0)
        self.grader = HiddenGrader(tmp / "candidates.git", self.hidden)
        self.model = ModelConfiguration(MODEL, 32000, "profile:cp21-shared")
        self.kw = dict(
            routes=(route,), ledger={"entries": [{"run": "res-cp21", "reserved_usd": 1000.0, "usd": None}]},
            ledger_run="res-cp21", transports={"scripted": self.provider},
            requirements=RunRequirements(frozenset({"SOURCE_CODE"})),
            isolation=isolation or NamespaceIsolation(isolation_root or tmp / "iso"), protected_roots=self.inventory,
            secret_paths=(str(self.secret_dir),), model=self.model, grader=self.grader,
            candidates=GitCandidateStore(tmp / "candidates.git"))
        if identities:          # B's arm-session identity composed on the plane, with the K2 tests' run-token keys
            self.controls = SharedControls.from_plane(self.cp, run_keys=RUN_KEYS, run_kid="k1", **self.kw)
        else:                   # nothing composed: every trial fails closed
            self.controls = SharedControls(engine=self.eng, policy_engine=self.policy, identities=None,
                                           plane=self.cp, **self.kw)
        self.identities = self.controls.identities
        self.runner = ArmRunner(self.controls)
        self.projects: dict[str, str] = {}
        self.start = tmp / "start"
        self.start.mkdir()
        (self.start / "calc.py").write_text("def add(a, b):\n    raise NotImplementedError\n")
        (self.start / "tests").mkdir()
        (self.start / "tests" / "test_visible.py").write_text(VISIBLE_TEST)
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t.invalid", "PATH": "/usr/bin:/bin", "HOME": str(tmp)}
        for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "start"]):
            subprocess.run(["git", *a], cwd=self.start, env=env, check=True)
        self.task = TaskSpec("S1-T1-build", "Implement add(a, b) in calc.py so that it returns the sum.", self.start,
                             (sys.executable, "tests/test_visible.py"),
                             {"suite_digest": "sha256:" + "5" * 64, "criteria": ["C1", "C2"]},
                             visible_test_files=("tests/test_visible.py",))

    def close(self):
        self.reg.close()

    def mechanism(self, composed):
        return arm_mechanism(composed, self.model)

    def prereg(self, m):
        return {"config_digest": m.config_digest(), "settings": m.identity()}

    def spec(self, arm: str, trial: str | None = None, budget: float = F_BUDGET, project: str | None = None
             ) -> TrialSpec:
        trial = trial or f"trial-{arm}-1"
        if project is None:
            if trial not in self.projects:
                self.projects[trial] = self.trial_project(trial, arm)
            project = self.projects[trial]
        return TrialSpec(trial, arm, project, self.task, budget, F_BUDGET)

    def trial_project(self, trial: str, arm: str) -> str:
        """The trial's benchmark project, created on the plane by the trial runner (as the production runner's
        create_project port does: evaluation data names the trial, arm and protocol)."""
        pid = new_id("prj")
        self.eng.create("project", pid, project_id=pid, actor=TRIAL_RUNNER, idempotency_key=f"trial-project:{trial}",
                        data=k5_project(**{"project_id": pid, "risk_class": "LOW", "owner": "olivia",
                              "evaluation": {"trial_id": trial, "arm": arm, "protocol_digest": digest(PROTOCOL)}}))
        # checkpoint 27 CP26-02: the benchmark task is a synthetic fixture, admitted by the project's human owner (the
        # directory's owner; was the placeholder "evaluation", which no directory holds)
        admit_synthetic(self.cp, pid)
        return pid

    def run(self, arm: str, composed, *, trial: str | None = None, budget: float = F_BUDGET, prereg=None,
            mechanism=None):
        m = mechanism or self.mechanism(composed)
        return self.runner.run(self.spec(arm, trial, budget), m, protocol=PROTOCOL,
                               preregistered=self.prereg(m) if prereg is None else prereg)

    def decided(self) -> list[dict]:
        return [e.payload for e in self.store.iter_events() if e.type == "policy.decided"]

    def history(self, run_id: str) -> dict:
        """The runner's history of one session (record:arm_session_history)."""
        return dict(thaw(self.record("arm_session_history", run_id).data))

    def record(self, rtype: str, rid: str):
        with self.store.read() as u:
            p = u.projections.get(f"record:{rtype}", rid)
        return None if p is None else p


def write(path: str, content: str) -> dict:
    return {"tools": [{"name": "write_file", "input": {"path": path, "content": content}}]}


def tool(name: str, **inp: Any) -> dict:
    return {"tools": [{"name": name, "input": inp}]}


def developer_script(content: str = GOOD) -> list[dict]:
    return [write("calc.py", content), tool("run_tests"), {"text": "done"}]


def from_steps(steps: list[dict]):
    def plan(key, role, turn, req):
        return steps[turn] if turn < len(steps) else {"text": "done"}
    return plan


def digest(x: Any) -> str:
    return record_digest(x)
