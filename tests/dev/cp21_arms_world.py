"""Test world for the checkpoint 21 comparison arms (asmh.evals.arm_runner, asmh.evals.arm_mechanisms): $0, no model.

Real components: B's PolicyEngine over a bundle signed with synthetic test keys and activated over the durable high
water in the same store as the arm sessions (real OPA), B's RunPermissionDecider, B's RoutedGateway/ModelGateway with
its reservation budget and host-side credential injection, B's observed_controls reader, the namespace isolation
(real user/mount/network namespaces), the git candidate store, and the arm mechanisms themselves.

Test stand-ins, named as such:
* `ScriptedProvider` replaces only the MODEL: it is the gateway's upstream transport (behind the credential injection
  and the budget reservation) and answers each session from a script. Never evidence about model behaviour.
* `StandInSessionIdentities` stands in for workstream B's session-scoped run identity (SESSION_IDENTITY_GAP), which
  does not exist yet: it creates the task and execution_run entities B's components key on, like
  tests/dev/test_observed_controls.py does. The policy CHECK itself is never simulated: every decision is the real
  engine's, logged as policy.decided.
* `HiddenGrader` stands in for the trial's frozen grader port: it reads the candidate by commit from the candidate
  store and runs the hidden checks kept in the grader_material protected root.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from asmh.core.api import InMemoryStateStore, TransitionEngine, new_id, record_digest
from asmh.evals.arm_mechanisms import arm_mechanism
from asmh.evals.arm_runner import (ArmRunner, GitCandidateStore, ModelConfiguration, NamespaceIsolation, SessionRun,
                                   SharedControls, TaskSpec, TrialSpec)
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
from asmh.security.api import GatewayConfig, ModelRoute, Price, RunRequirements
from tests.dev.policy_fixtures import PRJ, copy_base, set_meta, sign

MODEL = "claude-sonnet-5-5"
SECRET = "synthetic-test-credential-0001"          # a synthetic value, never a real key
ACT = {"id": "test-b-stand-in", "kind": "service"}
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
    optional "output_tokens" (what the scripted model reports it generated)."""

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
               "usage": {"input_tokens": len(body) // 4, "output_tokens": int(t.get("output_tokens", 40))}}
        return 200, "application/json", json.dumps(out).encode()


class StandInSessionIdentities:
    """Stand-in for B's SessionIdentityPort (see module docstring)."""

    def __init__(self, eng: TransitionEngine):
        self.eng, self.opened, self.closed, self._conf = eng, [], [], {}

    def open(self, *, project_id, trial_id, arm, role, session_key, confinement):
        tid, rid = new_id("tsk"), new_id("run")
        self.eng.create("task", tid, project_id=project_id, actor=ACT, idempotency_key=session_key,
                        data={"role": "builder", "kind": "IMPLEMENTATION", "arm_session": session_key})
        self.eng.create("execution_run", rid, project_id=project_id, actor=ACT, idempotency_key=session_key,
                        data={"task_id": tid, "arm_session": session_key})
        run = SessionRun(rid, f"lease-{rid}", 1, tid, project_id)
        self._conf[rid] = dict(confinement)
        self.opened.append((session_key, rid, role))
        return run

    def context_of(self, run):
        return {"role": "builder", "task_kind": "IMPLEMENTATION",
                "project": {"id": run.project_id, "profile": ["web_saas"], "risk_class": "LOW",
                            "lifecycle_state": "IMPLEMENTATION"},
                "data_classes": [], "context": {"time": "2026-12-17T00:00:00Z"},
                "confinement": self._conf[run.run_id]}

    def close(self, run, outcome):
        self.closed.append((run.run_id, outcome))


class HiddenGrader:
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
                 isolation_root: Path | None = None):
        self.tmp = tmp
        self.store = InMemoryStateStore()
        self.eng = TransitionEngine(self.store, guards={}, effects={})
        b = copy_base(tmp / "bundle")
        set_meta(b, serial=1, version="1.0.0-cp21.1")
        sign(b, policy_keys)
        self.reg = PolicyBundleRegistry(policy_trust, high_water=EngineBundleHighWater(self.eng, project_id=PRJ))
        self.reg.load(b)
        self.policy = PolicyEngine(self.reg, self.store)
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
        self.identities = StandInSessionIdentities(self.eng) if identities else None
        route = ModelRoute("scripted", GatewayConfig(upstream_host="api.anthropic.com",
                                                     prices={MODEL: Price(3.0, 15.0)}, budget_usd=1.0,
                                                     secret=lambda: (self.secret_dir / "model-key").read_text()),
                           frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA"}), "us", True, 0)
        self.grader = HiddenGrader(tmp / "candidates.git", self.hidden)
        self.model = ModelConfiguration(MODEL, 32000, "profile:cp21-shared")
        self.controls = SharedControls(
            engine=self.eng, policy_engine=self.policy, identities=self.identities, routes=(route,),
            ledger={"entries": [{"run": "res-cp21", "reserved_usd": 1000.0, "usd": None}]}, ledger_run="res-cp21",
            transports={"scripted": self.provider}, requirements=RunRequirements(frozenset({"SOURCE_CODE"})),
            isolation=NamespaceIsolation(isolation_root or tmp / "iso"), protected_roots=self.inventory,
            secret_paths=(str(self.secret_dir),), model=self.model, grader=self.grader,
            candidates=GitCandidateStore(tmp / "candidates.git"))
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
                             {"suite_digest": "sha256:" + "5" * 64, "criteria": ["C1", "C2"]})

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
            project = self.projects.setdefault(trial, new_id("prj"))
        return TrialSpec(trial, arm, project, self.task, budget, F_BUDGET)

    def run(self, arm: str, composed, *, trial: str | None = None, budget: float = F_BUDGET, prereg=None,
            mechanism=None):
        m = mechanism or self.mechanism(composed)
        return self.runner.run(self.spec(arm, trial, budget), m, protocol=PROTOCOL,
                               preregistered=self.prereg(m) if prereg is None else prereg)

    def decided(self) -> list[dict]:
        return [e.payload for e in self.store.iter_events() if e.type == "policy.decided"]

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
