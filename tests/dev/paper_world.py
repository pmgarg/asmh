"""Test world for level 3 research (phase 5: paper contract, paper-to-code, scientific replay): a real store and engine, a small paper with a
deterministic and a stochastic result, and a package that reproduces both. The approval store is the dictionary of `research_world`; the
executor runs the package as a child process of the test and is a stand-in for the isolated executor (it proves no isolation)."""
from __future__ import annotations

import copy
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from asmh.core.api import InMemoryStateStore, bytes_digest, new_id
from asmh.core.transitions import TransitionEngine
from asmh.research.broker import SOURCE_RECORD, snapshot_id
from asmh.research.paper import contract as PC
from asmh.verify.service import ExecResult
from tests.dev.research_world import Approvals as Grants

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
PAPER = """Square Roots by Newton Iteration

Abstract
We compute square roots by a two-line iteration.

1 Method
Starting from x_0 = a, repeat x_{k+1} = (x_k + a / x_k) / 2 until the change is below the tolerance.

2 Results
For a = 2 the result is 1.41421356237 with an absolute tolerance of 1e-9.
Over random inputs the mean relative residual is 0.25 with a relative tolerance of 0.2.
"""
AGENT = {"id": "research:run-p2c", "kind": "agent_role"}
EXPERT = {"id": "erin", "kind": "human"}
OWNER = {"id": "olga", "kind": "human"}
ROLES = {"erin": ("expert",), "olga": ("owner",), "dev": ("developer",)}

NEWTON = '''def step(x, a):
    return (x + a / x) / 2


def sqrt(a, tol=1e-12):
    x = a
    while True:
        y = step(x, a)
        if abs(y - x) <= tol * abs(y):
            return y
        x = y
'''
NOISE = '''import random


def residual(seed, n=400):
    r = random.Random(seed)
    return sum(r.random() / 2 for _ in range(n)) / n
'''
REPRODUCE = '''import json, os, pathlib, sys
sys.path.insert(0, "src")
from newton import sqrt
from noise import residual
out = pathlib.Path(os.environ["ASMH_BUILD_OUT"])
seed = int(os.environ["ASMH_REPLAY_SEED"])
(out / "metrics").mkdir(parents=True, exist_ok=True)
for name, value in (("sqrt2", sqrt(2.0)), ("residual", residual(seed))):
    (out / "metrics" / (name + ".json")).write_text(json.dumps({"value": value, "overflow": False, "converged": True}))
'''
FILES = {"src/newton.py": NEWTON, "src/noise.py": NOISE, "reproduce.py": REPRODUCE}


def unit(uid, kind, statement, quotes, surfaces, pkg, targets=None, **more):
    return {"unit_id": uid, "type": kind, "statement": statement, "paper_evidence": list(quotes),
            "source": [{"source_id": "SRC-1", "kind": "SECTION", "value": "1"}],
            "verification_targets": targets or [{"kind": "SURFACE", "description": statement, "method": "UNIT_TEST"}],
            "implementation_surfaces": list(surfaces), "code_obligations": ["as the paper says"], "owner_packages": [pkg], "status": "ACTIVE", **more}


def metric(name, value, **tol):
    return [{"kind": "METRIC", "description": name, "method": "REPLAY_METRIC", "metric": name, "paper_value": value, "tolerance": tol}]


def contract(project_id, digest) -> dict:
    return {"artifact_type": "PaperContract", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": 1,
            "created_at": "2026-12-28T00:00:00.000Z", "produced_by": {"principal": dict(AGENT)},
            "paper": {"title": "Square Roots by Newton Iteration", "arxiv_or_doi": "10.0000/none", "content_digest": digest},
            "units": [
                unit("unit_001", "ALGORITHM_STEP", "The Newton step", ["repeat x_{k+1} = (x_k + a / x_k) / 2"], ["src/newton.py::step"], "wp_core"),
                unit("unit_002", "METHOD", "The square root of 2", ["For a = 2 the result is 1.41421356237"], ["src/newton.py::sqrt"], "wp_core",
                     metric("sqrt2", 1.41421356237, abs=1e-9, mode="ABS", source="PAPER")),
                unit("unit_003", "METRIC", "The mean residual", ["the mean relative residual is 0.25"], ["src/noise.py::residual"], "wp_eval",
                     metric("residual", 0.25, rel=0.2, mode="REL", source="PAPER"),
                     stochastic={"seeds_min": 3, "aggregation": "MEAN", "ci_level": 0.95, "test": "NONE"})],
            "work_packages": [
                {"id": "wp_core", "goal": "the method", "units": ["unit_001", "unit_002"], "depends_on": [], "public_interface": ["sqrt(a, tol)"],
                 "artifacts": ["metrics/sqrt2.json"], "evidence_ids": []},
                {"id": "wp_eval", "goal": "the residual", "units": ["unit_003"], "depends_on": ["wp_core"], "public_interface": [],
                 "artifacts": ["metrics/residual.json"], "evidence_ids": ["REF-1"]}],
            "reference_evidence": [{"evidence_id": "REF-1", "repo": "https://example.org/roots", "commit": "a" * 40, "path": "noise.py", "region": "1-9",
                                    "units": ["unit_003"], "role": "STRUCTURE", "basis": {"signal": "SYMBOL_MATCH"}, "licence": "MIT", "package": "wp_eval"}],
            "architecture": {"file_tree": sorted(FILES), "entry_points": ["reproduce.py"], "stable_interfaces": [],
                             "dependency_graph": [["reproduce.py", "src/newton.py"], ["reproduce.py", "src/noise.py"]], "dependencies": []},
            "validation_plan": {"requirement_review": True, "runtime_checks": ["IMPORT", "ENTRY_POINTS", "SMOKE"], "replay_command": "python3 reproduce.py",
                                "unit_checks": [{"unit_id": f"unit_00{i}", "check": f"check {i}"} for i in (1, 2, 3)]},
            "repair_budget": 3}


class Approvals(Grants):
    def __init__(self):
        super().__init__()
        self.no = set()

    def denied(self, project_id, kinds, subject_id, digest):
        return "apr_no" if (subject_id, digest) in self.no else None


class ChildProcess:
    """Stand-in for the isolated executor: runs the command in the workspace as a child of the test."""

    def __init__(self):
        self.calls = []

    def identity(self):
        return {"image": "test-child", "image_id": "sha256:" + "1" * 64, "isolation": "NONE_TEST_ONLY"}

    def build(self, workspace, command, timeout_s, out=None):
        self.calls.append((Path(workspace), list(command)))
        env = {"PATH": f"{os.path.dirname(sys.executable)}:/usr/bin:/bin", "ASMH_BUILD_OUT": str(out), "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/tmp"}
        try:
            r = subprocess.run(command, cwd=workspace, env=env, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return ExecResult(None, True, None, "timeout")
        return ExecResult(r.returncode, False, None, (r.stdout + r.stderr)[-2000:])


class World:
    def __init__(self, phase=5):
        self.store = InMemoryStateStore()
        self.engine = TransitionEngine(self.store, guards={}, effects={})
        self.prj, self.task, self.phase = new_id("prj"), new_id("tsk"), phase
        self.approvals = Approvals()
        self.licences = {}
        self.digest = bytes_digest(PAPER.encode())
        self.hold(PAPER)
        self.contracts = PC.PaperContracts(self.engine, approvals=self.approvals, human_roles=lambda i: ROLES.get(i, ()), clock=lambda: NOW,
                                           licence_of=lambda repo, commit: self.licences.get(repo), phase=phase)
        self.cid = self.contracts.id_of(self.task)
        self.n = 0

    def hold(self, text):
        d = bytes_digest(text.encode())
        self.engine.put_record(SOURCE_RECORD, snapshot_id(d), {"digest": d, "text": text}, project_id=self.prj, actor=PC.CONTROLLER, idempotency_key=d)

    def key(self):
        self.n += 1
        return f"k{self.n}"

    def contract(self, **change):
        c = contract(self.prj, self.digest)
        for k, v in change.items():
            c[k] = v
        return c

    def submit(self, c=None, key=None):
        return self.contracts.submit(project_id=self.prj, task_id=self.task, contract=c or self.contract(), actor=AGENT, idempotency_key=key or self.key())

    def freeze(self):
        return self.contracts.freeze(project_id=self.prj, contract_id=self.cid, idempotency_key=self.key())

    def frozen(self, c=None):
        self.submit(c)
        p = self.freeze()
        assert p.data["status"] == "FROZEN", (p.data["violations"], p.data["questions"])
        return self.contracts.frozen(self.prj, self.cid)

    def rules(self, c=None):
        """The rules the freeze of this contract names."""
        self.submit(c)
        return {v["rule"] for v in self.freeze().data["violations"]}


def changed(c, path, value):
    c = copy.deepcopy(c)
    at = c
    for k in path[:-1]:
        at = at[k]
    at[path[-1]] = value
    return c
