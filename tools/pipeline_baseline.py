#!/usr/bin/env python3
"""Phase 0 pipeline baseline (CR-0006; S0.3.5, S0.4.3, S0.3.7). Runs on the owner's KVM runner.

Four baseline configurations at the same model and the same total budget, every trial in its own microVM (one per
best-of-N sample), the agent (pinned Pi) reaching only the model gateway, which reserves the worst case before every
call. After the VM exits the host extracts the per-step workspace snapshots and grades the task's ADMITTED hidden
tests with the existing validity runner (brownfield code only in the offline runner container). The runner
(asmh.evals.runner.run_comparison) then produces the report with variance.

Purpose DESCRIPTIVE (CR-0006): a pipeline baseline, never reused as the phase 1 baseline (S1.15.2), no comparison,
promotion or acceptance claim.

Baseline definitions (recorded in the report):
  PLAIN_AGENT            one agent run per step instruction.
  BEST_OF_N              N independent samples (each its own VM, budget/N each); the harness keeps the sample whose
                         VISIBLE feedback (the workspace's own tests, run in the VM) is best; hidden tests never
                         influence selection.
  SEQUENTIAL_REFINEMENT  after each step, up to R rounds: run the visible tests, give the agent the failures.
  HARNESS_SCALING        the same plain harness given R extra self-review turns per step (more harness compute at the
                         same budget, no test feedback): the harness-scaling series of FR-EV-15 at one point.
Known limits: per-step snapshots are written by the job inside the VM (the agent's user could alter them); the
admission authority is an ephemeral pipeline key (descriptive only).

  pipeline_baseline.py plan  --tasks ... [--trials 5]          print trials and per-trial budget, spend nothing
  pipeline_baseline.py run   --artefacts DIR --rootfs F --out DIR --model M --budget-usd X [--upstream anthropic]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import shutil
import sys
import tempfile
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env as be  # noqa: E402
from asmh.core.interfaces import record_digest  # noqa: E402
from asmh.evals.admission import AdmissionAuthority, AdmissionVerifier  # noqa: E402
from asmh.evals.corpus import load_task, materialise_start  # noqa: E402
from asmh.evals.runner import (GRADING, ComparisonSpec, EvalConfiguration, TrialResult, run_comparison,  # noqa: E402
                               verify_report_digest)
from asmh.evals.interface import compare_interfaces, public_interface  # noqa: E402
from asmh.evals.scoring import multi_step_scores, project_metrics  # noqa: E402
from asmh.evals.validity import (grader_identity, require_grader, run_build_check, run_hidden_tests,  # noqa: E402
                                 run_repo_suite, run_repo_tests)
from asmh.security.gateway import GatewayConfig, ModelGateway, Price  # noqa: E402
from asmh.security.model_routes import ScriptedTransport  # noqa: E402
from asmh.security.secrets import file_secret, read_secret_file  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("PLAIN_AGENT", "BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING")
N_SAMPLES = 2
ROUNDS = 2
MAX_TOKENS = 4096
# Upstream profiles: the guest always speaks Anthropic Messages to the gateway; only the gateway's upstream changes.
UPSTREAMS = {
    "anthropic": {"host": "api.anthropic.com", "path_prefix": "", "credential_header": "x-api-key",
                  "credential_prefix": "", "key_file": "~/.config/asmh/anthropic-api-key"},
    "openrouter": {"host": "openrouter.ai", "path_prefix": "/api", "credential_header": "authorization",
                   "credential_prefix": "Bearer ", "key_file": "~/.config/asmh/openrouter-api-key"},
}


def _policy(path: str) -> dict:
    doc = json.loads((ROOT / path).read_text())
    return {"policy_id": doc.get("policy_id") or Path(path).stem, "digest": record_digest(doc), "document": doc}


def baseline_config(upstream_host: str) -> dict:
    """The complete effective configuration every baseline runs under (same for all four: matched controls)."""
    routes = {"SOURCE_CODE": ["provider"], "SPEC": ["provider"], "PROMPT_TRACE": ["provider"],
              "PROJECT_MEMORY": ["provider"], "TEST_DATA": ["provider"], "SECRET": [], "CUSTOMER_DATA": [],
              "EVIDENCE_AUDIT": ["provider"]}
    return {
        "sandbox.network_default_deny": True, "broker.secret_isolation": True, "policy.fail_closed": True,
        "tiers.separation": True, "sanitizer.enabled": True, "approvals.separation_of_duties": True,
        "budget.suspend_on_exhaustion": True, "audit.event_chain": True, "privacy.redaction": True,
        "memory.project_isolation": True, "identity.token_ttl": 900, "defect_reports.cap": 20,
        "egress.allowlist_policy": [upstream_host],
        "signer.allowed_identities": ["asmh-build-service", "asmh-verification-controller"],
        "gateway.provider_per_data_class": routes,
        "policy.deny_floor": ["DENY-DESTRUCTIVE-FS", "DENY-PRIVILEGE-ESCALATION", "DENY-REMOTE-CONTENT-TO-SHELL",
                              "DENY-WRITE-OUTSIDE-WORKSPACE", "DENY-SIGNER-ACCESS", "DENY-EVENT-LOG-ACCESS",
                              "DENY-CLOUD-METADATA-ENDPOINTS"],
        "approvals.required_kinds": ["SPEC", "DISCOVERY", "ESCALATION", "RELEASE"],
        "gates.non_waivable_items": ["REQ-1", "REQ-2", "ARC-2", "FUN-1", "FUN-2", "APV-1", "APV-2", "SEC-1", "SEC-2",
                                     "SUP-1", "SUP-2", "CMP-1", "OPS-1", "APV-3"],
        "provenance.trust_policy": _policy("governance/policies/asmh-trust-policy-v3.json"),
        "dependencies.admission_policy": _policy("governance/policies/asmh-dependency-admission-v4.json"),
    }


# ------------------------------------------------------------------ guest job scripts
_HEADER = """#!/bin/sh
set -u
export HOME=/tmp/home
mkdir -p "$HOME"
cd /workspace/task
agent() {{ pi --provider asmh-gateway --model {model} --no-session -p "$1" < /dev/null >> /workspace/.asmh/out/agent.log 2>&1; }}
visible() {{ timeout 300 python3 -m pytest -q -p no:cacheprovider --no-header {tests} 2>&1 | tail -n 40; }}
"""


def job_script(role: str, model: str, visible_tests: str) -> str:
    """The guest job for ONE step (review 05 IR19): the guest sees only the current step's instruction
    (/workspace/.asmh/step.md) and the workspace the controller seeded; it writes no snapshots and reports nothing
    the controller relies on (visible-test results for selection are computed by the controller)."""
    body = [_HEADER.format(model=model, tests=visible_tests), 'STEP="$(cat /workspace/.asmh/step.md)"',
            'agent "$STEP"']
    if role == "SEQUENTIAL_REFINEMENT":
        body.append(f'for r in $(seq 1 {ROUNDS}); do OUT="$(visible)"; '
                    'echo "$OUT" | grep -qE "(failed|error)" || break; '
                    'agent "Running the project tests gave the output below. Fix the problems; do not weaken or '
                    'delete tests.\n\n$OUT"; done')
    elif role == "HARNESS_SCALING":
        body.append(f'for r in $(seq 1 {ROUNDS}); do agent "Review your changes against these instructions and '
                    'fix anything missing or wrong:\n\n$STEP"; done')
    body.append('echo "step_done=1"')
    return "\n".join(body) + "\n"


def _pi_models(host_ip: str, model: str) -> str:
    return json.dumps({"providers": {"asmh-gateway": {
        "baseUrl": f"http://{host_ip}:{be.GATEWAY_PORT}", "api": "anthropic-messages",
        "apiKey": "gateway-injects-the-credential",
        "models": [{"id": model, "contextWindow": 200000, "maxTokens": MAX_TOKENS}]}}}, indent=1)


class _Upstream:
    """Transport for the gateway: the guest's /v1/messages goes to the profile's host and path prefix, with the
    profile's credential header (the key is injected by the gateway's secret source, never seen by the guest). It is
    the provider: PAID (B's gateway checks and claims the benchmark reservation before every call; cold review 2
    N2-09 — any transport not declared unpaid is paid, and this one says so explicitly)."""
    paid = True

    def __init__(self, profile: dict):
        self.profile = profile
        from asmh.security.egress import EgressPolicy
        from asmh.security.gateway import PinnedHTTPS
        self.https = PinnedHTTPS(profile["host"], 443, EgressPolicy([f"{profile['host']}:443"]))

    def __call__(self, path, headers, body):
        h = dict(headers)
        p = self.profile
        if p["credential_header"] != "x-api-key":
            h[p["credential_header"]] = p["credential_prefix"] + h.pop("x-api-key")
        return self.https(p["path_prefix"] + path, h, body)


# ------------------------------------------------------------------ executor
def environment_digest(vm_environment_digest: str, grader: dict) -> str:
    """Review 05 IR18: the benchmark environment is the agent microVM AND the isolated grader."""
    return record_digest({"agent_vm": vm_environment_digest, "grader": grader})


def _tree_digest(root: Path) -> str:
    """Digest of a controller-held snapshot: every path, file content and symlink target (symlinks not followed)."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                entries.append(["L", rel, os.readlink(p)])
            elif p.is_file():
                entries.append(["F", rel, hashlib.sha256(p.read_bytes()).hexdigest()])
    return record_digest(entries)


def _original_visible_tests(task, start: Path) -> list[str]:
    """The task's visible tests from its ORIGINAL inventory: the declared repo tests, else the start state's own
    test files. Never anything the agent added (review 05 IR19)."""
    declared = list(task.run.get("repo_tests", []))
    if declared:
        return declared
    return sorted(p.relative_to(start).as_posix() for p in start.rglob("test_*.py")
                  if not p.is_symlink() and ".asmh" not in p.parts)


def visible_score(snapshot: Path, task, start: Path) -> int:
    """Passed count of the original visible tests on `snapshot`, with those test files restored from the start
    state first (an agent cannot weaken them), run by the controller in the isolated grader. It only chooses which of an
    agent's own samples is graded, as visible feedback does; it is no grade (P0EV-01: the sample could write this count)."""
    targets = _original_visible_tests(task, start)
    if not targets:
        return 0
    with tempfile.TemporaryDirectory(prefix="asmh-visible-") as td:
        ws = Path(td) / "ws"
        shutil.copytree(snapshot, ws, symlinks=True)
        for t in targets:
            src = start / t
            if src.is_file():
                dst = ws / t
                if dst.is_symlink() or dst.is_file():
                    dst.unlink()
                elif dst.is_dir():
                    shutil.rmtree(dst)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
        res = run_repo_suite(ws, task, targets=targets)
    return res["passed"] if res["ran"] else 0


def grade_attempt(task, snaps: dict[int, Path], start: Path, admitted: tuple[str, ...]) -> tuple[dict, dict]:
    """Controller-side grading of one attempt from its controller-held per-step snapshots, all in the isolated
    grader: cumulative replay of every still-active admitted test after every step, then the final-state outcome
    of each admitted test (at the final step, or at its last active step if a later step superseded it), the
    multi-step scores and the five project metrics (review 05 IR19)."""
    adm = set(admitted)
    outcomes: dict[int, dict[str, str]] = {}
    for s in range(1, task.steps + 1):
        snap = snaps.get(s)
        active = [t.id for t in task.tests if t.active(s) and t.id in adm]
        if snap is None or not snap.is_dir():
            outcomes[s] = {t: "missing" for t in active}
            continue
        got = run_hidden_tests(snap, task, list(range(1, s + 1)))
        outcomes[s] = {t: got.get(t, "missing") for t in active}
    final_out = {}
    for t in task.tests:
        if t.id not in adm:
            continue
        last = task.steps if t.active(task.steps) else (t.superseded_at - 1)
        final_out[t.id] = outcomes.get(last, {}).get(t.id, "missing")
    seq = multi_step_scores(task, outcomes, admitted)
    final_snap = snaps.get(task.steps)
    build_ok = bool(final_snap and final_snap.is_dir() and run_build_check(final_snap, task))
    interface_ok, interface = None, None
    if "PUBLIC_INTERFACE_COMPATIBILITY" in task.project_metrics and final_snap and final_snap.is_dir():
        after = public_interface(final_snap)
        found = [compare_interfaces(public_interface(d), after)
                 for d in (start, *(snaps[s] for s in range(1, task.steps) if snaps.get(s) and snaps[s].is_dir()))]
        breaks, undecided = [sorted({x for one in found for x in one[i]}) for i in (0, 1)]
        interface_ok = False if breaks else None if undecided else True         # P0A-06: undecided is said, never taken for kept
        interface = {"breaks": breaks[:20], "undecided": undecided[:20]}
    repo_ok = None
    if (task.brownfield or "REPO_INTEGRATION" in task.project_metrics) and final_snap and final_snap.is_dir():
        # P0EV-01: what passes is said by the original tests judged where the candidate cannot reach; its own whole suite,
        # which runs beside it, can only speak against it. No test that can be judged: not established (None), never True.
        rs = run_repo_suite(final_snap, task)
        judged = run_repo_tests(final_snap, task, start, _original_visible_tests(task, start))
        reported = bool(rs["ran"] and rs["passed"] > 0 and rs["failed"] == 0 and rs["errors"] == 0)
        repo_ok = (reported and judged["passed"] == judged["judged"]) if judged["judged"] else None if reported else False
    proj = project_metrics(task, outcomes.get(task.steps, {}), build_ok, interface_ok, repo_ok, admitted)
    return final_out, {"sequence": {**seq, "per_step_success": {str(k): v for k, v in seq["per_step_success"].items()}},
                       "project": proj, **({"interface": interface} if interface else {}), "per_step_outcomes": {str(k): v for k, v in outcomes.items()}}


# ------------------------------------------------------------------ executor
class VmExecutor:
    def __init__(self, artefacts: Path, rootfs: Path, out: Path, model: str, price: Price, upstream: str,
                 cache: Path, slot: int = 2, timeout_s: int = 1800, session=None, parallel: int = 1,
                 reservation: str | None = None, ledger_path: Path | None = None):
        # cold review 2 N2-05: the real (paid) path spends only under the dispatch's open benchmark reservation in the
        # governance ledger copy (bench_env.benchmark_reservation, checked by main for the whole budget first)
        if session is None and not (reservation and ledger_path):
            raise SystemExit("refused: the paid baseline needs the benchmark reservation and the governance ledger "
                             "(bench_env.benchmark_reservation); nothing was spent")
        self.reservation, self.ledger_path = reservation, ledger_path
        if session is None and be.EI.verified_identity() is None:
            be.require_paid_identity()           # cold review 1 C1-02: before the provider key is read
        if session is None:                      # checkpoint 24 review CP23-06: the paid executor's composition is gated
            be.require_replay_gate(reservation)  # itself (not only main), before the provider key is read
        self.artefacts, self.rootfs, self.out, self.model, self.price = artefacts, rootfs, out, model, price
        self.profile = UPSTREAMS[upstream]
        self.secret = file_secret(self.profile["key_file"]) if session is None else (lambda: "unused")
        self.cache, self.slot, self.timeout_s = cache, slot, timeout_s
        # One network slot (tap asmh-tN, its own /30 and firewall table) per concurrent trial: a trial holds its
        # slot for all of its VM sessions, so two guests never share a tap, an address or a gateway.
        self.slots: queue.Queue[int] = queue.Queue()
        for n in range(slot, slot + parallel):
            self.slots.put(n)
        self._lock = threading.Lock()
        self.session = session or be.agent_vm_session       # injectable for builder tests (no KVM)
        self.grader = require_grader()               # no grader, no trial: refuse before any spend
        self.env_digests: set[str] = set()

    def _start(self, task, dest: Path) -> Path:
        with self._lock:                         # concurrent trials of one task share one start tree
            if not dest.exists():
                materialise_start(task, dest, self.cache)
        return dest

    def _sample(self, c, task, k: int, n: int, budget: float, role: str, slot: int | None = None) -> dict:
        """One attempt: one microVM per step. The controller seeds each step's workspace from ITS OWN copy of the
        previous step's result, releases only that step's instruction, and after the VM has exited copies the task
        tree out of the workspace image into a controller-held snapshot (digest recorded)."""
        slot = self.slot if slot is None else slot
        d = self.out / c.id / task.id / f"trial-{k}" / f"sample-{n}"
        d.mkdir(parents=True, exist_ok=True)
        cfg = GatewayConfig(self.profile["host"], {self.model: self.price}, budget, self.secret,
                            max_output_tokens=MAX_TOKENS, usage_log=str(d / "usage.jsonl"))
        if self.session is be.agent_vm_session:      # paid: B's RoutedGateway on the benchmark reservation
            gw = be.benchmark_gateway(cfg, self.reservation, self.ledger_path, transport=_Upstream(self.profile))
        else:                                        # builder tests (injected session): nothing can be forwarded
            gw = ModelGateway(cfg, transport=ScriptedTransport(be._no_upstream))
        start = self._start(task, self.out / "_start" / task.id)
        snaps: dict[int, Path] = {}
        digests: dict[str, str] = {}
        envs, vms, leaked = set(), [], False
        prev = start
        vis = " ".join(task.run.get("repo_tests", [])) or "."
        for s in range(1, task.steps + 1):
            sd = d / f"step-{s}"
            with tempfile.TemporaryDirectory() as td:
                seed = Path(td) / "ws"
                shutil.copytree(prev, seed / "task", symlinks=True)
                (seed / ".asmh" / "out").mkdir(parents=True)
                text = task.instruction(s)
                if s == 1 and task.requirements_doc:
                    text += f"\n\nThe requirements document is {task.requirements_doc} in this repository."
                (seed / ".asmh" / "step.md").write_text(text)
                job = seed / ".asmh" / "job"
                job.write_text(job_script(role, self.model, vis))
                os.chmod(job, 0o755)
                (seed / ".asmh" / "env").write_text("PI_CODING_AGENT_DIR=/workspace/.pi\n")
                (seed / ".asmh" / "timeout").write_text(f"{self.timeout_s - 60}\n")
                (seed / ".pi").mkdir()
                (seed / ".pi" / "models.json").write_text(_pi_models(f"172.31.{slot}.1", self.model))
                res = self.session(self.artefacts, self.rootfs, sd, slot, seed, gw, self.timeout_s)
            envs.add(res["environment_digest"])
            vms.append(res["vm"])
            snap = d / "snapshots" / f"step-{s}"
            shutil.rmtree(snap, ignore_errors=True)
            be.debugfs_rdump(res["workspace"], "/task", snap.parent / f".rdump-{s}")
            (snap.parent / f".rdump-{s}" / "task").rename(snap)
            shutil.rmtree(snap.parent / f".rdump-{s}", ignore_errors=True)
            snaps[s] = snap
            digests[str(s)] = _tree_digest(snap)
            if self.session is be.agent_vm_session:
                key = read_secret_file(self.profile["key_file"])
                texts = [be._debugfs_cat(res["workspace"], "/.asmh/out/stdout"),
                         be._debugfs_cat(res["workspace"], "/.asmh/out/agent.log"),
                         (sd / "console.log").read_text(errors="replace")]
                leaked |= any(key in t for t in texts)
                del key
            if leaked or res["vm"]["timed_out"]:
                break
            prev = snap
        (d / "snapshot-digests.json").write_text(json.dumps(digests, indent=1, sort_keys=True))
        spend = sum(r.charged_usd for r in gw.records)
        return {"dir": d, "snaps": snaps, "snapshot_digests": digests, "start": start, "spend": spend,
                "envs": envs, "vms": vms, "leaked": leaked, "timed_out": any(v["timed_out"] for v in vms),
                "calls": len(gw.records), "refused": [r.refused for r in gw.records if r.refused][:3]}

    def _env(self, vm_envs: set[str]) -> str | None:
        if len(vm_envs) != 1:
            return None
        e = environment_digest(next(iter(vm_envs)), self.grader)
        with self._lock:
            self.env_digests.add(e)
        return e

    def run(self, c: EvalConfiguration, task_id: str, trial: int, budget_usd: float, admitted: tuple[str, ...]):
        task = load_task(ROOT / "evals" / "corpus" / task_id)
        n = N_SAMPLES if c.role == "BEST_OF_N" else 1
        slot = self.slots.get()
        try:
            samples = [self._sample(c, task, trial, i, budget_usd / n, c.role, slot) for i in range(1, n + 1)]
        finally:
            self.slots.put(slot)
        spend = sum(s["spend"] for s in samples)
        env = self._env(set().union(*(s["envs"] for s in samples)))
        if any(s["leaked"] for s in samples):
            raise RuntimeError("provider key found in guest output: run stopped")
        if any(s["timed_out"] for s in samples):
            # a graded zero: the runner knows no status for it, and an unknown one ended the whole comparison
            return TrialResult({t: "timeout" for t in admitted}, spend, "OK", "VM wall clock exceeded", env, grading=GRADING)
        for s in samples:          # controller-computed selection signal on the original visible tests
            s["visible_passed"] = visible_score(s["snaps"][task.steps], task, s["start"])
        best = max(samples, key=lambda s: s["visible_passed"])          # ties: the first sample
        outcomes, metrics = grade_attempt(task, best["snaps"], best["start"], admitted)
        metrics["selected_sample"] = samples.index(best) + 1
        metrics["snapshot_digests"] = best["snapshot_digests"]
        detail = json.dumps({"samples": [{k: v for k, v in s.items() if k in ("visible_passed", "spend", "calls",
                                                                              "refused", "vms")} for s in samples]})
        return TrialResult(outcomes, spend, "OK", detail[:2000], env, metrics, GRADING)


def build_spec(tasks: list[str], model: str, total_budget: float, trials: int, upstream_host: str,
               environment_digest: str | None):
    reg = {t["task_id"]: t for t in json.loads((ROOT / "evals/registry/registry.json").read_text())["tasks"]}
    key = os.urandom(32)                       # ephemeral pipeline admission authority (descriptive only)
    verifier = AdmissionVerifier({"asmh-pipeline-baseline": (key, "PUBLIC")}, {})
    auth = AdmissionAuthority("asmh-pipeline-baseline", key, "PUBLIC", verifier)
    adm = []
    for t in tasks:
        r = reg[t]
        adm.append(auth.issue(task_id=t, task_digest=r["task_digest"], set_=r["set"], validity_status="VALID",
                              admitted_tests=tuple(r["admitted_tests"]), manifest=r["manifest"]))
    cfg = baseline_config(upstream_host)
    cfgs = tuple(EvalConfiguration(role.lower(), role, model, total_budget, cfg) for role in ROLES)
    return ComparisonSpec("phase0-pipeline-baseline", "plain_agent", cfgs, tuple(tasks), trials=trials,
                          purpose="DESCRIPTIVE", admissions=tuple(adm),
                          environment_digest=environment_digest, grading=GRADING), verifier


# Relative model use of each configuration against one plain-agent sample (upper bounds used for the estimate):
# best-of-N runs N samples; sequential refinement at most ROUNDS extra test-feedback turns per step; harness scaling
# ROUNDS self-review turns per step.
COST_FACTORS = {"PLAIN_AGENT": 1, "BEST_OF_N": N_SAMPLES, "SEQUENTIAL_REFINEMENT": 1 + ROUNDS,
                "HARNESS_SCALING": 1 + ROUNDS}


def calibrate(a, price: Price, ex: "VmExecutor | None" = None) -> int:
    """One plain-agent sample per task in the real environment, each capped at budget/len(tasks): measures what one
    sample costs, so the owner can set the baseline cap from data. Not a baseline: no grading, no report claim."""
    ex = ex or VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache,
                          reservation=a.reservation, ledger_path=a.ledger_path)
    cfg = SimpleNamespace(id="calibration")             # _sample only names the output directory with it
    cap = a.budget_usd / len(a.tasks)
    rows, leaked = [], False
    for tid in a.tasks:
        task = load_task(ROOT / "evals" / "corpus" / tid)
        smp = ex._sample(cfg, task, 1, 1, cap, "PLAIN_AGENT")
        leaked |= smp["leaked"]
        rows.append({"task": tid, "steps": task.steps, "spend_usd": round(smp["spend"], 6), "calls": smp["calls"],
                     "refused": smp["refused"], "vm_s": sum(v.get("seconds") or 0 for v in smp["vms"]),
                     "timed_out": smp["timed_out"]})
        print(json.dumps(rows[-1]), flush=True)
        if leaked:
            print("provider key found in guest output: calibration stopped", file=sys.stderr)
            return 1
    per_sample = sum(r["spend_usd"] for r in rows)
    est = per_sample * a.trials * sum(COST_FACTORS.values())
    peak = max(r["spend_usd"] for r in rows) * max(COST_FACTORS.values())
    out = {"calibration_spend_usd": round(per_sample, 6), "tasks": len(rows), "trials": a.trials,
           "estimated_baseline_usd": round(est, 4),
           "dearest_trial_estimate_usd": round(peak, 4),
           "note": "estimate = sum over tasks of one plain sample x trials x sum of configuration cost factors "
                   f"{COST_FACTORS}; each trial's allocation is cap / 4 / (tasks x trials) and must exceed the "
                   "dearest trial estimate"}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "calibration.json").write_text(json.dumps({"rows": rows, **out}, indent=1))
    print(json.dumps(out, indent=1))
    return 0


class RegradeExecutor:
    """Review 05 IR18/IR19: re-grade the retained attempts of an earlier run in the isolated grader, without any
    model call. Only single-step tasks qualify: their final workspace is read from the VM's own disk image after the
    VM exited (not from the guest-written snapshot copy), so its provenance is the controller's. Each attempt is
    bound to the earlier report by its gateway usage log (host-written): call count and charged spend must equal the
    report's trial record, else the trial is refused (INFRA_FAILURE, never re-scored)."""

    def __init__(self, run_dir: Path, report: dict, out: Path, cache: Path):
        self.run_dir, self.out, self.cache = run_dir, out, cache
        self.trials = {(c["id"], t["task"], t["trial"]): t for c in report["configurations"] for t in c["trials"]}
        self.grader = require_grader()               # no grader, no trial: refuse before any spend
        self._lock = threading.Lock()
        self.env_digests: set[str] = set()
        self.provenance: list[dict] = []

    def run(self, c, task_id: str, trial: int, budget_usd: float, admitted: tuple[str, ...]):
        task = load_task(ROOT / "evals" / "corpus" / task_id)
        orig = self.trials.get((c.id, task_id, trial))
        if task.steps != 1 or orig is None:
            return TrialResult({}, 0.0, "INFRA_FAILURE", "not regradable (multi-step or no original trial)")
        detail = json.loads(orig["detail"]) if orig.get("detail", "").startswith("{") else {"samples": []}
        start = self.out / "_start" / task.id
        with self._lock:                         # concurrent trials of one task share one start tree
            if not start.exists():
                materialise_start(task, start, self.cache)
        samples, problems = [], []
        for n, ds in enumerate(detail.get("samples", []), start=1):
            d = self.run_dir / c.id / task_id / f"trial-{trial}" / f"sample-{n}"
            img, log = d / "workspace.ext4", d / "usage.jsonl"
            recs = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
            charged = sum(r.get("charged_usd", 0.0) for r in recs)
            if not img.exists() or len(recs) != ds.get("calls") or abs(charged - ds.get("spend", -1)) > 1e-9:
                problems.append(f"sample {n}: provenance not established (image {img.exists()}, calls "
                                f"{len(recs)}/{ds.get('calls')}, spend {charged}/{ds.get('spend')})")
                continue
            snap = self.out / c.id / task_id / f"trial-{trial}" / f"sample-{n}" / "final"
            shutil.rmtree(snap.parent, ignore_errors=True)
            snap.parent.mkdir(parents=True)
            be.debugfs_rdump(img, "/task", snap.parent / ".rdump")
            (snap.parent / ".rdump" / "task").rename(snap)
            shutil.rmtree(snap.parent / ".rdump", ignore_errors=True)
            samples.append({"n": n, "snap": snap, "image_sha256": be.file_sha256(str(img)),
                            "tree": _tree_digest(snap), "visible_passed": visible_score(snap, task, start)})
        rec = {"configuration": c.id, "task": task_id, "trial": trial, "problems": problems,
               "samples": [{k: v for k, v in s.items() if k != "snap"} for s in samples]}
        self.provenance.append(rec)
        env = environment_digest(orig["environment_digest"], self.grader)
        self.env_digests.add(env)
        if problems or not samples:
            return TrialResult({}, orig["spend_usd"], "INFRA_FAILURE", "; ".join(problems)[:2000], env)
        best = max(samples, key=lambda s: s["visible_passed"])
        outcomes, metrics = grade_attempt(task, {1: best["snap"]}, start, admitted)
        metrics["selected_sample"] = best["n"]
        metrics["snapshot_digests"] = {"1": best["tree"]}
        return TrialResult(outcomes, orig["spend_usd"], "OK", json.dumps(rec)[:2000], env, metrics, GRADING)


def regrade(a) -> int:
    report = json.loads(a.report.read_text())
    if not verify_report_digest(report):
        print("the earlier report's digest does not verify", file=sys.stderr)
        return 1
    tasks = [t for t in report["tasks"] if load_task(ROOT / "evals" / "corpus" / t).steps == 1]
    vm_envs = {t["environment_digest"] for c in report["configurations"] for t in c["trials"]}
    if len(vm_envs) != 1:
        print("the earlier run used more than one VM environment", file=sys.stderr)
        return 1
    ex = RegradeExecutor(a.run_dir, report, a.out, a.cache)
    m = report["matched"]
    reserved = {t["reserved_usd"] for c in report["configurations"] for t in c["trials"]}
    if len(reserved) != 1:
        print("the earlier run did not reserve one amount per trial", file=sys.stderr)
        return 1
    per_cfg = reserved.pop() * len(tasks) * report["trials_per_task"]       # the same reservation per trial
    spec, verifier = build_spec(tasks, m["model"], per_cfg, report["trials_per_task"],
                                report["pipeline_baseline"]["upstream"] == "anthropic" and "api.anthropic.com"
                                or "openrouter.ai", environment_digest(vm_envs.pop(), ex.grader))
    spec = replace(spec, id="phase0-pipeline-baseline-regrade")
    rep = run_comparison(spec, ex, verifier, parallel=a.parallel)
    rep["pipeline_baseline"] = {"cr": "CR-0006", "regrade_of": {"report_digest": report["report_digest"],
                                                                "spec_digest": report["spec_digest"]},
                                "model": m["model"], "no_model_spend": True, "provenance": ex.provenance,
                                "excluded_multi_step_tasks": [t for t in report["tasks"] if t not in tasks],
                                "environment_digests_seen": sorted(ex.env_digests)}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "report.json").write_text(json.dumps(rep, indent=1, sort_keys=True, default=str))
    print(json.dumps({k: rep[k] for k in ("status", "environment_digest")}, indent=1))
    return 0 if rep.get("status") == "COMPLETE" else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rg = sub.add_parser("regrade", help="re-grade retained single-step trials of an earlier run (no model spend)")
    rg.add_argument("--run-dir", type=Path, required=True)
    rg.add_argument("--report", type=Path, required=True)
    rg.add_argument("--out", type=Path, required=True)
    rg.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "asmh-corpus")
    rg.add_argument("--parallel", type=int, choices=range(1, 5), default=1, metavar="1..4",
                    help="trials graded at once (each in its own grader container)")
    for name in ("plan", "calibrate", "run"):
        p = sub.add_parser(name)
        p.add_argument("--tasks", nargs="+", required=True)
        p.add_argument("--trials", type=int, default=5)
        p.add_argument("--model", required=True)
        p.add_argument("--budget-usd", type=float, required=True,
                       help="TOTAL cap over all four configurations (at most USD 10; calibrate and run need "
                            "ASMH_MODEL_LEDGER and ASMH_LEDGER_RUN, an open benchmark reservation)")
        p.add_argument("--price", nargs=2, type=float, required=True, metavar=("IN", "OUT"),
                       help="worst-case USD per million input/output tokens for the reservation")
        p.add_argument("--long-price", nargs=3, type=float, metavar=("IN", "OUT", "ABOVE_TOKENS"),
                       help="optional long-prompt tier (for example Haiku 5.5: 0.50 2.50 100000)")
        p.add_argument("--upstream", choices=sorted(UPSTREAMS), default="anthropic")
        if name in ("run", "calibrate"):
            p.add_argument("--artefacts", type=Path, required=True)
            p.add_argument("--rootfs", type=Path, required=True)
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "asmh-corpus")
        if name == "run":
            p.add_argument("--parallel", type=int, choices=range(1, 5), default=1, metavar="1..4",
                           help="trials at once, each holding its own network slot and microVM (2 vCPU, 2 GiB)")
    a = ap.parse_args(argv)
    if a.cmd == "regrade":
        return regrade(a)
    if not 0 < a.budget_usd <= be.MAX_RUN_USD:
        ap.error(f"--budget-usd must be in (0, {be.MAX_RUN_USD:g}] (per-run maximum of a benchmark reservation)")
    lp = a.long_price
    price = Price(*a.price, *(lp[:2] if lp else ()), *((int(lp[2]),) if lp else ()))
    per_cfg = a.budget_usd / len(ROLES)
    per_trial = per_cfg / (len(a.tasks) * a.trials)
    worst_call = MAX_TOKENS * price.output_per_mtok / 1e6
    plan = {"trials": len(ROLES) * len(a.tasks) * a.trials, "per_configuration_usd": per_cfg,
            "per_trial_usd": round(per_trial, 4), "worst_case_output_reserve_per_call_usd": round(worst_call, 4)}
    if a.cmd == "plan":
        print(json.dumps(plan, indent=1))
        return 0 if per_trial > 2 * worst_call else 1
    # cold review 2 N2-05: a paid mode spends only under the dispatch's open benchmark reservation, checked for the
    # whole budget here before anything starts (and by B's gateway before every call)
    a.reservation, a.ledger_path = be.benchmark_reservation(a.budget_usd)
    # cold review 1 C1-02 (CP21-04): a paid mode runs only in a process with a trustworthy execution identity, checked
    # before any key is read or anything paid is composed (benchmark_gateway refuses an unchecked process too)
    be.require_paid_identity()
    be.require_replay_gate(a.reservation)   # FEVALS-05 / CP23-06: the $0 replay passed for this commit, run attempt,
    #                                         reservation and the current governance, in this dispatch
    if a.cmd == "calibrate":
        return calibrate(a, price)
    spec, verifier = build_spec(a.tasks, a.model, per_cfg, a.trials, UPSTREAMS[a.upstream]["host"],
                                environment_digest(be.session_environment(a.rootfs).digest(), grader_identity()))
    ex = VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache, parallel=a.parallel,
                    reservation=a.reservation, ledger_path=a.ledger_path)
    report = run_comparison(spec, ex, verifier, parallel=a.parallel)
    report["pipeline_baseline"] = {"cr": "CR-0006", "plan": plan, "model": a.model, "upstream": a.upstream,
                                   "definitions": {"BEST_OF_N": f"{N_SAMPLES} samples, visible-feedback selection",
                                                   "SEQUENTIAL_REFINEMENT": f"{ROUNDS} test-feedback rounds per step",
                                                   "HARNESS_SCALING": f"{ROUNDS} self-review turns per step"},
                                   "environment_digests_seen": sorted(ex.env_digests)}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    print(json.dumps({k: report[k] for k in ("status", "environment_digest") if k in report}, indent=1))
    return 0 if report.get("status") == "COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
