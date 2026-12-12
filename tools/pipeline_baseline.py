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
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env as be  # noqa: E402
from asmh.core.interfaces import record_digest  # noqa: E402
from asmh.evals.admission import AdmissionAuthority, AdmissionVerifier  # noqa: E402
from asmh.evals.corpus import load_task, materialise_start  # noqa: E402
from asmh.evals.runner import ComparisonSpec, EvalConfiguration, TrialResult, run_comparison  # noqa: E402
from asmh.evals.validity import run_hidden_tests  # noqa: E402
from asmh.security.gateway import GatewayConfig, ModelGateway, Price  # noqa: E402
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
mkdir -p "$HOME" /workspace/.asmh/snap
cd /workspace/task
agent() {{ pi --provider asmh-gateway --model {model} --no-session -p "$1" < /dev/null >> /workspace/.asmh/out/agent.log 2>&1; }}
visible() {{ timeout 300 python3 -m pytest -q -p no:cacheprovider --no-header {tests} 2>&1 | tail -n 40; }}
visible_passed() {{ timeout 300 python3 -m pytest -q -p no:cacheprovider --no-header {tests} 2>&1 | tail -n 1 | sed -n 's/.* \\([0-9][0-9]*\\) passed.*/\\1/p; s/^\\([0-9][0-9]*\\) passed.*/\\1/p' | head -n 1; }}
"""


def job_script(role: str, model: str, steps: int, visible_tests: str) -> str:
    body = [_HEADER.format(model=model, tests=visible_tests)]
    for s in range(1, steps + 1):
        body.append(f'STEP="$(cat /workspace/.asmh/steps/step-{s}.md)"')
        body.append('agent "$STEP"')
        if role == "SEQUENTIAL_REFINEMENT":
            body.append(f'for r in $(seq 1 {ROUNDS}); do OUT="$(visible)"; '
                        'echo "$OUT" | grep -qE "(failed|error)" || break; '
                        'agent "Running the project tests gave the output below. Fix the problems; do not weaken or '
                        'delete tests.\n\n$OUT"; done')
        elif role == "HARNESS_SCALING":
            body.append(f'for r in $(seq 1 {ROUNDS}); do agent "Review your changes against these instructions and '
                        'fix anything missing or wrong:\n\n$STEP"; done')
        body.append(f'cp -a /workspace/task /workspace/.asmh/snap/step-{s}')
        body.append(f'echo "step_done={s}"')
    body.append('echo "visible_passed=$(visible_passed)"')
    return "\n".join(body) + "\n"


def _pi_models(host_ip: str, model: str) -> str:
    return json.dumps({"providers": {"asmh-gateway": {
        "baseUrl": f"http://{host_ip}:{be.GATEWAY_PORT}", "api": "anthropic-messages",
        "apiKey": "gateway-injects-the-credential",
        "models": [{"id": model, "contextWindow": 200000, "maxTokens": MAX_TOKENS}]}}}, indent=1)


class _Upstream:
    """Transport for the gateway: the guest's /v1/messages goes to the profile's host and path prefix, with the
    profile's credential header (the key is injected by the gateway's secret source, never seen by the guest)."""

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
class VmExecutor:
    def __init__(self, artefacts: Path, rootfs: Path, out: Path, model: str, price: Price, upstream: str,
                 cache: Path, slot: int = 2, timeout_s: int = 1800, session=None):
        self.artefacts, self.rootfs, self.out, self.model, self.price = artefacts, rootfs, out, model, price
        self.profile = UPSTREAMS[upstream]
        self.secret = file_secret(self.profile["key_file"]) if session is None else (lambda: "unused")
        self.cache, self.slot, self.timeout_s = cache, slot, timeout_s
        self.session = session or be.agent_vm_session       # injectable for builder tests (no KVM)
        self.env_digests: set[str] = set()

    def _sample(self, c: EvalConfiguration, task, k: int, n: int, budget: float, role: str) -> dict:
        d = self.out / c.id / task.id / f"trial-{k}" / f"sample-{n}"
        with tempfile.TemporaryDirectory() as td:
            seed = Path(td) / "ws"
            materialise_start(task, seed / "task", self.cache)
            (seed / ".asmh" / "out").mkdir(parents=True)
            (seed / ".asmh" / "steps").mkdir()
            for s in range(1, task.steps + 1):
                text = task.instruction(s)
                if s == 1 and task.requirements_doc:
                    text += f"\n\nThe requirements document is {task.requirements_doc} in this repository."
                (seed / ".asmh" / "steps" / f"step-{s}.md").write_text(text)
            vis = " ".join(task.run.get("repo_tests", [])) or "."
            job = seed / ".asmh" / "job"
            job.write_text(job_script(role, self.model, task.steps, vis))
            os.chmod(job, 0o755)
            (seed / ".asmh" / "env").write_text("PI_CODING_AGENT_DIR=/workspace/.pi\n")
            (seed / ".asmh" / "timeout").write_text(f"{self.timeout_s - 60}\n")
            (seed / ".pi").mkdir()
            (seed / ".pi" / "models.json").write_text(_pi_models(f"172.31.{self.slot}.1", self.model))
            gw = ModelGateway(GatewayConfig(self.profile["host"], {self.model: self.price}, budget, self.secret,
                                            max_output_tokens=MAX_TOKENS, usage_log=str(d / "usage.jsonl")),
                              transport=_Upstream(self.profile) if self.session is be.agent_vm_session else None)
            d.mkdir(parents=True, exist_ok=True)
            res = self.session(self.artefacts, self.rootfs, d, self.slot, seed, gw, self.timeout_s)
        snaps = d / "snapshots"
        shutil.rmtree(snaps, ignore_errors=True)
        be.debugfs_rdump(res["workspace"], "/.asmh/snap", snaps)
        stdout = be._debugfs_cat(res["workspace"], "/.asmh/out/stdout")
        kv = dict(ln.split("=", 1) for ln in stdout.splitlines() if "=" in ln and " " not in ln)
        leaked = False
        if self.session is be.agent_vm_session:
            key = read_secret_file(self.profile["key_file"])
            texts = [stdout, be._debugfs_cat(res["workspace"], "/.asmh/out/agent.log"),
                     (d / "console.log").read_text(errors="replace")]
            leaked = any(key in t for t in texts)
            del key
        spend = sum(r.charged_usd for r in gw.records)
        return {"dir": d, "snaps": snaps / "snap", "visible_passed": int(kv.get("visible_passed") or 0),
                "spend": spend, "env": res["environment_digest"], "vm": res["vm"], "leaked": leaked,
                "calls": len(gw.records), "refused": [r.refused for r in gw.records if r.refused][:3]}

    def run(self, c: EvalConfiguration, task_id: str, trial: int, budget_usd: float, admitted: tuple[str, ...]):
        task = load_task(ROOT / "evals" / "corpus" / task_id)
        n = N_SAMPLES if c.role == "BEST_OF_N" else 1
        samples = [self._sample(c, task, trial, i, budget_usd / n, c.role) for i in range(1, n + 1)]
        spend = sum(s["spend"] for s in samples)
        envs = {s["env"] for s in samples}
        self.env_digests |= envs
        if any(s["leaked"] for s in samples):
            raise RuntimeError("provider key found in guest output: run stopped")
        if any(s["vm"]["timed_out"] for s in samples):
            return TrialResult({t: "timeout" for t in admitted}, spend, "TIMEOUT", "VM wall clock exceeded",
                               envs.pop() if len(envs) == 1 else None)
        best = max(samples, key=lambda s: s["visible_passed"])       # selection on VISIBLE feedback only
        outcomes = {}
        for s in range(1, task.steps + 1):
            snap = best["snaps"] / f"step-{s}"
            ids = [t.id for t in task.tests if t.step == s and t.id in admitted]
            if not ids:
                continue
            got = run_hidden_tests(snap, task, [s]) if snap.is_dir() else {}
            outcomes.update({t: got.get(t, "missing") for t in ids})
        detail = json.dumps({"samples": [{k: v for k, v in s.items() if k in ("visible_passed", "spend", "calls",
                                                                              "refused", "vm")} for s in samples]})
        return TrialResult(outcomes, spend, "OK", detail[:2000], envs.pop() if len(envs) == 1 else None)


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
                          environment_digest=environment_digest), verifier


# Relative model use of each configuration against one plain-agent sample (upper bounds used for the estimate):
# best-of-N runs N samples; sequential refinement at most ROUNDS extra test-feedback turns per step; harness scaling
# ROUNDS self-review turns per step.
COST_FACTORS = {"PLAIN_AGENT": 1, "BEST_OF_N": N_SAMPLES, "SEQUENTIAL_REFINEMENT": 1 + ROUNDS,
                "HARNESS_SCALING": 1 + ROUNDS}


def calibrate(a, price: Price, ex: "VmExecutor | None" = None) -> int:
    """One plain-agent sample per task in the real environment, each capped at budget/len(tasks): measures what one
    sample costs, so the owner can set the baseline cap from data. Not a baseline: no grading, no report claim."""
    ex = ex or VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache)
    cfg = SimpleNamespace(id="calibration")             # _sample only names the output directory with it
    cap = a.budget_usd / len(a.tasks)
    rows, leaked = [], False
    for tid in a.tasks:
        task = load_task(ROOT / "evals" / "corpus" / tid)
        smp = ex._sample(cfg, task, 1, 1, cap, "PLAIN_AGENT")
        leaked |= smp["leaked"]
        rows.append({"task": tid, "steps": task.steps, "spend_usd": round(smp["spend"], 6), "calls": smp["calls"],
                     "refused": smp["refused"], "visible_passed": smp["visible_passed"],
                     "vm_s": smp["vm"].get("seconds"), "timed_out": smp["vm"].get("timed_out")})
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "calibrate", "run"):
        p = sub.add_parser(name)
        p.add_argument("--tasks", nargs="+", required=True)
        p.add_argument("--trials", type=int, default=5)
        p.add_argument("--model", required=True)
        p.add_argument("--budget-usd", type=float, required=True, help="TOTAL cap over all four configurations")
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
    a = ap.parse_args(argv)
    if not 0 < a.budget_usd <= 20:
        ap.error("--budget-usd must be in (0, 20] (owner-approved cap)")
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
    if a.cmd == "calibrate":
        return calibrate(a, price)
    spec, verifier = build_spec(a.tasks, a.model, per_cfg, a.trials, UPSTREAMS[a.upstream]["host"],
                                be.session_environment(a.rootfs).digest())
    ex = VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache)
    report = run_comparison(spec, ex, verifier)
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
