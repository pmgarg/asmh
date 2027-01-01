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
                             every finished trial is in DIR/trials.jsonl at once; the same command again after an interruption runs
                             only the others. A trial that was cut off after a model call, and one that was lost while the run went on,
                             stays INFRA_FAILURE with score 0 and is named beside the score (P08#03). When the run stopped itself because
                             of lost trials (three in a row, or one that shows every later call would fail), those are run again.
                             It needs a NEW reservation: the first belongs to the process that died, and is refused before any trial.
                             From the workflow (a new dispatch has a new folder): add `--continue-run RUN_ID` to baseline_args, the
                             id of the interrupted run; its folder `baseline-RUN_ID` beside --out goes on, and --out gets the report
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env as be  # noqa: E402
from baseline_folder import FILE as STARTS, BaselineFolder  # noqa: E402
from asmh.core.interfaces import PolicyDenied, ValidationError, record_digest  # noqa: E402
from asmh.evals.admission import AdmissionAuthority, AdmissionVerifier  # noqa: E402
from asmh.evals.corpus import load_task, materialise_start  # noqa: E402
from asmh.evals.runner import (GRADING, ComparisonSpec, EvalConfiguration, TrialResult, run_comparison,  # noqa: E402
                               verify_report_digest)
from asmh.evals.interface import compare_interfaces, public_interface  # noqa: E402
from asmh.evals.scoring import multi_step_scores, project_metrics  # noqa: E402
from asmh.evals.validity import (GraderUnavailable, grader_identity, measure_original_tests, repo_integration, require_grader, run_build_check,  # noqa: E402
                                 run_hidden_tests, run_original_tests)
from asmh.security import reservation_registry  # noqa: E402
from asmh.security.gateway import GatewayConfig, ModelGateway, Price  # noqa: E402
from asmh.security.model_routes import ScriptedTransport  # noqa: E402
from asmh.security.reservation_rules import BENCHMARK  # noqa: E402
from asmh.security.secrets import file_secret, read_secret_file  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
# what a host fault around one trial raises (a full disk, a drive that cannot be read whole): that trial is lost, the run is not
HOST_FAULTS = (OSError, subprocess.SubprocessError, ValidationError, RecursionError)
ROLES = ("PLAIN_AGENT", "BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING")
N_SAMPLES = 2
ROUNDS = 2
MAX_TOKENS = 4096
CONTINUES = "the whole one and not what is left of it (from the workflow: --continue-run with the id of the first run)"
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
        "dependencies.admission_policy": _policy("governance/policies/asmh-dependency-admission-v5.json"),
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
            rel = os.fsencode(p.relative_to(root).as_posix()).decode("utf-8", "backslashreplace")     # any name a guest can give
            if p.is_symlink():
                entries.append(["L", rel, os.fsencode(os.readlink(p)).decode("utf-8", "backslashreplace")])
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
    """How many of the original visible tests pass on `snapshot`: the test files and folders are put back from the start state first,
    and only the names they hold there count, so tests an agent emptied, weakened or added change nothing (P0A-02). It only chooses
    which of an agent's own samples is graded, as visible feedback does; it is no grade (P0EV-01: the sample could write it)."""
    got = run_original_tests(snapshot, task, start, _original_visible_tests(task, start))
    return sum(o == "passed" for o in got.values())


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
    left = bool(final_snap and final_snap.is_dir())      # nothing left to grade: every obligation that applies is not met
    interface_ok, interface = None if left else False, None
    if "PUBLIC_INTERFACE_COMPATIBILITY" in task.project_metrics and final_snap and final_snap.is_dir():
        after = public_interface(final_snap)
        found = [compare_interfaces(public_interface(d), after)
                 for d in (start, *(snaps[s] for s in range(1, task.steps) if snaps.get(s) and snaps[s].is_dir()))]
        breaks, undecided = [sorted({x for one in found for x in one[i]}) for i in (0, 1)]
        interface_ok = False if breaks else None if undecided else True         # P0A-06: undecided is said, never taken for kept
        interface = {"breaks": breaks[:20], "undecided": undecided[:20]}
    repo_ok, repo = None if left else False, None
    if (task.brownfield or "REPO_INTEGRATION" in task.project_metrics) and final_snap and final_snap.is_dir():
        repo_ok, repo = repo_integration(final_snap, task, start, _original_visible_tests(task, start))     # P0EV-01, V-UC-01
    proj = project_metrics(task, outcomes.get(task.steps, {}), build_ok, interface_ok, repo_ok, admitted)
    return final_out, {"sequence": {**seq, "per_step_success": {str(k): v for k, v in seq["per_step_success"].items()}},
                       "project": proj, **({"interface": interface} if interface else {}),
                       **({"repo_integration": repo} if repo else {}), "per_step_outcomes": {str(k): v for k, v in outcomes.items()}}


def _plain_folder(out: Path) -> None:
    if re.search(r'[\s"\\<>]', str(out)):              # else every trial would be lost after it was paid (drive_tree.dump_tree)
        raise SystemExit(f"refused: the output folder {str(out)!r} needs a plain path (no blanks, quotes or angle brackets)")


# A refusal by the reservation, its registry, the ledger or the replay gate starts with its code; the trial's own cap and a request of the
# agent that names no model have none. No later call of this process can succeed (V-VC-01).
_NO_AUTHORITY = re.compile(r"\[[A-Z][A-Z_]+\]")
# V-XC-01: how the provider can fail a trial. An answer about the messages themselves (their length, or one by its path) is the agent's own
# fault. The key, the account, its credit or the model refuse every later call too. Everything else may pass.
_OF_THE_MESSAGES = re.compile(r"prompt is too long|input length|messages(\.\w+)*:", re.I)
_BROKEN_OFF = re.compile(r"the stream (has no|ends)")        # assess_usage of an answer that never came to its end (its other words: odd figures)
_LASTING = frozenset({401, 402, 403, 404})
_ACCOUNT = re.compile(r"credit|billing|usage limit|quota|disabled", re.I)
FAULTS_IN_A_ROW = 3                      # trials lost to the provider one after the other: it is away, and the run stops
GRADER_PAUSES = (10, 60)                 # seconds: a container engine that restarts is asked again; the trial is paid already


def _refusals(gw) -> tuple[list[str], dict[int, str]]:
    """(refusals that reach the guest as a plain 403 and leave no record in the gateway, HTTP status -> the last words it came with);
    filled while it serves."""
    said, words, handle = [], {}, gw.handle

    def watched(*a, **k):
        try:
            answer = handle(*a, **k)
        except PolicyDenied as e:
            said.append(str(e))
            raise
        if answer[0] != 200:
            try:
                words[answer[0]] = str(json.loads(answer[2])["error"]["message"])[:300]
            except (ValueError, KeyError, TypeError):
                words[answer[0]] = ""
        return answer
    gw.handle = watched
    return said, words


def provider_fault(records: list, words: dict[int, str]) -> tuple[str, bool] | None:
    """(what the provider answered, whether every later call fails too) when the last call of an agent that was sent to the provider got no
    model answer: the agent's work ended there, and what it left is no result (V-XC-01). None: it was answered, no call was sent, or the
    provider refused the request for what the agent wrote in it. A failed call that a later one made good is no fault."""
    r = next((r for r in reversed(records) if getattr(r, "reserved_usd", 0.0) > 0), None)
    if r is None or r.status == 200 and r.usage_status != "ERROR" and not _BROKEN_OFF.match(r.usage_problem):
        return None
    said = words.get(r.status, "")
    if r.status == 413 or r.status in (400, 422) and _OF_THE_MESSAGES.match(said):
        return None
    why = "; ".join(filter(None, (f"HTTP {r.status}", said, r.usage_problem)))
    return f"the provider gave no answer ({why})"[:500], r.status in _LASTING or r.status == 400 and bool(_ACCOUNT.search(said))


def _lost_to(sample: dict) -> str | None:
    """Why an attempt has no result that says anything of the agent. A host's fault after the wall clock hides none (P0A-01); a provider that
    did not answer is why the clock ran out."""
    return sample["fault"] if sample["fault"] and (sample["provider"] or not sample["timed_out"]) else None


def _graded(task, samples: list[dict], admitted: tuple[str, ...]) -> tuple[dict, dict, dict | None]:
    """(outcomes, metrics, the graded sample): the best by visible feedback of the samples that ended (ties: the first). A sample that
    hit the wall clock has no result and hides none of the others (P0A-01); when all did, every test is `timeout`."""
    ended = [s for s in samples if not s["timed_out"]]
    if not ended:
        return {t: "timeout" for t in admitted}, None, None
    for s in ended:
        snap = s["snaps"].get(task.steps)
        s["visible_passed"] = visible_score(snap, task, s["start"]) if snap else -1          # it removed its task folder
    best = max(ended, key=lambda s: s["visible_passed"])
    outcomes, metrics = grade_attempt(task, best["snaps"], best["start"], admitted)
    metrics["selected_sample"] = best["n"]
    if len(samples) > 1:                       # V-P0-03: without a visible test the first sample is taken unseen, and the report says so
        metrics["choice"] = {"samples": len(samples), "visible_tests": len(_original_visible_tests(task, best["start"]))}
    metrics["snapshot_digests"] = best["snapshot_digests"]
    return outcomes, metrics, best


# ------------------------------------------------------------------ executor
class VmExecutor:
    def __init__(self, artefacts: Path, rootfs: Path, out: Path, model: str, price: Price, upstream: str,
                 cache: Path, slot: int = 2, timeout_s: int = 1800, session=None, parallel: int = 1,
                 reservation: str | None = None, ledger_path: Path | None = None, budget_usd: float = 0.0,
                 signed: dict | None = None):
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
            be.require_owner_signatures("pipeline_baseline", reservation, budget_usd=budget_usd, model=model, settings=signed)
        _plain_folder(out)
        self.artefacts, self.rootfs, self.out, self.model, self.price = artefacts, rootfs, out, model, price
        self.profile = UPSTREAMS[upstream]
        settings = {"model": model, "upstream": upstream, "price": asdict(price), "timeout_s": timeout_s, "max_tokens": MAX_TOKENS,
                    "samples": N_SAMPLES, "rounds": ROUNDS, "guest_jobs": record_digest({r: job_script(r, model, ".") for r in ROLES})}
        self.folder = BaselineFolder(out, settings, reservation=reservation, key=lambda: (
            read_secret_file(self.profile["key_file"]) if session is None else "unused"))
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
        self._started, self._faults = False, []

    def start(self) -> None:
        """Claims the reservation, once, when the first trial that is not finished yet is about to begin: a start that the grader, the folder
        or the journal refuses has used none (V-XC-02). A reservation of another process is refused here, not at every call (V-VC-01)."""
        with self._lock:
            if self._started:
                return
            if self.session is be.agent_vm_session:
                try:
                    reservation_registry.claim(self.reservation, BENCHMARK.name)
                except PolicyDenied as e:
                    raise SystemExit(f"refused: {e}. No trial was started. An interrupted run goes on in its folder {self.out} with a NEW "
                                     f"reservation and the first command's budget, {CONTINUES}") from None
            self.folder.begin()
            self._started = True

    def _start(self, task, dest: Path) -> Path:
        with self._lock:                         # concurrent trials of one task share one start tree
            if not dest.exists():
                materialise_start(task, dest, self.cache)
        return dest

    def _sample(self, c, task, k: int, n: int, budget: float, role: str, slot: int | None = None) -> dict:
        """One attempt: one microVM per step. The controller seeds each step's workspace from ITS OWN copy of the
        previous step's result, releases only that step's instruction, and after the VM has exited copies the task
        tree out of the workspace image into a controller-held snapshot (digest recorded). The attempt ends early when a VM hits the
        wall clock, when the guest left no task folder, and on a fault of the host (`fault`), always with its spend."""
        slot = self.slot if slot is None else slot
        d = self.out / c.id / task.id / f"trial-{k}" / f"sample-{n}"
        d.mkdir(parents=True, exist_ok=True)
        cfg = GatewayConfig(self.profile["host"], {self.model: self.price}, budget, self.secret,
                            max_output_tokens=MAX_TOKENS, usage_log=str(d / "usage.jsonl"))
        if self.session is be.agent_vm_session:      # paid: B's RoutedGateway on the benchmark reservation
            gw = be.benchmark_gateway(cfg, self.reservation, self.ledger_path, transport=_Upstream(self.profile))
        else:                                        # builder tests (injected session): nothing can be forwarded
            gw = ModelGateway(cfg, transport=ScriptedTransport(be._no_upstream))
        refused, words = _refusals(gw)
        start = self._start(task, self.out / "_start" / task.id)
        snaps: dict[int, Path] = {}
        digests: dict[str, str] = {}
        envs, vms = set(), []
        fault, provider, leaked = None, None, False
        try:
            leaked, provider = self._steps(task, role, d, slot, gw, start, snaps, digests, envs, vms, words)
        except HOST_FAULTS as e:
            fault = f"{type(e).__name__}: {e}"[:300]
        why = next((r for r in [*refused, *(r.refused for r in gw.records)] if r and _NO_AUTHORITY.match(r)), None)
        if why and not leaked:                           # the agent could not work: what it left is no result (V-VC-01)
            self._give_up(f"{c.id}/{task.id}/trial-{k}", f"the reservation refused its model calls: {why}")
            raise SystemExit(f"stopped: the reservation refuses the model calls of {c.id}/{task.id}/trial-{k}: {why}"[:900])
        if self.session is be.agent_vm_session and not (provider or fault or leaked) and not any(r.status == 200 for r in gw.records):
            said = next((r.refused for r in gw.records if r.refused), "none reached the gateway")       # the agent never worked
            provider = f"no call of the agent got a model answer ({said})"[:500], False
        if provider and provider[1] and not leaked:      # a leaked key is written down first (`run`)
            self._give_up(f"{c.id}/{task.id}/trial-{k}", provider[0])
            raise SystemExit(f"stopped in {c.id}/{task.id}/trial-{k}: {provider[0]}. Correct it, then go on with a NEW reservation and the "
                             f"first command's budget, {CONTINUES}")
        (d / "snapshot-digests.json").write_text(json.dumps(digests, indent=1, sort_keys=True))
        spend = sum(r.charged_usd for r in gw.records)
        return {"n": n, "dir": d, "snaps": snaps, "snapshot_digests": digests, "start": start, "spend": spend,
                "fault": fault or (provider[0] if provider else None), "provider": bool(provider),
                "envs": envs, "vms": vms, "leaked": leaked, "timed_out": any(v["timed_out"] for v in vms),
                "calls": len(gw.records), "refused": [r.refused for r in gw.records if r.refused][:3]}

    def _steps(self, task, role: str, d: Path, slot: int, gw, start: Path, snaps: dict, digests: dict, envs: set, vms: list,
               words: dict[int, str]) -> tuple[bool, tuple[str, bool] | None]:
        """The VMs of one attempt, one after the other; what each left goes into `snaps`, `digests`, `envs` and `vms` as soon as it is
        there. (Whether the provider key was found in what a guest wrote, `provider_fault` of the step that ended the attempt.)"""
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
                before = len(gw.records)
                res = self.session(self.artefacts, self.rootfs, sd, slot, seed, gw, self.timeout_s)
            envs.add(res["environment_digest"])
            vms.append(res["vm"])
            if self.session is be.agent_vm_session:
                key = read_secret_file(self.profile["key_file"])
                texts = [be._debugfs_cat(res["workspace"], "/.asmh/out/stdout"),
                         be._debugfs_cat(res["workspace"], "/.asmh/out/agent.log"),
                         (sd / "console.log").read_text(errors="replace")]
                leaked = any(key in t for t in texts)
                del key
                if leaked:
                    return True, None
            provider = provider_fault(gw.records[before:], words)
            if provider:                                  # also when the agent asked again until its time was up
                return False, provider
            if res["vm"]["timed_out"]:                    # no result: the VM was stopped while it wrote
                break
            snap = d / "snapshots" / f"step-{s}"
            if not be.take_tree(res["workspace"], "/task", snap):
                break
            snaps[s] = prev = snap
            digests[str(s)] = _tree_digest(snap)
        return False, None

    def _env(self, vm_envs: set[str]) -> str | None:
        if len(vm_envs) != 1:
            return None
        e = environment_digest(next(iter(vm_envs)), self.grader)
        with self._lock:
            self.env_digests.add(e)
        return e

    def run(self, c: EvalConfiguration, task_id: str, trial: int, budget_usd: float, admitted: tuple[str, ...]):
        task = load_task(ROOT / "evals" / "corpus" / task_id)
        self.start()
        lost = self._lost(c, task_id, trial, budget_usd)
        if lost is not None:
            return lost
        self.folder.trial(f"{c.id}/{task_id}/trial-{trial}")
        n = N_SAMPLES if c.role == "BEST_OF_N" else 1
        slot, samples = self.slots.get(), []
        try:
            for i in range(1, n + 1):
                samples.append(self._sample(c, task, trial, i, budget_usd / n, c.role, slot))
                if samples[-1]["leaked"]:
                    self.folder.leaked(f"{c.id}/{task_id}/trial-{trial}", self.secret())
                    raise RuntimeError("provider key found in guest output: run stopped")
                if _lost_to(samples[-1]):
                    break                                 # the trial is lost: the others would be paid for nothing
        finally:
            self.slots.put(slot)
        spend = sum(s["spend"] for s in samples)
        env = self._env(set().union(*(s["envs"] for s in samples)))
        outcomes, metrics = {}, None
        why = next(filter(None, map(_lost_to, samples)), None)
        self._count_faults(f"{c.id}/{task_id}/trial-{trial}", why if any(s["provider"] for s in samples) else None)
        if why is None:
            try:
                outcomes, metrics, _ = self._grade(task, samples, admitted)
            except GraderUnavailable as e:
                self._give_up(f"{c.id}/{task_id}/trial-{trial}", f"it could not be graded: {e}")
                raise
            except HOST_FAULTS as e:
                why = f"grading: {type(e).__name__}: {e}"[:300]
        detail = {"samples": [{k: s.get(k) for k in ("visible_passed", "spend", "calls", "refused", "vms", "timed_out")}
                              for s in samples], **({"why": why} if why else {})}
        if why:
            return TrialResult({}, spend, "INFRA_FAILURE", json.dumps(detail), env)
        return TrialResult(outcomes, spend, "OK", json.dumps(detail), env, metrics, GRADING)

    def _give_up(self, trial: str, why: str) -> None:
        """The run ends because of this trial, and of those lost to the provider just before it: they are run again when it goes on."""
        with self._lock:
            self.folder.gave_up([*self._faults, trial], why[:500])

    def not_run(self) -> dict[tuple[str, str, int], str]:
        """For run_comparison: the trials whose loss ended an earlier start."""
        return self._keys(self.folder.not_run())

    def run_again(self) -> dict[tuple[str, str, int], list[str]]:
        """For the report: the trials that ran again, and why each earlier attempt was lost."""
        return self._keys(self.folder.run_again())

    @staticmethod
    def _keys(of: dict) -> dict:
        return {(c, t, int(k.removeprefix("trial-"))): why for x, why in of.items() for c, t, k in [x.split("/")]}

    def _count_faults(self, trial: str, why: str | None) -> None:
        with self._lock:
            self._faults = [*self._faults, trial] if why else []
            if len(self._faults) >= FAULTS_IN_A_ROW:
                self.folder.gave_up(self._faults, why)
                raise SystemExit(f"stopped: {len(self._faults)} trials in a row were lost, the last {trial}: {why}. When the provider answers again, "
                                 f"go on with a NEW reservation and the first command's budget, {CONTINUES}")

    def _grade(self, task, samples: list[dict], admitted: tuple[str, ...]) -> tuple[dict, dict, dict | None]:
        """`_graded`, asked again after a pause when the grader itself could not start. When it stays away the run stops: every later
        trial would be paid for nothing."""
        for pause in (*GRADER_PAUSES, None):
            try:
                return _graded(task, samples, admitted)
            except GraderUnavailable:
                if pause is None:
                    raise
                time.sleep(pause)

    def _lost(self, c, task_id: str, trial: int, budget_usd: float) -> TrialResult | None:
        """A trial that an earlier start of this run began and did not finish: it is not in the journal and may have called the model. Run
        again it could spend its reservation twice, so it is a failure of the infrastructure with what it spent (baseline_folder.py)."""
        lost = self.folder.lost(f"{c.id}/{task_id}/trial-{trial}", budget_usd)
        return None if lost is None else TrialResult({}, lost.pop("spend"), "INFRA_FAILURE", json.dumps(lost), None)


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


def owner_settings(a) -> dict[str, str]:
    """What this command line chose beside budget and model, as the owner signs it (tests/dev/owner_paid_tool.py SETTINGS)."""
    prices = [*a.price, *(a.long_price or ())]
    return {"mode": a.cmd, "tasks": "+".join(sorted(a.tasks)), "trials": str(a.trials), "upstream": a.upstream,
            "price": "/".join(repr(float(x)).removesuffix(".0") for x in prices), "continue": getattr(a, "continue_run", None) or "none"}


def calibrate(a, price: Price, ex: "VmExecutor | None" = None) -> int:
    """One plain-agent sample per task in the real environment, each capped at budget/len(tasks): measures what one
    sample costs, so the owner can set the baseline cap from data. Not a baseline: no grading, no report claim."""
    ex = ex or VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache,
                          reservation=a.reservation, ledger_path=a.ledger_path, budget_usd=a.budget_usd, signed=owner_settings(a))
    cfg = SimpleNamespace(id="calibration")             # _sample only names the output directory with it
    cap = a.budget_usd / len(a.tasks)
    rows, leaked = [], False
    ex.start()
    for tid in a.tasks:
        task = load_task(ROOT / "evals" / "corpus" / tid)
        smp = ex._sample(cfg, task, 1, 1, cap, "PLAIN_AGENT")
        leaked |= smp["leaked"]
        if leaked:                                       # FR-16-8: written down, so that the next command refuses the same key
            ex.folder.leaked(f"calibration/{tid}/trial-1", ex.secret())
        if _lost_to(smp):
            print(f"{tid}: {smp['fault']}: calibration stopped after USD {smp['spend']:.4f} for this task", file=sys.stderr)
            return 1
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
        _plain_folder(out)
        self.run_dir, self.out, self.cache = run_dir, out, cache
        self.trials = {(c["id"], t["task"], t["trial"]): t for c in report["configurations"] for t in c["trials"]}
        self.again = {c["id"]: c.get("trials_run_again", ()) for c in report["configurations"]}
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
        if orig["status"] != "OK":
            return TrialResult({}, orig["spend_usd"], "INFRA_FAILURE", json.dumps({"why": f"the original trial is {orig['status']}"}))
        start = self.out / "_start" / task.id
        with self._lock:                         # concurrent trials of one task share one start tree
            if not start.exists():
                materialise_start(task, start, self.cache)
        samples, problems = [], []
        for n, ds in enumerate(detail.get("samples", []), start=1):
            d = self.run_dir / c.id / task_id / f"trial-{trial}" / f"sample-{n}"
            img = next((p for p in (d / "step-1" / "workspace.ext4", d / "workspace.ext4") if p.is_file()), d / "workspace.ext4")
            log = d / "usage.jsonl"
            recs = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
            charged = sum(r.get("charged_usd", 0.0) for r in recs)
            if not img.exists() or len(recs) != ds.get("calls") or abs(charged - ds.get("spend", -1)) > 1e-9:
                problems.append(f"sample {n}: provenance not established (image {img.exists()}, calls "
                                f"{len(recs)}/{ds.get('calls')}, spend {charged}/{ds.get('spend')})")
                continue
            snap = self.out / c.id / task_id / f"trial-{trial}" / f"sample-{n}" / "final"
            shutil.rmtree(snap.parent, ignore_errors=True)
            sample = {"n": n, "snaps": {}, "start": start, "image_sha256": be.file_sha256(str(img)), "snapshot_digests": {},
                      "timed_out": any(v.get("timed_out") for v in ds.get("vms") or [])}
            samples.append(sample)
            try:
                if not sample["timed_out"] and be.take_tree(img, "/task", snap):
                    sample["snaps"][1], sample["snapshot_digests"] = snap, {"1": _tree_digest(snap)}
            except HOST_FAULTS as e:
                problems.append(f"sample {n}: {type(e).__name__}: {e}"[:300])
        outcomes, metrics, best = ({}, None, None) if problems or not samples else _graded(task, samples, admitted)
        rec = {"configuration": c.id, "task": task_id, "trial": trial, "problems": problems,
               "samples": [{"n": s["n"], "image_sha256": s["image_sha256"], "timed_out": s["timed_out"], "tree": s["snapshot_digests"].get("1"),
                            "visible_passed": s.get("visible_passed")} for s in samples]}
        self.provenance.append(rec)
        env = environment_digest(orig["environment_digest"], self.grader)
        self.env_digests.add(env)
        if problems or not samples:
            return TrialResult({}, orig["spend_usd"], "INFRA_FAILURE", json.dumps(rec), env)
        return TrialResult(outcomes, orig["spend_usd"], "OK", json.dumps(rec), env, metrics, GRADING)


    def run_again(self) -> dict[tuple[str, str, int], list[str]]:
        """What the earlier report says of trials that ran again, for those graded here."""
        out: dict[tuple[str, str, int], list[str]] = {}
        for c, said in self.again.items():
            for x in said:
                name, _, why = x.partition(": ")
                task, _, k = name.rpartition("/trial-")
                if load_task(ROOT / "evals" / "corpus" / task).steps == 1:
                    out.setdefault((c, task, int(k)), []).append(why)
        return out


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


def resumed(out: Path) -> Path:
    """The journal of the run in `out` (asmh/evals/trial_journal.py): the same command again goes on with it. Which folder may go on, and
    which trials were begun and never finished, BaselineFolder says."""
    return out / "trials.jsonl"


def measure_tasks(ids: list[str], cache: Path) -> None:
    """V-UC-04: what the grading of a repository needs to know of the controller's own trees takes minutes, on a slow machine many. It is
    measured before the reservation is claimed: a machine that cannot do it costs nothing."""
    for tid in ids:
        task = load_task(ROOT / "evals" / "corpus" / tid)
        with tempfile.TemporaryDirectory(prefix="baseline-start-") as d:
            start = Path(d) / "S"
            materialise_start(task, start, cache)
            targets = _original_visible_tests(task, start)
            if targets:
                took, left = measure_original_tests(task, start, targets)
                print(f"{tid}: the repository's own tests measured, slowest run {took:.0f} s; "
                      f"not judged, because they do not end when asked from outside: {', '.join(left) or 'none'}", flush=True)


def continued(out: Path, run_id: str) -> Path:
    """The folder of the interrupted run `run_id`, beside `out` (kvm-bench-env.yml names them baseline-<run id>)."""
    old = out.parent / f"baseline-{run_id}"
    if not re.fullmatch(r"[0-9]{1,20}", run_id) or old.is_symlink() or not (old / STARTS).is_file():
        raise SystemExit(f"refused: {old} is not the folder of an interrupted baseline ({STARTS} is missing)")
    return old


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
            p.add_argument("--continue-run", metavar="RUN_ID", help="go on with the interrupted run in baseline-RUN_ID beside --out, "
                           "under this dispatch's new reservation; --budget-usd is again the WHOLE budget of the first command, not what is "
                           "left of it, and the new reservation must cover it (finished trials are not paid again); all other options as in "
                           "the first command")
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
    be.require_owner_signatures("pipeline_baseline", a.reservation, budget_usd=a.budget_usd, model=a.model, settings=owner_settings(a))
    if a.cmd == "calibrate":
        return calibrate(a, price)
    report_to = a.out
    if a.continue_run:
        a.out = continued(a.out, a.continue_run)
    measure_tasks(a.tasks, a.cache)
    spec, verifier = build_spec(a.tasks, a.model, per_cfg, a.trials, UPSTREAMS[a.upstream]["host"],
                                environment_digest(be.session_environment(a.rootfs).digest(), grader_identity()))
    ex = VmExecutor(a.artefacts, a.rootfs, a.out, a.model, price, a.upstream, a.cache, parallel=a.parallel,
                    reservation=a.reservation, ledger_path=a.ledger_path, budget_usd=a.budget_usd, signed=owner_settings(a))
    report = run_comparison(spec, ex, verifier, parallel=a.parallel, journal=resumed(a.out), not_run=ex.not_run())
    report["pipeline_baseline"] = {"cr": "CR-0006", "plan": plan, "model": a.model, "upstream": a.upstream,
                                   "definitions": {"BEST_OF_N": f"{N_SAMPLES} samples, visible-feedback selection",
                                                   "SEQUENTIAL_REFINEMENT": f"{ROUNDS} test-feedback rounds per step",
                                                   "HARNESS_SCALING": f"{ROUNDS} self-review turns per step"},
                                   "environment_digests_seen": sorted(ex.env_digests),
                                   "money": ex.folder.account(sum(t["spend_usd"] for c in report["configurations"] for t in c["trials"]))}
    for d in {a.out, report_to}:
        d.mkdir(parents=True, exist_ok=True)
        (d / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    print(json.dumps({k: report[k] for k in ("status", "environment_digest") if k in report} | {
        "scores": {c["id"]: {k: c[k] for k in ("mean", "n_trials", "lost_trials", "trials_run_again", "no_choice") if k in c} for c in report["configurations"]}}, indent=1))
    return 0 if report.get("status") == "COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
