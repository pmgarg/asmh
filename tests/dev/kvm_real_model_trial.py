"""Checkpoint 16 review, section 5: ONE real-model composed development run, on the owner's KVM runner only (named
kvm_*.py so the CI suite never collects it; the real-model-trial workflow runs it by path on a manual dispatch).

The composed phase 1 trial of tests/dev/kvm_eval_trial.py (every agent run in B's Firecracker microVM, every
verification step on D's microVM executor) with the scripted model replaced by the provider: every model call of every
agent run goes through B's budgeted gateway (pinned model, the aggregate ledger's OPEN reservation, per-call
reservation and settlement from the provider's usage). The model key is read from the runner's key file at call time;
it never enters the repository, the logs or a command line.

This is DEVELOPMENT evidence, never a qualified result: no preregistration, no trial authorization, no held-out
grading, and the runtime manifest comes from the DEVELOPMENT QA stand-in (test_integration_flow.dev_qa_register). A reservation the
owner recorded an independent acceptance suite for (E07; independent review CP33-IR04) is refused here: it runs through
tests/dev/kvm_real_e07_trial.py, where a person signs the manifest and no stand-in takes part.
Whatever stage the trial reaches is reported as is (a stall is a finding, not a failure of the run); the run passes
when it ran under PROVIDER provenance within its budget with every agent run in a microVM.

The report keeps the checkpoint 17 review's evidence classes apart (`evidence_classes`, `evidence_class` = the
highest reached): PROVIDER_CONNECTIVITY (provider calls settled under PROVIDER provenance), DIAGNOSTIC (the composed
flow ran and reports where it stopped), FUNCTIONAL_SDLC (a REAL verified increment: an agent-built candidate merged
and reconciled with current signed verification evidence, i.e. a verified baseline of sequence >= 1, and the
project reached DONE). QUALIFIED is never reached here.

  ASMH_BENCH_ARTEFACTS=<dir> ASMH_TRIAL_ROOTFS=<rootfs.ext4> ASMH_KVM_REPORT=<out.json> ASMH_MODEL_BUDGET_USD=<usd> \\
  ASMH_LEDGER_RUN=<reservation> ASMH_MODEL_LEDGER=<governance ref's model-spend.json> \\
  ASMH_REVIEWER_REGISTER=<governance ref's governance/reviewers/register.json, outside the checkout> \\
  [ASMH_MODEL_KEY_FILE=~/.config/asmh/anthropic-api-key] [ASMH_TRIAL_STATE_KEY_FILE=~/.config/asmh/trial-state-key] \\
    python -m pytest -q -p no:cacheprovider tests/dev/kvm_real_model_trial.py

ASMH_LEDGER_RUN is the trial's base reservation for its first process and `<base>-resume-<N>` for its N-th
continuation (N >= 1, each single use, N = the generations so far; checkpoint 21 cold review P1-3).
"""
from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable

import pickle
import signal
import threading
from dataclasses import replace

from asmh.core.api import SqliteStateStore, thaw
from asmh.evals import trial_resume as TR

ROOT = Path(__file__).resolve().parents[2]

# Checkpoint 21 re-review CP21-04: the paid run's FIRST act, before the trial's lock, its owner check, its keys, the
# rest of this module's imports, any fixture or model route: the process's execution identity must be trustworthy (a
# clean immutable checkout: content hashed to the commit's tree, no untracked or ignored input, no planted bytecode,
# no code in an output location; an interpreter whose sys.path, loaded modules, bytecode and loader variables are all
# inside that identity; asmh.evals.execution_identity), else the collection fails and nothing runs. Then every later
# import reads and writes bytecode only in a fresh private cache, so no __pycache__ file is read from here on.
EXECUTION = None
if os.environ.get("ASMH_LEDGER_RUN"):
    EXECUTION = TR.require_trusted_execution(ROOT)
    TR.isolate_bytecode()

from tests.dev import test_integration_flow as F  # noqa: E402
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401,E402 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import Evidence  # noqa: E402
from tests.dev.test_pi_composed import pi_image  # noqa: F401,E402 (fixture)
from tests.dev.trial_accounting import CONTEXT_MANAGEMENT, earlier_figures, earlier_generations, provider_total  # noqa: E402

# The models a dispatch may name (workflow input `model`), with their list prices in USD per million tokens
# (input, output[, long-prompt input, long-prompt output, long-prompt threshold]). An unknown model is refused.
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50, 0.50, 2.50, 100_000),     # as tools/pi_smoke.py
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}
# cache reads as a fraction of input (provider model pages, read 2026-12-15): 5% on Sonnet/Opus 5.5, else 10%
CACHE_READ = {"claude-sonnet-5-5": 0.05, "claude-opus-5-5": 0.05}
MODEL_ID = os.environ.get("ASMH_MODEL_ID") or "claude-haiku-5-5"
assert MODEL_ID in PRICES, f"unknown model {MODEL_ID!r}: add its list price to PRICES first"

# C05.2 model profiles of the dispatchable models: limits and features as the provider documents them
# (platform.claude.com/docs/en/models/<model>/overview, read 2026-12-15), never invented. Pricing is NOT taken from
# here: the profile is priced exactly as B's gateway charges (gateway_pricing), so usage records reconcile with the
# ledger. read_price_ratio is the documented cache-read ratio (5% on Sonnet/Opus 5.5, as B's gateway charges
# via Price.cache_read_factor).
DOCUMENTED = {
    "claude-haiku-5-5": {"context_window": 1_000_000, "max_output_tokens": 128_000, "read_price_ratio": 0.10},
    "claude-sonnet-5-5": {"context_window": 1_000_000, "max_output_tokens": 128_000, "read_price_ratio": 0.05},
    "claude-opus-5-5": {"context_window": 1_000_000, "max_output_tokens": 128_000, "read_price_ratio": 0.05},
}
assert set(DOCUMENTED) == set(PRICES)


def documented_profile(model_id: str, price, data_classes) -> dict:
    """The K5 model profile (validated) of a dispatchable model: provider-documented limits, gateway pricing."""
    from asmh.router.api import gateway_pricing, validate_profile
    doc = DOCUMENTED[model_id]
    profile = {
        "artifact_type": "ModelProfile", "schema_version": "1.0.0-draft.3",
        "project_id": "tsk_01J00000000000000000000000", "version": 1, "created_at": "2026-12-15T00:00:00.000Z",
        "produced_by": {"principal": {"id": "asmh-integration-owner", "kind": "service"}},
        "provider": "anthropic", "model_id": model_id, "model_version": model_id,
        "context_window": doc["context_window"], "max_output_tokens": doc["max_output_tokens"],
        "streaming": "TEXT_AND_TOOL_DELTAS", "tool_call_format": "ANTHROPIC_BLOCKS", "parallel_tool_calls": True,
        "reasoning": {"supported": True, "control": "EFFORT_LEVEL", "levels": ["low", "medium", "high", "xhigh", "max"]},
        "prompt_caching": {"supported": True, "mode": "EXPLICIT_BREAKPOINTS", "min_tokens": 512, "ttl_seconds": 300,
                           "read_price_ratio": doc["read_price_ratio"]},
        "inputs": ["TEXT", "IMAGE"], "structured_output": True, "cancellation": "STREAM_ABORT",
        "token_counting": "PROVIDER_REPORTED", "data_class_permissions": sorted(data_classes),
        "pricing": gateway_pricing(price),
        "conformance_probe_ref": f"documented:platform.claude.com/docs/en/models/{model_id}",
    }
    validate_profile(profile)
    return profile


# Every call holds the price of its longest possible answer until it ends, and a call that no longer fits ends the trial: the
# route's 64,000 kept a fifth of a USD 5 trial out of use. The longest answer of all paid runs so far had 13,126 tokens.
MAX_ANSWER_TOKENS = 40_000
INFLIGHT: dict = {}          # id -> {"started": epoch s, "max_tokens": n, "path": ...}: calls not settled yet (run 42)


def _watch_inflight(gw) -> None:
    """Run 42 (49908080832) ended NO_PROGRESS in DESIGN 15 minutes after its last SETTLED call: the report could not say
    whether a model call was still running. The gateway records a call only when it settles, so the harness notes each
    call's start (time, requested max_tokens) and drops it when it returns; what is left at the end is reported."""
    if getattr(gw, "_asmh_inflight_watch", False) or not callable(getattr(gw, "handle", None)):
        return
    inner = gw.handle

    def handle(path, headers, body, **kw):      # kw: B's aggregate reservation account (checkpoint 22 CP21-05)
        key = object()
        try:
            mt = json.loads(body).get("max_tokens")
        except (ValueError, AttributeError, TypeError):
            mt = None
        INFLIGHT[id(key)] = {"started": time.time(), "max_tokens": mt, "path": str(path)}
        try:
            return inner(path, headers, body, **kw)
        finally:
            INFLIGHT.pop(id(key), None)
    gw.handle = handle
    gw._asmh_inflight_watch = True


def model_prices() -> dict:
    from asmh.security.gateway import Price
    return {MODEL_ID: Price(*PRICES[MODEL_ID], **({"cache_read_factor": CACHE_READ[MODEL_ID]} if MODEL_ID in CACHE_READ else {}))}


def _real_model(budget: float, ledger_run: str, key_file: Path | None, calls: list, limits_budget: float | None = None,
                 *, protocol=None, later: bool = False,
                 before: tuple[str, float] | None = None) -> dict:
    """`budget`: this process's gateway cap. `limits_budget` (CP20-05): the ORIGINAL trial budget the project's and
    tasks' committed limits are sized from (default `budget`); a resume never resizes them from its own dispatch.
    `key_file` None: this process has no provider key; the calls go through the broker service, which has it (NFR-SE-03)
    and opens a session only for the owner's signed `protocol` (tests/dev/owner_protocol.OwnerProtocol) of this reservation;
    `later`: its session opens with the first call (tests/dev/paid_gateway.LaterBroker), for an arm that runs after another one,
    which is `before` (its reservation and budget) where that one has not ended."""
    from asmh.security.api import Budget
    from asmh.security.gateway import GatewayConfig
    from asmh.security.model_routes import ModelRoute
    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", model_prices(), budget,
                                                  lambda: key_file.read_text().strip() if key_file else "", max_output_tokens=MAX_ANSWER_TOKENS),
                       frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
    # cold review cp21 P1-1: the AUTHORITATIVE ledger is the protected governance ref's copy the workflow fetched to the
    # runner (ASMH_MODEL_LEDGER), never the dispatched checkout's file; the gateway re-reads it before every paid call
    # and checks the trial's exact reservation under the TRIAL purpose (asmh.security.reservation_rules)
    from asmh.security.api import RESERVATION_TRIAL
    ledger_path = os.environ.get("ASMH_MODEL_LEDGER", "")
    if not ledger_path:
        raise RuntimeError("ASMH_MODEL_LEDGER is not set: the trial reads the ledger only from the governance ref's copy")
    ledger = json.loads(Path(ledger_path).read_text())

    def tap(gateway_for):
        def build(req):
            g = gateway_for(req)
            calls.append(g)
            _watch_inflight(getattr(g, "gateway", g))
            return g
        return build
    # cold review 2 N2-02: ONE gateway Budget for this whole generation (this process), capped at its allowance
    # (`budget`; the dispatch budget on a first generation) and shared by every agent run's gateway, so the runs
    # together never spend more than the allowance the continuation reservation covers
    broker = None
    if key_file is None and later:
        from tests.dev.paid_gateway import LaterBroker
        broker = LaterBroker(ledger_run, budget if limits_budget is None else limits_budget, protocol, before)
    elif key_file is None:
        from tests.dev.protected_composition import SESSIONS, Broker
        broker = Broker(reservation=base_reservation(ledger_run), project=trial_project(ledger_run, None), budget_usd=budget if limits_budget is None else limits_budget,
                        prices=route.gateway.prices, protocol_review=getattr(protocol, "record", None), sessions=run_state(ledger_run) / SESSIONS)
    return {"broker": broker, "transports": {route.name: broker.transport} if broker else {}, "route": route, "ledger": ledger,
            "ledger_run": ledger_run, "tap": tap, "process_budget": Budget(budget),
            "ledger_path": Path(ledger_path), "reservation_purpose": RESERVATION_TRIAL,
            "budget_usd": budget if limits_budget is None else limits_budget,
            "model_id": MODEL_ID,
            "profile": documented_profile(MODEL_ID, route.gateway.prices[MODEL_ID], route.data_classes)}


def protocol_probe(rm: dict, calls: list, *, transports=None, kept: dict | None = None) -> dict:
    """One tiny real call before anything else of a paid generation: does the provider's CURRENT answer settle MEASURED? Trial run
    51758007523 learned in its first agent run that no answer did, booked USD 2.07 for three calls, and waited 25 minutes for starts
    the accounting refused. Same gateway, reservation and process budget as the runs; a streamed tool call, as they make. An answer
    that does not settle stops the generation here, with the reason (what the pinned protocol does not know).
    `kept` (the report) names the probe's spend also then: it belongs to no run, and every later accounting asks for it (FR-18-1)."""
    from asmh.security.api import RoutedGateway, RunRequirements
    g = RoutedGateway(rm["ledger_run"], RunRequirements(frozenset({"SOURCE_CODE"})), (rm["route"],), rm["ledger"],
                      dict(rm.get("transports") or {} if transports is None else transports),
                      ledger_path=rm["ledger_path"], reservation_purpose=rm["reservation_purpose"])
    g.gateway.budget = rm["process_budget"]
    calls.append(g)                                     # its spend is in the report like every other call's
    # as the agents call: thinking on by default (its tokens count) and no forced tool, which Claude 5.5 models answer with 400
    # (run 51793438541 stopped here on `tool_choice: any`)
    body = json.dumps({"model": rm["model_id"], "max_tokens": 1024, "stream": True, "tool_choice": {"type": "auto"},
                       "tools": [{"name": "answer", "description": "Give the answer.", "input_schema": {
                           "type": "object", "properties": {"sum": {"type": "integer"}}, "required": ["sum"]}}],
                       "messages": [{"role": "user", "content": "What is 2 + 2? Give the answer with the answer tool."}]}).encode()
    for wait_s in (5, 20, None):                        # a busy provider (429, 5xx) is asked again, twice at most
        status, _ctype, _body = g.handle("/v1/messages", {"content-type": "application/json"}, body)
        if wait_s is None or not (status == 429 or status >= 500) or not g.records or g.records[-1].usage_status not in ("ERROR", "COMPLETE"):
            break
        time.sleep(wait_s)
    last = g.records[-1]
    out = {"status": status, "usage_status": last.usage_status, "problem": last.usage_problem or last.refused or "",
           "usd": round(sum(r.charged_usd for r in g.records), 6), "protocol": last.usage_protocol}
    if status != 200:                                   # the probe's own fixed question: its refusal says nothing private
        out["answer"] = bytes(_body)[:400].decode("utf-8", "replace")
    if kept is not None:
        kept["protocol_probe"] = out
    if status != 200 or last.usage_status != "COMPLETE":
        raise RuntimeError(f"PROTOCOL PROBE: the provider gave no answer that settles measured, no agent run is started: {out}")
    return out


def paid(agent_side: dict) -> bool:
    """`drive_trial`'s agent side reaches the provider: a real-model composition whose upstream is not a scripted one."""
    return "scripted_upstream" not in (agent_side.get("real_model") or {"scripted_upstream": None})


def require_protected_runner(keys=None) -> None:
    """USD 0, before a paid trial opens (a refusal here uses no reservation): the owner's data-protection file is usable, every
    path it names and the trial states' lie on encrypted volumes, the wrapping keys are in a custody of their own that this
    process cannot read (SEC-09; a recovery of them is the owner's choice, CR-0106), and no plaintext working copy of an ended process is left in
    the temporary root (deleted first: this job holds the paid runner alone). The composed plane is checked again, in full,
    before the first call (`_data_protection`). ``keys``: the port to the key service (asmh.security.api RemoteWrappingKeys); without it
    a paid trial is refused, because this process would read the wrapping keys itself (owner choice A)."""
    from asmh.core.api import PolicyDenied, workdirs
    from asmh.evals import deployment as D
    from asmh.evals import key_recovery
    from asmh.security.api import clock_problem, unencrypted_paths
    doc, problems = D.data_protection_config_problems(os.environ.get(D.DATA_PROTECTION_ENV), checkout=ROOT,
                                                      key_files="own" if keys is None else "away")
    if not problems:
        workdirs.sweep(tempfile.gettempdir())
        left = workdirs.leftovers(tempfile.gettempdir())
        problems += [f"{len(left)} plaintext working copies stay in the temporary root ({left[0]}, ...)"] if left else []
        problems += unencrypted_paths({**{k: doc[k] for k in D.PATH_KEYS}, "temporary root": tempfile.gettempdir(),
                                       "trial states": run_state("reservation:any").parent})
        problems += key_recovery.problems(doc, keys=keys)
    problems += filter(None, [clock_problem()])                          # V-ZB-03: what a paid run writes is dated by this clock
    if problems:
        raise PolicyDenied("a paid generation needs data protection that holds; nothing was opened or spent: " + "; ".join(problems),
                           issues=list(problems))


def require_product_vm(artefacts: Path, rootfs: Path) -> dict:
    """USD 0, before a trial opens (a refusal here uses no reservation): the finished product would run where the reviewer accepts it.
    Chosen as the plane chooses it (asmh.verify.product_vm.engine_for of the verification executor), and one session really opens in
    its microVM and runs a container. Returns what it ran on."""
    from asmh.verify.api import PRODUCT_SESSION_IMAGES, RUNNER_IMAGE, engine_for, verification_executor
    engine = engine_for(verification_executor(artefacts=artefacts, rootfs=rootfs, require_microvm=True), PRODUCT_SESSION_IMAGES)
    session = engine.open([RUNNER_IMAGE])
    try:
        r = session.docker("run", "--rm", "--network", "none", "--cap-drop", "ALL", "--user", "10001:10001", session.image(RUNNER_IMAGE),
                           "python", "-c", "print('ran')")
        assert r.returncode == 0 and r.stdout.split() == [b"ran"], r
        facts = session.facts()
    finally:
        session.close()
    assert facts["isolation"] == "MICROVM", facts
    print(f"PRODUCT MICROVM: {facts['identity']}", flush=True)
    return facts


def _usage(p, run_ids) -> dict:
    """S1.14.4 on the real run: per-run usage records (priced from the pinned profile) against the ledger's settled
    model spend (AT-FR-EV-11, 1%). Reported, not asserted: a reconciliation problem is a finding, not a crash."""
    from asmh.api.api import owner_resolved, reconcile_run, usage_records_of
    from tests.dev.test_integration_flow import ReadViewOf
    out = {"records": 0, "problems": []}
    with p.store.read() as u:
        view = ReadViewOf(u)
        accepted = owner_resolved(view)
        for rid in run_ids:
            out["records"] += len(usage_records_of(view, rid))
            rec = reconcile_run(view, rid, profiles=getattr(getattr(p, "cp", None), "model_profiles", None), accepted=accepted)
            out["problems"] += [f"{rid}: {x}" for x in rec.problems]
    return out


def _accounting(p, report: dict, run_ids) -> dict:
    """CP33-IR07: provider money, the scripted double's notional usage and the project's budget, call by call."""
    from asmh.api.api import usage_records_of
    from tests.dev.test_integration_flow import ReadViewOf
    from tests.dev.trial_accounting import accounting
    with p.store.read() as u:
        view = ReadViewOf(u)
        records = {rid: usage_records_of(view, rid) for rid in run_ids}
        accepted = _accepted_calls(view)
    return accounting(records, report["model_provenance"], budget_account_usd=report["budget_account_usd"],
                      gateway_calls=report.get("calls") or (), usage_problems=report["usage"]["problems"],
                      probe_usd=float((report.get("protocol_probe") or {}).get("usd") or 0.0),
                      earlier=report.get("earlier_generations"), accepted_by_owner=accepted)


def _accepted_calls(view) -> list[str]:
    """The calls whose uncertain charge the owner accepted with a signed USAGE_RESOLUTION (CR-0074)."""
    from asmh.api.api import USAGE_RECORD, owner_resolved
    return [str(view.projection(f"record:{USAGE_RECORD}", rid).data["call_id"]) for rid in sorted(owner_resolved(view))]


def _settle_isolation(p, timeout_s: float = 120.0) -> None:
    """The microVM harvest writes the final isolation record after the VM exits (B's remove() grants the guest a grace
    to exit): wait, bounded, until no agent run's record is still BOOTING, so the report reads settled records."""
    import time
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with p.store.read() as u:
            booting = [r.entity_id for r in u.projections.list("record:run_isolation")
                       if (r.data or {}).get("status") == "BOOTING"]
        if not booting:
            return
        time.sleep(2)


def _diagnostics(p, op) -> dict:
    """What a development run needs to explain a stall: the proposals the agents made and what became of them, the
    approvals and the operator's decisions, and each run's final message (truncated; no model key or prompt)."""
    out: dict = {"approvals": [], "operator": [], "runs": [], "proposal_acks": []}
    with p.store.read() as u:
        out["approvals"] = [{"kind": a.data.get("kind"), "state": a.state} for a in u.projections.list("approval")
                            if a.data.get("project_id") == p.prj]
        for r in u.projections.list("record:run_result"):
            d = thaw(r.data)
            if d.get("project_id") != p.prj:
                continue
            res = d.get("result") or {}
            out["runs"].append({"task_kind": next((t.data.get("kind") for t in u.projections.list("task")
                                                   if t.entity_id == d.get("task_id")), None),
                                "status": res.get("status"), "outcome": d.get("outcome"),
                                "proposal_ids": res.get("proposal_ids"), "errors": d.get("errors"),
                                "final_message": str(res.get("final_message") or "")[:400]})
        for a in u.projections.list("record:proposal_ack"):
            d = thaw(a.data)
            if d.get("project_id") not in (None, p.prj):
                continue
            out["proposal_acks"].append({k: (str(v)[:400] if not isinstance(v, (int, float, bool)) else v)
                                         for k, v in d.items() if k not in ("body",)})
        kinds = {t.entity_id: t.data.get("kind") for t in u.projections.list("task")}
        # every tool call each run requested on the permission path (B2), in order: what a run spent its turns on
        out["trajectories"] = []
        for r in u.projections.list("record:run_trajectory"):
            d = thaw(r.data)
            ev = list(d.get("events") or ())
            out["trajectories"].append({"task_kind": kinds.get(d.get("task_id")), "run_id": d.get("run_id"),
                                        "calls": len(ev), "events": [f"{e.get('kind')} {str(e.get('value'))[:160]}"
                                                                     for e in ev[-60:]]})
        out["verification"] = {kind: [f"{r.entity_id} {r.state or ''} {json.dumps(thaw(r.data), default=str)[:600]}"
                                      for r in u.projections.list(f"record:{kind}")][:30]
                               for kind in ("verification_request", "verification_job")}
        # run 24: a build task failed verification four times and the report could not say why. Per build task:
        # the controller's obligation outcomes and failure classes (no detail text: it names protected tests),
        # the run outcome and gaps, the refusal and the failure class that routed it
        out["build_tasks"] = []
        for t in u.projections.list("task"):
            d = thaw(t.data)
            if d.get("project_id") != p.prj or d.get("kind") not in ("IMPLEMENTATION", "REPAIR"):
                continue
            obs = d.get("obligation_set") or {}
            out["build_tasks"].append({
                "task": t.entity_id, "state": t.state, "attempt": d.get("attempt"),
                "last_failure": d.get("last_failure"), "last_failure_class": d.get("last_failure_class"),
                "verification_refusal": d.get("verification_refusal"),
                "run_outcome": obs.get("run_outcome"), "gaps": [str(g)[:300] for g in obs.get("gaps") or []][:20],
                "observed": [{k: o.get(k) for k in ("obligation_id", "outcome", "level")}
                             for o in obs.get("observed") or [] if isinstance(o, dict)][:40],
                "failures": list(obs.get("failures") or [])[:40],
                "defect_reports": len(d.get("defect_reports") or []) if isinstance(d.get("defect_reports"), list)
                else d.get("defect_reports")})
        # run 27: four runs stuck STARTING then EXPIRED with no gateway request and no recorded error. The start
        # effects' failures live on the outbox rows (last_error, attempts, state): show every row that failed
        out["outbox_failures"] = [{"effect": i.effect, "state": i.state, "attempts": i.attempts,
                                   "last_error": str(i.last_error)[:600]}
                                  for i in u.outbox.items() if i.last_error or i.state not in ("DONE",)][:40]
        # run 30: integration refused J03 with no reason the report could show: each merge request's branches, status,
        # refusal and the merge-tree verification's outcome and run outcome
        out["merge_requests"] = [{"task": d.get("task"), "status": d.get("status"), "source_branch": d.get("source_branch"),
                                  "target_branch": d.get("target_branch"), "refusal": list(d.get("refusal") or [])[:10],
                                  "integration": None if not d.get("integration") else {
                                      "outcome": (d["integration"].get("record") or {}).get("outcome"),
                                      "run_outcome": d["integration"].get("run_outcome")}}
                                 for d in (thaw(m.data) for m in u.projections.list("record:merge_request"))
                                 if d.get("project_id", p.prj) == p.prj][:20]
        out["isolation_records"] = sorted(str((r.data or {}).get("status"))
                                          for r in u.projections.list("record:run_isolation"))
    tel = getattr(p, "telemetry", None)
    if tel is not None:                 # the runtime's own tool spans: also the proposal tools, which skip B2
        by_run: dict = {}
        for sp in list(tel.spans):
            a = sp.attributes
            if sp.name == "asmh.tool":
                by_run.setdefault(a.get("asmh.run_id"), []).append(
                    f"{a.get('asmh.tool.name')} exit={a.get('asmh.tool.exit_code')} bytes={a.get('asmh.tool.output_bytes')}"
                    + (f" {a.get('asmh.tool.proposal_kind')} {a.get('asmh.tool.proposal_status')}"
                       if a.get("asmh.tool.proposal_kind") else "")
                    + (" body_was_string" if a.get("asmh.tool.body_was_string") else "")
                    + (f" refusal={str(a.get('asmh.tool.refusal'))[:600]}" if a.get("asmh.tool.refusal") else ""))
            elif sp.name == "gen_ai.client":
                by_run.setdefault(a.get("asmh.run_id"), []).append(
                    f"model in={a.get('gen_ai.usage.input_tokens')} cache_read={a.get('asmh.usage.cache_read_tokens')} "
                    f"out={a.get('gen_ai.usage.output_tokens')}")
        out["tool_spans"] = {rid: {"calls": len(v), "last": v[-60:]} for rid, v in by_run.items()}
    if op is not None:
        out["operator"] = [{"kind": d.kind, "outcome": d.outcome, "reason": d.reason[:300],
                            "failed_checks": {k: v[:200] for k, v in d.checks.items() if v}} for d in op.log][:40]
    out["product_validation"] = _product_validation(p)
    out["defect_reports"] = _defect_reports(p)
    out["design"] = _design(p)
    out["system_verification"] = _system_verification(p)
    out["criteria"] = _criteria(p)
    out["protected_tests"] = _protected_tests(p)
    return out


def _left_to_people(rec) -> dict:
    """V-TCA-01: what a person still has to answer, with the words they are asked, and which tests stand on the owner's yes to an open question."""
    return {"pending_human": [dict(x) for x in rec.pending_human], "accepted_questions": [dict(x) for x in rec.accepted_questions]}


def _protected_tests(p) -> dict:
    """CR-0024 C1 (owner 2026-12-17): every protected test of the run, whether a human reviewed it semantically, and
    the verification controller's deterministic analysis and null-candidate results (no bodies). A development run's
    TEST_REVIEW is the CR-0012 operator's rule (AUTOMATED_RULE): its results are DEVELOPMENT evidence only and never
    satisfy qualification or acceptance (C2)."""
    from asmh.verify.api import CONTROLLER
    store = p.cp.protected_store_of(p.prj) if getattr(p.cp, "protected_store_of", None) else None
    if store is None:
        return {"tests": [], "without_human_semantic_review": [], "note": "no protected test store"}
    from asmh.evals.conductor import Conductor
    yes = {q["test"]: q for q in Conductor(p.cp, p.prj, human=None).accepted_questions()}
    rows = []
    for t in store.inventory(CONTROLLER, purpose="real-model trial report (CR-0024 C1)"):
        f = store.review_facts(CONTROLLER, t["handle"], purpose="real-model trial report (CR-0024 C1)")
        a, v = f.get("analysis") or {}, f.get("vacuity") or {}
        rows.append({"obligation": f.get("obligation_id"), "criterion": f.get("criterion"), "status": f.get("status"),
                     "semantic_review": f.get("semantic_review") or "NOT_REVIEWED",
                     "analysis_ok": a.get("ok") if a else None,
                     "analysis_failed": {k: str((c or {}).get("detail"))[:200] for k, c in (a.get("checks") or {}).items()
                                         if isinstance(c, dict) and c.get("ok") is False},
                     "vacuity": v.get("status") or "NOT_RUN",
                     # V-TCA-01: a check that passed with a question passed only for a person who answers it
                     "open_questions": [str(q)[:1000] for q in (*(a.get("review") or ()), *(v.get("review") or ()))],
                     "accepted_by": {k: yes[t["handle"]].get(k) for k in ("person", "approval")} if t["handle"] in yes else None})
    return {"tests": rows,
            "on_the_owners_yes": [f"{r['obligation']} ({r['criterion']}): {r['accepted_by']['person']}" for r in rows if r["accepted_by"]],
            "without_human_semantic_review": [f"{r['obligation']} ({r['criterion']}): {r['semantic_review']}"
                                              for r in rows if r["semantic_review"] != "HUMAN"],
            "note": "CR-0024: tests without a HUMAN semantic review are development evidence only; never qualifying"}


def _system_verification(p) -> list[dict]:
    """Run 37: the first run past P10 stalled after "system: VERIFIED UNVERIFIABLE" with no reason in the report. Each
    system verification record's outcome, candidate, criteria without level 2 evidence and gaps (no evidence bodies)."""
    out = []
    with p.store.read() as u:
        for r in u.projections.list("record:system_verification"):
            d = thaw(r.data)
            if d.get("project_id") != p.prj:
                continue
            out.append({"request_id": d.get("request_id"), "outcome": d.get("outcome"), "candidate": d.get("candidate"),
                        "criteria": len(d.get("criteria") or ()), "evidence": len(d.get("evidence") or {}),
                        "criteria_without_evidence": list(d.get("criteria_without_evidence") or ())[:40],
                        "gaps": [str(g)[:300] for g in d.get("gaps") or ()][:20], "verified_at": d.get("verified_at")})
    return out


def _criteria(p) -> list[dict]:
    """Run 37: the request's "$PORT when set" behaviour never reached an approved criterion. The APPROVED criteria texts
    (from the public trial request, not protected material), so a dropped behaviour is visible in the report."""
    from asmh.core.api import ReadView
    from asmh.verify.product_loop import criteria_texts
    with p.store.read() as u:
        texts = criteria_texts(ReadView(u), p.prj)
    return [{"id": cid, **{k: str(t.get(k) or "")[:300] for k in ("given", "when", "then")}}
            for cid, t in sorted(texts.items())]


def _design(p) -> dict:
    """Run 35 / capability register (D batch 67): what the verifier would make of the current design before P07 refuses
    unroutable obligations. Per obligation: tier, level, trigger kind, assertion operators, interfaces, criteria,
    launch settings and D's route (or the missing capability); plus the declared startup settings. Report only: the
    decision to refuse at DESIGN is taken on this evidence. No contract text, test bodies or examples."""
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView
    from asmh.sched.design_stage import approved_criterion_texts, compilation_of
    from asmh.verify.api import design_routes
    with p.store.read() as u:
        rec = current_design_record(ReadView(u), p.prj)
        comp, why = compilation_of(rec)
        texts = approved_criterion_texts(ReadView(u), p.prj)
    if comp is None:
        return {"problem": why}
    routes = design_routes(comp, criteria_texts=texts, phase=p.cp.deployed_phase)      # as P07 routes it (N2-13)
    obls = []
    for o in comp.get("test_obligations") or ():
        c = o.get("contract") if isinstance(o.get("contract"), dict) else {}
        route, reason = routes.get(o.get("id"), (None, None))
        obls.append({"id": o.get("id"), "tier": o.get("tier"), "level": o.get("level"),
                     "trigger": (c.get("trigger") or {}).get("kind") if isinstance(c.get("trigger"), dict) else None,
                     "operators": sorted({str(a.get("operator")) for a in c.get("assertions") or ()
                                          if isinstance(a, dict)}),
                     "interfaces": list(o.get("interfaces") or ()), "criteria": list(o.get("criteria") or ()),
                     "launch_settings": list(o.get("launch_settings") or ()), "route": route,
                     "unroutable": str(reason)[:300] if reason else None})
    return {"interfaces": [{"id": i.get("id"), "kind": i.get("kind")} for i in comp.get("interfaces") or ()],
            "configuration": [{k: e.get(k) for k in ("name", "type", "default", "required", "criteria")}
                              for e in comp.get("configuration") or () if isinstance(e, dict)],
            "said_then_withdrawn": thaw(rec.data).get("said_then_withdrawn") or [],       # V-RCA-02
            "obligations": obls}


REPORT_FIELDS = ("task_id", "report_no", "attempt", "criterion_ref", "failure_class", "error_class",
                 "observed_behaviour", "interface")


def _defect_reports(p) -> list[dict]:
    """Run 35: a build task failed four times on one criterion and every builder said it could not reproduce the
    failure; the report could not show what the builders were told. Each defect report of the project with exactly the
    sanitized fields the builder's context shows (K5 defect-report; observed_behaviour is capped at 600 by the schema),
    oldest first. Nothing else from the record: never test text."""
    out = []
    with p.store.read() as u:
        for r in u.projections.list("record:defect_report"):
            d = thaw(r.data)
            if d.get("project_id") != p.prj:
                continue
            out.append({k: (str(d[k])[:600] if isinstance(d.get(k), str) else d.get(k)) for k in REPORT_FIELDS})
    return sorted(out, key=lambda x: (str(x["task_id"]), x["report_no"] or 0))


def _product_validation(p) -> dict:
    """Runs 31 and 34 had a merge refused on a FAIL product-validation session with no reason in the report: each
    session's stage, verdict, reasons, lifecycle phases and journey verdicts, and each defect ticket's class, where,
    route and status. No reproduction steps, journey definitions or product evidence bodies."""
    def cut(x, n=300):
        return str(x)[:n]
    sessions, tickets = [], []
    with p.store.read() as u:
        for r in u.projections.list("record:product_validation_session"):
            d = thaw(r.data)
            if d.get("project_id") != p.prj:
                continue
            rec = d.get("record") or {}
            sessions.append({"order": d.get("order"), "session": rec.get("session"), "stage": rec.get("stage"),
                             "verdict": rec.get("verdict"), "reasons": [cut(x) for x in (rec.get("reasons") or [])[:10]],
                             "phases": rec.get("phases"),
                             "journeys": [{"id": j.get("id"), "verdict": j.get("verdict"), "reason": cut(j.get("reason", ""))}
                                          for j in rec.get("journeys") or [] if isinstance(j, dict)][:10]})
        for r in u.projections.list("record:defect_ticket"):
            d = thaw(r.data)
            if d.get("project_id") != p.prj:
                continue
            rec = d.get("record") or {}
            tickets.append({"ticket": d.get("ticket_id"), "status": d.get("status"), "stage": rec.get("stage"),
                            "class": rec.get("class"), "where": cut(rec.get("where"), 200), "route": rec.get("route"),
                            "mandatory": rec.get("mandatory")})
    return {"sessions": sorted(sessions, key=lambda x: x["order"] or 0), "defect_tickets": tickets}


def _evidence_classes(p, report: dict) -> dict:
    """The evidence classes this run reached, from committed state (never from the agents' claims)."""
    from asmh.sched.integration.controller import latest_verified_baseline
    base = latest_verified_baseline(p.eng, p.prj)
    with p.store.read() as u:
        merges = sorted(f"{m.data.get('target')}:{m.state}" for m in u.projections.list("side_effect_intent")
                        if m.data.get("project_id") == p.prj)
    increment = base is not None and int(base.get("sequence") or 0) >= 1
    classes = {"PROVIDER_CONNECTIVITY": report.get("model_calls", 0) > 0
               and set((report.get("model_provenance") or {}).values()) == {"PROVIDER"},
               "DIAGNOSTIC": True,
               "FUNCTIONAL_SDLC": increment and report.get("outcome") == "DONE",
               "QUALIFIED": False}
    order = ["QUALIFIED", "FUNCTIONAL_SDLC", "DIAGNOSTIC", "PROVIDER_CONNECTIVITY"]
    return {"evidence_classes": classes, "evidence_class": next((c for c in order if classes[c]), "NONE"),
            "verified_increment": {"baseline": base and {k: base.get(k) for k in ("sequence", "commit", "verified_commit",
                                                                                  "tree")},
                                   "merge_intents": merges}}


NOT_STARTED = {"REQUESTED", "NEGOTIATING", "STARTING", "REJECTED"}      # K2 run states before R04 (runtime.start_ack)


# Run 26 (49649101892): the service task passed independent verification, but the packaging criteria (build.sh,
# install.sh) need a tier 2 protected-test obligation (SR-01) that no phase 1 test mode can observe (D: BLACK_BOX only
# reaches the running service; IN_PROCESS evidence is CANDIDATE_REPORTED). Until the owner decides that conflict (CR
# draft), a development run may use the same request without its packaging sentence, to exercise integration and
# product validation. Every report names the variant; the default stays the full TRIAL_REQUEST.
SERVICE_ONLY_REQUEST = {"text": (
    "Build a small HTTP service in Python (standard library only). `server.py` listens on port 8080 (or $PORT when "
    "set) and answers GET /add?a=<integer>&b=<integer> with HTTP 200 and the JSON body {\"sum\": a+b}. A request with "
    "a missing or non-integer parameter gets HTTP 400. GET /health answers HTTP 200 once the service is ready. No "
    "other endpoints, no persistence, no authentication. Users: developers who call it from scripts.")}
# the workflow passes no variant input (protected file); CR-0018 decided the packaging conflict (gov 3594671), so the
# default is the full request again
DEFAULT_REQUEST_VARIANT = "full"


def request_variant() -> str:
    """The request this dispatch is for; the owner's approval names it (V-ZA-04), and a resume goes on with the same one."""
    variant = os.environ.get("ASMH_REQUEST_VARIANT", DEFAULT_REQUEST_VARIANT)
    assert variant in ("full", "service-only"), variant
    return variant


RESUME_SUFFIX = "-resume"          # a continuation is <base>-resume-<N> (N >= 1); the legacy <base>-resume is N 1
# CP20-05: what the session fixtures make in the state directory before the test body runs (the synthetic keys, after
# the owner check below); anything else in a directory without an identity record is unattributable state (the lock
# file, asmh.evals.trial_resume.LOCK_FILE, is always allowed)
KEPT_BEFORE_BEGIN = ("keys",)


def base_reservation(ledger_run: str) -> str:
    """The trial's complete (base) reservation: generation N >= 1 is dispatched on `<base>-resume-<N>`
    (checkpoint 21 cold review P1-3; asmh.evals.trial_resume.continuation_of)."""
    return TR.continuation_of(ledger_run)[0]


def trial_project(ledger_run: str, kept: str | None) -> str:
    """The trial's one project (CR-0098, DEC28-18): the one that its reservation stands for, which the owner's signature names. `kept`: what the
    trial's identity record says; a trial of another project does not go on."""
    from asmh.core.api import PolicyDenied
    from asmh.evals.protocol import project_of
    project = project_of(base_reservation(ledger_run))
    if kept not in (None, project):
        raise PolicyDenied(f"{base_reservation(ledger_run)} is for project {project}, and the kept trial is of {kept}: begin a new trial under a new reservation")
    return project


def is_resume(ledger_run: str) -> bool:
    return TR.continuation_of(ledger_run)[1] > 0


def whole_budget(ledger_run: str, dispatch_usd: float) -> float:
    """The whole trial's budget: ASMH_MODEL_BUDGET_USD is only what this generation may spend (V-P1B-01)."""
    return TR.whole_budget(run_state(ledger_run), reservation_id=ledger_run, dispatch_budget_usd=dispatch_usd)


def run_state(ledger_run: str) -> Path:
    """Checkpoint 19 review CP19-01: the whole state of one real-model trial stays on the runner, keyed by its BASE
    ledger reservation, so a trial that waits for a person can be resumed by a later job: the SQLite state store, B's
    evidence stores, D's persistent protected store, the product repository and work tree, the synthetic development
    keys and the carried world state (`carry-<generation>.pickle`). Generation N is dispatched on the reservation
    `<original>-resume-<N>` (each single use; every one maps back to this directory). The path stays short: AF_UNIX
    socket paths under the work tree must stay <= 107 bytes, so the name is a six-character digest prefix that proves
    nothing: the identity record inside (asmh.evals.trial_resume, CP20-05) names the complete reservation and is
    checked before anything kept there is used. Never uploaded. The rule is asmh.evals.trial_resume.state_dir_of (the
    $0 allowance step, tools/trial_allowance.py, finds the same directory)."""
    state = TR.state_dir_of(ledger_run)
    state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return state


# the synthetic development keys must be the same in the resuming process: the session fixtures read
# ASMH_DEV_KEY_ROOT (tests/dev/conftest.py), so it is set when this module is collected, before any fixture exists.
# Checkpoint 21 cold review P2-3: first this process takes the trial's exclusive lock and holds it until it exits
# (a second, concurrent dispatch on the same trial is refused here, before it reads or makes anything).
# CP20-05: then the directory's owner is checked (its identity record names the complete reservation, and a resume's
# continuation reservation must be the next unconsumed one), so no key kept for another reservation whose id shares
# the abbreviated state id is ever loaded or made there
STANDING_JOB_WAIT_S = 60.0           # V-RB-07: the hourly data-protection job holds an idle trial's lock for some seconds
PROCESS_LOCK = None
if os.environ.get("ASMH_LEDGER_RUN"):
    _LEDGER_RUN = os.environ["ASMH_LEDGER_RUN"]
    PROCESS_LOCK = TR.lock_state(run_state(_LEDGER_RUN), wait_s=STANDING_JOB_WAIT_S)
    TR.check_owner(run_state(_LEDGER_RUN), base_reservation(_LEDGER_RUN), resume=is_resume(_LEDGER_RUN),
                   preexisting=KEPT_BEFORE_BEGIN, reservation_id=_LEDGER_RUN if is_resume(_LEDGER_RUN) else None)
    if not os.environ.get("ASMH_DEV_KEY_ROOT"):
        os.environ["ASMH_DEV_KEY_ROOT"] = str(run_state(_LEDGER_RUN) / "keys")


# the trial's configuration and committed limits: part of its identity (a resume runs under the same ones)
TRIAL_ROUNDS = 1500
CONDUCTOR_OPTS = {"durable_limits": True}


def limits_problem(opts: dict, *, provider: bool = True) -> str | None:
    """CORE-03: why a trial under these conductor options would use its rounds up before its wall time. A wait uses one round per poll,
    and ROUND_LIMIT is final: the trial would end for good while a person still has time to answer, instead of being suspended."""
    poll, wall = (F.REAL_MODEL_POLL_S, F.REAL_MODEL_WALL_S) if provider else (F.SCRIPTED_PI_POLL_S, F.SCRIPTED_PI_WALL_S)
    poll, wall = float(opts.get("poll_s", poll)), float(opts.get("wall_limit_s", wall))
    return None if TRIAL_ROUNDS * poll >= wall else (f"{TRIAL_ROUNDS} rounds of {poll:g} s are {TRIAL_ROUNDS * poll:g} s, less than the wall limit of "
                                                     f"{wall:g} s: the rounds would run out while the trial waits (poll every {wall / TRIAL_ROUNDS:g} s or less often)")


def _pi_image_id(name: str) -> str | None:
    """The content id of the Pi runtime image `name` (None when Docker does not have it: a null runtime identity,
    which no trial begins or resumes on)."""
    pi = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", name], capture_output=True, text=True,
                        timeout=120)
    return (pi.stdout.strip() or None) if pi.returncode == 0 else None


def execution_environment(*, model_id: str, runtime: dict, config: dict) -> TR.Environment:
    """CP21-04: the environment with the harness and interpreter identity MEASURED from this checkout and this
    process (TR.measure_execution): the checkout as it is on disk and the interpreter that runs it; a trial begins
    and resumes only when both are trustworthy (TR.begin/TR.resume, before anything kept is loaded)."""
    harness, interpreter = TR.measure_execution(ROOT)
    return TR.Environment(harness=harness, model_id=model_id, runtime={**runtime, "interpreter": interpreter},
                          config=config)


def qa_config(acceptance) -> dict:
    """Who does QA, as part of a trial's identity: the labelled stand-in, or a person over a recorded suite (CP33-IR04)."""
    from tests.dev.acceptance_run import identity_of
    return {"dev_qa": True} if acceptance is None else {"dev_qa": False, "acceptance": identity_of(acceptance)}


def _environment(variant: str, artefacts: Path, rootfs: Path, pi_image: str, acceptance=None) -> TR.Environment:
    """CP20-05: what this process runs the trial under, compared with the trial's identity record on a resume: the
    harness commit and tree, the model, the runtime images and the verification environment (pinned Firecracker,
    guest kernel, D's trial rootfs and the image it was made from, the product microVM's rootfs), and the trial's
    configuration and limits.
    CP21-04: the harness identity covers every input in the checkout and the runtime the interpreter
    (execution_environment); a null runtime value (an image Docker does not have, a rootfs with no image id) is not
    an identity: refused."""
    image_id, product_vm = rootfs.parent / "image-id.txt", Path(os.environ.get("ASMH_PRODUCT_VM_ROOTFS") or os.devnull)
    runtime = {"pi_image": {"name": pi_image, "id": _pi_image_id(pi_image)},
               "firecracker": TR.file_sha256(artefacts / "firecracker"), "guest_kernel": TR.file_sha256(artefacts / "vmlinux"),
               "trial_rootfs": TR.file_sha256(rootfs),
               "product_vm_rootfs": TR.file_sha256(product_vm) if product_vm.is_file() else None,
               "trial_rootfs_image": image_id.read_text().strip() if image_id.is_file() else None,
               "python": platform.python_version()}
    return execution_environment(model_id=MODEL_ID, runtime=runtime,
                                 config={"request_variant": variant, "rounds": TRIAL_ROUNDS,
                                         "conductor_opts": CONDUCTOR_OPTS, "price": list(PRICES[MODEL_ID]),
                                         "cache_read": CACHE_READ.get(MODEL_ID), "pi": True,
                                         "merges": True, "persistent": True, **qa_config(acceptance)})


def _reconciliation(state: Path) -> tuple[dict | None, Path | None]:
    """CP20-05: an explicit reconciliation record the owner put on the runner, at $ASMH_RESUME_RECONCILIATION or
    <state>/reconciliation.json; None when there is none. Checkpoint 21 cold review 2 N2-08: it must be SIGNED
    (asmh-trial-reconciliation/2, tools/reviewer_cli.py reconcile --state <state>) by an ACTIVE registered
    OWNER_APPROVER key (cold review 3 N3-04); TR.resume verifies it against the PROTECTED governance ref's reviewer
    register (_reconciliation_trust) and the exact identity record, and refuses plain JSON, an edited, foreign-trial or
    replayed record."""
    path = Path(os.environ.get("ASMH_RESUME_RECONCILIATION") or state / "reconciliation.json")
    if not path.is_file():
        return None, None
    try:
        return json.loads(path.read_text()), path
    except ValueError as exc:
        raise TR.TrialStateError(f"reconciliation record {path.name} is not valid JSON: {exc}") from None


def _governance_register():
    """Cold review 3 N3-04: the reviewer register every owner signature of this trial is verified against (a
    reconciliation, the person's source review): the copy the workflow fetched from the PROTECTED governance ref
    (refs/remotes/origin/governance/phase1-controls:governance/reviewers/register.json) to $RUNNER_TEMP, named by
    $ASMH_REVIEWER_REGISTER. Never ROOT/governance/reviewers/register.json: the dispatched checkout is whatever branch
    was dispatched, so a key added there would sign. Missing, or a path inside the checkout: TR.TrialStateError."""
    return TR.governance_register(os.environ.get(TR.REVIEWER_REGISTER_ENV), checkout=ROOT)


def _reconciliation_trust(rec_doc: dict | None):
    """The register a signed reconciliation is verified against: the protected governance ref's reviewer register
    (_governance_register; None when there is no reconciliation to verify). Fail closed: with a reconciliation on the
    runner and no governance register the resume is refused before anything is loaded or written: nothing the record
    states takes effect (remove it to resume with the lost process charged its whole allowance; an environment change
    stays refused)."""
    from asmh.evals.reviewers import ReviewerTrust
    if rec_doc is None:
        return None
    return ReviewerTrust(_governance_register())


def _source_review(report: dict):
    """CR-0017 part 2 (owner card 2026-12-16): the person reviews the source of a run with prohibitions on this runner.
    Packets go to $ASMH_SOURCE_REVIEW_DIR (default ~/asmh-source-reviews/<run>); the person signs with their own
    registered key on their OWN machine from a copy of the packet folder and copies only decision.json back
    (checkpoint 24 CP23-05: never `source-review --wait` with the key on this runner). Cold review 3 N3-04: the register is the PROTECTED
    governance ref's (_governance_register), never the dispatched checkout's. Phase 2: every other approval the operator
    leaves open (design mapping, architecture selection, tier 1 tests, escalations ...) is decided by a person the same way,
    under <review dir>/approvals (asmh.evals.approval_review); unanswered, the trial ends AWAITING_HUMAN and resumes."""
    from asmh.evals.approval_review import ApprovalReviewPort
    from asmh.evals.reviewers import ReviewerTrust
    root = Path(os.environ.get("ASMH_SOURCE_REVIEW_DIR") or Path.home() / "asmh-source-reviews")
    review_dir = Path(report["source_review_dir"]) if report.get("source_review_dir") else \
        root / f"run-{os.environ.get('GITHUB_RUN_ID') or 'local'}"
    trust = ReviewerTrust(_governance_register())
    report["source_review"] = {"dir": f"~/{review_dir.relative_to(Path.home())}" if review_dir.is_relative_to(Path.home())
                               else str(review_dir), "wait_s": F.SOURCE_REVIEW_WAIT_S}

    def log(line: str) -> None:
        with open(root / "LOG.txt", "a", encoding="utf-8") as f:
            f.write(line + "\n")
    root.mkdir(parents=True, exist_ok=True)
    return ApprovalReviewPort(review_dir, trust, log=log)


REQUIREMENT_REVIEW_DIR = "requirement-review"     # under the trial's state directory (TB-2), outside every sandbox


def _requirement_review(report: dict, state: Path):
    """Checkpoint 23 TB-2 (C06.7, FR-RQ-13): the owner's channel for the stakeholder map and the REQUIREMENT_REVIEW of
    a real run, in the pattern of the source review: the plane's `signed_requirement_review` maintenance job
    (ControlPlane.requirement_review_dir) writes the packets to <state>/requirement-review/<project>/ on the runner and
    ingests the owner's files signed with their own OWNER_APPROVER key (tools/reviewer_cli.py stakeholder-map /
    requirement-review), verified against the PROTECTED governance ref's reviewer register (_governance_register: never
    the run's files or the dispatched checkout). Until they verify the project waits at REQUIREMENTS and the trial
    ends AWAITING_HUMAN, kept resumable; the next generation (or this one, while it waits) ingests them."""
    from asmh.evals.api import RequirementReviewChannel
    from asmh.evals.reviewers import ReviewerTrust
    review_dir = state / REQUIREMENT_REVIEW_DIR
    channel = RequirementReviewChannel(review_dir, ReviewerTrust(_governance_register()))
    review_dir.mkdir(mode=0o700, exist_ok=True)
    from asmh.evals.requirement_review import LEDGER_DIR
    (review_dir / LEDGER_DIR).mkdir(mode=0o700, exist_ok=True)       # CP23-05: owner decisions imported once
    report["requirement_review"] = {"dir": str(review_dir), "owners": sorted(channel.principals)}
    return channel


DATA_ADMISSION_DATASET = {"description": "the trial's own request (synthetic) and the product built from it",
                          "source": "tests/dev/kvm_real_model_trial.py"}
DATA_ADMISSION_WAIT_S = 900.0             # beside the trial's own wall limit: an attended trial's job has room for both


def _data_admission(report: dict, state: Path, channel, *, owner_only: bool = False, acceptance: dict | None = None):
    """SW4-07 (CR-0029; owner decision 21 of 2026-12-27): the project's data are admitted only by the owner's own signed file, put at
    <state>/data-admission/<project>/admission.json while this generation waits ($ASMH_DATA_ADMISSION_WAIT_S, before its first
    model call; tools/owner_round.py brings it). `owner_only` (a paid generation, or one that requires data protection): always.
    Any other generation is a labelled development one: the driver's synthetic owner key admits its synthetic request, and the
    report says so, unless ASMH_DATA_ADMISSION=owner."""
    from asmh.evals.api import DataAdmissionChannel
    mode = os.environ.get("ASMH_DATA_ADMISSION") or ("owner" if owner_only else "synthetic")
    if mode not in ("synthetic", "owner"):
        raise RuntimeError(f"ASMH_DATA_ADMISSION is owner or synthetic, not {mode!r}")
    if mode == "synthetic":
        if owner_only:
            raise RuntimeError("a paid or protected generation takes only the owner's own signed data admission, not a synthetic one")
        return None
    if channel is None or not channel.principals:
        raise RuntimeError("ASMH_DATA_ADMISSION=owner needs the governance register's owners (the requirement review channel)")
    dataset = DATA_ADMISSION_DATASET if acceptance is None else {
        "description": f"the task of the independent acceptance suite {acceptance['name']} (synthetic) and the product built from it",
        "source": "governance/acceptance-suites.json"}
    return DataAdmissionChannel(state / "data-admission", provenance="SYNTHETIC_FIXTURE", dataset=dataset,
                                wait_s=float(os.environ.get("ASMH_DATA_ADMISSION_WAIT_S") or DATA_ADMISSION_WAIT_S))


def _admission_signer(cp, project: str, channel) -> tuple[dict, dict | None, bool]:
    """(who signed the project's committed admission, that key's entry in the plane's register, whether it is a synthetic one: not
    a key of the register this driver was given)."""
    from asmh.evals.reviewers import OWNER_APPROVER
    with cp.store.read() as u:
        rec = u.projections.get("record:data_admission", project)
    by = thaw(rec.data)["statement"]["body"]["attested_by"] if rec is not None else {}
    known = (by.get("identity"), OWNER_APPROVER, by.get("key_id"))
    entry = cp.reviewer_trust.register.find(*known) if rec is not None and cp.reviewer_trust is not None else None
    return by, entry, rec is not None and (channel is None or channel.trust.register.find(*known) is None)


def _synthetic_owners(p, channel) -> list[dict]:
    """The PUBLIC register entry of the synthetic key that admitted the project's data, for the next process: that key exists only
    in the process that made it, and the admission is verified again at every use, so without the entry no resume could make a
    model call. Kept in the trial's authenticated carry. Never an entry of the governance register: a key revoked there must stop."""
    _, entry, synthetic = _admission_signer(p.cp, p.prj, channel)
    return [dict(entry)] if synthetic and entry is not None else []


def _known_synthetic_owners(cp, entries) -> None:
    from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust
    for e in entries:
        t = cp.reviewer_trust
        if t is None:
            cp.reviewer_trust = ReviewerTrust(ReviewerRegister([e]))
        elif t.register.find(e["identity"], OWNER_APPROVER, e["key_id"]) is None:
            cp.reviewer_trust = ReviewerTrust(t.register.add(e), list(t._keys.values()))


def _admission_report(cp, project: str, channel) -> dict:
    by, _, synthetic = _admission_signer(cp, project, channel)
    return {"attested_by": by, "key": "SYNTHETIC (made by the driver for its synthetic request)" if synthetic else "GOVERNANCE",
            "problems": cp.data_admission_problems(project)}


def _requirement_review_report(report: dict, channel, project: str | None, state: Path) -> None:
    """What the owner must sign now, with the exact reviewer_cli commands: in the report (the job log prints it) and in
    <review dir>/OWNER-STEPS.txt on the runner. Packets and commands only: no key, no requirement text."""
    steps = channel.owner_steps(project) if project else []
    report.setdefault("requirement_review", {}).update(owner_steps=steps)
    if steps:
        # checkpoint 24 / CP23-05: the owner's key never comes to this runner (or the builder machine)
        lines = [f"The trial waits for the owner's requirement review ({len(steps)} step(s)). Your OWNER_APPROVER key "
                 "stays on your own machine: never put it on this runner. For each step: (1) ON THIS RUNNER run the "
                 "export command (no key) and note the request_digest it prints; (2) copy the request file to your own "
                 "machine; there run verify-request and the sign-offline command with REQUEST_DIGEST set to that "
                 "digest (it shows the packet, asks for every item and the confirmation phrase); (3) copy ONLY the "
                 "signed decision back to the path shown and ON THIS RUNNER run the import command (register, scope, "
                 "expiry and single-use checks); then dispatch the resume (<reservation>-resume-<N>) or let the "
                 "waiting run take it:"]
        for s in steps:
            if s.get("problem"):
                lines.append(f"  [{s['step']}] nothing to sign yet: {s['problem']}")
                continue
            lines += [f"  [{s['step']}] on the runner:        {s['export']}",
                      f"  [{s['step']}] transfer out:         {s['transfer_out']}",
                      f"  [{s['step']}] on your own machine:  {s['sign_offline']}",
                      f"  [{s['step']}] transfer back to:     {s['transfer_back']}",
                      f"  [{s['step']}] on the runner:        {s['import']}"]
    else:
        lines = ["Nothing for the owner to sign in the requirement review now."]
    # checkpoint 27 / CP26-01: an ambiguous owner-decision delivery is never repeated by itself: shown to the owner
    esc = channel.owner_escalations(project) if project and hasattr(channel, "owner_escalations") else []
    report["requirement_review"]["owner_escalations"] = esc
    for e in esc:
        lines.append(f"  [ESCALATED delivery {e['request_id']} -> {e['out']}] {e['escalation_delivery']}: "
                     f"{e['escalation']}. {e['next']}")
    from asmh.evals.review_files import write_text_atomic
    write_text_atomic(Path(channel.review_dir) / "OWNER-STEPS.txt", "\n".join(lines) + "\n")
    for line in lines if steps or esc else ():
        print(f"REQUIREMENT REVIEW: {line}", flush=True)


def test_one_real_model_composed_trial_in_microvms(producer, verifier, policy_trust, signed_base, tmp_path,  # noqa: F811
                                                   pi_image, monkeypatch):
    """One real-model composed trial. The workflow runs this whole file, so the reservation decides the mode: a
    dispatch on `<original reservation>-resume-<N>` (after the person signed) RESUMES the waiting trial (CP19-01) as its
    generation N: a new process composes a fresh plane on the trial's own files (run_state), C02.7 recovery first,
    and drives the SAME project on; the project's committed budget account stays the hard cap on the total and the
    conductor's limits continue. Any other reservation starts a new trial (refused if that reservation already has
    one)."""
    _drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image)


def _pi_carry(p, agents) -> dict:
    """What a real-model trial carries to its next process: the project and the plane's clock. Agent tasks run on C's
    Pi runtime (repositories from the runtime, never p.repos), so the model double's memory stays empty."""
    return {"project": p.prj, "clock": p.clock,
            "agents": {"repos": dict(p.repos), "done": set(), "outputs": {}, "results": {}}}


def _drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image, acceptance=None,
           program=None, plane_kw=None, finish=None):  # noqa: F811
    """`program`: the driver's own file, which the owner's signed protocol names (None: this one, or E07's for an acceptance trial).
    `plane_kw`: what a driver of a later phase composes its plane with (F.trial's own parameter), e.g. {"deployed_phase": 5, "enabled_phase": 5};
    None: today's run. `finish(p, report)`: what a driver takes out of the plane once the run's outcome stands in the report (drive_trial)."""
    # checkpoint 22 FEVALS-05 (owner 2026-12-18): a first generation AND every continuation (<base>-resume-<N>) of the
    # paid trial runs only after a fresh passing $0 replay of the current checks of this commit in this dispatch
    # (tools/replay_checks.py records it; asmh.evals.replay_gate), before the trial is opened or anything is spent
    # checkpoint 23 CP23-06: bound to this generation's reservation, run attempt, runner and the current governance;
    # the trial's paid composition (test_integration_flow.PiRuntime) checks it again before anything paid is composed
    from asmh.evals.replay_gate import require_gate_pass
    require_gate_pass(repo=ROOT, reservation=os.environ.get("ASMH_LEDGER_RUN"))
    if acceptance is None:          # the development QA stand-in below: never for a reservation with an independent suite
        from tests.dev.acceptance_run import refuse_recorded_suite
        refuse_recorded_suite(base_reservation(os.environ["ASMH_LEDGER_RUN"]))
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])        # this dispatch's budget (a resume's is capped below)
    ledger_run = os.environ["ASMH_LEDGER_RUN"]
    assert 0 < budget <= 10.0, "a development run stays within the owner's USD 10 per-run approval (2026-12-15 14:02 UTC)"
    from tests.dev import protected_composition as PC
    # where the broker service is set up, and for a protected trial always, the provider's key is the broker's alone
    key_file = None if acceptance is not None or PC.zones_deployed() else \
        Path(os.environ.get("ASMH_MODEL_KEY_FILE", Path.home() / ".config/asmh/anthropic-api-key"))
    assert key_file is None or key_file.is_file(), "the model key lives only on the self-hosted runner"
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    _governance_register()      # N3-04: no governance reviewer register, no trial (refused before the trial opens)
    # CP32 final closure, "Policy activation": paid use only under the OWNER-SIGNED base bundle, verified against the
    # protected governance ref's policy signers' register (tests/dev/owner_policy.py), never the synthetic development
    # keys (tests/dev/policy_fixtures.py); refused before the trial opens or anything is spent
    from tests.dev.owner_policy import owner_signed_policy
    owner_trust, owner_bundle, activation = owner_signed_policy()
    from tests.dev.owner_protocol import PaidRun, owner_signed_protocol
    # EV2-09, CR-0098: signed for exactly this run (candidate, policy, budget, program, model), or it does not open
    whole = whole_budget(ledger_run, budget)
    protocol = owner_signed_protocol(PaidRun(base_reservation(ledger_run), whole, program or (
        "tests/dev/kvm_real_model_trial.py" if acceptance is None else "tests/dev/kvm_real_e07_trial.py"),
                                             MODEL_ID, {"request": request_variant()}))
    PC.with_deployed_keys(require_protected_runner)
    require_product_vm(artefacts, rootfs)
    prechecks = None
    if acceptance is not None:          # E07 (owner decisions 5 and 12, 2026-12-27), before the trial opens or anything is spent
        PC.require_qualified_verifier(PC.ServiceExecutor())
        prechecks = PC.protected_prechecks(reservation=base_reservation(ledger_run), budget_usd=whole, allowance_usd=budget, prices=model_prices(),
                                           protocol=protocol)

    def plane(allowance: float, trial_budget: float, gateways: list) -> dict:
        return {"pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs}, **({"plane_kw": dict(plane_kw)} if plane_kw else {}),
                "real_model": _real_model(allowance, ledger_run, key_file, gateways, limits_budget=trial_budget, protocol=protocol)}
    report = drive_trial(ledger_run=ledger_run, budget=budget, state=run_state(ledger_run),
                         report_path=Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "real-model-trial.json")),
                         producer=producer, verifier=verifier, policy_bundle=(owner_trust, owner_bundle),
                         monkeypatch=monkeypatch,
                         environment=lambda variant: _environment(variant, artefacts, rootfs, pi_image, acceptance),
                         plane=plane, carry_of=_pi_carry,
                         process={"github_run": os.environ.get("GITHUB_RUN_ID")}, policy_activation=activation,
                         anchor_witness=owner_checkpointed_anchor_problems, acceptance=acceptance, protocol=protocol,
                         prechecks=prechecks, finish=finish)
    resume, allowance, trial_budget = is_resume(ledger_run), report["budget_usd"], report["trial_budget_usd"]
    assert resume or report["model_calls"] > 0, report
    # the adapter records a run's provenance when it starts the run, before any model call (asmh/adapters/pi/adapter.py):
    # only a run the trial ended before it started may lack it (run 13: the DESIGN run requested as the wall limit hit)
    unrecorded = report["runs_unrecorded"]
    assert set(report["model_provenance"].values()) <= {"PROVIDER", "UNRECORDED"}, report["model_provenance"]
    assert set(unrecorded.values()) <= NOT_STARTED, unrecorded
    assert "PROVIDER" in report["model_provenance"].values(), report["model_provenance"]
    assert report["charged_usd"] <= allowance, (report["charged_usd"], allowance)
    assert float(report.get("charged_usd_cumulative") or 0.0) <= trial_budget + 1e-6, report.get("charged_usd_cumulative")
    assert microvm_problems(report) == [], microvm_problems(report)
    # CP33-IR07: provider money, usage records and budget account agree call by call, over every generation of the trial
    assert (report.get("accounting") or {}).get("ok") is True, (report.get("accounting") or {}).get("problems", "no accounting")
    thaw(report)
    return report


def microvm_problems(report: dict) -> list[str]:
    """CP33-IR01: every agent run, every verification attempt and every whole-product session of the trial ran in a microVM, judged one
    by one from `isolation_detail` (`isolation` holds only the distinct classes, so one MICROVM hid the others). A finished trial has
    at least one of each; a generation that waits for a person is judged on what it executed. A run the plane never started has no
    isolation record and is not an execution. A container is never accepted here (reviewer decision, Dec 26 2026)."""
    from asmh.evals.api import isolation_problems
    done = report.get("outcome") == "DONE"
    idle = [r for r, state in (report.get("runs_unrecorded") or {}).items() if state in NOT_STARTED]
    return isolation_problems(report.get("isolation_detail") or {}, not_started=idle,
                              needs=("run", "attempt", "verification", "product-session") if done else ())


def owner_checkpointed_anchor_problems(state: Path, reservation: str) -> list[str]:
    """CR-0070 (E02 external rollback witness) for a paid resume: the trial store's log anchor against the latest anchor
    summary under the owner's signed archive chain checkpoint (the governance ref's list the workflow fetched,
    $ASMH_ARCHIVE_CHECKPOINTS, verified against the governance reviewer register): asmh.evals.trial_resume
    anchor_rollback_problems."""
    from asmh.evals import late_recovery as LR
    from asmh.evals import replay_gate as RG
    from asmh.evals import run_archive as RA
    from asmh.evals.reviewers import ReviewerTrust
    records, probs = RG.governance_checkpoints(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)
    if probs:
        return list(probs)
    anchor = TR.log_anchor_of(state, reservation)
    cp, probs = RA.checkpointed_log_anchor(RG.paid_archive_root(), anchor.store_id, checkpoints=records,
                                           trust=ReviewerTrust(_governance_register()))
    if probs:
        return list(probs)
    if (cp or {}).get("store_head"):                           # CR-0094: a killed generation, stated late and signed
        off = RG.late_recovery_problems(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)
        if off:
            return off
    return TR.anchor_rollback_problems(LR.local_anchor(state, reservation, cp), cp)


def _open_generation(state: Path, *, ledger_run: str, budget: float, environment, process: dict,
                     anchor_witness=None):
    """Begin the trial (base reservation) or resume it (continuation reservation): every identity, continuation,
    environment and budget check of asmh.evals.trial_resume runs BEFORE any carried state is loaded. On success the
    record is RUNNING for this process (and only then must this process finalize it). A resume opens the trial
    store first: its hash-chained project budget account is the spend authority weighed against the record."""
    reservation, n = TR.continuation_of(ledger_run)
    if n == 0:
        variant = request_variant()
        meta = TR.begin(state, reservation=reservation, env=environment(variant), budget_usd=budget, process=process,
                        preexisting=KEPT_BEFORE_BEGIN)
        return {"meta": meta, "res": None, "carry": None, "variant": variant, "trial_budget": budget,
                "allowance": budget, "store": None, "reconciliation": None}
    kept = TR.read_record(state)
    if not (state / "trial.db").is_file():
        raise TR.TrialStateError("no kept trial store for this reservation")
    variant = kept["config"].get("request_variant")
    if variant != request_variant():
        raise TR.TrialStateError(f"refused: resume: the trial is for the request {variant!r}, this dispatch for {request_variant()!r}")
    if anchor_witness is not None:
        # CR-0070 (E02): the kept store's log anchor must not be behind the anchor the owner's signed archive chain
        # checkpoint fixed (a rollback of store, anchor and witness together passes every local check)
        problems = anchor_witness(state, reservation)
        if problems:
            raise TR.TrialStateError("refused: resume: " + "; ".join(problems))
    rec_doc, rec_path = _reconciliation(state)
    store = SqliteStateStore(state / "trial.db")
    try:
        res = TR.resume(state, reservation=reservation, reservation_id=ledger_run, env=environment(variant),
                        dispatch_budget_usd=budget, process=process, reconciliation=rec_doc,
                        store_spent_usd=TR.store_spend_of(store), trust=_reconciliation_trust(rec_doc))
    except BaseException:
        store.close()
        raise
    return {"meta": res.record, "res": res, "carry": res.carry, "variant": variant, "trial_budget": res.budget_usd,
            "allowance": res.allowance_usd, "store": store, "reconciliation": rec_path}


def drive_trial(*, ledger_run: str, budget: float, state: Path, report_path: Path, producer, verifier,  # noqa: F811
                policy_bundle, monkeypatch, environment, plane, carry_of, source_review=None,
                rounds: int | None = None, provider: bool = True, conductor_opts: dict | None = None, process: dict | None = None,
                requirement_review=None, policy_activation: dict | None = None, anchor_witness=None,
                data_protection_required: bool = False, acceptance: dict | None = None, protocol=None,
                prechecks: dict | None = None, finish: Callable[[Any, dict], None] | None = None) -> dict:
    """One generation of a persistent development trial, everything but the KVM/provider specifics (checkpoint 21
    cold review P2-2: a $0 scripted kill-and-resume drives this same code, tests/dev/cp21_trial_drive_drill.py).

    `environment(variant)` -> TR.Environment; `plane(allowance, trial_budget, gateways)` -> the agent side of F.trial
    (the real model on Pi in microVMs, or nothing: the scripted double); `carry_of(p, agents)` -> what the next
    process carries (None: keep the previous); `source_review(report)` -> the source review port;
    `requirement_review(report, state)` -> the owner's requirement review channel (TB-2; default
    _requirement_review: the governance register and <state>/requirement-review; None from it: the scripted
    DEVELOPMENT stand-ins of a $0 drill). Data protection that is not composed or does not hold refuses the generation
    before anything is spent (phase 1 review of 5438de11, P1) when the agent side reaches the provider (`paid`) or the
    driver asks for it (`data_protection_required`: the protected free run); a paid generation's tiny first call
    (`protocol_probe`) comes only after that check, the plane's durable recovery against its signed anchor, the policy activation
    and the reservation check passed (`pre_call_checks`, independent review CP33-IR02).
    `provider` False: the scripted double on Pi, whose default limits differ (limits_problem).
    `acceptance` (tests/dev/acceptance_run.acceptance_for, independent review CP33-IR04): the independent reviewer's task and checks
    instead of the driver's own request, and the QA person's signed manifest instead of the development stand-in. Such a trial is a
    PROTECTED one: its evidence is signed by the deployed signer zone (tests/dev/protected_composition.SignerZone), never by the
    fixture keys behind `producer` and `verifier`, and a paid one needs a verifier qualification in force. `prechecks`: what the
    driver showed before the trial opened, for the report.
    `protocol` (tests/dev/owner_protocol.OwnerProtocol, owner decision EV2-09): the owner's signed review of the evaluation protocol
    for this reservation; a paid generation without it makes no provider call. None: a development run on a synthetic review.
    `finish(p, report)`: called once the run's outcome is in the report and before the stores close, also after a failure; its own error is
    reported (`finish_error`) and changes neither outcome nor spend. None: nothing.

    Order (P2-3): this process takes the trial's exclusive lock; the generation opens (record RUNNING only if every
    check passed); from then on EVERY step runs inside the try whose finally ends the generation in order: a failure
    before any model call is an orderly STOPPED with no spend (resumed as ORDERLY_STOP), never an abrupt loss. After
    a resume the carried plane clock is reconciled with the store's latest committed event (P2-2)."""
    conductor_opts = dict(CONDUCTOR_OPTS if conductor_opts is None else conductor_opts)
    if rounds is None:              # a driver; a $0 drill states its own rounds and runs on a scripted clock
        if why := limits_problem(conductor_opts, provider=provider):
            raise ValueError(f"refused before the trial opens: {why}")
        rounds = TRIAL_ROUNDS
    source_review = source_review or _source_review
    requirement_review = requirement_review or _requirement_review
    key = TR.key_file()
    assert not key.resolve().is_relative_to(ROOT), "the trial-state key never lives in the repository"
    reservation = base_reservation(ledger_run)
    report: dict = {"format": "asmh-real-model-trial/1", "commit": os.environ.get("GITHUB_SHA"), "model": MODEL_ID,
                    "dispatch_budget_usd": budget, "ledger_run": ledger_run,
                    "qualification": "DEVELOPMENT (not qualified: no preregistration, authorization or held-out grading)",
                    "qa_manifest": "DEVELOPMENT QA stand-in: request-derived checks; each check names only the criteria it observes (RM-44)",
                    "qa_verdict": "NONE: a stand-in wrote the manifest, so nobody can sign a QA PASS for this run",
                    "protocol_review": protocol.as_report() if protocol is not None else
                    {"key": "SYNTHETIC (labelled free development run)", "scope": []},
                    "run_state": f"{state.parent.name}/{state.name} (kept on the runner for a resume; never uploaded)"}
    report["context_management"] = dict(CONTEXT_MANAGEMENT)
    if acceptance is not None:
        report["qa_manifest"] = "signed by the QA person for this project's requirements and design, over an independent suite"
        report["qa_verdict"] = "NOT SIGNED: only the QA person decides it, after the run, on its evidence packet"
    report.update(prechecks or {})
    if policy_activation is not None:           # which signed policy was in force (digest and signers; no secret)
        report["policy_activation"] = dict(policy_activation)
    process = {"ledger_run": ledger_run, **dict(process or {}), "dispatch_budget_usd": budget}
    lock = TR.lock_state(state, wait_s=STANDING_JOB_WAIT_S)
    try:
        age, read_from = job_clock()
        report["orderly_stop"] = {"job_age_s": None if age is None else round(age), "read_from": read_from}
        if read_from == "assumed":           # reviewer, 1 Jan 2027: the run itself checks it, before the trial opens and anything is spent
            require_job_clock()
        with OrderlyStop(None if age is None else STOP_AFTER_JOB_START_S - age) as stop:
            g = _open_generation(state, ledger_run=ledger_run, budget=budget, environment=environment, process=process,
                                 anchor_witness=anchor_witness)
            _run_generation(g, report, ledger_run=ledger_run, reservation=reservation, state=state,
                            report_path=report_path, producer=producer, verifier=verifier, policy_bundle=policy_bundle,
                            monkeypatch=monkeypatch, plane=plane, carry_of=carry_of, source_review=source_review,
                            rounds=rounds, conductor_opts=conductor_opts, requirement_review=requirement_review,
                            data_protection_required=data_protection_required, acceptance=acceptance, protocol=protocol,
                            witnessed=anchor_witness is not None, stop=stop, finish=finish)
    finally:
        lock.release()
    if report.get("resume_blocked"):
        # CORE-01: never a green job over a trial that looks resumable and is not
        raise TR.TrialStateError("this generation did not finish and cannot be resumed: " + report["resume_blocked"])
    return report


def process_opts(conductor_opts: dict, generation: int) -> dict:
    """The conductor's options for one generation. `first_process_wait_s` (a driver that shows a stop and a resume): the first
    generation waits only that long for people and leaves the rest of `human_wait_s` to the next one."""
    opts = dict(conductor_opts)
    first = opts.pop("first_process_wait_s", None)
    return opts if first is None or int(generation) > 0 else {**opts, "process_wait_s": first}


STOP_AFTER_JOB_START_S = 165 * 60.0      # reviewer, 31 Dec 2026: an orderly stop before the workflow's own limit (180 minutes), enforced here


def job_age_s(proc: Path = Path("/proc")) -> float | None:
    """job_clock's first value."""
    return job_clock(proc)[0]


def job_clock(proc: Path = Path("/proc")) -> tuple[float | None, str]:
    """(age, where it was read: "Runner.Worker", "assumed" or "no job"). How long the workflow job this process belongs to has been running: the age of the runner's worker process (one per job) among this
    process's ancestors. None: no job (a drill on a developer's machine). A job whose worker cannot be seen counts as 15 minutes old at the start
    of this process, more than its steps before the trial take."""
    def stat(pid: str) -> tuple[str, int, float]:
        name, rest = (proc / pid / "stat").read_text().split("(", 1)[1].rsplit(")", 1)
        return name, int(rest.split()[1]), float(rest.split()[19]) / os.sysconf("SC_CLK_TCK")
    up, pid, own = float((proc / "uptime").read_text().split()[0]), str(os.getpid()), None
    try:
        while pid != "0":
            name, parent, started = stat(pid)
            own = started if own is None else own
            if name.startswith("Runner.Worker"):
                return up - started, "Runner.Worker"
            pid = str(parent)
    except (OSError, ValueError, IndexError):        # an ancestor this user cannot read
        pass
    return (None, "no job") if os.environ.get("GITHUB_ACTIONS") != "true" else (900.0 + (up - own if own is not None else 0.0), "assumed")


def require_job_clock() -> dict:
    """The start check of the orderly stop: on this runner the job's real start is seen, not assumed (reviewer, 1 Jan 2027)."""
    age, source = job_clock()
    if source != "Runner.Worker":
        raise RuntimeError(f"the start of this job cannot be read here ({source}): the orderly stop would count from a guess")
    return {"job_age_s": round(age), "read_from": source, "stops_itself_at_s": STOP_AFTER_JOB_START_S}


class OrderlyStop:
    """CORE-02 (a): SIGINT and SIGTERM (Ctrl-C, a cancelled job) end the generation in order. The first one is raised as a
    KeyboardInterrupt in the main thread, so the finally of _run_generation keeps what a resume needs; one that comes while a
    generation is already ending (`ending`) is noted and changes nothing, also after the end: the process still removes its working
    copies then, and the runner's second signal comes about when it does (V-UD-03). Outside the main thread no handler is set.
    `within_s`: the program sends itself the first one after that time, whoever forgets to cancel the job, so that the workflow's hard limit
    never ends a trial that is still running."""

    def __init__(self, within_s: float | None = None) -> None:
        self.ending, self.signals, self._old = False, [], {}
        self.why, self._timer = "", None
        if within_s is not None:
            self._timer = threading.Timer(max(within_s, 1.0), self._time_is_up)
            self._timer.daemon = True

    def _time_is_up(self) -> None:
        if not self.ending:
            self.why = f"its own time limit, {STOP_AFTER_JOB_START_S / 60:.0f} minutes after the job began"
            signal.pthread_kill(threading.main_thread().ident, signal.SIGTERM)

    def _handle(self, signum, _frame) -> None:
        self.signals.append(signal.Signals(signum).name)
        if self.ending:
            print(f"{self.signals[-1]}: the generation is already ending in order", flush=True)
            return
        self.ending = True
        raise KeyboardInterrupt(f"stopped by {self.why or self.signals[-1]}")

    def __enter__(self) -> "OrderlyStop":
        if threading.current_thread() is threading.main_thread():
            self._old = {s: signal.signal(s, self._handle) for s in (signal.SIGINT, signal.SIGTERM)}
            if self._timer is not None:
                self._timer.start()
        return self

    def __exit__(self, *_exc) -> None:
        if self._timer is not None:
            self._timer.cancel()
        if not self.signals:
            for s, h in self._old.items():
                signal.signal(s, h)


def _run_generation(g: dict, report: dict, *, ledger_run, reservation, state, report_path, producer, verifier,  # noqa: F811
                    policy_bundle, monkeypatch, plane, carry_of, source_review, rounds, conductor_opts,
                    requirement_review, data_protection_required: bool = False, acceptance: dict | None = None,
                    protocol=None, witnessed: bool = False, stop: OrderlyStop | None = None, finish=None) -> None:
    """The generation after its record is RUNNING: nothing here runs outside the finally that ends it in order. What a resume
    needs is kept first (the log anchor's inventory entry, then the identity record with the carried state); the diagnostics
    come after it and cannot cost the trial its resume (CORE-01). `witnessed`: a resume of this trial is checked against the
    owner's archive checkpoint (CR-0070), so a generation without its entry is reported as not resumable."""
    stop = stop or OrderlyStop()
    anchor = TR.log_anchor_of(state, reservation)
    meta, res, carry, variant = g["meta"], g["res"], g["carry"], g["variant"]
    trial_budget, allowance, store = g["trial_budget"], g["allowance"], g["store"]
    resume = res is not None
    gateways: list = []
    composed: list = []         # the plane once composed: also for an error raised while its sandboxes are closed
    evidence = port = p = op = agents = channel = qa = admission = zone = broker = project = controller = None
    kept_carry_of = carry_of

    def carry_of(plane, agents):
        c = kept_carry_of(plane, agents)
        return c if c is None else {**c, "synthetic_owners": _synthetic_owners(plane, channel)}
    served: list = []                   # the plane's API server, when the deployment configures one
    try:
        if g["reconciliation"] is not None:          # applied once: a later resume never reuses it
            g["reconciliation"].rename(state / f"reconciliation-applied-{meta['generation']}.json")
        report.update({"budget_usd": allowance, "trial_budget_usd": trial_budget, "request_variant": variant,
                       "identity": {k: meta[k] for k in ("reservation", "project_id", "generation", "harness",
                                                         "model_id", "runtime", "config")},
                       "reservation_id": meta["process"]["reservation_id"],
                       "continuation": meta["process"]["continuation"]})
        if variant == "service-only":
            monkeypatch.setattr(F, "TRIAL_REQUEST", SERVICE_ONLY_REQUEST)
        if acceptance is not None:
            from tests.dev.acceptance_run import channel_of
            monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": acceptance["loaded"]["task"]})
            qa = channel_of(acceptance, state / REQUIREMENT_REVIEW_DIR, lambda: controller.service)
        report["request"] = F.TRIAL_REQUEST["text"]
        if resume:
            prev = meta["history"][-1]
            report["earlier_generations"] = earlier_generations(meta)
            report.update(resumed_from={"github_run": prev.get("github_run"), "ledger_run": prev.get("ledger_run"),
                                        "reservation_id": prev.get("reservation_id"), "ended": prev.get("ended"),
                                        "recovery": res.recovery, "charged_usd_before": res.charged_usd,
                                        "store_charged_usd": res.store_charged_usd,
                                        "unaccounted_usd": res.unaccounted_usd, "unaccounted_is": TR.FORFEITED, "reconciled": list(res.reconciled)},
                          source_review_dir=(meta.get("carried") or {}).get("source_review_dir"))
        from asmh.verify.api import drop_protected_copies
        drop_protected_copies(state / TR.WORK_DIR / "verify")       # V-SA-06: of a generation that was killed
        work = state                                     # short: every AF_UNIX socket path stays <= 107 bytes
        (state / "evidence").mkdir(mode=0o700, exist_ok=True)
        if store is None:
            store = SqliteStateStore(state / "trial.db")
        from tests.dev import protected_composition as PC
        project = trial_project(ledger_run, meta["project_id"])
        if acceptance is not None:
            zone = PC.SignerZone(project=project, operations=PC.operations_project(), sessions=state / PC.SESSIONS, store=anchor.genesis_project)
            controller = PC.ControllerZone(project=project, signer=zone, reservation=base_reservation(ledger_run),
                                          protocol_review=getattr(protocol, "record", None), sessions=state / PC.SESSIONS)
            producer, verifier, report["evidence_signing"] = controller.producer, zone.verifier, controller.report()
        else:
            from asmh.evals.deployment import DATA_PROTECTION_ENV
            if PC.zones_deployed() and os.environ.get(DATA_PROTECTION_ENV):          # for its wrapping keys only (owner choice A)
                zone = PC.SignerZone(project=project, operations=PC.operations_project(), sessions=state / PC.SESSIONS, store=anchor.genesis_project)
            report["evidence_signing"] = PC.signing_report(producer.signer.public_keys(), PC.TEST_KEYS)
        evidence = Evidence(producer, verifier, state / "evidence")
        port = source_review(report)
        channel = requirement_review(report, state)
        agent_side = plane(allowance, trial_budget, gateways)
        broker = (agent_side.get("real_model") or {}).get("broker")
        if broker is not None:
            earlier = report.get("earlier_generations")
            PC.require_whole_books(broker, earlier_figures(earlier), lost=bool(earlier and earlier["problems"]))
        admission = _data_admission(report, state, channel, owner_only=paid(agent_side) or data_protection_required, acceptance=acceptance)
        if carry is not None:
            # P2-2: the carried state is from the last ORDERLY end; the store may hold later commits (a process lost
            # abruptly): the plane clock moves forward to the latest committed event, never backwards. The kept
            # store holds the record's project (checked before the plane)
            report["carry_reconciled"] = TR.reconcile_carry(carry, store, meta["project_id"])
            with store.read() as u:
                assert u.projections.get("project", meta["project_id"]) is not None, \
                    "the kept trial store does not hold the identity record's project"
        # checkpoint 23 F-core-02: the kept store is verified against the trial's signed log anchor (composed from
        # the runner's state; witness outside the state directory) in ControlPlane.start, on begin and on resume

        def protect(new_plane):
            """The composed plane's data protection, before its first write; a paid generation is refused without it."""
            new_plane.cp.owner_operations = owner_operations(new_plane.cp, state)
            st = _data_protection(report, new_plane, producer, required=paid(agent_side) or data_protection_required,
                                  keys=zone and zone.keys)
            if st.composed:                                 # SEC-02: sealed, in the evidence root and so in every backup
                protected_evidence(evidence, new_plane.cp.data_protection)
            return st

        def before_first_call(new_plane):
            """Independent review CP33-IR02: the generation's first provider call comes only after everything that can refuse it."""
            # CORE-02 (a): the project and what a resume carries are kept as soon as they exist, not only at an orderly end; the
            # anchor's entry is written before the runtime's sandboxes are closed, which can outlast a cancelled job's grace
            _known_synthetic_owners(new_plane.cp, (carry or {}).get("synthetic_owners") or ())
            first = carry_of(new_plane, None)
            if first is not None:
                TR.keep_first_carry(state, reservation=reservation, project_id=new_plane.prj, carry_bytes=pickle.dumps(first))
            composed.append(new_plane)
            def before_close():
                _stop_serving(report, served)
                _anchor_entry(report, new_plane.store, anchor)
            new_plane.before_close = before_close
            if admission is not None:
                admission.admit(new_plane.cp, new_plane.prj)
            report["data_admission"] = _admission_report(new_plane.cp, new_plane.prj, channel)
            serve_api(new_plane.cp, report, served)
            report["pre_call_checks"] = pre_call_checks(new_plane, report, agent_side,
                                                        required=paid(agent_side) or data_protection_required,
                                                        policy_digest=(report.get("policy_activation") or {}).get("digest"),
                                                        protocol=protocol, owners=channel.trust if channel is not None else None)
            if acceptance is not None:                       # EV2-08 (FR-VR-19): stated, never assumed
                from tests.dev.acceptance_run import verifier_qualification
                report["verifier_qualification"] = verifier_qualification(controller.service.executor)
                print(f"VERIFIER QUALIFICATION: {report['verifier_qualification']}", flush=True)
                if paid(agent_side):
                    PC.require_qualified_verifier(None, report["verifier_qualification"])
            if paid(agent_side):
                protocol_probe(agent_side["real_model"], gateways, kept=report)
                print(f"PROTOCOL PROBE: {report['protocol_probe']}", flush=True)
        p, rec, op, agents = F.trial(store, evidence=evidence, rounds=rounds, work=work / TR.WORK_DIR, merges=True,
                                     policy_bundle=policy_bundle, dev_qa=qa is None, qa_review=qa, source_review=port,
                                     persistent=True, clock=trial_clock(),
                                     resume=carry, conductor_opts=process_opts(conductor_opts, meta["generation"]),
                                     data_protection=protect, before_first_call=before_first_call,
                                     log_anchor=anchor, requirement_review=channel,
                                     project_id=project, verification_service=controller and controller.service,
                                     project_owners=sorted(channel.principals) if channel is not None else None,
                                     synthetic_admission=admission is None,
                                     protocol_review=(protocol.protocol, protocol.review) if protocol is not None else None,
                                     **agent_side)
    except BaseException as exc:         # run 39: a crash inside the trial still reports the spend and the error
        report.update(outcome="CRASHED", exception=f"{type(exc).__name__}: {str(exc)[:1500]}")
        p, op = getattr(exc, "trial_plane", None) or (next(iter(composed), None), None)  # the plane up to the crash: tasks, diagnostics
        agents = None
        raise
    else:
        report.update(outcome=rec.outcome, final_state=rec.final_state, errors=[str(e)[:500] for e in rec.errors],
                      blockers=list(rec.blockers)[:20], rounds=rec.rounds, **_left_to_people(rec),
                      # run 19 stalled with the build task VERIFYING and only the last round's reports kept: every
                      # report of the workers and triggers, in order (what verification said when it ran)
                      actions=[f"r{a['round']} {a['actor']}: {str(a['action'])[:600]}" for a in rec.actions
                               if a["actor"] not in ("dispatcher", "scheduler", "launcher", "jobs")
                               or (a["actor"] == "jobs" and " FAILED" in str(a["action"]))][-200:])     # SW2-06
    finally:
        stop.ending = True
        try:
            _spend_report(report, gateways)
        except Exception as exc:              # unknown spend counts as the whole allowance, never as nothing
            report.update(spend_report_error=f"{type(exc).__name__}: {str(exc)[:300]}", charged_upper_usd=allowance,
                          charged_uncertain_usd=allowance)
        try:
            _stop_serving(report, served)
            kept_store = p.store if p is not None else store
            if kept_store is not None:
                _anchor_entry(report, kept_store, anchor)
                if p is not None and getattr(kept_store, "content_cipher", None) is None:
                    _content_archive(report, p, anchor, settle_s=0.0 if stop.signals else 120.0)
        finally:
            _end_generation(report, state=state, reservation=reservation, store=store, p=p, agents=agents,
                            carry_of=carry_of, port=port, anchor=anchor if witnessed else None)
            if p is not None:
                try:
                    _plane_report(report, p, op, settle_s=0.0 if stop.signals else 120.0)
                except Exception as exc:      # the report never hides the run's own outcome, spend or kept state
                    report["plane_report_error"] = f"{type(exc).__name__}: {str(exc)[:600]}"
                if finish is not None:            # the stores are still open; what fails here never hides the run's outcome or its spend
                    try:
                        finish(p, report)
                    except Exception as exc:  # noqa: BLE001 - reported
                        report["finish_error"] = f"{type(exc).__name__}: {str(exc)[:600]}"
                if qa is not None:
                    from tests.dev.acceptance_run import qa_report
                    try:
                        report["acceptance"] = qa_report(p, acceptance, qa, report.get("isolation_detail") or {})
                    except Exception as exc:  # noqa: BLE001 - reported, never hides the run's outcome
                        report["acceptance"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            if channel is not None:
                try:
                    _requirement_review_report(report, channel, getattr(p, "prj", None) or g["meta"].get("project_id"),
                                               state)
                except Exception as exc:  # noqa: BLE001 - reported, never hides the run's outcome
                    report.setdefault("requirement_review", {})["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
            _zones_report(report, controller, broker)
            for closing in (evidence, store, controller, zone, broker):
                if closing is not None:
                    try:
                        closing.close()
                    except Exception:
                        pass
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))


def _zones_report(report: dict, controller, broker=None) -> None:
    """What the verification controller with its signer and the broker say of this trial, over all its generations and by their own counts, asked when everything is over."""
    from tests.dev.trial_accounting import provider_total
    for key, ask in (("evidence_signing", controller and controller.report),
                     ("broker", broker and (lambda: broker.report(provider_total(report, report.get("earlier_generations")))))):
        if ask:
            try:
                report[key] = ask()
            except Exception as exc:  # noqa: BLE001 - reported: evidence without this answer is not accepted
                report[key] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}


def pre_call_checks(p, report: dict, agent_side: dict, *, required: bool, policy_digest: str | None = None, protocol=None,
                    owners=None) -> dict:
    """What must hold on the composed plane before a generation's first provider call (independent review CP33-IR02), in this
    order: data protection holds; the project's data admission verifies against this plane's register and, where `required`, was signed
    by an owner of the governance register (SW4-07); the durable recovery ran in this process and accepted the store against its signed log anchor
    and separate witness (FR-CP-05; a resume's owner-checkpointed witness, CR-0070, was verified before the store was opened);
    the policy in force is the activated, signed bundle (FR-POL-03/04; the owner's digest when the driver names one); the
    ledger's reservation admits this generation's allowance under the TRIAL purpose; the owner's signed protocol review covers this run
    with the whole trial's budget and the active policy, and its key is still in the register (`protocol`, `owners`; EV2-09, CR-0098). Returns what held, for the report.
    ``required`` (a paid generation, or the protected free run): any problem refuses the generation, with no provider call."""
    from asmh.core.api import PolicyDenied
    problems: list[str] = []
    dp = report.get("data_protection") or {}
    if not dp.get("holds"):
        problems.append("data protection does not hold")
    problems += p.cp.recovery_problems()
    problems += p.cp.data_admission_problems(p.prj)
    if required and (report.get("data_admission") or {}).get("key") != "GOVERNANCE":
        problems.append("the data admission is not signed by an owner of the governance register")
    active = p.policy_registry.active() if p.policy_registry is not None else None
    digest = active[0].digest if active else None
    if active is None:
        problems.append("no signed policy bundle is active on this plane")
    elif policy_digest is not None and digest != policy_digest:
        problems.append(f"the active policy {digest} is not the owner-signed one ({policy_digest})")
    out = {"recovery": "RECOVERED" if p.cp.recovery_problems() == [] else "REFUSED", "policy": digest}
    if paid(agent_side):
        from asmh.security.reservation_rules import evaluate
        rm = agent_side["real_model"]
        v = evaluate(json.loads(Path(rm["ledger_path"]).read_text()), rm["ledger_run"], report["budget_usd"],
                     rm["reservation_purpose"])
        out["reservation"] = {"run": rm["ledger_run"], "usd": report["budget_usd"], "admitted": bool(v.ok)}
        if not v.ok:
            problems.append(f"the reservation does not admit this generation: {v.reason}")
        if protocol is None:
            problems.append("no evaluation protocol signed by the owner for this run")
    if protocol is not None:
        problems += protocol.problems(owners, run=replace(protocol.run, budget_usd=report["trial_budget_usd"]), policy_digest=digest)
    out["problems"] = problems
    if required and problems:
        raise PolicyDenied("a paid generation needs its recovery, policy and reservation in order; no provider call was made: "
                           + "; ".join(problems), issues=problems)
    return out


def owner_operations(cp, state: Path):
    """SW4-02: where the owner's signed single operations (tools/reviewer_cli.py owner-operation; a revocation of signed evidence)
    are put for this trial: <state>/owner-operations/<project>/. Their signatures are checked against the reviewer
    register of the protected governance ref, fetched when a file is there."""
    from asmh.sched.api import OwnerOperations
    return OwnerOperations(cp, state / "owner-operations", trust_of=owner_trust, clock=real_time)


def real_time():
    """The machine's time: the owner signs in it, and what the trial writes is kept for its period from it (V-WB-01), while the
    trial's plane keeps its own clock."""
    return datetime.now(timezone.utc)


def trial_clock():
    """The clock of a new trial's plane: it starts at the machine's time (V-WB-01: it began at a fixed day of the past) and then moves
    while the conductor waits. A resumed trial goes on with its own: the time between two processes does not use up its deadline."""
    return F.Clock(real_time())


def owner_trust(*, patient: bool = False):
    """The reviewer register as it is now on the protected governance ref (ReviewerTrust: the owner's OWNER_APPROVER key signs their
    operations); Unavailable when the ref cannot be read, so an operation of the owner waits instead of being refused."""
    from asmh.core.api import Unavailable
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    from tests.dev.owner_policy import OwnerPolicyRefused, protected_register
    try:
        return ReviewerTrust(ReviewerRegister(json.loads(protected_register(path="governance/reviewers/register.json", patient=patient))["entries"]))
    except OwnerPolicyRefused as e:
        raise Unavailable(str(e)) from None


def serve_api(cp, report: dict, served: list) -> None:
    """SEC-08: the plane's K4 API for people, when the deployment's owner configured one ($ASMH_API_CONFIG); an incomplete
    configuration refuses the generation, so nobody waits for an answer through a server that is not there."""
    from asmh.api import deployment as A
    if os.environ.get(A.API_CONFIG_ENV):
        srv, report["api"] = A.serve(cp, os.environ[A.API_CONFIG_ENV], checkout=ROOT)
        served.append(srv)


def _stop_serving(report: dict, served: list) -> None:
    """Nobody writes through the API any more: what comes after this fixes the store's last anchor in the archive (CORE-01)."""
    while served:
        srv = served.pop()
        try:
            srv.shutdown()
            srv.server_close()                                  # its port is free for the next generation
        except Exception as exc:  # noqa: BLE001 - reported; the entry is read back against the anchor anyway
            report["api_shutdown_error"] = f"{type(exc).__name__}: {str(exc)[:300]}"


def protected_evidence(evidence, dp) -> None:
    """The trial's evidence goes into the plane's own encrypted stores (SEC-02, SEC-03): before, it lay in clear beside the
    trial's state, outside the evidence root, so no backup held it. A trial begun that way is not continued."""
    from asmh.core.api import PolicyDenied
    old = sorted(Path(evidence.root).glob("*.sqlite"))
    if old:
        raise PolicyDenied(f"the kept trial state holds unencrypted evidence ({old[0].name}), written before the evidence was "
                           "part of the plane's data protection: start a new trial")
    evidence.opener = dp.evidence_store


def _data_protection(report: dict, plane, producer, *, required: bool = False, keys=None):
    """Checkpoint 24 round 4 (S1.13.1/S1.13.4): the production root's data protection in DEVELOPMENT mode, from the
    runner's data-protection deployment file ($ASMH_DATA_PROTECTION_CONFIG; asmh.evals.deployment). Composed when the
    owner's file, volumes and custodian key are there; otherwise every missing piece is recorded in the report (never
    silently): this development run then holds synthetic or public data only. ``required`` (a paid generation; phase 1 review of
    5438de11, P1): protection that is not composed or does not hold refuses the generation, before any provider call."""
    from asmh.core.api import workdirs
    from asmh.evals import deployment as D
    from asmh.security.api import clock_problem
    if os.environ.get(D.DATA_PROTECTION_ENV):
        # phase 2 paid run 51758007523: the earlier steps of this dispatch (replay gate, scale preflight) and earlier
        # dispatches left plaintext working copies in the protected temporary root. This job holds the paid runner
        # alone (concurrency group kvm-runner), so every asmh-* entry no running process owns is deleted here, before
        # the check, and the count is reported (never silently)
        report["temp_leftovers_deleted"] = len(workdirs.sweep(tempfile.gettempdir()))
    st = D.compose_data_protection(plane.cp, os.environ.get(D.DATA_PROTECTION_ENV), qualified=False, checkout=ROOT,
                                   signer=getattr(producer, "signer", None), owner_trust_of=owner_trust,
                                   recovery_trust_of=partial(owner_trust, patient=True), owner_clock=real_time, clock_check=clock_problem,
                                   keys=keys)
    report["data_protection"] = st.as_report()
    if required and not report["data_protection"]["holds"]:
        from asmh.core.api import PolicyDenied
        raise PolicyDenied("a paid generation needs data protection that holds; no provider call was made: "
                           + "; ".join(st.problems), issues=list(st.problems))
    return st


def _spend_report(report: dict, gateways: list) -> None:
    """Run 39 (49871140087): the trial raised inside F.trial, so `p` was never bound and the report had no spend; the
    gateways' settled records exist regardless, so the money and the calls are always reported."""
    recs = [r for g in gateways for r in getattr(getattr(g, "gateway", g), "records", [])]
    t0 = min((r.at for r in recs), default=0.0)       # per call: where the tokens and the money went
    # run 42 (49908080832): the trial ended NO_PROGRESS while a DESIGN model call was still in flight; a gateway
    # call is recorded only when it settles, so the reservations still open are reported as the upper bound
    # N2-02: the gateways of one generation share one Budget: count each Budget's open reservations once
    from asmh.security.gateway import TRANSPORT_ERROR
    budgets = {id(b): b for b in (getattr(getattr(g, "gateway", g), "budget", None) for g in gateways)
               if b is not None}
    inflight = sum(float(getattr(b, "reserved", 0.0) or 0.0) for b in budgets.values())
    now = time.time()
    report.update(inflight_calls=[{"running_s": round(now - c["started"]), "max_tokens": c["max_tokens"],
                                   "path": c["path"]} for c in list(INFLIGHT.values())])
    report.update(inflight_reserved_usd=round(inflight, 6),
                  charged_upper_usd=round(sum(r.charged_usd for r in recs) + inflight, 6),
                  # of that, booked at the highest price because nobody knows here how the call ended
                  charged_uncertain_usd=round(sum(r.charged_usd for r in recs if r.usage_status == TRANSPORT_ERROR) + inflight, 6))
    # cold review 1 C1-09: the reservation's ONE aggregate account as the runner registry holds it (calls, settled,
    # in flight, and any overrun that closed it, for the owner's reconciliation)
    try:
        from asmh.security import reservation_registry as RR
        run = os.environ.get("ASMH_LEDGER_RUN", "")
        acct = RR.account(run) if run else {}
    except Exception as e:                      # noqa: BLE001 - reported, never hidden
        acct = {"error": f"{type(e).__name__}: {e}"[:300]}
    report.update(reservation_account=acct)
    report.update(model_calls=len(recs), charged_usd=round(sum(r.charged_usd for r in recs), 6),
                  statuses=sorted({str(r.status) for r in recs}),
                  calls=[{"s": round(r.at - t0), "status": r.status, "in": r.input_tokens,
                          "cache_read": r.cache_read_input_tokens, "cache_write": r.cache_creation_input_tokens,
                          "out": r.output_tokens, "usd": round(r.charged_usd, 6),
                          **({"problem": (r.usage_problem or r.refused)[:300]} if r.usage_problem or r.refused else {})}
                         for r in recs])


def _plane_report(report: dict, p, op, *, settle_s: float = 120.0) -> None:
    """What the plane of this generation shows: tasks, runs, diagnostics, provenance, isolation, evidence classes and
    usage. The run's archive or anchor entry is written before it (_anchor_entry, _content_archive; CORE-01)."""
    sr = getattr(p, "source_reviewer", None)
    if sr is not None:
        report.setdefault("source_review", {}).update(decided=sr.decided, refused=sr.refused, waiting=sr.waiting())
        ar = getattr(sr, "approvals", None)
        if ar is not None:
            report["approval_review"] = {"decided": ar.decided, "refused": ar.refused, "waiting": ar.waiting()}
            for w in report["approval_review"]["waiting"]:
                print(f"APPROVAL REVIEW: {w['kind']} {(w['subject'] or {}).get('type')} {w['approval']} (key role "
                      f"{' or '.join(w['signer_roles'])}): {w['sign']}", flush=True)
    research = getattr(p.cp, "phase2_research", None)
    report["research_waiting"] = research.human_needs(p.prj) if research is not None else []
    for w in report["research_waiting"]:
        print(f"{w['kind'].replace('_', ' ')}: {w.get('job_id') or w.get('why')}: {w['action']}", flush=True)
    with p.store.read() as u:
        tasks = {t.entity_id: {"kind": t.data.get("kind"), "state": t.state}
                 for t in u.projections.list("task") if t.data.get("project_id") == p.prj}
        runs = [r for r in u.projections.list("execution_run") if r.data.get("project_id") == p.prj]
    _settle_isolation(p, settle_s)
    report["diagnostics"] = _diagnostics(p, op)
    from asmh.evals.api import trial_state
    st = trial_state(p.cp, p.prj)
    report.update(tasks=sorted(tasks.values(), key=lambda t: str(t["kind"])), runs=len(runs),
                  model_provenance=st["model_provenance"], isolation=st["isolation"],
                  isolation_detail=st["isolation_detail"],
                  budget_account_usd=st["model_usd"])
    report.update(_evidence_classes(p, report))
    # EV2-05 (FR-POL-12, S1.17.3): a development trial may run without the model inventory gate; its report says so
    inventory = p.cp.model_inventory_problems()
    report["model_inventory"] = {"in_force": not inventory, "problems": inventory}
    report["usage"] = _usage(p, [r.entity_id for r in runs])
    report["accounting"] = _accounting(p, report, [r.entity_id for r in runs])
    report["runs_unrecorded"] = {r.entity_id: r.state for r in runs
                                 if report["model_provenance"].get(r.entity_id) == "UNRECORDED"}


ANCHOR_ENTRY_WAITS_S = (0.5, 2.0, None)      # a busy or briefly full archive volume is tried again, twice


def _archive_root() -> Path:
    return Path(os.environ.get("ASMH_RUN_ARCHIVE") or Path.home() / "asmh-run-archive")


def _anchor_unrecorded(anchor) -> str | None:
    """Why the trial's log anchor as it stands now is not in the runner's archive inventory (a resume would be refused:
    CR-0070), or None when the store's newest entry there is exactly this anchor. Read from the inventory, never from what a
    step reported."""
    from asmh.evals import run_archive as RA
    try:
        local = RA.log_anchor_summary(anchor)
        newest = RA.recorded_log_anchor(anchor.store_id)
    except Exception as exc:  # noqa: BLE001 - what cannot be read is not recorded
        return f"the log anchor or the archive inventory cannot be read ({type(exc).__name__}: {str(exc)[:200]})"
    if local is None:
        return "the trial store's log anchor is absent or does not verify"
    if newest != local:
        return (f"the archive inventory holds no entry of this trial's log anchor generation {local['generation']} "
                f"(newest: {newest and newest['generation']})")
    return None


def _anchor_entry(report: dict, store, anchor) -> None:
    """The archive inventory's entry of the trial's log anchor for a store under per-project encryption (CR-0072: its content is
    never archived, Fcold-05; the owner's checkpoint still witnesses the anchor for a resume, CR-0070). Its own step before the
    record and every diagnostic, tried again on a failure, and written once: an anchor already recorded gets no second entry
    (CORE-01). An unencrypted store's entry comes with its content (_content_archive)."""
    from asmh.evals import run_archive as RA
    report["log_anchor"] = RA.log_anchor_summary(anchor)
    if getattr(store, "content_cipher", None) is None:
        return
    for wait_s in ANCHOR_ENTRY_WAITS_S:
        try:
            if _anchor_unrecorded(anchor) is None:
                report.setdefault("run_archive", "ANCHOR ONLY (CR-0072): the inventory already holds this anchor")
                return
            seq = RA.write_log_anchor_entry(_archive_root(), os.environ.get("GITHUB_RUN_ID", "local"), report["log_anchor"])
            report["run_archive"] = (f"ANCHOR ONLY (CR-0072): inventory entry {seq}; the run's content is under "
                                     "per-project encryption and is not archived")
            return
        except Exception as exc:  # noqa: BLE001 - reported; _end_generation says what it means for a resume
            report["run_archive"] = f"NOT WRITTEN: {type(exc).__name__}: {str(exc)[:300]}"
            if wait_s is None or report["log_anchor"] is None:
                return
            time.sleep(wait_s)


def _content_archive(report: dict, p, anchor, *, settle_s: float) -> None:
    """owner 2026-12-17 07:31 UTC: keep what the real agents produced, privately on the runner, so every check can be replayed
    over it at no model cost before credit is spent (asmh.evals.run_archive; never uploaded). CR-0070: its inventory entry
    fixes the store's anchor generation under the owner's checkpoint. Tried again on a failure."""
    from asmh.evals import run_archive as RA
    from asmh.verify.api import CONTROLLER
    try:
        _settle_isolation(p, settle_s)
    except Exception as exc:  # noqa: BLE001 - an archive with an unsettled record is better than none
        report["isolation_settle_error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    of, ev_of = getattr(p.cp, "protected_store_of", None), getattr(p.cp, "evidence_store_of", None)
    for wait_s in ANCHOR_ENTRY_WAITS_S:
        try:
            arch = RA.write_archive(_archive_root(), os.environ.get("GITHUB_RUN_ID", "local"), p.store, p.prj,
                                    of(p.prj) if of is not None else None, CONTROLLER,
                                    evidence_store=ev_of(p.prj) if ev_of is not None else None, log_anchor=report["log_anchor"])
            report["run_archive"] = f"~/{arch.relative_to(Path.home())}" if arch.is_relative_to(Path.home()) \
                else arch.name
            return
        except Exception as exc:  # noqa: BLE001 - the archive never hides the run's own outcome or spend
            report["run_archive"] = f"NOT WRITTEN: {type(exc).__name__}: {str(exc)[:300]}"
            if wait_s is None or not isinstance(exc, OSError):      # a refusal stays a refusal
                return
            time.sleep(wait_s)


def _end_generation(report: dict, *, state: Path, reservation: str, store, p, agents, carry_of, port,
                    anchor=None) -> None:
    """CP19-01: what a later job needs to resume this trial (kept on the runner). CP20-05: the orderly end of this
    process, durably: its spend (upper bound, in-flight reservations included) joins the cumulative spend (never less
    than the trial store's project account), the carried state is written before the record that names it, and the
    status tells a human wait (SUSPENDED_AWAITING_HUMAN) from an orderly stop and a final outcome. A process that
    never gets here leaves the record RUNNING, which the next resume reports as ABRUPT_PROCESS_LOSS. `anchor` (a trial whose
    resume is checked against the owner's archive checkpoint): a log anchor missing in the archive inventory is said here, in
    `resumable` and `resume_blocked`, never left for the resume to find (CORE-01)."""
    try:
        project = getattr(p, "prj", None)
        carry = carry_of(p, agents) if p is not None else None
        store_usd = None
        if store is not None and project is not None:
            try:
                store_usd = TR.store_spend_of(store)(project)
            except TR.TrialStateError as exc:
                report["store_spend"] = f"NOT READ: {str(exc)[:300]}"
        carried = {"source_review_dir": str(port.review_dir)} if port is not None and \
            getattr(port, "review_dir", None) is not None else None
        carried = {**(carried or {}), "provider": provider_total(report, report.get("earlier_generations"))}
        fin = TR.finalize(state, reservation=reservation, outcome=report.get("outcome"),
                          charged_usd=float(report.get("charged_upper_usd") or 0.0), project_id=project,
                          carry_bytes=None if carry is None else pickle.dumps(carry), carried=carried,
                          store_spent_usd=store_usd)
        for f in state.glob("*"):
            if f.is_file():
                f.chmod(0o600)
        report.update(resumable=TR.resumable(fin), trial_status=fin["status"],
                      charged_usd_cumulative=fin["charged_usd"], generation=fin["generation"])
        missing = _anchor_unrecorded(anchor) if anchor is not None and report["resumable"] else None
        if missing:
            report.update(resumable=False, resume_blocked=f"{missing}; {report.get('run_archive', 'no entry was attempted')}")
            print(f"NOT RESUMABLE: {report['resume_blocked']}", flush=True)
    except Exception as exc:         # the kept state never hides the run's own outcome or spend
        # FR-18-2: said in the field `drive_trial` refuses by; the record still says RUNNING, so this is no orderly end
        report.update(resumable=False, resume_blocked=f"the end of this generation was NOT KEPT: {type(exc).__name__}: {str(exc)[:300]}")
        print(f"NOT RESUMABLE: {report['resume_blocked']}", flush=True)
