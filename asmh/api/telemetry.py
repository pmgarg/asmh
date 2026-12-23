"""Telemetry pipeline and trace completeness (S1.14.2; FR-RT-09, NFR-OB-01, NFR-PF-02; K1 section 9; LLD C17).

One trace tree per task (NFR-OB-01): the trace id is derived from the task id, the root span is `asmh.task`, every
run of the task is an `asmh.run` child of that root, and the runtime's spans (`gen_ai.client`, `asmh.tool`,
`asmh.policy`, `asmh.error`, `asmh.subagent`) hang under their run. Control-plane spans (API requests, policy
decisions, verification) join the same tree by task id.

The collector never trusts identity from the runtime: `asmh.project_id`, `asmh.task_id` and `asmh.run_id` are
stamped from the run record the batch was authenticated for, span ids are re-issued per run (a runtime cannot attach
spans to another run's tree), string attributes are redacted (secret patterns, registered canaries and B's shared
telemetry pipeline: personal data, JWTs, registered secret values) before storage, and model-call cost is computed
from the routed model profile (C06.6 pricing), not reported by the runtime.

`completeness()` is the trace completeness check (AT-NFR-OB-01, AT-FR-RT-09); `overhead()` is the trace analysis of
control-plane overhead against run wall time (AT-NFR-PF-02, under 10%). `otlp_json()` exports OTLP/JSON
(`resourceSpans`) for any OpenTelemetry collector.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.context.api import SECRET_PATTERNS

ROOT = "asmh.task"
RUN = "asmh.run"
RUNTIME_SPANS = ("asmh.run", "gen_ai.client", "asmh.tool", "asmh.policy", "asmh.error", "asmh.subagent")
CONTROL_SPANS = ("asmh.api", "asmh.policy.decision", "asmh.verification", "asmh.scheduler")
IDENTITY = ("asmh.project_id", "asmh.task_id", "asmh.run_id")
# K1 section 9 and FR-EV-11: what each span kind must carry for the trace to be complete.
REQUIRED: dict[str, tuple[str, ...]] = {
    RUN: IDENTITY + ("asmh.runtime", "asmh.status"),
    "gen_ai.client": IDENTITY + ("gen_ai.request.model", "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens",
                                 "asmh.usage.cache_read_tokens", "asmh.usage.cache_write_tokens",
                                 "asmh.usage.reasoning_tokens", "asmh.cost_usd"),
    "asmh.tool": IDENTITY + ("asmh.tool.name", "asmh.tool.args_digest", "asmh.tool.exit_code",
                             "asmh.tool.output_bytes"),
    "asmh.policy": IDENTITY + ("asmh.policy.decision", "asmh.policy.bundle_digest"),
    "asmh.error": IDENTITY + ("asmh.error.class",),
    "asmh.subagent": IDENTITY,
    ROOT: ("asmh.project_id", "asmh.task_id"),
}
OVERHEAD_LIMIT = 0.10


def trace_id_for(task_id: str) -> str:
    return hashlib.sha256(f"asmh-trace:{task_id}".encode()).hexdigest()[:32]


def root_span_id(task_id: str) -> str:
    return hashlib.sha256(f"asmh-task-root:{task_id}".encode()).hexdigest()[:16]


def _ns(ts: str | float | int) -> int:
    if isinstance(ts, (int, float)):
        return int(ts * 1e9)
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1e9)


def _iso(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Span:
    trace_id: str
    span_id: str
    parent_id: str | None
    name: str
    start_ns: int
    end_ns: int
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def seconds(self) -> float:
        return max(0, self.end_ns - self.start_ns) / 1e9


class Redactor:
    def __init__(self, canaries: Iterable[str] = ()) -> None:
        self.canaries = [c for c in canaries if c]

    def __call__(self, value: Any) -> Any:
        if isinstance(value, str):
            for c in self.canaries:
                value = value.replace(c, "[REDACTED]")
            for pat in SECRET_PATTERNS:
                value = pat.sub("[REDACTED]", value)
            # checkpoint 30 (NFR-PR-05): span attributes are stored telemetry, so they also pass B's shared redaction
            # pipeline (secret shapes incl. JWTs and bearer headers, registered secret values, personal data: e-mail,
            # phone, card, SSN, IBAN). Pre-fix only the context secret patterns ran: PII and JWTs were stored.
            from asmh.security.api import TELEMETRY_REDACTOR
            return TELEMETRY_REDACTOR.text(value)[0]
        if isinstance(value, (list, tuple)):
            return [self(v) for v in value]
        if isinstance(value, Mapping):
            return {k: self(v) for k, v in value.items()}
        return value


class Collector:
    """Receives K1 telemetry batches (the run endpoints' `telemetry` hook) and control-plane spans; stores spans.

    pricing(model) -> (input, output, cache_read, cache_write) USD per million tokens, from the model profile of the
    run's route; a model with no profile pricing makes the span cost None, which the completeness check reports.
    model_of(run_id) -> the model the host routed the run to (its launch provenance), which prices the run's model
    calls; the model name the runtime reports for a call (the provider's answer) is only used when the host has no
    record of the run's route."""

    def __init__(self, *, pricing: Callable[[str], tuple[float, float, float, float] | None],
                 redactor: Redactor | None = None, clock: Callable[[], float] | None = None,
                 model_of: Callable[[str], str | None] | None = None) -> None:
        import time
        self.pricing, self.redact = pricing, redactor or Redactor()
        self.model_of = model_of
        self.clock = clock or time.time
        self._lock = threading.Lock()
        self.spans: list[Span] = []
        self._roots: set[str] = set()
        self._run_span: dict[str, str] = {}
        self._ids: dict[tuple[str, str], str] = {}
        self.rejected: list[dict[str, Any]] = []

    # ---------------------------------------------------------------------------------------- tree structure
    def task_root(self, project_id: str, task_id: str, start_ns: int | None = None) -> str:
        with self._lock:
            if task_id not in self._roots:
                t = start_ns or int(self.clock() * 1e9)
                self.spans.append(Span(trace_id_for(task_id), root_span_id(task_id), None, ROOT, t, t,
                                       {"asmh.project_id": project_id, "asmh.task_id": task_id}))
                self._roots.add(task_id)
        return root_span_id(task_id)

    def _extend_root(self, task_id: str, end_ns: int) -> None:
        for s in self.spans:
            if s.name == ROOT and s.attributes.get("asmh.task_id") == task_id:
                s.start_ns = min(s.start_ns, end_ns) if s.start_ns else end_ns
                s.end_ns = max(s.end_ns, end_ns)

    def _mapped(self, run_id: str, runtime_span_id: str) -> str:
        key = (run_id, runtime_span_id)
        if key not in self._ids:
            self._ids[key] = secrets.token_hex(8)
        return self._ids[key]

    # ---------------------------------------------------------------------------------------- ingestion
    def telemetry(self, uow: Any, run: Any, batch: Mapping[str, Any]) -> None:
        """RunSink.telemetry: `run` is the authenticated RunView (run_id, task_id, project_id)."""
        self.ingest(run.project_id, run.task_id, run.run_id, batch["spans"])

    def ingest(self, project_id: str, task_id: str, run_id: str, spans: Iterable[Mapping[str, Any]]) -> None:
        root = self.task_root(project_id, task_id)
        ident = {"asmh.project_id": project_id, "asmh.task_id": task_id, "asmh.run_id": run_id}
        out: list[Span] = []
        with self._lock:
            for raw in spans:
                name = raw.get("name")
                if name not in RUNTIME_SPANS:
                    self.rejected.append({"run_id": run_id, "name": name, "reason": "unknown span name"})
                    continue
                attrs = self.redact(dict(raw.get("attributes") or {}))
                forged = {k: attrs.get(k) for k in IDENTITY if k in attrs and attrs[k] != ident[k]}
                if forged:
                    attrs["asmh.identity_overridden"] = sorted(forged)
                attrs.update(ident)
                sid = self._mapped(run_id, str(raw["span_id"]))
                if name == RUN:
                    if run_id in self._run_span and self._run_span[run_id] != sid:
                        self.rejected.append({"run_id": run_id, "name": name, "reason": "second asmh.run span"})
                        continue
                    self._run_span[run_id] = sid
                    parent = root
                else:
                    parent = self._mapped(run_id, str(raw["parent_id"])) if raw.get("parent_id") else None
                if name == "gen_ai.client":
                    attrs["asmh.cost_usd"] = self._cost(attrs)
                out.append(Span(trace_id_for(task_id), sid, parent, name, _ns(raw["start"]), _ns(raw["end"]), attrs))
            for s in out:
                if s.parent_id is None:                  # unparented runtime span: under the run span
                    s.parent_id = self._run_span.get(run_id) or self._mapped(run_id, "__run__")
                self.spans.append(s)
            if out:
                self._extend_root(task_id, max(s.end_ns for s in out))
                self._extend_root(task_id, min(s.start_ns for s in out))

    def _cost(self, a: Mapping[str, Any]) -> float | None:
        """The span's `asmh.cost_usd`: an ESTIMATE from the runtime-reported tokens at the profile pricing (one
        cache-write rate, no TTL tier, no maximum-basis charge). Checkpoint 27 CP26-04 / CR-0028: no budget or report
        sums it; the authoritative cost is the gateway's settled amount (the K5 usage record's cost_usd, the ledger)."""
        routed = self.model_of(str(a.get("asmh.run_id", ""))) if self.model_of is not None else None
        p = self.pricing(str(routed or a.get("gen_ai.request.model", "")))
        if p is None:
            return None
        pin, pout, pcr, pcw = p
        toks = [a.get(k) for k in ("gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens",
                                   "asmh.usage.cache_read_tokens", "asmh.usage.cache_write_tokens",
                                   "asmh.usage.reasoning_tokens")]
        if any(not isinstance(t, int) for t in toks):
            return None
        i, o, cr, cw, r = toks
        return round((i * pin + (o + r) * pout + cr * pcr + cw * pcw) / 1e6, 8)

    def control_span(self, name: str, *, project_id: str, task_id: str, run_id: str | None, start: float,
                     end: float, attributes: Mapping[str, Any] | None = None) -> Span:
        """A control-plane span in the task's tree (under the run when given, else under the task root)."""
        if name not in CONTROL_SPANS:
            raise ValueError(f"unknown control-plane span {name}")
        root = self.task_root(project_id, task_id)
        attrs = {**self.redact(dict(attributes or {})), "asmh.project_id": project_id, "asmh.task_id": task_id}
        if run_id:
            attrs["asmh.run_id"] = run_id
        with self._lock:
            parent = self._run_span.get(run_id, root) if run_id else root
            s = Span(trace_id_for(task_id), secrets.token_hex(8), parent, name, int(start * 1e9), int(end * 1e9), attrs)
            self.spans.append(s)
            self._extend_root(task_id, s.end_ns)
        return s

    # ---------------------------------------------------------------------------------------- API spans
    def start_api_span(self, method: str, path: str, headers: Mapping[str, str]) -> dict[str, Any]:
        return {"method": method, "path": path, "start": self.clock(), "task_id": headers.get("x-asmh-task-id"),
                "project_id": headers.get("x-asmh-project-id")}

    def end_api_span(self, span: Mapping[str, Any], status: int) -> None:
        if span.get("task_id") and span.get("project_id"):
            self.control_span("asmh.api", project_id=span["project_id"], task_id=span["task_id"], run_id=None,
                              start=span["start"], end=self.clock(),
                              attributes={"http.request.method": span["method"], "url.path": span["path"],
                                          "http.response.status_code": status})

    # ---------------------------------------------------------------------------------------- export
    def trace(self, task_id: str) -> list[Span]:
        tid = trace_id_for(task_id)
        with self._lock:
            return [s for s in self.spans if s.trace_id == tid]

    def otlp_json(self) -> dict[str, Any]:
        def val(v):
            if isinstance(v, bool):
                return {"boolValue": v}
            if isinstance(v, int):
                return {"intValue": str(v)}
            if isinstance(v, float):
                return {"doubleValue": v}
            if v is None:
                return {"stringValue": ""}
            return {"stringValue": v if isinstance(v, str) else json.dumps(v, sort_keys=True)}
        with self._lock:
            spans = [{"traceId": s.trace_id, "spanId": s.span_id, **({"parentSpanId": s.parent_id} if s.parent_id
                                                                      else {}),
                      "name": s.name, "kind": 1, "startTimeUnixNano": str(s.start_ns),
                      "endTimeUnixNano": str(s.end_ns),
                      "attributes": [{"key": k, "value": val(v)} for k, v in sorted(s.attributes.items())]}
                     for s in self.spans]
        return {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name",
                                                                "value": {"stringValue": "asmh-control-plane"}}]},
                                   "scopeSpans": [{"scope": {"name": "asmh.api.telemetry"}, "spans": spans}]}]}


# -------------------------------------------------------------------------------------------- checks
def completeness(spans: Iterable[Span], *, tasks: Iterable[str], runs: Mapping[str, str]) -> list[str]:
    """Problems that make the trace incomplete. `runs` maps run_id -> task_id for every run that must appear."""
    spans = list(spans)
    problems: list[str] = []
    by_trace: dict[str, list[Span]] = {}
    for s in spans:
        by_trace.setdefault(s.trace_id, []).append(s)
    for task in tasks:
        tree = by_trace.get(trace_id_for(task), [])
        roots = [s for s in tree if s.parent_id is None]
        if len(roots) != 1 or roots[0].name != ROOT:
            problems.append(f"task {task}: expected one {ROOT} root, found {[r.name for r in roots]}")
        ids = {s.span_id for s in tree}
        for s in tree:
            if s.parent_id is not None and s.parent_id not in ids:
                problems.append(f"task {task}: span {s.name} {s.span_id} has no parent in the trace")
            if s.end_ns < s.start_ns:
                problems.append(f"task {task}: span {s.name} ends before it starts")
            missing = [k for k in REQUIRED.get(s.name, ("asmh.project_id", "asmh.task_id"))
                       if s.attributes.get(k) is None]
            if missing:
                problems.append(f"task {task}: {s.name} {s.span_id} lacks {missing}")
            if s.attributes.get("asmh.task_id") != task:
                problems.append(f"task {task}: span {s.name} carries task {s.attributes.get('asmh.task_id')}")
        parents = {s.span_id: s.parent_id for s in tree}
        for sid in parents:                                   # no cycles: every chain reaches the root
            seen, cur = set(), sid
            while cur is not None and cur not in seen:
                seen.add(cur)
                cur = parents.get(cur)
            if cur is not None:
                problems.append(f"task {task}: span {sid} is in a parent cycle")
                break
    for run, task in runs.items():
        tree = by_trace.get(trace_id_for(task), [])
        rs = [s for s in tree if s.name == RUN and s.attributes.get("asmh.run_id") == run]
        if len(rs) != 1:
            problems.append(f"run {run}: expected one {RUN} span in task {task}'s trace, found {len(rs)}")
        elif rs[0].parent_id != root_span_id(task):
            problems.append(f"run {run}: {RUN} is not a child of the task root")
        if not any(s.name == "gen_ai.client" and s.attributes.get("asmh.run_id") == run for s in tree):
            problems.append(f"run {run}: no gen_ai.client span (model calls are not traced)")
    return problems


def _union_seconds(intervals: Iterable[tuple[int, int]]) -> float:
    total, cur = 0, None
    for a, b in sorted(intervals):
        if cur is None or a > cur[1]:
            if cur is not None:
                total += cur[1] - cur[0]
            cur = [a, b]
        else:
            cur[1] = max(cur[1], b)
    if cur is not None:
        total += cur[1] - cur[0]
    return total / 1e9


def overhead(spans: Iterable[Span], run_id: str) -> dict[str, Any]:
    """NFR-PF-02 trace analysis for one run: control-plane share of run wall time, excluding model and test time.

    wall = the asmh.run span; model = union of gen_ai.client spans; tool = union of asmh.tool spans (agent work and
    tests); control plane = union of asmh.policy spans and control-plane spans attached to the run. The ratio is
    control_plane / wall; `ok` when under 10%. `unattributed_s` (wall time in no span: runtime start-up, the agent's
    own processing) is reported, not hidden; the eval-suite analysis (AT-NFR-PF-02) reviews it."""
    run = [s for s in spans if s.attributes.get("asmh.run_id") == run_id]
    roots = [s for s in run if s.name == RUN]
    if len(roots) > 1:                       # two run spans for one run: not one trace, nothing to measure against
        return {"run_id": run_id, "ok": False, "reason": f"{len(roots)} asmh.run spans for one run"}
    r = roots[0] if roots else None
    if r is None or r.end_ns <= r.start_ns:
        return {"run_id": run_id, "ok": False, "reason": "no asmh.run span with a duration"}
    clip = lambda s: (max(s.start_ns, r.start_ns), min(s.end_ns, r.end_ns))   # noqa: E731
    model = _union_seconds(clip(s) for s in run if s.name == "gen_ai.client")
    tool = _union_seconds(clip(s) for s in run if s.name == "asmh.tool")
    cp = _union_seconds(clip(s) for s in run if s.name in ("asmh.policy",) + CONTROL_SPANS)
    covered = _union_seconds(clip(s) for s in run if s.name != RUN)
    ratio = cp / r.seconds
    return {"run_id": run_id, "wall_s": round(r.seconds, 6), "model_s": round(model, 6), "tool_s": round(tool, 6),
            "control_plane_s": round(cp, 6), "unattributed_s": round(max(0.0, r.seconds - covered), 6),
            "ratio": round(ratio, 6), "ok": ratio < OVERHEAD_LIMIT}


__all__ = ["Collector", "Redactor", "Span", "completeness", "overhead", "trace_id_for", "root_span_id", "REQUIRED",
           "RUNTIME_SPANS", "CONTROL_SPANS", "OVERHEAD_LIMIT", "_iso"]
