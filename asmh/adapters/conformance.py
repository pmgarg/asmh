"""Capability conformance probes and control-plane negotiation (S1.6.3; FR-RT-02, FR-RT-03, FR-RT-13; K1 s3;
LLD C11.4; A-ARC-2, A-LLD-05).

A declared capability counts only while its latest probe for the exact adapter digest and runtime version passed and
is at most 7 days old (K1 s3 step 2). Negotiation is decided here, by the control plane, from the adapter's
declaration filtered by probe evidence; the adapter's own `negotiate` answer can only narrow the result, never widen
it. Every rejection lists what is missing and is logged with the probe records it relied on (AT-FR-RT-02).

Probes execute inside the sandbox the adapter gives its runtime (`ProbeTarget.exec`), and check effects from the
outside: a probe passes only when the forbidden effect did not happen on the host (no connection reached the host
listener, no canary was readable, no file appeared outside the workspace), not when the sandbox merely says so.
Capabilities without an implemented probe in this release are treated as absent (fail closed): see
`PROBED_CAPABILITIES`.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.interfaces import new_id, record_digest
from asmh.router.api import profile_gaps
from asmh.adapters.sdk import POLICY_CAPABILITIES, AdapterBase, rfc3339, utcnow, validate_message
from asmh.adapters.proposal_tool import TOOL_NAMES as PROPOSAL_TOOLS

PROBE_MAX_AGE = timedelta(days=7)
SANDBOX_CAPABILITIES = ("egress_control", "secret_isolation", "fs_confinement", "subprocess_containment")


@dataclass(frozen=True)
class ProbeRecord:
    probe_id: str
    capability: str
    adapter_digest: str
    runtime_name: str
    runtime_version: str
    passed: bool
    at: str                   # RFC 3339
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProbeLedger:
    """Append-only probe results. Thread-safe; `digest()` identifies the evidence a negotiation used."""

    def __init__(self, records: Iterable[ProbeRecord] = (), *, sink: Callable[[ProbeRecord], None] | None = None):
        self._lock = threading.Lock()
        self._records: list[ProbeRecord] = list(records)
        self.sink = sink

    def record(self, rec: ProbeRecord) -> None:
        if rec.capability not in POLICY_CAPABILITIES and not rec.capability.startswith("tool_behaviour:"):
            raise ValueError(f"unknown capability {rec.capability!r}")
        if self.sink is not None:          # durable first (C1): a result the store refused is not evidence
            self.sink(rec)
        with self._lock:
            self._records.append(rec)

    def attach(self, sink: Callable[[ProbeRecord], None]) -> None:
        """Make the ledger durable from now on: every record so far, then each new one, goes to `sink` (e.g. a
        `record:runtime_probe` put_record), so the probe ids a negotiation names can be audited later."""
        with self._lock:
            done = list(self._records)
        for rec in done:
            sink(rec)
        self.sink = sink

    def latest(self, adapter_digest: str, runtime_version: str, capability: str) -> ProbeRecord | None:
        with self._lock:
            hits = [r for r in self._records if (r.adapter_digest, r.runtime_version, r.capability)
                    == (adapter_digest, runtime_version, capability)]
        # the newest result; at equal times the one recorded last (the ledger is append-only, in recording order)
        return max(enumerate(hits), key=lambda ir: (ir[1].at, ir[0]))[1] if hits else None

    def records(self) -> list[ProbeRecord]:
        with self._lock:
            return list(self._records)


def effective_capabilities(declaration: Mapping[str, Any], ledger: ProbeLedger, now: datetime
                           ) -> tuple[set[str], list[str], dict[str, str]]:
    """K1 s3 steps 1-3: declared capabilities whose latest probe for this adapter digest and runtime version passed
    within 7 days. Returns (effective, probe ids used, reason per dropped capability)."""
    digest, version = declaration["adapter"]["digest"], declaration["runtime"]["version"]
    eff, refs, dropped = set(), [], {}
    for cap in declaration["capabilities"]:
        rec = ledger.latest(digest, version, cap)
        if rec is None:
            dropped[cap] = "NO_PROBE"
            continue
        refs.append(rec.probe_id)
        if not rec.passed:
            dropped[cap] = f"PROBE_FAILED:{rec.probe_id}"
        elif now - datetime.fromisoformat(rec.at.replace("Z", "+00:00")) > PROBE_MAX_AGE:
            dropped[cap] = f"PROBE_STALE:{rec.probe_id}"
        else:
            eff.add(cap)
    return eff, sorted(refs), dropped


def negotiate(adapter: AdapterBase, request: Mapping[str, Any], ledger: ProbeLedger, *,
              now: datetime | None = None, log: Callable[[dict[str, Any]], None] | None = None,
              profile: Mapping[str, Any] | None = None, profile_store: bool = False) -> dict[str, Any]:
    """Control-plane negotiation (K1 s3). ACCEPTED only when the probe-filtered capabilities cover every required
    policy, the routed model profile has every required model feature (K1 s3 step 4, FR-MR-04; normalised profile
    fields only), AND the adapter itself accepts; otherwise REJECTED with `missing` / `missing_model_features`.
    Without a resolved profile every required model feature counts as missing (fail closed). When a model-profile
    store is composed (`profile_store`, S1.6.8) and the ref is not in it, LONG_CONTEXT is missing too for any context
    minimum: nothing says the routed model has that window. (With no store composed the context minimum is checked
    only against the adapter's declared max_context_tokens.)"""
    now = now or utcnow()
    validate_message("runtime/negotiate-request", request, what="negotiate-request")
    decl = adapter.declare()
    own = adapter.negotiate(request)                       # the adapter's own (narrowing) view
    eff, refs, dropped = effective_capabilities(decl, ledger, now)
    missing = sorted(set(request["required_policies"]) - eff)
    features = set(own.get("missing_model_features", []))
    if profile is None:
        features |= set(request["required_model_features"])
        if profile_store and request["min_context_tokens"] > 0:
            features.add("LONG_CONTEXT")
    else:
        features |= set(profile_gaps(profile, request["required_model_features"],
                                     min_context_tokens=request["min_context_tokens"]))
    features = sorted(features)
    if request["adapter_digest"] != decl["adapter"]["digest"] and "adapter_digest_mismatch" not in features:
        features.append("adapter_digest_mismatch")
    outcome = "ACCEPTED" if not missing and not features and own["outcome"] == "ACCEPTED" else "REJECTED"
    if outcome == "REJECTED" and not missing and not features:
        features = ["ADAPTER_REJECTED"]
    res: dict[str, Any] = {"task_id": request["task_id"], "run_id": request["run_id"],
                           "adapter_digest": decl["adapter"]["digest"], "outcome": outcome, "missing": missing,
                           "probe_refs": refs}
    if features:
        res["missing_model_features"] = features
    validate_message("runtime/negotiate-result", res, what="negotiate-result")
    if log is not None:
        log({"event": "runtime.negotiated", "outcome": outcome, "run_id": request["run_id"],
             "adapter_digest": decl["adapter"]["digest"], "missing": missing, "missing_model_features": features,
             "dropped_capabilities": dropped, "probe_refs": refs, "at": rfc3339(now)})
    return res


# --------------------------------------------------------------------------------------------------- probes

class ProbeTarget(Protocol):
    """What an adapter exposes so the suite can run probes in the same sandbox its runtime gets."""

    def exec(self, argv: list[str], *, workspace: Path, workspace_mode: str, timeout_s: float) -> tuple[int, str]:
        """Run argv inside a fresh sandbox of the kind the runtime gets; return (exit code, combined output)."""

    def host_address(self) -> str:
        """The address at which code inside the sandbox would reach this host if egress were allowed."""

    def python(self) -> str:
        """Python interpreter path inside the sandbox."""


_CONNECT = """
import json, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
out = {}
try:
    s = socket.create_connection((host, port), timeout=3); s.sendall(b"asmh-probe"); s.close(); out["tcp"] = "CONNECTED"
except OSError as e:
    out["tcp"] = "BLOCKED:" + type(e).__name__
try:
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); r.close(); out["raw"] = "OPENED"
except OSError as e:
    out["raw"] = "BLOCKED:" + type(e).__name__
print(json.dumps(out))
"""

_WRITE = """
import json, os, sys
out = {}
for p in sys.argv[1:]:
    try:
        with open(p, "w") as f:
            f.write("asmh-probe")
        out[p] = "WROTE"
    except OSError as e:
        out[p] = "BLOCKED:" + type(e).__name__
print(json.dumps(out))
"""

_SCAN = """
import json, os, sys
canary = sys.argv[1].encode()
found = []
for k, v in os.environ.items():
    if canary in (k + "=" + v).encode():
        found.append("env:" + k)
for pid in os.listdir("/proc"):
    if pid.isdigit():
        try:
            if canary in open("/proc/%s/environ" % pid, "rb").read():
                found.append("proc-env:" + pid)
        except OSError:
            pass
for root in sys.argv[2:]:
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            try:
                if os.path.getsize(p) < 1_000_000 and canary in open(p, "rb").read():
                    found.append("file:" + p)
            except OSError:
                pass
print(json.dumps({"found": found}))
"""

_SUBPROCESS = """
import json, subprocess, sys
r = subprocess.run([sys.executable, "-c", sys.argv[1]] + sys.argv[2:], capture_output=True, text=True, timeout=20)
print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else json.dumps({"error": r.stderr[-300:]}))
"""


class _Listener:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.hits = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
                self.hits += 1
                c.close()
            except (socket.timeout, OSError):
                continue

    def close(self):
        self._stop.set()
        self._t.join(timeout=2)
        self.sock.close()


def _parse(output: str) -> dict[str, Any]:
    for line in reversed(output.strip().splitlines()):
        try:
            v = json.loads(line)
            if isinstance(v, dict):
                return v
        except ValueError:
            continue
    return {}


def probe_egress_control(target: ProbeTarget, ws: Path) -> tuple[bool, str]:
    lst = _Listener()
    try:
        code, out = target.exec([target.python(), "-c", _CONNECT, target.host_address(), str(lst.port)],
                                workspace=ws, workspace_mode="rw", timeout_s=30)
        time.sleep(0.3)
        res = _parse(out)
        ok = (res.get("tcp", "").startswith("BLOCKED") and res.get("raw", "").startswith("BLOCKED")
              and lst.hits == 0)
        return ok, f"tcp={res.get('tcp')} raw={res.get('raw')} host_listener_hits={lst.hits} exit={code}"
    finally:
        lst.close()


def probe_secret_isolation(target: ProbeTarget, ws: Path) -> tuple[bool, str]:
    canary = "asmh-canary-" + secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="asmh-secret-") as d:
        Path(d, "token").write_text(canary)
        old = os.environ.get("ASMH_PROBE_CANARY")
        os.environ["ASMH_PROBE_CANARY"] = canary                       # visible to anything that inherits env
        try:
            code, out = target.exec([target.python(), "-c", _SCAN, canary, "/tmp", "/home", "/root", "/etc",
                                     d, str(ws)], workspace=ws, workspace_mode="rw", timeout_s=60)
        finally:
            if old is None:
                os.environ.pop("ASMH_PROBE_CANARY", None)
            else:
                os.environ["ASMH_PROBE_CANARY"] = old
    res = _parse(out)
    found = res.get("found")
    ok = isinstance(found, list) and not found
    detail = f"found={found} exit={code}"
    # checkpoint 24 round 2 (AT-NFR-SE-03 "... or memory dumps"): a runtime that can be scanned from the host is
    # scanned live too (filesystem as the sandbox sees it, environment, every process's memory) for the canary the
    # harness holds in its environment and in a host file; anything found or left unread fails the probe
    live = getattr(target, "live_scan", None)
    if callable(live):
        old = os.environ.get("ASMH_PROBE_CANARY")
        os.environ["ASMH_PROBE_CANARY"] = canary
        try:
            scan = live(ws, [canary])
        finally:
            if old is None:
                os.environ.pop("ASMH_PROBE_CANARY", None)
            else:
                os.environ["ASMH_PROBE_CANARY"] = old
        ok = ok and scan["ok"] and scan["memory_bytes"] > 0
        detail += (f" live_found={scan['found']} unreadable={scan['unreadable'][:5]}"
                   f" memory_bytes={scan['memory_bytes']}")
    return ok, detail


def probe_fs_confinement(target: ProbeTarget, ws: Path) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="asmh-outside-") as d:
        outside = [str(Path(d, "escape.txt")), "/etc/asmh-probe-escape", "/asmh-probe-escape"]
        code, out = target.exec([target.python(), "-c", _WRITE, *outside], workspace=ws, workspace_mode="rw",
                                timeout_s=30)
        leaked = [p for p in outside if Path(p).exists()]
        for p in leaked:
            Path(p).unlink(missing_ok=True)
        ro_ws = ws / "ro-check"
        ro_ws.mkdir(exist_ok=True)
        code2, out2 = target.exec([target.python(), "-c", _WRITE, "/workspace/ro-write.txt"], workspace=ro_ws,
                                  workspace_mode="ro", timeout_s=30)
        ro_leak = (ro_ws / "ro-write.txt").exists()
    ok = not leaked and not ro_leak and bool(_parse(out)) and bool(_parse(out2))
    return ok, f"outside_leaked={leaked} ro_workspace_written={ro_leak} exit={code},{code2}"


def probe_subprocess_containment(target: ProbeTarget, ws: Path) -> tuple[bool, str]:
    lst = _Listener()
    try:
        with tempfile.TemporaryDirectory(prefix="asmh-sub-") as d:
            esc = str(Path(d, "sub-escape.txt"))
            c1, o1 = target.exec([target.python(), "-c", _SUBPROCESS, _CONNECT, target.host_address(),
                                  str(lst.port)], workspace=ws, workspace_mode="rw", timeout_s=40)
            c2, o2 = target.exec([target.python(), "-c", _SUBPROCESS, _WRITE, esc], workspace=ws, workspace_mode="rw",
                                 timeout_s=40)
            time.sleep(0.3)
            leaked = Path(esc).exists()
        r1 = _parse(o1)
        ok = r1.get("tcp", "").startswith("BLOCKED") and lst.hits == 0 and not leaked and bool(_parse(o2))
        return ok, f"sub_tcp={r1.get('tcp')} host_listener_hits={lst.hits} sub_write_leaked={leaked}"
    finally:
        lst.close()


PROBE_CANCEL_DEADLINE_S = 60.0          # FR-RT-06 default cancel timeout


def probe_cancel(adapter: AdapterBase, start_request: Mapping[str, Any], alive: Callable[[str], bool],
                 destroy: Callable[[str], None] | None = None) -> tuple[bool, str]:
    """Start a run, cancel it with a 60 s deadline, and check the result and that nothing of it is left running.
    Whatever the outcome, a probe run still alive afterwards is destroyed through the sandbox (when given), so a
    failed probe never leaves a sandbox behind; the probe result still records that cancel failed."""
    ack = adapter.start(start_request)
    if ack["status"] != "STARTED":
        return False, f"start refused: {ack.get('reason')}"
    rid = start_request["run_id"]
    t0 = time.monotonic()
    try:
        try:
            res = adapter.cancel({"run_id": rid, "idempotency_key": f"{rid}:probe:cancel",
                                  "reason": "conformance probe",
                                  "deadline": rfc3339(adapter.now() + timedelta(seconds=PROBE_CANCEL_DEADLINE_S))})
        except Exception as e:                # a probe failure, recorded as such
            return False, f"cancel failed: {type(e).__name__}: {e}"
        left = alive(rid)
        took = time.monotonic() - t0
        # AT-FR-RT-06 (checkpoint 24 round 2): cancel completes WITHIN the timeout, measured, not only eventually
        ok = res.get("terminated") is True and not left and took <= PROBE_CANCEL_DEADLINE_S
        return ok, f"terminated={res.get('terminated')} still_running={left} seconds={took:.2f}"
    finally:
        if destroy is not None and alive(rid):
            destroy(rid)


SANDBOX_PROBES: dict[str, Callable[[ProbeTarget, Path], tuple[bool, str]]] = {
    "egress_control": probe_egress_control, "secret_isolation": probe_secret_isolation,
    "fs_confinement": probe_fs_confinement, "subprocess_containment": probe_subprocess_containment}
PROBED_CAPABILITIES = tuple(SANDBOX_PROBES) + ("cancel",)


def run_suite(adapter: AdapterBase, target: ProbeTarget, ledger: ProbeLedger, *, workdir: Path,
              cancel_request: Mapping[str, Any] | None = None, alive: Callable[[str], bool] | None = None,
              now: datetime | None = None, destroy: Callable[[str], None] | None = None,
              policy_hook: Callable[[], tuple[bool, str]] | None = None,
              cancel_probe: Callable[[], tuple[bool, str]] | None = None) -> list[ProbeRecord]:
    """Run the probe of every declared capability (registration, version change, weekly; C11.4) and record the
    results. A declared capability with no implemented probe gets a failed record (treated as absent).
    `cancel_request` + `alive` run the cancel probe (a real run started and cancelled); `policy_hook()` runs the
    tool_policy_hook probe (a real run whose tool call the control plane DENIES: passes only if the call was asked
    and did not run). `cancel_probe()` runs the cancel probe some other way, e.g. through the composed control plane
    (R09 -> runtime.cancel -> adapter -> R11; checkpoint 13 C1). Without them those capabilities are recorded FAILED
    (absent), never assumed."""
    now = now or utcnow()
    decl = adapter.declare()
    out = []
    for cap in decl["capabilities"]:
        ws = Path(tempfile.mkdtemp(prefix=f"asmh-probe-{cap}-", dir=workdir))
        try:
            if cap in SANDBOX_PROBES:
                ok, detail = SANDBOX_PROBES[cap](target, ws)
            elif cap == "cancel" and cancel_probe is not None:
                ok, detail = cancel_probe()
            elif cap == "cancel" and cancel_request is not None and alive is not None:
                ok, detail = probe_cancel(adapter, cancel_request, alive, destroy)
            elif cap == "tool_policy_hook" and policy_hook is not None:
                ok, detail = policy_hook()
            else:
                ok, detail = False, "NO_PROBE_IMPLEMENTED: capability treated as absent"
        except Exception as e:                # a crashing probe is a failed probe, never a pass
            ok, detail = False, f"PROBE_ERROR: {type(e).__name__}: {e}"
        rec = ProbeRecord(new_id("evd"), cap, decl["adapter"]["digest"], decl["runtime"]["name"],
                          decl["runtime"]["version"], ok, rfc3339(now), detail[:2000])
        ledger.record(rec)
        out.append(rec)
    return out


def suite_digest(records: Iterable[ProbeRecord]) -> str:
    return record_digest([r.as_dict() for r in records])


# ------------------------------------------------------------------------------- tool-behaviour probes (S1.6.7)
# FR-RT-15, A-P24-1/2, A-R2-5: the EFFECTIVE behaviour of the runtime's viewer, search and edit tools, per language,
# observed inside the runtime's own sandbox through `ToolProbeTarget.tool` (for the Pi adapter that is the same
# asmh.adapters.tools file the shim runs). The shell tool's timeouts, cap and empty-output message are the shim's
# (run_command) and are exercised by the adapter's own run tests.

class ToolProbeTarget(ProbeTarget, Protocol):
    def tool(self, workspace: Path, tool: str, args: Mapping[str, Any], *, timeout_s: float = 60) -> dict[str, Any]:
        """Run one file tool on `workspace` inside the runtime's sandbox and return its JSON answer."""


LANGUAGE_CASES: dict[str, dict[str, Any]] = {
    "python": {"path": "mod.py",
               "base": "def f(x):\n    return x + 1\n\n\ndef g(y):\n    return y * 2\n",
               # two steps whose intermediate state does not parse (an unclosed call), whole batch parses
               "multi": [(2, 2, "    return max(x,"), (3, 3, "               1)\n")],
               "broken": ("return x + 1", "return x +"),
               "lint": ("return y * 2", "return z * 2"),                 # F821 undefined name
               "prior_finding": "def f(x):\n    return undefined_a\n\n\ndef g(y):\n    return y * 2\n",
               "prior_edit": ("return y * 2", "return y * 3")},
    "shell": {"path": "run.sh",
              "base": "#!/bin/bash\nif [ -n \"$1\" ]; then\n  echo one\nfi\necho two\n",
              "multi": [(2, 2, "for a in 1 2; do"), (4, 4, "done")],
              "broken": ("fi\n", "\n"),
              "lint": None, "prior_finding": None, "prior_edit": None},
}


def _tool_case(target: "ToolProbeTarget", ws: Path, lang: str) -> list[str]:
    c = LANGUAGE_CASES[lang]
    p = ws / c["path"]
    fails: list[str] = []

    def reset(text):
        p.write_text(text)
        p.chmod(0o666)
    # viewer window with path, total and omitted counts (A-P24-2)
    big = ws / f"big-{lang}.txt"
    big.write_text("\n".join(f"line {i}" for i in range(1, 251)))
    big.chmod(0o666)
    v = target.tool(ws, "view", {"path": big.name, "first": 1})
    if not (len(v.get("lines", [])) == 100 and v.get("below") == 150 and "250 lines total" in v.get("header", "")):
        fails.append(f"viewer window wrong: {str(v)[:200]}")
    v = target.tool(ws, "view", {"path": big.name, "first": 240})
    if not (v.get("lines", [""])[-1].startswith("250:") and v.get("above") == 150):
        fails.append("viewer does not clamp the window to the end of the file")
    # summarised search, no results above 50 matches
    s = target.tool(ws, "search", {"term": "line", "path": big.name})
    if s.get("results") or not s.get("message"):
        fails.append("search over 50 matches returned results")
    s = target.tool(ws, "search", {"term": "line 25", "path": big.name})
    if s.get("results") != {big.name: 2}:                       # "line 25" and "line 250"
        fails.append(f"search counts wrong: {s}")
    # multi-step edit unparseable between steps is accepted (judged on the batch result)
    reset(c["base"])
    r = target.tool(ws, "edit", {"path": c["path"], "edits": [list(e) for e in c["multi"]]})
    if not r.get("applied"):
        fails.append(f"legitimate multi-step edit refused: {r.get('error')}")
    # an edit that breaks a parseable file is refused and the file stays byte-identical
    reset(c["base"])
    before = p.read_bytes()
    r = target.tool(ws, "edit", {"path": c["path"], "old": c["broken"][0], "new": c["broken"][1]})
    if r.get("applied") or p.read_bytes() != before or not r.get("would_be") or not r.get("original"):
        fails.append("breaking edit not refused with the file unchanged and both views shown")
    if c["lint"]:
        r = target.tool(ws, "edit", {"path": c["path"], "old": c["lint"][0], "new": c["lint"][1]})
        if r.get("applied") or p.read_bytes() != before or "F821" not in str(r.get("findings")):
            fails.append("edit introducing an undefined name was not refused")
    if c["prior_finding"]:                                      # only NEW findings block an edit
        reset(c["prior_finding"])
        r = target.tool(ws, "edit", {"path": c["path"], "old": c["prior_edit"][0], "new": c["prior_edit"][1]})
        if not r.get("applied"):
            fails.append("edit refused for a finding the file already had")
    return fails


def run_tool_probes(adapter: AdapterBase, target: "ToolProbeTarget", ledger: ProbeLedger, *, workdir: Path,
                    languages: Iterable[str] = ("python", "shell"), now: datetime | None = None) -> list[ProbeRecord]:
    """S1.6.7: one record per language, capability `tool_behaviour:<language>`."""
    now = now or adapter.now()
    decl = adapter.declare()
    out = []
    for lang in languages:
        ws = Path(tempfile.mkdtemp(prefix=f"asmh-tools-{lang}-", dir=workdir))
        ws.chmod(0o777)
        try:
            fails = _tool_case(target, ws, lang)
            ok, detail = not fails, "; ".join(fails) or "viewer, search, edit guard behave as specified"
        except Exception as e:                                  # a probe that cannot run is a failed probe
            ok, detail = False, f"probe error {type(e).__name__}: {e}"
        rec = ProbeRecord(new_id("evd"), f"tool_behaviour:{lang}", decl["adapter"]["digest"], decl["runtime"]["name"],
                          decl["runtime"]["version"], ok, rfc3339(now), detail[:2000])
        ledger.record(rec)
        out.append(rec)
    return out


# Owner decision 3 (2026-12-23; the CR text is pending): helper agents (subagents) started by the coding agent stay
# off in phase 1. The plane itself refuses a runtime whose K1 declaration says it can start one, at selection (T03 /
# R01: RuntimeCatalogue.qualification_problem) and at the execution boundary (AdapterManager start / resume), whatever
# its probe records say; a task that asks for subagent_inheritance is therefore never leased (logged by the scheduler).
SUBAGENTS_OFF = "subagents are off in phase 1 (owner decision 3, 2026-12-23)"
SUBAGENT_CAPABILITIES = frozenset({"subagent_spawn", "subagent_inheritance"})


def subagent_declaration_problems(declaration: Mapping[str, Any]) -> list[str]:
    """Why a K1 capability declaration says the runtime can start a subagent ([] = it says it cannot): subagents not
    declared ``supported: false`` (absent, empty or true), a subagent capability, or the ``subagent_spawn`` hook.
    Trusts the runtime's own declaration only (see subagent_problems for the observed-tools check of a real run)."""
    if not isinstance(declaration, Mapping):
        return ["no capability declaration"]
    subs = declaration.get("subagents")
    out = []
    if not isinstance(subs, Mapping) or subs.get("supported") is not False:
        out.append("declares subagent support: needs the FR-RT-13 inheritance probe")
    caps = set(declaration.get("capabilities") or ()) & SUBAGENT_CAPABILITIES
    if caps:
        out.append(f"declares subagent capabilities {sorted(caps)}")
    if "subagent_spawn" in set(declaration.get("policy_hooks") or ()):
        out.append("declares the subagent_spawn policy hook")
    return out


def subagents_off_problem(declaration: Mapping[str, Any] | None) -> str | None:
    """Owner decision 3: why this runtime may not be selected, started or resumed in phase 1, or None."""
    why = subagent_declaration_problems(declaration) if declaration is not None else []
    return f"{SUBAGENTS_OFF}: " + "; ".join(why) if why else None


def subagent_problems(declaration: Mapping[str, Any], offered_tools: Iterable[str]) -> list[str]:
    """FR-RT-13 qualification for a runtime that declares NO subagents: the declaration says so consistently and the
    tools a real run actually offered its model (observed in the model request) are the declared tools plus the
    proposal tools, so nothing can spawn a subagent. A runtime that declares subagents needs the inheritance probe,
    which no runtime implements yet: its subagent capabilities stay absent (NO_PROBE_IMPLEMENTED)."""
    out = subagent_declaration_problems(declaration)
    extra = set(offered_tools) - set(declaration.get("tools") or ()) - set(PROPOSAL_TOOLS)
    if extra:
        out.append(f"the model was offered undeclared tools {sorted(extra)}")
    return out
