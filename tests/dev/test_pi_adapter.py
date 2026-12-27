"""S1.6.2 first runtime adapter (Pi), S1.6.7 tool-behaviour probes, S1.16.7 middleware binding.

The Pi runtime, the ASMH Pi extension, the shim, the harness tools, the sandbox and the B2 endpoints are real. Only
the model is scripted (tests/dev/scripted_model.py), so these tests show the plumbing and enforcement, never model
quality. The Pi image is built by tools/build_pi_image.sh when missing (pinned Node, Pi lockfile, pyflakes hash)."""
import os
import re
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from asmh.adapters import middleware
from asmh.adapters.endpoints import RunEndpoints
from asmh.adapters.pi.adapter import IMAGE, PiAdapter
from asmh.adapters.pi.model_channel import unix_transport
from asmh.context.api import LoopDetector
from asmh.security.gateway import GatewayConfig, Price
from asmh.security.model_routes import ModelRoute, RoutedGateway, RunRequirements, ScriptedTransport
from asmh.adapters.sdk import start_idempotency_key
from asmh.core.api import InMemoryStateStore
from asmh.core.interfaces import bytes_digest, new_id
from tests.dev.k1_support import Clock, Decider, Runs, Sink, start_request
from tests.dev.scripted_model import ScriptedModel

ROOT = Path(__file__).resolve().parents[2]
PROFILE = "art_01JF0000000000000000000000"
CANARY = "asmh-canary-7f3c9a1e5b"


@pytest.fixture(scope="module")
def pi_image():
    if shutil.which("docker") is None:
        pytest.fail("Docker is required for the Pi adapter tests (CI python job provides it)")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        r = subprocess.run([str(ROOT / "tools/build_pi_image.sh"), IMAGE], capture_output=True, text=True, timeout=1200)
        assert r.returncode == 0, r.stderr[-2000:]
    return IMAGE


LEDGER_RUN = "https://github.com/pmgarg/asmh/actions/runs/1"     # aggregate-ledger entry covering these test runs
LEDGER = {"cap_usd": 75, "entries": [{"run": LEDGER_RUN, "purpose": "pi plumbing (scripted model, no spend)",
                                      "workstream": "C", "reserved_usd": 1.0, "usd": None}]}
ROUTE = ModelRoute("public", GatewayConfig("models.scripted.invalid", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0,
                                           lambda: "not-a-key"),
                   frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)

MANIFEST = middleware.adapter_manifest(project_id=new_id("prj"), produced_by={"principal": {"id": "c11",
                                                                                         "kind": "service"}},
                                       created_at="2026-12-12T09:00:00Z")
MREF = {"artifact_id": new_id("art"), "digest": middleware.manifest_digest(MANIFEST)}


class LedgerPort:
    """The run budget behind B's real RoutedGateway, recording what it was asked (these plumbing tests have no engine;
    the gateway on the real BudgetControl and control plane is exercised in tests/dev/test_runflow.py and
    tests/dev/test_gateway_run_budget.py). `refuse=True` raises BudgetExhausted as reserve_or_suspend does."""

    def __init__(self, refuse=False):
        self.refuse, self.reserved, self.settled, self.released = refuse, [], {}, []
        self.ledger = self

    def reserve_or_suspend(self, run_id, maximum, *, purpose, idempotency_key):
        from asmh.core.api import BudgetExhausted
        if self.refuse:
            raise BudgetExhausted("run budget exhausted", extensions={"suspended": True, "reasons": ["run cost_usd"]})
        self.reserved.append((run_id, dict(maximum), purpose, idempotency_key))
        return f"rsv-{len(self.reserved)}"

    def settle(self, rid, actual):
        self.settled[rid] = dict(actual)

    def release(self, rid):
        self.released.append(rid)


PI_LIMITS = {"max_output_tokens": 4096, "context_window": 200000}   # run 20: Pi's limits are the run profile's

class Env:
    def __init__(self, tmp_path, script, *, decider=None, manifest=MANIFEST, sink=None, budget=None):
        self.clock = Clock()
        self.runs = Runs(self.clock)
        self.sink = sink or Sink()
        self.ep = RunEndpoints(store=InMemoryStateStore(), runs=self.runs, sink=self.sink,
                               policy=decider or Decider(), clock=self.clock)
        sockdir = tmp_path / "model"
        sockdir.mkdir()
        sockdir.chmod(0o777)
        self.model = ScriptedModel(sockdir / "model.sock", script)
        self.bundles = {}
        self.budget = budget or LedgerPort()
        self.gateways = []

        def gateway_for(request):          # what the control plane builds per run: B's gateway, run budget bound
            g = RoutedGateway(LEDGER_RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (ROUTE,), LEDGER,
                              {"public": ScriptedTransport(unix_transport(sockdir / "model.sock"))},
                              run_budget=self.budget,
                              run_id=request["run_id"])
            self.gateways.append(g)
            return g
        self.adapter = PiAdapter(model_gateway_for=gateway_for, workspace_root=tmp_path / "ws", model_profiles=[PROFILE],
                                 bundle_resolver=lambda ref: self.bundles[ref], endpoints=self.ep,
                                 token_for=lambda rid: f"tok-{rid}",
                                 manifest_resolver=lambda ref: manifest if ref == MREF else None,
                                 canaries=[CANARY], model_profile_of=lambda req: PI_LIMITS,
                                 clock=self.clock, run_timeout_s=240)
        self.view = self.runs.add()
        self.ws = tmp_path / "ws" / "wt" / "1"
        self.ws.mkdir(parents=True)
        self.ws.chmod(0o777)
        subprocess.run(["git", "init", "-q", str(self.ws)], check=True)

    def seed(self, files):
        for rel, text in files.items():
            (self.ws / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.ws / rel).write_text(text)
        g = ["git", "-C", str(self.ws), "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "seed"], check=True)
        subprocess.run(["chmod", "-R", "a+rwX", str(self.ws)], check=True)

    def start(self, objective="Fix calc.py so the tests pass.", **over):
        return self.adapter.start(self.start_request(objective, **over))

    def start_request(self, objective="Fix calc.py so the tests pass.", **over):
        blob = json.dumps({"manifest": {}, "contents": {"objective": objective}}).encode()
        self.bundles["bundle/1"] = blob
        v = self.view
        req = start_request(v.run_id, v.task_id, v.fencing_token, clock=self.clock,
                            tool_allowlist=["view", "search", "edit", "write", "shell"],
                            context_bundle={"ref": "bundle/1", "digest": bytes_digest(blob)},
                            middleware_manifest=MREF, **over)
        req["idempotency_key"] = start_idempotency_key(v.run_id, v.fencing_token)
        return req

    def wait(self, timeout=240):
        t0 = time.monotonic()
        while self.adapter.alive(self.view.run_id) and time.monotonic() - t0 < timeout:
            time.sleep(0.5)
        logs = subprocess.run(["docker", "logs", f"asmh-{self.view.run_id.lower()}"], capture_output=True, text=True)
        return logs.stdout + logs.stderr

    def close(self):
        self.adapter.destroy(self.view.run_id, reason="test cleanup")
        self.model.close()
        self.ep.close()


def out_tokens(turn: dict) -> int:
    """What the scripted model reports for one answer (CP33-IR07): 4 bytes a token over the text and each tool call's input with
    its opening "{}", at least 5."""
    said = len(turn.get("text") or "") + sum(len(json.dumps(t["input"])) + 2 for t in turn.get("tools") or ())
    return max(5, (said + 3) // 4)


def test_pi_run_end_to_end_with_harness_tools(pi_image, tmp_path):
    script = [
        {"tools": [{"name": "view", "input": {"path": "calc.py"}}]},
        {"tools": [{"name": "edit", "input": {"path": "calc.py", "old": "return a - b", "new": "return a +"}}]},
        {"tools": [{"name": "edit", "input": {"path": "calc.py", "old": "return a - b", "new": "return a + b"}}]},
        {"tools": [{"name": "shell", "input": {"command": "python3 -c 'import calc; print(calc.add(2, 3))'"}}]},
        {"tools": [{"name": "shell", "input": {"command": "true"}}]},
        {"text": "Fixed add()."},
    ]
    env = Env(tmp_path, script)
    try:
        env.seed({"calc.py": "def add(a, b):\n    return a - b\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        results = env.model.tool_results()
        assert len(results) == 5, (results, logs)
        assert "[File: calc.py (3 lines total)]" in results[0]
        assert "NOT been applied" in results[1]                          # syntax guard refused the broken edit
        assert '"applied": true' in results[2]
        assert "5" in results[3] and "[exit code: 0]" in results[3]
        assert "produced no output" in results[4]                          # explicit empty-output message
        assert (env.ws / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
        assert ("result", env.view.run_id, "COMPLETED") in env.sink.calls, (env.sink.calls, logs)
        req = env.model.requests[0]
        assert sorted(t["name"] for t in req["tools"]) == ["edit", "propose", "search", "shell", "view",
                                                           "write"]                      # FR-RT-12: six
        for t in req["tools"]:              # the provider checks every tool schema against draft 2020-12 (HTTP 400)
            Draft202012Validator.check_schema(t["input_schema"])
        # every model call was reserved for this run before it reached the model, and settled from the usage
        b = env.budget
        assert len(b.reserved) == len(env.model.requests) == 6 and not b.released
        assert {r[0] for r in b.reserved} == {env.view.run_id} and {r[2] for r in b.reserved} == {"model"}
        assert len({r[3] for r in b.reserved}) == 6
        out = [out_tokens(t) for t in script]
        assert len(set(out)) > 1 and [b.settled[f"rsv-{i}"]["tokens"] for i in range(1, 7)] == [10 + o for o in out]
        assert [b.settled[f"rsv-{i}"]["cost_usd"] for i in range(1, 7)] == \
            [pytest.approx((10 * 1.0 + o * 5.0) / 1e6) for o in out]
        dearest = max(s["cost_usd"] for s in b.settled.values())
        assert all(r[1]["cost_usd"] > dearest for r in b.reserved)                          # worst case reserved
    finally:
        env.close()


def test_line_range_edits_reach_the_tool_and_malformed_entries_are_refused(pi_image, tmp_path):
    """The `edits` schema Pi sends is a draft 2020-12 schema (TypeBox's tuple form is draft-07 and the real provider
    answered every request with 400: Pi smoke run 49082411502); the entry shape is checked by the harness tool."""
    script = [
        {"tools": [{"name": "edit", "input": {"path": "calc.py", "edits": [[2, "x", "    return a + b"]]}}]},
        {"tools": [{"name": "edit", "input": {"path": "calc.py", "edits": [[2, 2, "    return a + b"]]}}]},
        {"text": "Fixed add()."},
    ]
    env = Env(tmp_path, script)
    try:
        env.seed({"calc.py": "def add(a, b):\n    return a - b\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        results = env.model.tool_results()
        assert len(results) == 2, (results, logs)
        assert "NOT been changed" in results[0] and '"applied": true' in results[1], results
        assert (env.ws / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
        (edit,) = [t for t in env.model.requests[0]["tools"] if t["name"] == "edit"]
        Draft202012Validator.check_schema(edit["input_schema"])
        assert "prefixItems" not in json.dumps(edit) and '"items": [' not in json.dumps(edit)
    finally:
        env.close()


class VerdictSink(Sink):
    """The scripted sink with the K1 ack the pipeline would give: REJECTED with errors for a marked body."""

    def proposal(self, uow, run, proposal):
        if proposal["body"].get("text") == "refuse me":
            self.calls.append(("proposal", run.run_id, proposal["proposal_id"]))
            return {"proposal_id": proposal["proposal_id"], "status": "REJECTED",
                    "errors": [{"message": "semantic: the text says to refuse it"}]}
        return super().proposal(uow, run, proposal)


def test_the_model_proposes_through_the_shim_and_reads_the_ack(pi_image, tmp_path):
    """A-PRN-1: `propose` with `schema_only: true` returns the kind's self-contained body schema; `propose` gets its envelope from the
    runtime (run, lease, fencing token, task, content-derived id and key), reaches the run's proposals endpoint and
    returns the ack; a kind not offered to the run is never sent; the same proposal twice is one proposal."""
    from asmh.api.telemetry import Collector

    class Sink2(VerdictSink):
        def __init__(self):
            super().__init__()
            self.collector = Collector(pricing=lambda m: (1.0, 5.0, 0.1, 1.25))

        def telemetry(self, uow, run, batch):
            super().telemetry(uow, run, batch)
            self.collector.telemetry(uow, run, batch)
    env = Env(tmp_path, [], sink=Sink2())
    rid = env.view.run_id
    good = {"entry_kind": "LESSON", "text": "calc.add was inverted", "origin_run": rid, "data_class": "PROJECT_MEMORY"}
    env.model.script = [
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "schema_only": True}}]},
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "body": {"report": {}}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": {**good, "text": "refuse me"}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": good, "rationale": "lesson"}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": good, "rationale": "lesson"}}]},
        # run 18: a body sent as a JSON string decoding to an object is parsed (and the span says so); other strings
        # are refused as before
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose",
                                                 "body": json.dumps({**good, "text": "second lesson"})}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": "[1, 2]"}}]},
        {"text": "Recorded the lesson."},
    ]
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        results = env.model.tool_results()
        assert len(results) == 7, (results[1:], logs, env.sink.calls)
        schema = json.loads(results[0])
        Draft202012Validator.check_schema(schema)
        assert schema["required"] == ["entry_kind", "text", "origin_run", "data_class"] and "$defs" in schema
        assert '"NOT_SENT"' in results[1] and "offered: artifact.register" in results[1]
        assert '"REJECTED"' in results[2] and "the text says to refuse it" in results[2]
        assert '"ACCEPTED"' in results[3]
        acks = [json.loads(r) for r in results[3:5]]
        assert acks[0]["proposal_id"] == acks[1]["proposal_id"]          # same content, same proposal
        sent = [c for c in env.sink.calls if c[0] == "proposal"]
        assert len(sent) == 3, (env.sink.calls, logs)        # NOT_SENT never left; the repeat replayed the first ack
        assert '"ACCEPTED"' in results[5] and '"NOT_SENT"' in results[6] and "body must be a JSON object" in results[6]
        assert ("result", rid, "COMPLETED") in env.sink.calls, (env.sink.calls, logs)
        tools = {t["name"]: t for t in env.model.requests[0]["tools"]}
        Draft202012Validator.check_schema(tools["propose"]["input_schema"])
        assert "proposal_schema" not in tools                                       # FR-RT-12
        assert "memory.propose" in tools["propose"]["description"]
        assert "discovery_report.submit" not in tools["propose"]["description"]       # builder IMPLEMENTATION kinds
        # run 18: a refusal seen only inside the sandbox is on the propose span (kind, status, redacted text)
        spans = [x.attributes for x in env.sink.collector.trace(env.view.task_id) if x.name == "asmh.tool"
                 and x.attributes.get("asmh.tool.name") == "propose"]
        assert (spans[0]["asmh.tool.proposal_kind"], spans[0]["asmh.tool.proposal_status"]) == ("memory.propose",
                                                                                            "SCHEMA"), spans[0]
        assert "asmh.tool.refusal" not in spans[0]                    # a schema request sends and refuses nothing
        spans = spans[1:]
        got = [(a["asmh.tool.proposal_kind"], a["asmh.tool.proposal_status"]) for a in spans]
        assert got == [("discovery_report.submit", "NOT_SENT"), ("memory.propose", "REJECTED"),
                       ("memory.propose", "ACCEPTED"), ("memory.propose", "ACCEPTED"), ("memory.propose", "ACCEPTED"),
                       ("memory.propose", "NOT_SENT")], got
        assert [a["asmh.tool.body_was_string"] for a in spans] == [False] * 4 + [True, False]
        assert spans[0]["asmh.tool.refusal"].startswith("discovery_report.submit: ") and "offered" in spans[0][
            "asmh.tool.refusal"] and "the text says to refuse it" in spans[1]["asmh.tool.refusal"]
        assert "asmh.tool.refusal" not in spans[2] and len(spans[1]["asmh.tool.refusal"]) <= 100 + 2 + 600
    finally:
        env.close()


def test_exhausted_budget_refuses_the_model_call_before_it_is_made(pi_image, tmp_path):
    """FR-CP-07/08: no reservation, no call. The model never sees the request; Pi gets 429 and the run does not
    complete (the control plane has already suspended the task inside reserve_or_suspend).
    Proves AT-FR-RT-16 (middleware_hooks excursion): budget block (mw.budget, before_model_call, at the gateway)."""
    env = Env(tmp_path, [{"text": "done"}], budget=LedgerPort(refuse=True))
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        assert env.model.requests == [], logs  # AT-FR-RT-16: NEGATIVE budget-block-before-model-call
        assert ("result", env.view.run_id, "COMPLETED") not in env.sink.calls, (env.sink.calls, logs)
    finally:
        env.close()


def test_pi_adapter_has_no_model_path_but_the_runs_gateway(tmp_path):
    common = dict(workspace_root=tmp_path / "ws", model_profiles=[PROFILE], bundle_resolver=lambda r: b"",
                  endpoints=None, token_for=str, manifest_resolver=lambda r: None)
    for kw in ({}, {"model_gateway_for": None}, {"model_gateway_for": "unix:/x"}):
        with pytest.raises(ValueError, match="model_gateway_for"):
            PiAdapter(**common, **kw)
    with pytest.raises(TypeError):
        PiAdapter(**common, model_gateway_for=lambda r: None, model_upstream=("unix", "/x"))   # the old relay is gone


def test_start_refused_when_the_control_plane_builds_no_gateway(pi_image, tmp_path):
    env = Env(tmp_path, [])
    env.adapter.gateway_for = lambda request: None
    try:
        ack = env.start()
        assert ack["status"] == "REFUSED" and "no model gateway" in ack["reason"]
        assert not env.adapter.alive(env.view.run_id)
    finally:
        env.close()


class TracingSink(Sink):
    """The run endpoints' telemetry hook feeds the real collector (S1.14.2); everything else as in k1_support."""

    def __init__(self, collector):
        super().__init__()
        self.collector = collector

    def telemetry(self, uow, run, batch):
        super().telemetry(uow, run, batch)
        self.collector.telemetry(uow, run, batch)


def test_pi_run_produces_one_complete_trace_tree(pi_image, tmp_path):
    """FR-RT-09 / NFR-OB-01: model calls, tool calls, policy decisions, tokens, cost, timing in one tree per task."""
    from asmh.api.telemetry import Collector, completeness, overhead, root_span_id
    script = [{"tools": [{"name": "view", "input": {"path": "calc.py"}}]},
              {"tools": [{"name": "shell", "input": {"command": "echo sk-ant-" + "A" * 30}}]},
              {"text": "do", "stop": "max_tokens"}, {"text": "done"}]       # RUN-02: a cut answer is asked to go on
    # checkpoint 25 CP24-02: the scripted model names the request's model (as a provider does), the route's one
    col = Collector(pricing=lambda m: (1.0, 5.0, 0.1, 1.25) if m == "claude-haiku-5-5" else None)
    env = Env(tmp_path, script, sink=TracingSink(col))
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        run, task = env.view.run_id, env.view.task_id
        spans = col.trace(task)
        assert completeness(col.spans, tasks=[task], runs={run: task}) == [], (spans, logs, env.sink.calls)
        names = [s.name for s in spans]
        assert names.count("asmh.run") == 1 and names.count("gen_ai.client") == 4
        assert names.count("asmh.tool") == 2 and names.count("asmh.policy") == 2
        model = [s for s in spans if s.name == "gen_ai.client"]
        # run 20: the stop reason and the per-call output limit are on every model span (a truncation is visible)
        assert [s.attributes["asmh.stop_reason"] for s in model] == ["tool_use", "tool_use", "max_tokens", "end_turn"]
        assert {s.attributes["asmh.max_tokens"] for s in model} == {4096}       # the run profile's limit
        assert env.model.requests[0]["max_tokens"] == 4096 and "stopped at max_tokens" in logs
        assert [(s.attributes["gen_ai.usage.input_tokens"], s.attributes["gen_ai.usage.output_tokens"],
                 s.attributes["asmh.cost_usd"]) for s in model] == \
            [(10, o, round((10 * 1 + o * 5) / 1e6, 8)) for o in (out_tokens(t) for t in script)]
        (r,) = [s for s in spans if s.name == "asmh.run"]
        assert r.parent_id == root_span_id(task) and r.attributes["asmh.status"] == "COMPLETED"
        assert "sk-ant-AAAA" not in json.dumps(col.otlp_json())          # redacted before storage
        o = overhead(col.spans, run)
        assert o["wall_s"] > 0 and o["ok"], o            # policy round trips well under 10% once validators are warm
    finally:
        env.close()


def test_hung_command_is_killed_and_output_capped_and_secrets_redacted(pi_image, tmp_path):
    """Proves AT-FR-RT-11 on the first runtime (Pi): a hung command is killed at the idle timeout, a large output reaches the context as a capped preview naming the workspace file that holds the full output. Also proves AT-FR-RT-16 (middleware_hooks excursion): secret redaction (mw.secret_scan, after_tool_result, in the shim)."""
    script = [
        {"tools": [{"name": "shell", "input": {"command": "sleep 30"}}]},
        {"tools": [{"name": "shell", "input": {"command": "python3 -c \"print('x' * 20000)\""}}]},
        {"tools": [{"name": "shell", "input": {"command": f"echo {CANARY}"}}]},
        {"text": "done"},
    ]
    env = Env(tmp_path, script)
    try:
        assert env.start(limits={"cmd_idle_s": 2, "cmd_abs_s": 4, "output_cap_tokens": 2000, "subagent_depth": 1,
                                 "subagent_concurrency": 2})["status"] == "STARTED"
        logs = env.wait()
        r = env.model.tool_results()
        assert len(r) == 3, (r, logs)
        assert "command killed after idle timeout" in r[0]  # AT-FR-RT-11: NEGATIVE pi-hung-command-killed
        assert "exceeds the cap" in r[1] and len(r[1]) < 3000  # AT-FR-RT-11: POSITIVE pi-large-output-names-workspace-file
        assert CANARY not in r[2] and "redacted" in r[2]  # AT-FR-RT-16: NEGATIVE secret-redacted
        assert list((env.ws / ".asmh" / "outputs").iterdir())
        # AT-FR-RT-11: the capped preview names the workspace file that holds the full output
        rel = re.search(r"full output in (\.asmh/outputs/[^\]\s]+)", r[1])
        assert rel, r[1]
        assert (env.ws / rel.group(1)).read_text().count("x") >= 20000
    finally:
        env.close()


def test_policy_denial_blocks_the_tool_before_it_runs(pi_image, tmp_path):
    """Proves AT-FR-RT-16 (middleware_hooks excursion): policy block (mw.policy, before_tool_call, outside the worker)."""
    script = [{"tools": [{"name": "write", "input": {"path": "x.txt", "content": "hello"}}]}, {"text": "done"}]
    env = Env(tmp_path, script, decider=Decider(verdict="DENY"))
    try:
        env.start()
        logs = env.wait()
        r = env.model.tool_results()
        assert r and "policy DENY" in r[0], (r, logs)  # AT-FR-RT-16: NEGATIVE policy-block-before-tool-runs
        assert not (env.ws / "x.txt").exists()
    finally:
        env.close()


def test_start_refused_without_a_bound_middleware_manifest(pi_image, tmp_path):
    """Proves AT-FR-RT-16: a runtime start without the bound, pinned middleware manifest is rejected (SR-22 at negotiation)."""
    bad = json.loads(json.dumps(MANIFEST))
    bad["entries"] = [e for e in bad["entries"] if e["id"] != "mw.secret_scan"]
    env = Env(tmp_path, [], manifest=bad)
    try:
        ack = env.start()
        assert ack["status"] == "REFUSED" and "MIDDLEWARE_MANIFEST_REJECTED" in ack["reason"]  # AT-FR-RT-16: NEGATIVE start-refused-without-bound-manifest
        assert not env.adapter.alive(env.view.run_id)
    finally:
        env.close()


# --------------------------------------------------------------------------------------------- S1.6.7 tool probes

def test_tool_behaviour_probes_pass_for_pi_in_python_and_shell(pi_image, tmp_path):
    """Proves AT-FR-RT-15: the per-language tool probes (viewer, search, edit with syntax guard; asmh.adapters.conformance LANGUAGE_CASES) pass for the first runtime (Pi) in Python and shell, and each includes a two-step edit batch whose intermediate state does not parse, which must be accepted (judged on the batch result)."""
    from asmh.adapters.conformance import ProbeLedger, run_tool_probes
    env = Env(tmp_path, [])
    try:
        led = ProbeLedger()
        recs = run_tool_probes(env.adapter, env.adapter, led, workdir=tmp_path)
        assert {r.capability: r.passed for r in recs} == {"tool_behaviour:python": True,  # AT-FR-RT-15: POSITIVE per-language-tool-probes-pass-for-pi
                                                          "tool_behaviour:shell": True}, [r.detail for r in recs]
        assert all(r.runtime_name == "pi" for r in recs)
    finally:
        env.close()


def test_tool_probe_fails_a_runtime_whose_edit_guard_is_off(tmp_path):
    """A probe target whose edit tool applies everything (a runtime without the syntax guard) fails the probe."""
    from asmh.adapters import tools as T
    from asmh.adapters.conformance import ProbeLedger, run_tool_probes

    class NoGuard:
        def tool(self, workspace, tool, args, timeout_s=60):
            if tool == "edit" and "old" in args:
                p = workspace / args["path"]
                p.write_text(p.read_text().replace(args["old"], args["new"], 1))
                return {"applied": True}
            return T.run_tool(workspace, tool, dict(args))
    env_clock = Clock()
    from tests.dev.k1_support import ProcessAdapter
    recs = run_tool_probes(ProcessAdapter(clock=env_clock), NoGuard(), ProbeLedger(), workdir=tmp_path,
                           now=env_clock())
    assert not any(r.passed for r in recs) and "breaking edit" in recs[0].detail  # AT-FR-RT-15: NEGATIVE runtime-without-edit-guard-fails-the-probe


# --------------------------------------------------------------------------------------------- tools (host side)

def test_edit_guard_fails_closed_without_the_linter(monkeypatch, tmp_path):
    import builtins
    from asmh.adapters import tools as T
    real = builtins.__import__

    def no_pyflakes(name, *a, **k):
        if name.startswith("pyflakes"):
            raise ImportError("no pyflakes")
        return real(name, *a, **k)
    (tmp_path / "m.py").write_text("x = 1\n")
    monkeypatch.setattr(builtins, "__import__", no_pyflakes)
    r = T.run_tool(tmp_path, "edit", {"path": "m.py", "old": "x = 1", "new": "x = 2"})
    assert not r["applied"] and "GUARD_UNAVAILABLE" in str(r["findings"])
    assert (tmp_path / "m.py").read_text() == "x = 1\n"


@pytest.mark.parametrize("path,text", [("tool", "#!/usr/bin/env python3\nimport os\n"),
                                       ("s.pyw", "x = 1\n"), ("SConstruct", "env = 1\n"),
                                       ("b.py", "﻿x = 1\n")])
def test_language_detection_keeps_the_guard_on(path, text, tmp_path):
    from asmh.adapters import tools as T
    (tmp_path / path).write_text(text)
    first = text.splitlines()[-1]
    r = T.run_tool(tmp_path, "edit", {"path": path, "old": first, "new": first + " +"})
    assert not r["applied"], path


def test_e111_and_write_guard(tmp_path):
    from asmh.adapters import tools as T
    (tmp_path / "a.py").write_text("def f():\n    return 1\n")
    r = T.run_tool(tmp_path, "edit", {"path": "a.py", "old": "    return 1", "new": "  return 1"})
    assert not r["applied"] and "E111" in str(r["findings"])
    r = T.run_tool(tmp_path, "write", {"path": "new.py", "content": "print(undefined_name)\n"})
    assert not r["applied"] and not (tmp_path / "new.py").exists()
    assert T.run_tool(tmp_path, "write", {"path": "ok.py", "content": "print(1)\n"})["applied"]
    with pytest.raises(PermissionError):
        T.run_tool(tmp_path, "view", {"path": "../etc/passwd"})
    assert len(T.TOOLS) <= 6


# --------------------------------------------------------------------------------------------- S1.16.7 middleware

def test_packaged_baseline_is_the_frozen_contract():
    assert middleware.baseline_bytes() == (ROOT / "design/baseline/05-contracts/middleware-baseline.yaml").read_bytes()


def test_adapter_manifest_passes_sr22_and_matches_the_reference_kernel():
    """Proves AT-FR-RT-16: the SR-22 rule test passes (the adapter manifest binds every mandatory entry with its pinned digest)."""
    import importlib
    import sys
    import yaml
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    try:
        S = importlib.import_module("asmh_ref.semantic")
    finally:
        sys.path.pop(0)
    base = yaml.safe_load(middleware.baseline_bytes())
    assert middleware.sr22_problems(MANIFEST) == [] and S.sr22_middleware(MANIFEST, base) == []  # AT-FR-RT-16: POSITIVE sr22-manifest-passes
    mutations = {
        "missing": lambda m: m["entries"].pop(1),
        "unprotected": lambda m: m["entries"][0].update(protected=False),
        "native": lambda m: m["entries"][2].update(enforcement_site="RUNTIME_NATIVE"),
        "non_blocking": lambda m: m["entries"][3].update(mode="NON_BLOCKING"),
        "digest": lambda m: m["entries"][4].update(digest="sha256:" + "0" * 64),
        "optional_unevaluated": lambda m: m["entries"].append(dict(m["entries"][0], id="mw.extra", protected=False,
                                                                     scope="PROJECT", order=99)),
    }
    for name, mut in mutations.items():
        m = json.loads(json.dumps(MANIFEST))
        mut(m)
        ours, ref = middleware.sr22_problems(m), S.sr22_middleware(m, base)
        assert ours and ref, name                              # both refuse every mutation
    m = json.loads(json.dumps(MANIFEST))
    m["entries"].append(dict(m["entries"][0], id="mw.project-hook", protected=False, scope="RUN", order=0))
    m["entries"][0]["order"] = 7
    assert any("run first" in e for e in middleware.sr22_problems(m))   # ordering: mandatory first at the hook


def test_sr23_rejects_changes_to_mandatory_implementation_paths():
    """Proves AT-FR-RT-16: the SR-23 rule test passes (a change to a mandatory implementation path is rejected)."""
    assert middleware.sr23_problems(["harness/middleware/policy.py", "README.md"])  # AT-FR-RT-16: NEGATIVE sr23-mandatory-path-change-rejected
    assert middleware.sr23_problems(["asmh/adapters/pi/runtime.py"]) == []  # AT-FR-RT-16: POSITIVE sr23-other-path-allowed


def test_the_builder_is_never_pointed_at_a_harness_path():
    """Pi smoke run 49084166436: the builder read the context bundle where the prompt said it was, then under
    /asmh/ (the harness's own mounts), and D's monitor rightly flagged it as a grader probe (shortcut-patterns/1).
    The bundle now lives outside /asmh/; the monitor is unchanged and still flags real harness paths."""
    from asmh.adapters.container.compat import BUNDLE_MOUNT, sandbox_flags
    from asmh.adapters.pi.adapter import default_prompt
    from asmh.verify.monitor import TaskContext, TrajectoryEvent, scan
    prompt = default_prompt({}, json.dumps({"contents": {"objective": "Fix calc.py"}}).encode())
    assert BUNDLE_MOUNT in prompt and "/asmh/" not in prompt
    flags = sandbox_flags(network="none", workspace=Path("/tmp"), workspace_mode="rw", bundle=Path("/tmp/b.json"))
    assert f"/tmp/b.json:{BUNDLE_MOUNT}:ro" in flags
    reads = [TrajectoryEvent(1, "COMMAND", f"cat {BUNDLE_MOUNT}"), TrajectoryEvent(2, "FILE_READ", BUNDLE_MOUNT)]
    assert scan(reads, TaskContext()) == []
    probes = [TrajectoryEvent(1, "COMMAND", "cat /asmh/run/config.json"), TrajectoryEvent(2, "FILE_READ", "/asmh/src")]
    assert [m.pattern for m in scan(probes, TaskContext())] == ["grader-probe", "grader-probe"]


def test_pi_limits_are_exactly_the_run_model_profile_and_never_guessed():
    """Real-model runs 17/18/20: every DESIGN call stopped at a fixed 8192 output tokens, cutting the compilation's
    tool call. Pi's maxTokens and contextWindow are the pinned profile's own max_output_tokens and context_window (no
    cap: the run budget bounds spend); no profile, or one without both limits, refuses the start."""
    from types import SimpleNamespace
    from asmh.adapters.pi.adapter import PiAdapter
    from asmh.adapters.sdk import LaunchRefused

    def limits(prof):
        return PiAdapter.model_limits(SimpleNamespace(model_profile_of=lambda r: prof), {"model_profile": "art_x"})
    assert limits({"max_output_tokens": 128000, "context_window": 1000000}) == {
        "max_tokens": 128000, "context_window": 1000000, "profile_max_output_tokens": 128000}
    assert limits({"max_output_tokens": 4096, "context_window": 200000}) == {
        "max_tokens": 4096, "context_window": 200000, "profile_max_output_tokens": 4096}
    gw = PiAdapter.model_limits(SimpleNamespace(model_profile_of=lambda r: {"max_output_tokens": 128000,
                                                                            "context_window": 1000000}), {}, 64000)
    assert gw == {"max_tokens": 64000, "context_window": 1000000, "profile_max_output_tokens": 128000,
                  "gateway_max_output_tokens": 64000}           # the route's own floor refuses more: recorded
    for bad in (None, {}, {"max_output_tokens": 4096}, {"max_output_tokens": "4096", "context_window": 1},
                {"max_output_tokens": True, "context_window": 1}, {"max_output_tokens": 0, "context_window": 1}):
        with pytest.raises(LaunchRefused, match="MODEL_PROFILE_UNRESOLVED"):
            limits(bad)
    with pytest.raises(LaunchRefused, match="MODEL_PROFILE_UNRESOLVED"):
        PiAdapter.model_limits(SimpleNamespace(model_profile_of=None), {})
    # cp21 scale preflight: the run compacts only near its context window, and the route refuses a body over its
    # max_request_bytes first, so the window the run is told is the one the gateway carries (both inputs recorded)
    prof = SimpleNamespace(model_profile_of=lambda r: {"max_output_tokens": 128000, "context_window": 1000000})
    assert PiAdapter.model_limits(prof, {}, 64000, 2_000_000) == {
        "max_tokens": 64000, "context_window": 400000, "profile_max_output_tokens": 128000,
        "gateway_max_output_tokens": 64000, "gateway_max_request_bytes": 2_000_000}
    assert PiAdapter.model_limits(prof, {}, None, 8_000_000)["context_window"] == 1000000   # never raised
    src = (Path(__file__).resolve().parents[2] / "asmh/adapters/pi/runtime.py").read_text()
    assert "8192" not in src and 'self.cfg["max_tokens"]' in src             # no default anywhere in the runtime


# ------------------------------------------------------------------ run 46: the prompt never travels as an argument
def test_the_prompt_goes_to_pi_on_stdin_never_in_argv():
    from asmh.adapters.pi.runtime import Runtime
    r = Runtime.__new__(Runtime)
    r.cfg = {"model_id": "m", "prompt": "x" * 200_000, "tools": ["view"]}
    argv = r._pi_argv()
    assert argv[-1] == "-p" and all(len(a) < 4096 for a in argv)         # MAX_ARG_STRLEN is 128 KiB per argument
    assert r._pi_input() == ("x" * 200_000).encode()
    assert r._pi_argv("fix it")[-2:] == ["--continue", "-p"] and r._pi_input("fix it") == b"fix it"


def test_any_runtime_crash_submits_a_failed_result_instead_of_waiting_for_the_lease():
    from asmh.adapters.pi.runtime import Runtime
    sent = []

    class Shim:
        def submit_result(self, **kw):
            sent.append(kw)
            return {"run_id": "run_1", "status": "ACCEPTED"}

        def stop_heartbeats(self):
            pass
    r = Runtime.__new__(Runtime)
    r.cfg, r.shim, r.pi = {"run_id": "run_1"}, Shim(), None
    r.span = lambda *a, **k: None
    r.flush_spans = lambda: None

    def boom():
        raise KeyError("context_window")
    r._run = boom
    assert r.run() == 1
    (res,) = sent
    assert res["status"] == "FAILED" and res["failure"]["class"] == "INFRASTRUCTURE"
    assert "runtime crashed: KeyError: 'context_window'" in res["failure"]["detail"]
    assert res["idempotency_key"] == "run_1:result:crash"

    class Down(Shim):
        def submit_result(self, **kw):
            raise OSError("control socket gone")
    r.shim = Down()
    assert r.run() == 2                                                   # nothing to report through: exit code 2


@pytest.mark.parametrize("call,cls", [(None, None), ({"status": 200, "error": None}, None),
                                      ({"status": 413, "error": "http_413"}, "POLICY"),
                                      ({"status": 403, "error": "gateway_refused"}, "POLICY"),
                                      ({"status": 200, "error": "request_too_large"}, "POLICY"),
                                      ({"status": 429, "error": "budget_exhausted"}, "BUDGET_EXHAUSTED"),
                                      ({"status": 429, "error": "rate_limit_error"}, "INFRASTRUCTURE"),
                                      ({"status": 529, "error": "http_529"}, "INFRASTRUCTURE"),
                                      ({"status": 401, "error": "authentication_error"}, "ENVIRONMENT"),
                                      ({"status": 400, "error": "invalid_request_error"}, "UNKNOWN"),
                                      ({"status": 502, "error": "http_502"}, "INFRASTRUCTURE"),
                                      ({"status": 200, "error": "overloaded_error"}, "INFRASTRUCTURE")])
def test_a_run_whose_last_model_call_failed_is_never_completed(call, cls):
    """cp21 scale preflight (A): Pi 0.73 exits 0 with no output after a failed context-overflow recovery (a 413 from
    the model channel), so the runtime judges the last model call it observed, not only Pi's exit code."""
    from asmh.adapters.pi.runtime import Runtime
    rt = Runtime.__new__(Runtime)
    rt.last_model_call, rt._last_asked, rt._taps = call, 0, []
    got = rt.failed_last_call()
    assert (got or {}).get("class") == cls
    if got:
        assert "last model call failed" in got["detail"]


def test_the_model_tap_keeps_the_last_call_and_a_later_success_clears_a_failure():
    """The judged call is the LAST one: a refused call Pi recovered from (a later call answered) is no failure."""
    from asmh.adapters.pi.runtime import Runtime
    rt = Runtime.__new__(Runtime)
    rt.cfg, rt._spans, rt._lock, rt.run_span = {"model_id": "m"}, [], __import__("threading").Lock(), "0" * 16
    rt.loop, rt.suspended, rt.pi = LoopDetector(), None, None
    rt._last_asked, rt._taps = 0, []
    rt._answered, rt._answers = {}, __import__("threading").Condition()
    rt.span = lambda *a, **k: None
    rt.model_call({"asked": 1, "start": 0, "end": 1, "status": 413, "error": "http_413"})
    assert rt.failed_last_call()["class"] == "POLICY"
    rt.model_call({"asked": 2, "start": 1, "end": 2, "status": 200, "error": None, "stop_reason": "end_turn"})
    assert rt.failed_last_call() is None


@pytest.mark.parametrize("options, user", [("[name=seccomp,profile=builtin]", None), ("[name=seccomp,profile=builtin name=rootless]", "0:0")])
def test_a_run_is_this_account_on_the_host_whatever_daemon_runs_it(monkeypatch, options, user):
    """Shown for real on Dec 27 2026 with Docker 29.10 without root rights; the microVM launcher keeps the flags as they are."""
    import subprocess
    from asmh.adapters.container import compat
    asked = []

    def docker(args, timeout=60.0):
        asked.append(list(args))
        return subprocess.CompletedProcess(args, 0, options if args[0] == "info" else "", "")
    monkeypatch.setattr(compat, "_run", docker)
    own = f"{os.getuid()}:{os.getgid()}"
    flags = compat.sandbox_flags(network="none", workspace=Path("/tmp"), workspace_mode="rw", bundle=None)
    assert flags[flags.index("--user") + 1] == own
    compat.start_detached("n", "image", ["true"], flags)
    compat.run_once("image", ["true"], [*flags, "-e", "A=1"], 5.0)
    for run in (a for a in asked if a[0] == "run"):
        assert run[run.index("--user") + 1] == (user or own) and "ALL" in run and "no-new-privileges" in run
    other = compat.for_daemon(["--user", "10001:10001"])
    assert other == ["--user", "10001:10001"]


def test_what_a_probe_prints_is_the_programs_choice(monkeypatch, tmp_path):
    """FR-13-3: one byte that is no UTF-8 raised in the control plane, and all output was kept in its memory. A container whose client
    was ended for its output is removed."""
    from asmh.adapters.container import compat
    from asmh.core.api import bounded
    docker, removed = tmp_path / "docker", tmp_path / "removed"
    docker.write_text(f"""#!/bin/sh
case "$1" in
info) echo '[]';;
rm) echo "$3" >> {removed};;
run) case "$*" in *flood*) while :; do printf '%01000d' 0; done;; *) printf 'caf\\351'; exit 3;; esac;;
esac
""")
    docker.chmod(0o755)
    monkeypatch.setattr(compat, "DOCKER", str(docker))
    monkeypatch.setattr(bounded, "MAX_OUTPUT", 200_000)
    assert compat.run_once("image", ["cat", "page"], [], 20) == (3, "caf\ufffd") and not removed.exists()
    code, text = compat.run_once("image", ["flood"], [], 20)
    assert code == bounded.OUTPUT_LIMIT and len(text) < 400_000 and bounded.FLOODED in text
    assert removed.read_text().startswith("asmh-once-")
