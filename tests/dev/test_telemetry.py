"""S1.14.2 (FR-RT-09, NFR-OB-01, NFR-PF-02): collector, trace completeness check, overhead analysis, OTLP export.
The end-to-end trace of a real Pi run is in test_pi_adapter.py::test_pi_run_produces_one_complete_trace_tree."""
from __future__ import annotations

import json
from types import SimpleNamespace

from asmh.adapters.pi.channel import ModelTap
from asmh.api.telemetry import (REQUIRED, Collector, Redactor, completeness, overhead, root_span_id, trace_id_for)

PRJ, TASK, RUN, RUN2 = "prj_A", "tsk_A", "run_A", "run_B"
T0 = 1_797_000_000.0


def ts(s: float) -> str:
    from asmh.api.telemetry import _iso
    return _iso(int((T0 + s) * 1e9))


def ident(run=RUN):
    return {"asmh.project_id": PRJ, "asmh.task_id": TASK, "asmh.run_id": run}


def model(sid, a, b, **extra):
    return {"name": "gen_ai.client", "span_id": sid, "parent_id": "r", "start": ts(a), "end": ts(b),
            "attributes": {**ident(), "gen_ai.request.model": "m1", "gen_ai.usage.input_tokens": 100,
                           "gen_ai.usage.output_tokens": 20, "asmh.usage.cache_read_tokens": 50,
                           "asmh.usage.cache_write_tokens": 0, "asmh.usage.reasoning_tokens": 10, **extra}}


def run_batch(run=RUN, wall=10.0):
    return [
        model("m1", 0.1, 3.0),
        {"name": "asmh.policy", "span_id": "p1", "parent_id": "r", "start": ts(3.0), "end": ts(3.1),
         "attributes": {**ident(run), "asmh.policy.decision": "ALLOW", "asmh.policy.bundle_digest": "sha256:x"}},
        {"name": "asmh.tool", "span_id": "t1", "parent_id": "r", "start": ts(3.1), "end": ts(6.0),
         "attributes": {**ident(run), "asmh.tool.name": "shell", "asmh.tool.args_digest": "sha256:y",
                        "asmh.tool.exit_code": 0, "asmh.tool.output_bytes": 12}},
        model("m2", 6.0, 9.5),
        {"name": "asmh.run", "span_id": "r", "start": ts(0), "end": ts(wall),
         "attributes": {**ident(run), "asmh.runtime": "pi", "asmh.status": "COMPLETED"}},
    ]


def collector():
    return Collector(pricing=lambda m: (1.0, 5.0, 0.1, 1.25) if m == "m1" else None, clock=lambda: T0)


def test_one_tree_per_task_with_runs_under_the_root_and_costs_from_the_profile():
    c = collector()
    c.ingest(PRJ, TASK, RUN, run_batch())
    c.ingest(PRJ, TASK, RUN2, [{**s, "attributes": {**s["attributes"], "asmh.run_id": RUN2}} for s in run_batch(RUN2)])
    assert completeness(c.spans, tasks=[TASK], runs={RUN: TASK, RUN2: TASK}) == []
    tree = c.trace(TASK)
    assert {s.trace_id for s in tree} == {trace_id_for(TASK)}
    roots = [s for s in tree if s.parent_id is None]
    assert [r.name for r in roots] == ["asmh.task"] and roots[0].span_id == root_span_id(TASK)
    runs = [s for s in tree if s.name == "asmh.run"]
    assert len(runs) == 2 and all(r.parent_id == root_span_id(TASK) for r in runs)
    m = [s for s in tree if s.name == "gen_ai.client"][0]
    assert m.attributes["asmh.cost_usd"] == round((100 * 1 + (20 + 10) * 5 + 50 * 0.1) / 1e6, 8)
    assert len({s.span_id for s in tree}) == len(tree)               # span ids re-issued per run: no collisions


def test_identity_comes_from_the_run_record_not_the_runtime():
    c = collector()
    forged = run_batch()
    forged[2]["attributes"]["asmh.task_id"] = "tsk_OTHER"
    forged[2]["attributes"]["asmh.project_id"] = "prj_OTHER"
    c.ingest(PRJ, TASK, RUN, forged)
    tool = [s for s in c.spans if s.name == "asmh.tool"][0]
    assert tool.attributes["asmh.task_id"] == TASK and tool.attributes["asmh.project_id"] == PRJ
    assert tool.attributes["asmh.identity_overridden"] == ["asmh.project_id", "asmh.task_id"]
    assert not c.trace("tsk_OTHER")


def test_secrets_and_canaries_are_redacted_before_storage():
    c = Collector(pricing=lambda m: (1, 1, 1, 1), redactor=Redactor(["CANARY-123"]), clock=lambda: T0)
    b = run_batch()
    b[2]["attributes"]["asmh.tool.preview"] = "token sk-ant-" + "B" * 30 + " and CANARY-123"
    c.ingest(PRJ, TASK, RUN, b)
    dump = json.dumps(c.otlp_json())
    assert "sk-ant-BBBB" not in dump and "CANARY-123" not in dump and "[REDACTED]" in dump


def test_completeness_finds_every_gap():
    c = collector()
    b = run_batch()
    del b[2]["attributes"]["asmh.tool.exit_code"]                       # tool span without its exit code
    b[3]["attributes"]["gen_ai.request.model"] = "unpriced"            # cost unknown
    c.ingest(PRJ, TASK, RUN, b)
    c.ingest(PRJ, TASK, RUN2, [{"name": "asmh.tool", "span_id": "x", "parent_id": "nope", "start": ts(1),
                                "end": ts(0.5), "attributes": {}}])     # orphan, backwards, no run span, no model span
    c.ingest(PRJ, TASK, RUN, [{"name": "made.up", "span_id": "z", "start": ts(0), "end": ts(1), "attributes": {}}])
    probs = completeness(c.spans, tasks=[TASK, "tsk_MISSING"], runs={RUN: TASK, RUN2: TASK})
    text = "\n".join(probs)
    assert "lacks ['asmh.tool.exit_code']" in text
    assert "lacks ['asmh.cost_usd']" in text
    assert "has no parent in the trace" in text
    assert "ends before it starts" in text
    assert f"run {RUN2}: expected one asmh.run span" in text and f"run {RUN2}: no gen_ai.client span" in text
    assert "task tsk_MISSING: expected one asmh.task root" in text
    assert c.rejected == [{"run_id": RUN, "name": "made.up", "reason": "unknown span name"}]


def test_a_second_run_span_for_the_same_run_is_rejected():
    c = collector()
    c.ingest(PRJ, TASK, RUN, run_batch())
    c.ingest(PRJ, TASK, RUN, [{**run_batch()[-1], "span_id": "r2"}])
    assert [s.name for s in c.spans].count("asmh.run") == 1
    assert c.rejected[-1]["reason"] == "second asmh.run span"


def test_overhead_is_control_plane_time_over_run_wall_time():
    c = collector()
    c.ingest(PRJ, TASK, RUN, run_batch(wall=10.0))
    o = overhead(c.spans, RUN)
    assert o["wall_s"] == 10.0 and abs(o["model_s"] - 6.4) < 1e-6 and abs(o["tool_s"] - 2.9) < 1e-6
    assert abs(o["control_plane_s"] - 0.1) < 1e-6 and o["ok"] is True and abs(o["unattributed_s"] - 0.6) < 1e-6
    c.control_span("asmh.verification", project_id=PRJ, task_id=TASK, run_id=RUN, start=T0 + 9.5, end=T0 + 10.0)
    o = overhead(c.spans, RUN)
    assert abs(o["control_plane_s"] - 0.6) < 1e-6 and o["ratio"] == 0.06 and o["ok"]
    c.control_span("asmh.verification", project_id=PRJ, task_id=TASK, run_id=RUN, start=T0 + 0, end=T0 + 1.0)
    assert overhead(c.spans, RUN)["ok"] is False                      # 1.6 s of 10 s: over the 10% budget
    assert overhead(c.spans, "run_NONE")["ok"] is False


def test_control_plane_spans_join_the_tree_and_api_spans_need_a_task():
    c = collector()
    c.ingest(PRJ, TASK, RUN, run_batch())
    s = c.control_span("asmh.policy.decision", project_id=PRJ, task_id=TASK, run_id=None, start=T0, end=T0 + 0.01,
                       attributes={"asmh.policy.decision": "DENY"})
    assert s.parent_id == root_span_id(TASK) and s.trace_id == trace_id_for(TASK)
    span = c.start_api_span("POST", "/v1/projects/p/tasks/t:cancel", {"x-asmh-task-id": TASK, "x-asmh-project-id": PRJ})
    c.end_api_span(span, 202)
    assert any(x.name == "asmh.api" and x.attributes["http.response.status_code"] == 202 for x in c.trace(TASK))
    assert completeness(c.spans, tasks=[TASK], runs={RUN: TASK}) == []


def test_otlp_json_export_shape():
    c = collector()
    c.ingest(PRJ, TASK, RUN, run_batch())
    doc = c.otlp_json()
    spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 6 and all(len(s["traceId"]) == 32 and len(s["spanId"]) == 16 for s in spans)
    tool = next(s for s in spans if s["name"] == "asmh.tool")
    attrs = {a["key"]: a["value"] for a in tool["attributes"]}
    assert attrs["asmh.tool.exit_code"] == {"intValue": "0"} and attrs["asmh.run_id"] == {"stringValue": RUN}


def test_sink_hook_uses_the_authenticated_run_view():
    c = collector()
    view = SimpleNamespace(project_id=PRJ, task_id=TASK, run_id=RUN)
    c.telemetry(None, view, {"spans": run_batch()})
    assert completeness(c.spans, tasks=[TASK], runs={RUN: TASK}) == []


def test_required_attributes_cover_k1_section_9():
    assert set(REQUIRED) >= {"asmh.run", "gen_ai.client", "asmh.tool", "asmh.policy", "asmh.error", "asmh.task"}
    for name in ("asmh.run", "gen_ai.client", "asmh.tool", "asmh.policy", "asmh.error"):
        assert {"asmh.project_id", "asmh.task_id", "asmh.run_id"} <= set(REQUIRED[name])


def test_model_tap_reads_usage_from_streamed_responses_without_changing_bytes():
    calls = []
    clock = iter(range(100))
    tap = ModelTap(calls.append, clock=lambda: float(next(clock)))
    body = (b'event: message_start\ndata: {"type":"message_start","message":{"model":"m1","usage":'
            b'{"input_tokens":10,"cache_read_input_tokens":3,"cache_creation_input_tokens":2,"output_tokens":1}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},'
            b'"usage":{"output_tokens":7}}\n\n')
    tap.request(b"POST /v1/messages HTTP/1.1\r\n")
    tap.request(b"more request bytes")
    whole = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    for i in range(0, len(whole), 7):
        tap.response(whole[i:i + 7])
    tap.request(b"POST again")
    chunked = b"HTTP/1.1 529 Overloaded\r\nTransfer-Encoding: chunked\r\n\r\n"
    for i in range(0, len(body), 40):
        part = body[i:i + 40]
        chunked += b"%x\r\n" % len(part) + part + b"\r\n"
    chunked += b"0\r\n\r\n"
    for i in range(0, len(chunked), 5):
        tap.response(chunked[i:i + 5])
    assert len(calls) == 2
    a, b = calls
    assert (a["model"], a["input_tokens"], a["output_tokens"], a["cache_read_tokens"], a["cache_write_tokens"]) == \
        ("m1", 10, 7, 3, 2)
    assert a["start"] == 0.0 and a["end"] > a["start"] and a["error"] is None
    assert b["output_tokens"] == 7 and b["error"] == "http_529" and b["start"] > a["end"] - 1
