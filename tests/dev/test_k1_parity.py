"""S1.6.6 / FR-RT-14 / AT-FR-RT-14: every K1 operation has request and response schemas; every shim-to-control-plane
message carries run_id, lease_id, fencing_token and idempotency_key; the implementation's K1 operation table, the B2
run endpoints of trust-zones.yaml and the OpenAPI /v1/runs/{runId}/... paths are identical; CHK-01 and CHK-03 of
the baseline contract validator pass."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from asmh.adapters.api import K1_OPERATIONS, OPS, RUN_ENDPOINTS, SHIM_HEADER, message_issues
from asmh.schemas import k5

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "design/baseline/05-contracts"


def _timeout(text: str):
    """'30 s' -> 30.0, '250 ms, fail closed' -> 0.25, '60 s, then forced ...' -> 60.0; periodic/stream -> None."""
    m = re.match(r"^(\d+(?:\.\d+)?) (s|ms)(?:,|$)", text.strip())
    if not m:
        return None
    return float(m.group(1)) / (1000 if m.group(2) == "ms" else 1)


def test_operation_table_equals_k1_operations_yaml():
    spec = yaml.safe_load((CONTRACTS / "k1-operations.yaml").read_text())["operations"]
    assert [o["op"] for o in spec] == [o.op for o in K1_OPERATIONS]
    for s, o in zip(spec, K1_OPERATIONS):
        assert (s["direction"], s["request"], s["response"], s["endpoint"]) == \
               (o.direction, o.request, o.response, o.endpoint), o.op
        assert _timeout(str(s["timeout"])) == o.timeout_s, o.op


def test_b2_endpoints_equal_trust_zones_and_openapi_run_paths():
    tz = yaml.safe_load((CONTRACTS / "trust-zones.yaml").read_text())
    assert tuple(tz["boundaries"]["B2"]["run_endpoints"]) == RUN_ENDPOINTS
    api = yaml.safe_load((CONTRACTS / "openapi.yaml").read_text())
    run_paths = sorted(p.rsplit("/", 1)[1] for p in api["paths"] if p.startswith("/v1/runs/{runId}/"))
    assert run_paths == sorted(RUN_ENDPOINTS)
    for ep in RUN_ENDPOINTS:
        post = api["paths"][f"/v1/runs/{{runId}}/{ep}"]["post"]
        op = [o for o in K1_OPERATIONS if o.endpoint == ep][0]
        req_ref = post["requestBody"]["content"]["application/json"]["schema"]["$ref"]
        assert req_ref == f"schemas/{op.request}.schema.json"
        ok = [c for c in ("200", "202", "204") if c in post["responses"]]
        assert len(ok) == 1
        content = post["responses"][ok[0]].get("content")
        if op.response is None:
            assert content is None
        else:
            assert content["application/json"]["schema"]["$ref"] == f"schemas/{op.response}.schema.json"
        assert post["x-asmh-permission"]["principal"] == "run" and post["x-asmh-permission"]["fencing"] is True


@pytest.mark.parametrize("op", [o for o in K1_OPERATIONS], ids=lambda o: o.op)
def test_every_operation_schema_exists_and_shim_messages_require_the_header(op):
    for name in (op.request, op.response):
        if name is not None:
            k5().schema(f"{name}.schema.json")
    assert op.request is not None or op.op == "declare"
    assert op.response is not None or op.op == "events"
    if op.direction == "shim_to_cp":
        req = k5().schema(f"{op.request}.schema.json")
        assert set(SHIM_HEADER) <= set(req["required"]), op.op


@pytest.mark.parametrize("ep", RUN_ENDPOINTS)
@pytest.mark.parametrize("field", SHIM_HEADER)
def test_a_shim_message_missing_any_header_field_is_rejected_by_its_schema(ep, field):
    from tests.dev.k1_support import ARTIFACT_BODY, Clock, Runs, header, permission, run_result
    v = Runs(Clock()).add()
    bodies = {"heartbeat": {**header(v), "ts": "2026-12-12T09:00:00Z"},
              "events": {**header(v), "spans": [{"name": "asmh.run", "span_id": "s1", "start": "2026-12-12T09:00:00Z",
                                                 "end": "2026-12-12T09:00:01Z", "attributes": {}}]},
              "permission": permission(v),
              "proposals": {**header(v), "proposal_id": "prp_01JF0000000000000000000000", "task_id": v.task_id,
                            "kind": "artifact.register", "target": {"entity": "artifact"},
                            "body": dict(ARTIFACT_BODY)},
              "result": run_result(v)}
    body = bodies[ep]
    schema = OPS[[o.op for o in K1_OPERATIONS if o.endpoint == ep][0]].request
    assert not [i for i in message_issues(schema, body) if i["pointer"] in ("", *(f"/{h}" for h in SHIM_HEADER))]
    body.pop(field)
    assert any(i["keyword"] == "required" and field in i["message"] for i in message_issues(schema, body))


def test_baseline_validator_chk01_and_chk03_green(tmp_path):
    out = tmp_path / "v.json"
    r = subprocess.run([sys.executable, str(ROOT / "tools/run_contract_validator.py"), "--checks", "CHK-01,CHK-03",
                        "--json", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    rep = json.loads(out.read_text())
    text = json.dumps(rep)
    assert "CHK-01" in text and "CHK-03" in text
