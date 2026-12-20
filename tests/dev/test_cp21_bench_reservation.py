"""Cold review 2 N2-05: the paid steps of kvm-bench-env.yml (tools/bench_env.py trial, tools/pipeline_baseline.py
calibrate/run) spend only under the dispatch's open BENCHMARK reservation in the governance ledger copy
(ASMH_MODEL_LEDGER, ASMH_LEDGER_RUN), through B's RoutedGateway (re-checked and claimed before every call), at most
USD 10 (MAX_RUN_USD). The workflow binding is checked by tests/dev/test_cp21_reservation_authority.py."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security import reservation_registry as RR
from asmh.security.api import RESERVATION_BENCHMARK, RoutedGateway
from asmh.security.gateway import GatewayConfig, Price

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pb = _load("pipeline_baseline_bench", "tools/pipeline_baseline.py")
be = _load("bench_env_bench", "tools/bench_env.py")
SMOKE_P = "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, claude-haiku-5-5, workflow pi-smoke.yml)"
BENCH_P = "CR-0006 pipeline baseline (workflow kvm-bench-env.yml)"
REQ = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 10,
                  "messages": [{"role": "user", "content": "hi"}]}).encode()


def entry(run, reserved, usd=None, ws="C", purpose=SMOKE_P):
    return {"run": run, "purpose": purpose, "workstream": ws, "reserved_usd": reserved, "usd": usd}


def ledger_file(path: Path, *entries) -> Path:
    path.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": list(entries)}))
    return path


class RealShaped:
    """Forwards like a provider transport and declares nothing (so it is paid); records instead of sending."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 2}}).encode()


def test_the_benchmark_tools_cap_at_the_per_run_maximum_and_need_the_reservation(tmp_path, monkeypatch):
    assert be.MAX_RUN_USD == 10.0
    for bad in ("10.5", "20"):
        with pytest.raises(SystemExit):
            be.main(["trial", "--artefacts", "/x", "--rootfs", "/x", "--out", "/x", "--net-slot", "1",
                     "--budget-usd", bad])
        with pytest.raises(SystemExit):
            pb.main(["plan", "--tasks", "rate-limiter", "--model", "m", "--budget-usd", bad, "--price", "0.5", "2.5"])
    monkeypatch.delenv("ASMH_MODEL_LEDGER", raising=False)
    monkeypatch.delenv("ASMH_LEDGER_RUN", raising=False)
    with pytest.raises(SystemExit, match="ASMH_MODEL_LEDGER"):
        be.benchmark_reservation(1.0)
    with pytest.raises(SystemExit, match="ASMH_MODEL_LEDGER"):      # the paid trial refuses before anything starts
        be.main(["trial", "--artefacts", "/x", "--rootfs", "/x", "--out", str(tmp_path / "o"), "--net-slot", "1",
                 "--budget-usd", "1"])
    with pytest.raises(SystemExit, match="ASMH_MODEL_LEDGER"):      # the paid baseline modes too
        pb.main(["calibrate", "--tasks", "rate-limiter", "--model", "m", "--budget-usd", "1", "--price", "0.5", "2.5",
                 "--artefacts", "/x", "--rootfs", "/x", "--out", str(tmp_path / "o")])
    with pytest.raises(SystemExit, match="benchmark reservation"):   # and the real-session executor
        pb.VmExecutor(tmp_path, tmp_path, tmp_path / "o", "m", Price(1.0, 5.0), "anthropic", tmp_path)
    assert not (tmp_path / "o").exists()
    gov = ledger_file(tmp_path / "gov.json", entry("r:bench", 4.0, ws="A", purpose=BENCH_P),
                      entry("r:smoke", 1.0), entry("r:done", 4.0, 1.0, ws="A", purpose=BENCH_P))
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(gov))
    for run, usd, code in (("r:smoke", 0.5, "PURPOSE"), ("r:done", 1.0, "CLOSED"), ("r:bench", 4.5, "OVER_RESERVATION"),
                           ("r:none", 1.0, "UNKNOWN")):
        monkeypatch.setenv("ASMH_LEDGER_RUN", run)
        with pytest.raises(SystemExit, match=rf"\[{code}\]"):
            be.benchmark_reservation(usd)
    monkeypatch.setenv("ASMH_LEDGER_RUN", "r:bench")
    assert be.benchmark_reservation(4.0) == ("r:bench", gov)


def test_the_benchmark_gateway_is_b_routed_gateway_on_the_benchmark_reservation(tmp_path, monkeypatch):
    # cold review 1 C1-02: benchmark_gateway is composed only in a process that passed the execution identity check;
    # this test process cannot (foreign sys.path), so it stands in for one that did (the refusal itself:
    # tests/dev/test_cp22_cold_review_identity.py)
    from asmh.evals import execution_identity as EI
    monkeypatch.setattr(EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    gov = ledger_file(tmp_path / "gov.json", entry("r:bench", 4.0, ws="A", purpose=BENCH_P))
    up = pb._Upstream(pb.UPSTREAMS["anthropic"])
    rec = RealShaped()
    up.https = rec                                                  # nothing leaves the test
    cfg = GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0, lambda: "k",
                        usage_log=str(tmp_path / "usage.jsonl"))
    g = be.benchmark_gateway(cfg, "r:bench", gov, transport=up)
    assert isinstance(g, RoutedGateway) and g.paid() and g.reservation_purpose is RESERVATION_BENCHMARK
    assert g.ledger_path == gov and g.run == "r:bench"
    assert g.handle("/v1/messages", {}, REQ)[0] == 200 and len(rec.calls) == 1 and len(g.records) == 1
    assert RR.claims()["r:bench"]["purpose"] == "benchmark"
    ledger_file(gov, entry("r:bench", 4.0, 0.3, ws="A", purpose=BENCH_P))   # closed mid-run: the next call stops
    with pytest.raises(PolicyDenied, match=r"^\[CLOSED\]"):
        g.handle("/v1/messages", {}, REQ)
    assert len(rec.calls) == 1
    # served over HTTP (the guest's only route), a refusal answers 403 and forwards nothing
    import http.client
    srv = g.serve("127.0.0.1", 0)
    try:
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
        c.request("POST", "/v1/messages", body=REQ, headers={"content-type": "application/json"})
        r = c.getresponse()
        assert r.status == 403 and b"CLOSED" in r.read()
    finally:
        srv.shutdown()
    assert len(rec.calls) == 1
    with pytest.raises(SystemExit):                                 # above the per-run maximum
        be.benchmark_gateway(GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 10.5,
                                           lambda: "k"), "r:bench", gov)


def test_the_paid_tools_compose_no_raw_model_gateway_to_the_provider():
    """Source check: the paid trial of bench_env and the baseline's real-session sample go through
    benchmark_gateway; the only raw ModelGateways left forward nowhere (`_no_upstream`)."""
    bench = (ROOT / "tools/bench_env.py").read_text()
    base = (ROOT / "tools/pipeline_baseline.py").read_text()
    import re
    raw = [src[m.start():m.start() + 250] for src in (bench, base) for m in re.finditer(r"ModelGateway\(", src)]
    assert len(raw) == 2 and all("transport=_no_upstream" in c or "ScriptedTransport(be._no_upstream)" in c
                                 for c in raw), raw
    assert "gw = benchmark_gateway(" in bench and "be.benchmark_gateway(cfg, self.reservation" in base
    assert "a.reservation, a.ledger_path = be.benchmark_reservation(a.budget_usd)" in base
