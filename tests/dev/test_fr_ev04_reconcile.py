"""FR-EV-04 reconciliation tools (phase 0 exit review): recovered only from retained records, bound to the report."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fr_ev04_reconcile as rec  # noqa: E402
import usage_summary as us  # noqa: E402


def test_every_phase0_baseline_metric_has_an_honest_status():
    res = rec.compute([])
    assert sorted(res) == sorted(rec.catalogue_ids())
    allowed = {"RECOVERED", "NONE_BY_CONSTRUCTION", "PENDING_USAGE_LOGS", "UNAVAILABLE"}
    for mid, v in res.items():
        assert v["status"] in allowed, mid
        if v["status"] == "UNAVAILABLE":
            assert v["values"] == {} and v["note"], mid            # never a made-up number
        if v["status"] == "RECOVERED":
            assert v["values"], mid
    assert res["cost.tokens_per_component"]["status"] == "PENDING_USAGE_LOGS"


def test_sources_are_never_pooled():
    res = rec.compute([])
    for v in res.values():
        assert set(v["values"]) <= {"R1", "R2", "R3"}
    assert res["agent.task_success"]["values"]["R1"]["plain_agent"] == round(48 / 55, 6)


def _run(tmp: Path, calls: int, spend: float) -> Path:
    d = tmp / "run"
    s = d / "plain_agent" / "t1" / "trial-1" / "sample-1"
    s.mkdir(parents=True)
    recs = [{"charged_usd": 0.001, "input_tokens": 100, "output_tokens": 20, "cache_creation_input_tokens": 0,
             "cache_read_input_tokens": 300, "usage_reported": True, "refused": ""}] * 2
    (s / "usage.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    rep = {"report_digest": "sha256:x", "configurations": [{"id": "plain_agent", "trials": [
        {"task": "t1", "trial": 1, "detail": json.dumps({"samples": [{"calls": calls, "spend": spend}]})}]}]}
    (d / "report.json").write_text(json.dumps(rep))
    return d


def test_usage_summary_binds_to_the_report(tmp_path):
    good = us.summarise(_run(tmp_path / "a", 2, 0.002), json.loads((tmp_path / "a/run/report.json").read_text()))
    assert good["problems"] == []
    c = good["configurations"]["plain_agent"]
    assert c["tokens"]["agent_runtime"]["cache_read_input_tokens"] == 600 and c["cache_efficiency"] == 0.75
    bad = us.summarise(_run(tmp_path / "b", 3, 0.5), json.loads((tmp_path / "b/run/report.json").read_text()))
    assert len(bad["problems"]) == 2                                   # call count and spend mismatch both listed


def test_usage_feeds_the_token_metrics(tmp_path):
    u = {"source": "R1", "run": "1", "digest": "sha256:d", "configurations": {
        "plain_agent": {"tokens": {"agent_runtime": {"input_tokens": 1}}, "cache_efficiency": 0.5}}}
    res = rec.compute([u])
    assert res["cost.tokens_per_component"]["status"] == "RECOVERED"
    assert res["cost.cache_efficiency"]["values"]["R1"]["plain_agent"] == 0.5


def test_cli_writes_the_reconciliation(tmp_path):
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/fr_ev04_reconcile.py"), "--out", str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    doc = json.loads((tmp_path / "fr-ev-04-reconciliation.json").read_text())
    assert doc["requirement"] == "FR-EV-04" and sum(doc["summary"].values()) == len(rec.catalogue_ids())
