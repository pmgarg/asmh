"""Checkpoint 30 evidence lane L3b (E06): acceptance tests of non-mandatory rows that had no executable test mapped
(AT-FR-RT-14, AT-FR-MR-01, AT-NFR-RE-01), each on the production ControlPlane (tests/dev/test_runflow.py RunPlatform:
the integration Platform with C's runtime guards and the runtime path composed, a real runtime process), with marked
positive and negative assertions.

What each check trusts, and who can write it:
* AT-FR-RT-14: the K1 request schemas (asmh/schemas/k5, verbatim copies of the frozen K5/K1 contracts) and the frozen
  baseline validator (design/baseline/tools/validate_contracts.py, run by tools/run_contract_validator.py after the
  release manifest check); the run's header values are the plane's lease record.
* AT-FR-MR-01: the ExecutionRun projection written by the plane's TransitionEngine (R01 negotiation records the routed
  model); the K5 execution-run schema checked on every core-entity write.
* AT-NFR-RE-01: the plane's SQLite WAL store and hash-chained event log; the acknowledged events are what the killed
  process had committed (written by the KillStore after commit, before the next kill point)."""
from __future__ import annotations

import json
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.adapters.api import RUN_ENDPOINTS, SHIM_HEADER
from asmh.core.api import new_id, record_digest, thaw
from asmh.core.entities import EntitySchemaViolation
# (import order: the composing helpers first; tools/requirement_map.py resolves test-helper composition in import
# order and a module first reached through a cycle (test_crash_recovery) is seen as composing nothing)
from tests.dev.test_runflow import MODEL, RunPlatform, plat, result, started  # noqa: F401 (plat: fixture)
from tests.dev.test_integration_flow import Clock
from tests.dev.test_model_routing import composed, table
from tests.dev.k1_support import ARTIFACT_BODY
from tests.dev.k5_fixtures import k5_run
from tests.dev.test_composed_crash_drill import _DrillBackend, _spawn
from tests.dev.test_crash_recovery import KillStore

ROOT = Path(__file__).resolve().parents[2]


# ================================================================================================ AT-FR-RT-14
def _bodies(impl):
    params = {"path": "app/approve.py"}
    return {"heartbeat": {"ts": "2026-12-12T09:00:00Z"},
            "events": {"spans": [{"name": "asmh.run", "span_id": "s1", "start": "2026-12-12T09:00:00Z",
                                  "end": "2026-12-12T09:00:01Z", "attributes": {}}]},
            "permission": {"tool": "read_file", "params": params, "params_digest": record_digest(params)},
            "proposals": {"proposal_id": new_id("prp"), "task_id": impl, "kind": "artifact.register",
                          "target": {"entity": "artifact"}, "body": dict(ARTIFACT_BODY)},
            "result": result(impl)}


def test_at_fr_rt_14_contracts_check_and_every_shim_message_missing_a_header_field_is_rejected_by_the_plane(
        plat, tmp_path):
    """Proves AT-FR-RT-14: (1) the frozen baseline validator's CHK-01 (K1 operations have request and response
    schemas) and CHK-03 (the K1 operation list, the B2 endpoint list and the OpenAPI run endpoints are identical) pass
    on the release-manifest-checked baseline; (2) on the composed plane, with a RUNNING build run started through the
    real runtime path, a complete shim-to-control-plane message is accepted and, for every B2 run endpoint
    (heartbeat, events, permission, proposals, result), a message missing any one of run_id, lease_id, fencing_token
    and idempotency_key is rejected as invalid (400, validation): a heartbeat, events, permission or proposals message
    has no effect (the run stays RUNNING on its lease); a result message is never recorded as the run's result (K1
    ends the run as OUTPUT_INVALID)."""
    out = tmp_path / "v.json"
    r = subprocess.run([sys.executable, str(ROOT / "tools/run_contract_validator.py"), "--checks", "CHK-01,CHK-03",
                        "--json", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]  # AT-FR-RT-14: POSITIVE chk-01-and-chk-03-pass
    impl, run, tok = started(plat)
    t = plat.proj("task", impl)

    def send(ep, missing=None):
        body = {"run_id": run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
                "idempotency_key": "k-" + new_id("evt"), **_bodies(impl)[ep]}
        key = body["idempotency_key"]
        if missing:
            body.pop(missing)
        return plat.b2.handle(ep, run, token="wl-" + run, idempotency_key=key, body=body)

    ok = send("heartbeat")
    assert ok.status == 200 and ok.body["run_id"] == run and ok.body["status"] != "REVOKED"  # AT-FR-RT-14: POSITIVE complete-header-message-accepted
    refused = {(ep, f): send(ep, f) for ep in RUN_ENDPOINTS if ep != "result" for f in SHIM_HEADER}
    assert plat.state("execution_run", run) == "RUNNING" and plat.state("task", impl) == "RUNNING" and \
        plat.proj("task", impl).data["lease_token"] == tok                 # rejected before any effect
    # a result missing a header field is rejected too; K1 then ends the run as OUTPUT_INVALID (never COMPLETED)
    refused.update({("result", f): send("result", f) for f in SHIM_HEADER})
    assert len(refused) == len(RUN_ENDPOINTS) * 4 == 20
    assert {k: (v.status, v.body.get("type")) for k, v in refused.items()} == \
        {k: (400, "urn:asmh:problem:validation") for k in refused}  # AT-FR-RT-14: NEGATIVE message-missing-a-header-field-rejected
    assert plat.state("execution_run", run) == "FAILED" and plat.proj("record:run_result", run) is None


# ================================================================================================ AT-FR-MR-01
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_mr_01_a_started_run_carries_provider_model_and_version_and_a_partial_model_is_refused(tmp_path, kind):
    """AT-FR-MR-01 on the composed plane with the routing table as the run path's model port: the run started through
    the real runtime path (R01 negotiation, routing gate, start) carries provider, model id and version on its
    ExecutionRun record, the routed table's entry; a run record whose model lacks any of the three is refused by the
    K5 core-entity check (nothing committed).
    A run in REQUESTED (created by T04 before negotiation routes it) carries no model: owner decision 4 (CR-0039
    overlay) requires the model once the run has started, not before (tests/dev/test_cp30_dt01_required_when.py).
    Not proven (row stays PARTIAL): an empty-string provider/model id/version passes the frozen K5 model definition."""
    p, s, _ = composed(tmp_path, kind, accepted=table())
    try:
        impl, run, _ = started(p)
        rec = thaw(p.proj("execution_run", run).data)
        assert {k: rec["model"][k] for k in ("provider", "model_id", "model_version")} == MODEL and \
            all(rec["model"][k] for k in ("provider", "model_id", "model_version"))  # AT-FR-MR-01: POSITIVE started-run-records-provider-model-and-version
        tid = p.proj("execution_run", run).data["task_id"]
        for drop in ("provider", "model_id", "model_version"):
            partial = {k: v for k, v in MODEL.items() if k != drop}
            fresh = new_id("run")
            with pytest.raises(EntitySchemaViolation, match=drop):  # AT-FR-MR-01: NEGATIVE run-record-without-provider-model-or-version-refused
                p.eng.create("execution_run", fresh, project_id=p.prj, actor={"id": "test", "kind": "service"},
                             idempotency_key=fresh, data=k5_run(tid, project_id=p.prj, model=partial))
            assert p.proj("execution_run", fresh) is None
    finally:
        p.close()
        s.close()


# ================================================================================================ AT-NFR-RE-01
def _recover(db: Path, ws: Path):
    """A fresh process's composition of the plane on the killed process's files (as the drill's own recovery step:
    the runtime path, B's credential broker, D's verification.enqueue owner, B's sandbox manager), then C02.7
    recovery through ControlPlane.recovery."""
    from asmh.security.api import SecretBroker
    clock = Clock()
    store = KillStore(db, clock=clock.dt)
    p = RunPlatform(store, clock, ws)
    p.cp.credentials(SecretBroker([], vault=lambda ref: "", log=lambda entry: None))
    p.cp.verification(None, None)
    p.cp.sandboxes(_DrillBackend(ws.parent / "sandboxes"), state_dirs=(str(db.parent),))
    return p, store, p.cp.recovery(relaunch=p.launcher.relaunch_requested).start()


def test_at_nfr_re_01_kill_9_crash_drill_measures_rpo_0_and_rto_on_the_composed_plane(tmp_path):
    """AT-NFR-RE-01 crash drill measurements on the composed plane: a child process runs the composed plane (intake
    to a build task in VERIFYING through the runtime path, the outbox, a real runtime process and the B2 result
    endpoint) on a SQLite WAL store and is SIGKILLed with a transaction open (before commit) and just after a commit;
    a fresh process composes the plane on the same files and runs recovery. Measured: the recovery time (RTO, under
    the 5-minute limit) and RPO 0 (every event the killed process had committed is present with the same seq and
    hash), the chain verifies and recovery is not read-only. Refusal: a committed event edited behind the store
    makes recovery stop read-only (the chain does not verify), never recover on altered history."""
    ref = _spawn(tmp_path, "reference", 0)
    assert ref["returncode"] == 0, ref["stderr"]
    names = json.loads(ref["trace"].read_text())
    mid = len(names) // 2
    points = [next(i for i in range(mid, len(names)) if names[i] == n) + 1
              for n in ("txn.before_commit", "txn.after_commit")]
    measured = []
    for k in points:
        got = _spawn(tmp_path, f"kill-{k}", k)
        assert got["returncode"] == -signal.SIGKILL, got["stderr"]
        p, store, out = _recover(got["db"], got["ws"])
        try:
            measured.append({"point": names[k - 1], "rto_s": out.elapsed_s})
            assert out.chain_ok and not out.read_only and out.within_rto and out.elapsed_s < 300.0, out  # AT-NFR-RE-01: POSITIVE recovery-within-rto-on-a-verified-chain
            acked = [json.loads(x) for x in got["ack"].read_text().splitlines()]
            with store.read() as u:
                lost = [a["id"] for a in acked if (lambda ev: ev is None or ev.seq != a["seq"]
                                                    or ev.envelope.get("hash") != a["hash"])(u.events.get(a["id"]))]
            assert acked and lost == []  # AT-NFR-RE-01: POSITIVE rpo-0-every-committed-event-survives
        finally:
            p.close()
            store.close()
    assert [m["point"] for m in measured] == ["txn.before_commit", "txn.after_commit"]
    # an edited committed event: recovery refuses to proceed on altered history
    got = _spawn(tmp_path, "tamper", points[1])
    con = sqlite3.connect(got["db"])
    con.executescript("DROP TRIGGER events_no_update; "
                      "UPDATE events SET actor='{\"id\":\"forged\",\"kind\":\"service\"}' WHERE seq=3;")
    con.close()
    p, store, out = _recover(got["db"], got["ws"])
    try:
        assert out.read_only and not out.chain_ok  # AT-NFR-RE-01: NEGATIVE altered-history-stops-recovery-read-only
    finally:
        p.close()
        store.close()
