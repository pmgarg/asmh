"""CP19-07 S1.13.1/S1.13.2 (NFR-PR-02/03, AT-NFR-PR-02/03) on the composed plane: B's LifecycleJob runs as one of the
plane's MaintenanceJobs (ControlPlane.maintenance). When a record's retention expires the job crypto-shreds it,
reconciles legal holds (a held record is retained and the conflict logged), rotates the KMS key backups, and records
the signed deletion proof on the plane (`record:deletion_proof`) of the data's project. Data stays encrypted per
project at rest (AT-NFR-PR-01/04 are test_privacy.py)."""
from __future__ import annotations

import hashlib
import json

import pytest

from asmh.core.api import InMemoryStateStore, NotFound, canonical_json, new_id, thaw
from asmh.security.api import (IN_TOTO_PAYLOAD_TYPE, Kms, LifecycleJob, ProtectedStore, SignerKeyRegister,
                               SigningService, verify_envelope)
from asmh.security.privacy import DELETION_PREDICATE, DELETION_RECORD
from tests.dev.test_evidence import TRUST
from tests.dev.test_privacy import _recorded
from tests.dev.test_integration_flow import SVC, Clock, Platform
from tests.dev.k5_fixtures import k5_project



@pytest.fixture
def plane(tmp_path, identity_keys):
    clock = Clock()
    p = Platform(InMemoryStateStore(), clock)
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    kms = Kms(tmp_path / "kms.db", clock=clock.ts, backup_window_s=7 * 86400)
    log: list = []
    store = ProtectedStore(tmp_path / "data.db", kms, clock=clock.ts, log=log.append,
                           retention_days={(pid, "PROMPT_TRACE"): 1})
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    jobs = p.cp.maintenance(pid)
    jobs.register("data_lifecycle", 86400.0, LifecycleJob(store, signer=signer, engine=p.eng).run)
    return p, pid, store, kms, signer, jobs, clock, log


def proofs(p):
    with p.store.read() as u:
        return sorted((thaw(x.data) for x in u.projections.list(f"record:{DELETION_RECORD}")), key=lambda r: r["at"])


def test_expired_records_are_shredded_by_the_planes_job_with_a_signed_proof_and_holds_win(plane, tmp_path):
    p, pid, store, kms, signer, jobs, clock, log = plane
    trace = store.write(pid, "PROMPT_TRACE", b"prompt: approve expense 42")
    held = store.write(pid, "PROMPT_TRACE", b"prompt under investigation")
    spec = store.write(pid, "SPEC", b"managers approve expenses")
    store.place_hold(pid, held, record=_recorded(store, pid, held, "hold"))    # SEC-04: a recorded owner decision
    kms.backup()
    assert jobs.run_due()["data_lifecycle"] == "RAN" and proofs(p) == []          # nothing expired yet
    clock.advance(days=2)
    assert jobs.run_due()["data_lifecycle"] == "RAN"
    (rec,) = proofs(p)
    assert rec["project_id"] == pid and rec["reason"] == "retention period expired"
    assert {o["record"]: o["outcome"] for o in rec["outcomes"]} == {trace: "DELETED", held: "RETAINED_LEGAL_HOLD"}
    with pytest.raises(NotFound):
        store.read(pid, trace)
    assert store.read(pid, held) == b"prompt under investigation" and store.read(pid, spec)
    assert any(e["event"] == "deletion.conflict" and e["record"] == held for e in log)
    # the plane's record binds the signed proof kept in the store, signed by the lifecycle manager
    (env_json,) = [r[0] for r in store._c.execute("SELECT envelope FROM proof WHERE id=?", (rec["proof_id"],))]
    env = json.loads(env_json)
    assert hashlib.sha256(canonical_json(env)).hexdigest() == rec["envelope_sha256"]
    keys = SignerKeyRegister.from_records(signer.public_keys())
    ver = verify_envelope(env, keys.keys())
    st = json.loads(ver.payload)
    assert ver.payload_type == IN_TOTO_PAYLOAD_TYPE and st["predicateType"] == DELETION_PREDICATE
    assert {keys.identity(k) for k in ver.keyids} == {"asmh-lifecycle-manager"}
    # after the KMS backup window the destroyed key is in no backup either (crypto-shred reaches backups)
    assert kms.backups_containing(trace) == 1
    clock.advance(days=8)
    jobs.run_due()
    assert kms.backups_containing(trace) == 0
    # the hold is released by a human; the next run deletes the record and proves it
    store.release_hold(pid, held, record=_recorded(store, pid, held, "release_hold"))
    clock.advance(days=1)
    jobs.run_due()
    assert {o["record"]: o["outcome"] for o in proofs(p)[-1]["outcomes"]} == {held: "DELETED"}
