"""SW4-02 (FR-VR-11, FR-TG-08): the owner revokes signed evidence of a running plane with one signed file.

Trusts: the owner-provisioned signer register given to the channel (the owner's; the builder holds no key of it), the
plane's hash-chained log for single use. Untrusted: the files. Probes: ABSENT (no register), EMPTY (no nonce, no
target), OLDER COPY (the same file again, an expired one), ALTERED WITH ITS OWN METADATA (payload changed; signed by a
key that is not an owner's), ALTERNATE PATH (another project's directory, another project's evidence)."""
from __future__ import annotations

import argparse
import base64
import json
from datetime import timedelta

import pytest

from asmh.core.api import InMemoryStateStore, NotFound, new_id
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.test_approvals import owner_key, owner_trust
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_gates_composed import gate_evidence


class Ops:
    def __init__(self, ev, tmp):
        self.p = IF.Platform(InMemoryStateStore(), evidence=ev)
        IF.to_requirements(self.p)
        self.prj, self.ev, self.cp = self.p.prj, ev, self.p.cp
        self.trust = owner_trust()
        self.cp.evidence_store_of = ev.store
        self.cp.evidence_producers[self.prj] = ev.producer
        self.cp.owner_operations = OwnerOperations(self.cp, tmp / "ops", trust_of=lambda: self.trust)
        self.dir = tmp / "ops" / self.prj
        self.dir.mkdir(parents=True)

    def evidence(self, pid=None):
        pid = pid or self.prj
        return self.ev.store(pid).append_evidence(self.ev.producer.produce(gate_evidence(pid, "SEC-1", "PASS")))

    def sign(self, eid, name="op.json", *, at=None, **override):
        from asmh.core.api import canonical_json
        from asmh.policy.waiver_authority import PREDICATE
        from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
        now = at or self.cp.clock.dt()
        pred = {"capability": "EVIDENCE_REVOCATION", "operation": "revoke", "projects": [self.prj],
                "target": {"evidence_id": eid, "reason": "VERIFIER_DEFECT"}, "decided_by": "olivia-owner",
                "decision_ref": "decision 1", "nonce": new_id("evt"), "granted_at": now.isoformat(),
                "expires_at": (now + timedelta(hours=1)).isoformat(), **override}
        env = sign_envelope(canonical_json({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                                            "predicateType": PREDICATE, "predicate": pred}),
                            IN_TOTO_PAYLOAD_TYPE, [owner_key()])
        (self.dir / name).write_text(json.dumps(env))
        return env

    def step(self):
        return self.cp.owner_operations.step(self.prj)

    def revoked(self):
        return self.ev.store(self.prj).revoked_ids()


@pytest.fixture
def ops(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path / "ev")
    (tmp_path / "ev").mkdir(exist_ok=True)
    yield Ops(e, tmp_path)
    e.close()


def test_the_owners_file_revokes_the_evidence_once_through_the_maintenance_job(ops):
    eid = ops.evidence()
    ops.sign(eid)
    seen = []
    ops.cp.evidence_revoked = lambda project, evidence: seen.append((project, evidence))
    jobs = ops.cp.maintenance(ops.prj)
    assert "owner_operations" in jobs.jobs
    jobs.jobs["owner_operations"].fn()
    assert ops.revoked() == {eid} and seen == [(ops.prj, eid)]
    assert [f.name.split("-")[0] for f in ops.dir.iterdir()] == ["op.json.applied"]
    with ops.cp.store.read() as u:
        (rec,) = u.projections.list("record:owner_operation")
    assert rec.data["by"]["id"] == "olivia-owner" and rec.data["target"]["evidence_id"] == eid
    rev = json.loads(base64.b64decode(json.loads(ops.ev.store(ops.prj)._envelopes(
        "kind = 'REVOCATION'")[0])["payload"]))["predicate"]
    assert rev["revoked_by"] == {"id": "olivia-owner", "kind": "human"} and rev["reason"] == "VERIFIER_DEFECT"


def test_a_used_expired_altered_or_foreign_file_revokes_nothing(ops, tmp_path):
    first, eid = ops.evidence(), ops.evidence()
    used = ops.sign(first)
    ops.step()
    (ops.dir / "again.json").write_text(json.dumps(used))                                   # OLDER COPY
    assert "single use" in ops.step()[0]
    now = ops.cp.clock.dt()

    def refused(why, **kw):
        ops.sign(eid, **kw)
        (line,) = ops.step()
        assert "refused" in line and why in line, line
        assert why in (ops.dir / "refused.txt").read_text()
    refused("not in force", at=now - timedelta(hours=3))
    refused("longer than", expires_at=(now + timedelta(days=9)).isoformat())
    refused("no nonce", nonce="")
    refused("not exactly project", projects=[ops.prj, new_id("prj")])
    refused("not exactly project", projects=[new_id("prj")])
    refused("exactly its evidence_id", target={"evidence_id": eid})
    refused("no owner operation", capability="WAIVERS")
    refused("different decider", decided_by="prateek")
    refused("reason must be", target={"evidence_id": eid, "reason": "BORED"})
    env = ops.sign(eid)                                                                     # ALTERED payload
    st = json.loads(base64.b64decode(env["payload"]))
    st["predicate"]["target"]["reason"] = "OTHER"
    env["payload"] = base64.b64encode(json.dumps(st).encode()).decode()
    (ops.dir / "op.json").write_text(json.dumps(env))
    assert "refused" in ops.step()[0]
    (ops.dir / "op.json").write_text("{")
    assert "not JSON" in ops.step()[0]
    ops.trust = owner_trust(roles=("policy_author",))                                        # not an owner's key
    refused("no human owner key")
    ops.trust = owner_trust()
    refused("", target={"evidence_id": new_id("evd"), "reason": "OTHER"})                    # no such evidence
    assert ops.revoked() == {first}


def test_an_operation_waits_while_the_register_or_the_store_cannot_be_read(ops):
    eid = ops.evidence()
    ops.sign(eid)
    ops.trust = None                                                                         # ABSENT
    assert "waits" in ops.step()[0] and (ops.dir / "op.json").exists()
    ops.trust = owner_trust()
    ops.cp.evidence_producers.clear()
    assert "waits" in ops.step()[0] and ops.revoked() == set()


def test_a_crash_after_the_revocation_only_completes_the_record(ops, monkeypatch):
    eid = ops.evidence()
    ops.sign(eid)
    put = ops.cp.engine.put_record

    def crash(kind, *a, **kw):
        if kind == "owner_operation":
            raise KeyboardInterrupt
        return put(kind, *a, **kw)
    monkeypatch.setattr(ops.cp.engine, "put_record", crash)
    with pytest.raises(KeyboardInterrupt):
        ops.step()
    monkeypatch.undo()
    assert ops.revoked() == {eid} and "applied" in ops.step()[0]
    assert len(ops.ev.store(ops.prj)._envelopes("kind = 'REVOCATION'")) == 1


def test_a_revocation_derives_the_capability_register_again(ops, monkeypatch):
    """FR-TG-08: with a register, the revoked evidence is derived from at once; without one nothing is written."""
    calls = []
    monkeypatch.setattr(ops.cp.capabilities, "on_evidence", lambda pid, *, idempotency_key: calls.append(pid))
    eid = ops.evidence()
    ops.cp.evidence_revoked(ops.prj, eid)
    assert calls == []
    monkeypatch.setattr(ops.cp.capabilities, "register", lambda pid: {"capabilities": []})
    ops.cp.evidence_revoked(ops.prj, eid)
    assert calls == [ops.prj]


def test_the_owners_tool_signs_what_the_plane_applies(ops, tmp_path, monkeypatch):
    import tools.owner_operation as T
    eid, k = ops.evidence(), owner_key()
    monkeypatch.setattr(ops.cp.clock.__class__, "dt", lambda self: __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc))
    args = argparse.Namespace(project=ops.prj, capability="EVIDENCE_REVOCATION", operation="revoke",
                              target=[f"evidence_id={eid}", "reason=SUITE_DEFECT"], principal="olivia-owner",
                              decision_ref="d", key=str(k.private_key), pub=None, hours=1, yes=False,
                              out=str(ops.dir / "op.json"))
    with pytest.raises(Exception, match="not signed"):
        T.sign(args, prompt=lambda _p: k.password(), ask=lambda _p: "no")
    T.sign(args, prompt=lambda _p: k.password(), ask=lambda _p: "yes")
    assert "applied" in ops.step()[0] and ops.revoked() == {eid}
    args.capability = "WAIVERS"
    with pytest.raises(Exception, match="no operation"):
        T.sign(args)


def test_evidence_of_another_project_is_not_found(ops):
    other = new_id("prj")
    eid = ops.evidence(other)
    with pytest.raises(NotFound):
        ops.ev.store(ops.prj).get(eid)
    ops.sign(eid)
    assert "refused" in ops.step()[0] and ops.ev.store(other).revoked_ids() == set()
