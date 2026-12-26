"""Internal review SW4-03 and E2E-09: what only the owner may do has a signed way in on a running plane.

Trusts: the reviewer register the channel was composed with (governance), the plane's directory (who is a human owner) and its
hash-chained log. Untrusted: the files. Probes: ABSENT (another key, no such denial), EMPTY (no reason), OLDER COPY (the file of
an earlier denial or candidate, the same file again), ALTERED, ALTERNATE PATH (another project)."""
from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_cp23_fix2_review import _decided_by_olivia, _escalated_review, _release, keys, p  # noqa: F401
from tests.dev.test_project_lifecycle import CAND_A, CAND_B

KEY = owner_key("olivia")


class Files:
    """The owner's directory of one project of a plane."""

    def __init__(self, cp, prj, tmp):
        self.cp, self.prj, self.dir = cp, prj, tmp / "ops" / prj
        self.ops = OwnerOperations(cp, tmp / "ops", trust_of=lambda: owner_register(KEY[0], owner_key("rita")[0]))
        self.dir.mkdir(parents=True)

    def put(self, capability, operation, target, key=KEY, **over):
        now = self.cp.clock.dt()
        env = signed_operation({"capability": capability, "operation": operation, "projects": [self.prj], "target": target,
                                "decision_ref": "d 1", "nonce": new_id("evt"), "granted_at": now.isoformat(),
                                "expires_at": (now + timedelta(hours=1)).isoformat(), **over}, key=key)
        (self.dir / "op.json").write_text(json.dumps(env))
        (line,) = self.ops.step(self.prj)
        return line


def test_the_owner_reopens_a_wait_they_denied(p, keys, tmp_path):  # noqa: F811
    esc, _ = _escalated_review(p)
    files = Files(p.cp, p.prj, tmp_path)
    assert "refused" in files.put("WAIT_ESCALATION", "reopen", {"wait": "x", "escalation": esc.entity_id, "reason": "r"})
    p.cp.approvals.deny(esc.entity_id, IF.OWNER)
    _release(p)
    (d,) = p.cp.waits.denied(p.prj)
    target = {"wait": d["key"], "escalation": d["escalation"], "reason": "I denied the wrong one"}
    for bad, kw in (({**target, "escalation": new_id("apr")}, {}), ({**target, "wait": "merge:x"}, {}),
                    ({**target, "reason": " "}, {}), ({k: target[k] for k in ("wait", "reason")}, {}),
                    (target, {"projects": [new_id("prj")]}), (target, {"key": owner_key("rita")})):
        assert "refused" in files.put("WAIT_ESCALATION", "reopen", bad, **kw), bad
    assert p.cp.waits.denied(p.prj)
    assert "applied" in files.put("WAIT_ESCALATION", "reopen", target)
    assert p.cp.waits.denied(p.prj) == []
    assert p.cp.requirements.ensure_quality_review(p.prj)[0].startswith("opened requirement review")


def test_a_crash_after_the_reopening_only_completes_the_record(p, keys, tmp_path, monkeypatch):  # noqa: F811
    esc, _ = _escalated_review(p)
    files = Files(p.cp, p.prj, tmp_path)
    p.cp.approvals.deny(esc.entity_id, IF.OWNER)
    _release(p)
    (d,) = p.cp.waits.denied(p.prj)
    real = p.cp.engine.put_record

    def crash(kind, *a, **kw):
        if kind == "owner_operation":
            raise KeyboardInterrupt
        return real(kind, *a, **kw)
    monkeypatch.setattr(p.cp.engine, "put_record", crash)
    with pytest.raises(KeyboardInterrupt):
        files.put("WAIT_ESCALATION", "reopen", {"wait": d["key"], "escalation": d["escalation"], "reason": "r"})
    monkeypatch.setattr(p.cp.engine, "put_record", real)
    generation = p.cp.waits.record(p.prj, d["key"])["generation"]
    assert "applied" in files.ops.step(p.prj)[0]
    assert p.cp.waits.record(p.prj, d["key"])["generation"] == generation


def test_the_pending_items_name_what_the_owner_signs(p, keys, tmp_path):  # noqa: F811
    from asmh.evals.conductor import Conductor
    from asmh.policy.api import OWNER_OPERATIONS
    esc, _ = _escalated_review(p)
    p.cp.approvals.deny(esc.entity_id, IF.OWNER)
    _release(p)
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), wait=lambda s: None)
    (need,) = [x for x in c.pending_human() if x.get("kind") == "OWNER_DENIED_ESCALATION"]
    assert "WAIT_ESCALATION reopen" in need["action"] and esc.entity_id in need["action"]
    assert "reopen" in OWNER_OPERATIONS["WAIT_ESCALATION"]


def test_the_owner_reopens_a_requirement_review_they_revoked(p, keys, tmp_path):  # noqa: F811
    rr, ra, d, old = _decided_by_olivia(p, keys, tmp_path)
    files = Files(p.cp, p.prj, tmp_path)
    rid = ra.data["subject"]["id"]
    target = {"review": rid, "approval": ra.entity_id, "reason": "revoked by mistake"}
    assert "not a revoked grant" in files.put("REQUIREMENT_REVIEW_CONTROL", "reopen", target)       # still granted
    p.cp.approvals.revoke(ra.entity_id, IF.OWNER)
    (need,) = p.cp.requirements.review_needs(p.prj)
    assert "REQUIREMENT_REVIEW_CONTROL reopen" in need["action"] and rid in need["action"] and ra.entity_id in need["action"]
    for bad, kw in (({**target, "approval": new_id("apr")}, {}), ({**target, "review": new_id("art")}, {}),
                    ({**target, "reason": ""}, {}), (target, {"key": owner_key("rita")})):
        assert "refused" in files.put("REQUIREMENT_REVIEW_CONTROL", "reopen", bad, **kw), bad
    assert p.cp.requirements.review_needs(p.prj)
    assert "applied" in files.put("REQUIREMENT_REVIEW_CONTROL", "reopen", target)
    assert p.cp.requirements.review_needs(p.prj) == []
    (d / "decision.json").write_text(json.dumps(old))                       # the old decision never answers the new ask
    assert any("answers ask" in x for x in rr.step(p.prj))
    before = len(p.listing("approval"))
    assert "applied" in files.put("REQUIREMENT_REVIEW_CONTROL", "reopen", target)      # signed again: the same ask, no second one
    assert len(p.listing("approval")) == before


def test_the_owner_leaves_a_refused_build_out_for_good(tmp_path):
    q = IF.Platform(InMemoryStateStore())
    IF.to_requirements(q)
    files = Files(q.cp, q.prj, tmp_path)
    task, unfinished = new_id("tsk"), new_id("tsk")
    from asmh.core.store import projection
    from tests.dev.k5_fixtures import k5_task
    with q.store.transaction() as u:
        for t, state in ((task, "SUCCEEDED"), (unfinished, "RUNNING")):
            u.projections.put(projection("task", t, state, 1, k5_task(project_id=q.prj, kind="IMPLEMENTATION",
                                                                      verification_job={"candidate": CAND_A}), 1))
    target = {"task": task, "candidate": CAND_A, "reason": "its merge is refused for good"}

    def rows():
        with q.store.read() as u:
            return [dict(r.data) for r in u.projections.list("record:increment_exclusion")]
    for bad, kw in (({**target, "candidate": CAND_B}, {}), ({**target, "task": unfinished}, {}),
                    ({**target, "task": new_id("tsk")}, {}), ({**target, "reason": ""}, {}), (target, {"key": owner_key("rita")})):
        assert "refused" in files.put("INCREMENT_EXCLUSION", "exclude", bad, **kw), bad
    assert rows() == []
    assert "applied" in files.put("INCREMENT_EXCLUSION", "exclude", target)
    assert "applied" in files.put("INCREMENT_EXCLUSION", "exclude", target)            # signed again: one record
    (row,) = rows()
    assert row["by"] == {"id": "olivia", "kind": "human"} and (row["task"], row["candidate"]) == (task, CAND_A)
    from asmh.core.transitions import ReadView
    from asmh.sched.project import increment_excluded
    with q.store.read() as u:
        assert increment_excluded(ReadView(u), q.prj, task, CAND_A) and not increment_excluded(ReadView(u), q.prj, task, CAND_B)
