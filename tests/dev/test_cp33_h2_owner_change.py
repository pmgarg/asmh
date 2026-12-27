"""CR-0083 (SW3-09; K2 Q01, Q04, P06; FR-SM-07, FR-RQ-13): the owner's signed operation makes the next version of an approved
requirement. It approves nothing: another person reviews it, the owner approves it, and only then the old version and what rests
on it end. Probes: ABSENT (no other owner to review), OLDER COPY (a version that is no longer the approved one), ALTERED (fields nobody
may set), the author reviewing their own change, a change whose content fails its checks, a repeat after a crash."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, PreconditionFailed, new_id, thaw
from asmh.policy.api import Directory
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_register, signed_operation

AUTHOR = {"id": "olivia-owner", "kind": "human"}                 # signs the change; IF.OWNER is the other person with the owner role
NEW = "A manager can approve or reject a pending expense."


class World:
    def __init__(self, tmp, directory=None):
        who = directory or Directory({**IF.DIRECTORY.principals, AUTHOR["id"]: {"kind": "human", "roles": ["owner"]}})
        self.p = p = IF.Platform(InMemoryStateStore(), directory=who)
        self.old, self.task = IF.to_implementation(p)
        p.tick()
        self.ops = tmp / "ops" / p.prj
        self.ops.mkdir(parents=True)
        p.cp.owner_operations = OwnerOperations(p.cp, tmp / "ops", trust_of=owner_register)

    def sign(self, operation="propose", **target):
        now = self.p.cp.clock.dt()
        env = signed_operation({
            "capability": "REQUIREMENT_CHANGE", "operation": operation, "projects": [self.p.prj], "decision_ref": "CR-0083",
            "target": {"reason": "the rule changed", **target}, "nonce": new_id("evt"), "granted_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat()})
        (self.ops / "change.json").write_text(json.dumps(env))
        return self.p.cp.owner_operations.step(self.p.prj)[0]

    def change(self, change=None, **target):
        return self.sign(**{"requirement": self.old, "version": "1", "change": json.dumps(change or {"statement": NEW}), **target})

    def next(self):
        rows = [r for r in self.p.listing("requirement") if r.data.get("supersedes") == self.old]
        return rows[-1] if rows else None

    def untouched(self):
        assert self.p.cp.triggers.advance(self.p.prj) == []
        assert self.p.state("requirement", self.old) == "APPROVED" and self.p.state("task", self.task) == "LEASED"
        assert self.p.state("project", self.p.prj) == "IMPLEMENTATION"


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_the_change_is_reviewed_by_another_person_approved_by_the_owner_and_then_replaces_the_old_version(w):
    p = w.p
    before = thaw(p.proj("requirement", w.old).data)
    assert "applied" in w.change()
    new = w.next()
    d = thaw(new.data)
    assert new.state == "PROPOSED" and d["version"] == 2 and d["statement"] == NEW and d["created_by"] == AUTHOR
    assert [{k: c[k] for k in ("given", "when", "then")} for c in d["acceptance_criteria"]] == \
        [{k: c[k] for k in ("given", "when", "then")} for c in before["acceptance_criteria"]]           # what was not changed is kept
    w.untouched()                                                       # nothing is approved yet: the old rule is still built
    apr = d["pending_spec_approval"]
    with pytest.raises(AsmhError):
        p.cp.approvals.grant(apr, AUTHOR, p.cp.approvals.record(apr)["binds_digest"])      # not before the requirement review
    with pytest.raises(AsmhError, match="author"):
        IF.quality_review(p, reviewer=AUTHOR)                           # the author does not review the change
    IF.quality_review(p, reviewer=IF.OWNER)
    w.untouched()
    old_spec = [a.entity_id for a in p.listing("approval") if a.state == "GRANTED" and a.data.get("kind") == "SPEC"]
    p.cp.approvals.grant(apr, AUTHOR, p.cp.approvals.record(apr)["binds_digest"])
    fired = p.cp.triggers.advance(p.prj)
    assert [t for _, _, t in fired][:3] == ["Q02", "Q04", "P06"] or {"Q02", "Q04", "P06"} <= {t for _, _, t in fired}
    assert p.state("requirement", new.entity_id) == "APPROVED" and p.state("requirement", w.old) == "SUPERSEDED"
    after = thaw(p.proj("requirement", w.old).data)                     # the old version stays readable, unchanged
    assert {k: after[k] for k in ("statement", "version", "acceptance_criteria", "approver")} == \
        {k: before[k] for k in ("statement", "version", "acceptance_criteria", "approver")}
    assert p.state("task", w.task) == "INVALIDATED"
    assert [p.state("approval", a) for a in old_spec] == ["STALE"]
    with p.store.read() as u:
        assert len([e for e in u.events.since(0, project_id=p.prj) if e.transition_id == "P06"]) == 1


@pytest.mark.parametrize("target,why", [
    ({"version": "2"}, "only the approved version you name"), ({"change": {"approver": {"id": "x"}}}, "object of the new values"),
    ({"change": {"title": "Approve expense"}}, "changes nothing"), ({"change": {"statement": "short"}}, "body invalid"),
    ({"change": {"acceptance_criteria": [{"given": "x", "when": "y", "then": "it works well"}]}}, "refused"),
    ({"requirement": "req_01J00000000000000000000000"}, "no requirement")])
def test_a_change_that_is_no_change_of_the_approved_version_leaves_nothing_behind(w, target, why):
    change = target.pop("change", None) if "change" in target else None
    line = w.change(change, **target)
    assert "refused" in line and why in line, line
    assert w.next() is None or w.next().state == "WITHDRAWN"            # no draft stays to hold other reviews back
    w.untouched()


def test_one_change_at_a_time_and_a_withdrawn_one_changed_nothing(w):
    w.change()
    first = w.next().entity_id
    assert "already has a next version" in w.change({"statement": NEW + " And see why."})
    assert "applied" in w.sign("withdraw", requirement=first)
    assert w.p.state("requirement", first) == "WITHDRAWN"
    w.untouched()
    assert "applied" in w.change({"statement": NEW + " And see why."})
    assert "only a change" in w.sign("withdraw", requirement=w.old) or "no changed version" in w.sign("withdraw", requirement=w.old)


def test_a_change_the_reviewer_refuses_is_shown_and_the_approved_version_stays(w):
    from asmh.core.api import ReadView
    from asmh.req.api import current_review_set, pending_owner_changes, quality_items
    p = w.p
    w.change()
    new = w.next().entity_id
    with p.store.read() as u:
        entries, _, _ = current_review_set(ReadView(u), p.prj)
    items = quality_items([e["id"] for e in entries])
    bad = next(i for i in items if new in i)
    p.req.record_quality_review(p.prj, reviewer=IF.OWNER, idempotency_key="qr-no", verdicts={
        i: {"verdict": "FAIL" if i == bad else "PASS", "evidence": f"checked {i}"} for i in items})
    for _ in range(3):
        p.cp.triggers.advance(p.prj)
        p.cp.maintenance(p.prj).run_due()
    assert p.state("requirement", w.old) == "APPROVED" and p.state("project", p.prj) == "IMPLEMENTATION"
    assert p.state("requirement", new) == "DRAFT"
    (need,) = pending_owner_changes(p.req, p.prj)
    assert need["requirement"] == new and need["defects"]
    assert "applied" in w.sign("withdraw", requirement=new) and pending_owner_changes(p.req, p.prj) == []
    w.untouched()


def test_a_repeat_after_a_crash_finishes_the_same_version(w, monkeypatch):
    from asmh.req.api import propose_owner_change
    svc, target = w.p.req, {"requirement": w.old, "version": "1", "change": json.dumps({"statement": NEW}), "reason": "r"}

    def lost(*a, **k):
        raise PreconditionFailed("process lost")
    monkeypatch.setattr(svc, "submit_spec", lost)
    with pytest.raises(PreconditionFailed):
        propose_owner_change(svc, w.p.prj, target, AUTHOR, authorization="sha256:1")
    monkeypatch.undo()
    first = propose_owner_change(svc, w.p.prj, target, AUTHOR, authorization="sha256:1")
    assert first["state"] == "PROPOSED" and propose_owner_change(svc, w.p.prj, target, AUTHOR, authorization="sha256:1") == first
    assert len([r for r in w.p.listing("requirement") if r.data.get("supersedes") == w.old]) == 1


def test_without_a_second_person_who_can_review_the_operation_says_so(tmp_path):
    only = {k: v for k, v in IF.DIRECTORY.principals.items() if "owner" not in (v.get("roles") or ())}
    w = World.__new__(World)
    base = World(tmp_path)
    w.__dict__.update(base.__dict__)
    w.p.cp.directory = Directory({**only, AUTHOR["id"]: {"kind": "human", "roles": ["owner"]}})
    assert "another person with the owner role" in w.change()
    assert w.next() is None


def test_the_cli_signs_the_content_of_the_change_file(tmp_path):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from tools import reviewer_cli
    f = tmp_path / "change.json"
    f.write_text(json.dumps({"statement": NEW}, indent=1))
    args = SimpleNamespace(capability="REQUIREMENT_CHANGE", operation="propose", project="prj_1", ref="r", hours=1, status=None,
                           target=["requirement=req_1", "version=1", f"change=@{f}", "reason=the rule changed"])
    got = reviewer_cli.owner_operation_predicate(args, datetime.now(timezone.utc))["target"]
    assert json.loads(got["change"]) == {"statement": NEW}
