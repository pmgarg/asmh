"""CR-0083 (SW3-09; K2 Q01, Q04, P06; FR-SM-07, FR-RQ-13): the owner's signed operation makes the next version of an approved
requirement. It approves nothing: an owner who is another person reviews and approves it, and only then the old version and what rests
on it end. Probes: ABSENT (no other owner to review), OLDER COPY (a version that is no longer the approved one), ALTERED (fields nobody
may set), the author reviewing their own change, a change whose content fails its checks, a repeat after a crash."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, PreconditionFailed, Unavailable, new_id, thaw
from asmh.policy.api import Directory
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_key, owner_register, signed_operation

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
        self.ended = {}                                                             # what else the register says of a key: its end
        self.people = {AUTHOR["id"]: "Olivia One", IF.OWNER["id"]: "Oliver Two"}      # who holds which owner key, as the register says
        p.cp.owner_operations = OwnerOperations(p.cp, tmp / "ops", trust_of=lambda: owner_register(
            *({**(owner_key() if i == AUTHOR["id"] else owner_key(i))[0], **({"person": who} if who else {}), **self.ended.get(i, {})} for i, who in self.people.items())))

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
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, AUTHOR, p.cp.approvals.record(apr)["binds_digest"])      # reviewed, and still not by its author
    assert "requester or an author" in str(e.value.extensions["failed"])
    w.untouched()
    old_spec = [a.entity_id for a in p.listing("approval") if a.state == "GRANTED" and a.data.get("kind") == "SPEC"]
    p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    told, derive = [], p.cp.capabilities.on_evidence
    p.cp.capabilities.on_evidence = lambda pid, **kw: (told.append(pid), derive(pid, **kw))[1]
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "the changed rule", "requirement_refs": [{"id": w.old, "version": 1}]}], actor=IF.OWNER,
                             idempotency_key="cap") if p.cp.capabilities.register(p.prj) is None else None
    fired = p.cp.triggers.advance(p.prj)
    assert told == [p.prj]                                              # V-P1B-04: what the register says is derived again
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


@pytest.mark.parametrize("people, why", [
    ({"olivia": "olivia  ONE"}, "are the same person"), ({"olivia": None}, "do not say which person holds the key of olivia"),
    ({AUTHOR["id"]: None}, "do not say which person holds the key of olivia-owner"), ({"olivia": "gone"}, "no key in use")])
def test_two_owner_names_are_no_proof_of_two_people(w, people, why):
    w.people.update(people)
    if "gone" in w.people.values():
        del w.people["olivia"]                                          # in the directory, and without a key in the register
    line = w.change()
    assert "refused" in line and why in line and w.next() is None
    w.untouched()


def test_an_owner_not_shown_to_be_another_person_neither_reviews_nor_approves(tmp_path):
    """Three owners: one is the author's second name. The change is taken because of the third; the second name decides nothing."""
    alias = {"id": "olivia-2", "kind": "human"}
    w = World(tmp_path, Directory({**IF.DIRECTORY.principals, **{i: {"kind": "human", "roles": ["owner"]} for i in (AUTHOR["id"], alias["id"])}}))
    w.people[alias["id"]] = "Olivia One"
    p = w.p
    assert "applied" in w.change()
    with pytest.raises(AsmhError, match="author"):
        IF.quality_review(p, reviewer=alias)
    IF.quality_review(p, reviewer=IF.OWNER)
    apr = w.next().data["pending_spec_approval"]
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, alias, p.cp.approvals.record(apr)["binds_digest"])
    assert "are the same person" in str(e.value.extensions["failed"])
    p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", w.old) == "SUPERSEDED"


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


# ---------------------------------------------------------------- V-TA-03 (CR-0083 clauses 3 and 5)
def _granted(p):
    return {a.entity_id: (a.data["kind"], a.data["subject"]["id"]) for a in p.listing("approval") if a.state == "GRANTED"}


def _maintain(p):
    p.clock.advance(minutes=30)
    p.cp.maintenance(p.prj).run_due()


def test_a_proposed_change_leaves_the_approvals_in_force_and_a_withdrawn_one_too(w):
    p = w.p
    _maintain(p)
    before = _granted(p)
    assert ("SPEC", w.old) in before.values()
    w.change()
    _maintain(p)
    assert _granted(p) == before
    w.sign("withdraw", requirement=w.next().entity_id)
    _maintain(p)
    assert _granted(p) == before and p.state("requirement", w.old) == "APPROVED"


def test_a_second_requirement_is_changed_only_when_the_first_change_is_decided(w):
    """V-VC-06: with two changes open, the withdrawal of one ended the approval of the other for good, and an approval rested on a
    coverage report of a set of requirements that never came into force."""
    p = w.p
    elic = next(t for t in p.listing("task") if (t.data.get("kind") or "") == "ELICITATION")
    other = p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
        "title": "List expenses", "statement": "A manager can list the pending expenses.", "kind": "FUNCTIONAL", "priority": "OPTIONAL",
        "acceptance_criteria": [{"given": "a pending expense", "when": "the manager lists expenses", "then": "the expense is listed"}],
        "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}, idempotency_key="d-other")
    p.req.submit_spec(other, review=p.req.current_review(other), elicitation_report=None, idempotency_key="s-other")
    IF.quality_review(p)
    p.grant(p.proj("requirement", other).data["pending_spec_approval"], IF.OWNER)
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", other) == p.state("requirement", w.old) == "APPROVED"
    title = json.dumps({"title": "Another title of it"})
    w.change()
    new = w.next()
    line = w.sign(requirement=other, version="1", change=title)
    assert "refused" in line and new.entity_id in line and "one change at a time" in line
    assert not [r for r in p.listing("requirement") if r.data.get("supersedes") == other]
    IF.quality_review(p, reviewer=IF.OWNER)
    apr = new.data["pending_spec_approval"]
    p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    p.cp.triggers.advance(p.prj)
    _maintain(p)
    assert "applied" in w.sign(requirement=other, version="1", change=title)
    (second,) = [r for r in p.listing("requirement") if r.data.get("supersedes") == other]
    held = _granted(p)
    assert ("SPEC", new.entity_id) in held.values()
    assert "applied" in w.sign("withdraw", requirement=second.entity_id)
    _maintain(p)
    assert _granted(p) == held                                     # a withdrawn change ended no approval


def test_an_approved_change_still_ends_the_approval_of_the_old_version(w):
    p = w.p
    w.change()
    new = w.next()
    IF.quality_review(p, reviewer=IF.OWNER)
    apr = new.data["pending_spec_approval"]
    p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    p.cp.triggers.advance(p.prj)
    _maintain(p)
    held = _granted(p)
    assert p.state("requirement", w.old) == "SUPERSEDED" and ("SPEC", w.old) not in held.values() and ("SPEC", new.entity_id) in held.values()


def test_a_report_of_an_approved_requirement_is_stale_for_every_other_change(w, monkeypatch):
    """The negative side: only a pending next version is looked past. Another requirement, a change of the request or of a
    resolution, and the report of a requirement that is not approved are judged as before."""
    from asmh.core.api import ReadView
    from asmh.req import coverage as C
    p = w.p

    def stale(**kw):
        with p.store.read() as u:
            return C.report_stale(ReadView(u), p.prj, report, **kw)
    with p.store.read() as u:
        report = thaw(u.projections.get("requirement", w.old).data)["review"].get("coverage")
    if report is None:                                          # the fixture's project was reviewed without the coverage pass
        with p.store.read() as u:
            view = ReadView(u)
            report = {"requirements": sorted((C.requirement_reading(r) for r in C.project_requirements(view, p.prj)), key=lambda x: x["id"]),
                      "resolutions": {}, "request_digest": "sha256:r"}
        monkeypatch.setattr(C, "accepted_request", lambda *a: ("r", "text"))
        monkeypatch.setattr(C, "request_digest", lambda t: "sha256:r")
        monkeypatch.setattr(C, "resolutions_of", lambda *a, **k: {})
    assert stale(of_approved=True) is None and stale() is None
    w.change()
    assert stale(of_approved=True) is None and "requirements changed" in stale()
    real = C.project_requirements
    monkeypatch.setattr(C, "project_requirements", lambda *a, **k: [*real(*a, **k), {"id": "req_zzz", "version": 1}])
    assert "requirements changed" in stale(of_approved=True)
    monkeypatch.setattr(C, "project_requirements", real)
    monkeypatch.setattr(C, "request_digest", lambda t: "sha256:other")
    assert "request changed" in stale(of_approved=True)


# ------------------------------------------------------------------------------------------------ V-ZA-01, V-ZA-02
SECOND = {"id": "olivia-second", "kind": "human"}


def _approve(p, new, who):
    apr = p.proj("requirement", new).data["pending_spec_approval"]
    IF.quality_review(p, reviewer=who)
    p.cp.approvals.grant(apr, who, p.cp.approvals.record(apr)["binds_digest"])
    p.cp.triggers.advance(p.prj)
    return p.state("requirement", new)


def _joins(w, person):
    """The second account becomes an owner of the plane, as after a restart, with this statement in the register."""
    d = w.p.cp.directory
    object.__setattr__(d, "principals", {**d.principals, SECOND["id"]: {"kind": "human", "roles": ["owner"]}})
    w.people[SECOND["id"]] = person


def _proposes(w, who, requirement, version, text):
    now = w.p.cp.clock.dt()
    env = signed_operation({"capability": "REQUIREMENT_CHANGE", "operation": "propose", "projects": [w.p.prj], "decision_ref": "again",
                            "target": {"reason": "again", "requirement": requirement, "version": version, "change": json.dumps({"statement": text})},
                            "nonce": new_id("evt"), "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()},
                           key=owner_key() if who == AUTHOR else owner_key(who["id"]))
    (w.ops / f"{new_id('evt')}.json").write_text(json.dumps(env))
    return w.p.cp.owner_operations.step(w.p.prj)[0]


def test_two_owners_change_the_same_requirement_in_turn(w):
    """V-ZA-01: the version that the other person reviewed and approved bars nobody any more; the author of the open one stays barred."""
    p = w.p
    w.change()
    last = w.next().entity_id
    assert _approve(p, last, IF.OWNER) == "APPROVED"
    for n, (by, checks) in enumerate([(IF.OWNER, AUTHOR), (AUTHOR, IF.OWNER), (AUTHOR, IF.OWNER)], 2):
        assert "applied" in _proposes(w, by, last, str(n), f"{NEW} Round {n}.")
        new = [r for r in p.listing("requirement") if r.data.get("supersedes") == last][-1].entity_id
        with pytest.raises(AsmhError, match="author"):
            IF.quality_review(p, reviewer=by)
        assert _approve(p, new, checks) == "APPROVED" and p.state("requirement", last) == "SUPERSEDED"
        last = new


@pytest.mark.parametrize("when", ["before the review", "before the approval"])
@pytest.mark.parametrize("who", ["a second account", "the known owner"])
def test_the_register_is_asked_again_at_the_review_and_at_the_approval(w, when, who):
    """V-ZA-02: what the owner corrects after the proposal counts."""
    p = w.p
    w.change()
    new = w.next()
    apr, by = new.data["pending_spec_approval"], SECOND if who == "a second account" else IF.OWNER
    if who == "a second account":
        _joins(w, "Olivia One" if when == "before the review" else "Third Person")
    elif when == "before the review":
        w.people[IF.OWNER["id"]] = "OLIVIA one"
    if when == "before the review":
        with pytest.raises(AsmhError, match="same person"):
            IF.quality_review(p, reviewer=by)
        return
    IF.quality_review(p, reviewer=by)
    w.people[by["id"]] = "Olivia One"
    for _ in range(2):
        with pytest.raises(PreconditionFailed) as e:
            p.cp.approvals.grant(apr, by, p.cp.approvals.record(apr)["binds_digest"])
        assert "same person" in str(e.value.extensions["failed"])
        p.cp.triggers.advance(p.prj)
        w.untouched()


@pytest.mark.parametrize("cause", ["person corrected", "key revoked"])
def test_a_review_that_stopped_counting_names_the_way_on_and_the_owner_is_told(w, cause):
    """V-WAA-01: the approval and a second review were refused, nothing said what to do, and the open change blocked every other one."""
    p = w.p
    _joins(w, "Third Person")
    w.change()
    new = w.next()
    apr, told = new.data["pending_spec_approval"], w.ops / "questions.json"

    def listed():
        p.cp.owner_operations.step(p.prj)
        return json.loads(told.read_text()).get("changes") if told.is_file() else None
    IF.quality_review(p, reviewer=SECOND)
    assert not listed()                                                     # it counts: nothing waits for the owner
    if cause == "person corrected":
        w.people[SECOND["id"]] = "Olivia One"
    else:
        w.ended = {SECOND["id"]: {"status": "REVOKED"}}
    way = f"withdraws {new.entity_id} (owner operation REQUIREMENT_CHANGE / withdraw"
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    assert way in str(e.value.extensions["failed"])
    with pytest.raises(AsmhError) as e:
        IF.quality_review(p, reviewer=IF.OWNER)
    assert "never decided again" in str(e.value) and way in str(e.value)
    (row,) = listed()
    assert (row["kind"], row["requirement"]) == ("OWNER_CHANGE_REVIEW_LAPSED", new.entity_id) and way in row["action"]
    asked, p.cp.requirements.other_person = p.cp.requirements.other_person, lambda *_: (_ for _ in ()).throw(Unavailable("the register cannot be read"))
    (row,) = listed()
    assert "cannot be read" in row["why"] and "withdraws" not in row["action"]      # unreadable says nothing about the review
    p.cp.requirements.other_person = asked
    assert "applied" in w.sign("withdraw", requirement=new.entity_id) and not listed()
    assert "applied" in w.change({"statement": NEW + " Again."})
    last = [r for r in p.listing("requirement") if r.data.get("supersedes") == w.old and r.state != "WITHDRAWN"][-1]
    assert _approve(p, last.entity_id, IF.OWNER) == "APPROVED"


def test_a_review_by_somebody_who_turns_out_to_be_the_author_does_not_carry_another_ones_approval(w):
    p = w.p
    _joins(w, "Third Person")
    w.change()
    apr = w.next().data["pending_spec_approval"]
    IF.quality_review(p, reviewer=SECOND)
    w.people[SECOND["id"]] = "Olivia One"
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    assert "not shown to be independent now" in str(e.value.extensions["failed"])


@pytest.mark.parametrize("stated", ["new", "completed"])
def test_an_honest_person_who_is_added_or_named_after_the_proposal_may_approve(w, stated):
    if stated == "completed":
        _joins(w, None)
    w.change()
    if stated == "new":
        _joins(w, "Third Person")
    w.people[SECOND["id"]] = "Third Person"
    assert _approve(w.p, w.next().entity_id, SECOND) == "APPROVED"


def test_a_person_whose_owner_key_ended_does_not_approve_and_an_author_whose_key_ended_stays_the_author(w):
    p = w.p
    w.change()
    apr = w.next().data["pending_spec_approval"]
    IF.quality_review(p, reviewer=IF.OWNER)
    w.ended = {IF.OWNER["id"]: {"status": "REVOKED"}}
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    assert "no key in use" in str(e.value.extensions["failed"])
    w.ended = {AUTHOR["id"]: {"status": "REVOKED"}}
    w.people[IF.OWNER["id"]] = "Olivia One"
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    assert "same person" in str(e.value.extensions["failed"])


def test_an_unreadable_register_at_the_approval_refuses_and_the_approval_works_afterwards(w):
    p = w.p
    w.change()
    new = w.next()
    apr = new.data["pending_spec_approval"]
    IF.quality_review(p, reviewer=IF.OWNER)
    ops = p.cp.owner_operations
    readable, ops.trust_of = ops.trust_of, lambda: None
    with pytest.raises(PreconditionFailed) as e:
        p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    assert "register" in str(e.value.extensions["failed"])
    ops.trust_of = readable
    p.cp.approvals.grant(apr, IF.OWNER, p.cp.approvals.record(apr)["binds_digest"])
    p.cp.triggers.advance(p.prj)
    assert p.state("requirement", new.entity_id) == "APPROVED"
