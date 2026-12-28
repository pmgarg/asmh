"""S6.2.2 (AT-FR-OP-06, FR-OP-06, LLD C16.6): no release goes to production without approved operating targets, with a used-up
error budget, or without a passing restore, disaster recovery and dependency-failure drill.

Trusted: the owner's approvals (K2), the evidence store's verified records, the plane's own health log. Probed: ABSENT, OLDER
COPY (a pass before a failure, a drill before the interval), ALTERED (another release's artifacts, another declaration),
ALTERNATE PATH (what the candidate reports about itself).
"""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PreconditionFailed, Unavailable, ValidationError, record_digest, thaw
from asmh.ops.drills import DEAD, REFUSES, WORKS
from asmh.ops.resilience import INTAKE, RECOVERY, RESTORE, checked_declaration, fault_obligation
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.ops_world import SVC, World

DECL = {"services": [{"name": "expenses", "objective": 0.99, "window_days": 28}],
        "dependencies": [{"name": "db", "critical": True, "without": "REFUSES", "recovery_s": 60},
                         {"name": "mail", "critical": False, "reason": "messages wait in the database"}],
        "drills": {"interval_days": 90, "rto_s": 600, "rpo_s": 300},
        "disclosure": {"contact": "security@example.test", "policy": "an answer within five days"},
        "runbook": {"expenses": {"seen_by": "the health question", "steps": ["read the incident", "take the release back"]},
                    "db": {"seen_by": "the health question", "steps": ["restart the database", "restore the last backup"]}}}
BUDGET_S = 0.01 * 28 * 86400


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    use_phase1_data_profile_for_later_phases(monkeypatch)


class Copy:
    """STAND-IN for the isolated copy of the product: keeps markers, a backup and a clock that moves when it recovers."""

    def __init__(self, w, *, restore_s=30, keeps=True, without=REFUSES, mends=True, loses=True, cuts=True, there=True, stores=True,
                 rests_on={"design": "sha256:" + "d" * 64}, text="Report to security@example.test"):
        self.text, self.rests_on = text, rests_on
        self.w, self.restore_s, self.keeps, self.without, self.mends, self.loses = w, restore_s, keeps, without, mends, loses
        self.stopped, self.cuts, self.there, self.has = 0, cuts, there, stores

    def start(self, release_id):
        self.data, self.saved, self.up, self.off = set(), set(), True, None

    def ask(self):
        return (self.without if self.off else WORKS) if self.up else DEAD

    def stores(self):
        return self.has

    def nothing(self):
        return self.rests_on

    def write(self, marker):
        assert self.has
        self.data.add(marker)
        self.w.clock.advance(seconds=10)

    def markers(self):
        return set(self.data)

    def backup(self):
        assert self.has
        self.saved = set(self.data) if self.keeps else set()

    def lose(self, everything):
        assert self.has or everything
        if self.loses:
            self.data, self.up = set(), False

    def restore(self):
        self.w.clock.advance(seconds=self.restore_s)
        self.data, self.up = set(self.saved) | (self.data if not self.loses else set()), True

    def cut(self, dependency):
        self.off = dependency if self.cuts else None

    def reaches(self, dependency):
        return self.there and self.off != dependency

    def mend(self, dependency):
        self.off = None if self.mends else dependency

    def published(self):
        return self.text

    def describe(self):
        return {"image": "copy"}

    def stop(self):
        self.stopped += 1


def _drill(w, rid, target=None):
    def sign(rec):
        from asmh.thread.evidence import validate_evidence_record
        validate_evidence_record(rec)                                    # the K5 record the verification controller signs
        w.evidence.records.setdefault(rec["obligation_id"], []).append(rec)
        return rec["id"]
    return w.ops.run_drills(w.prj, rid, target or Copy(w), sign=sign, bundle=lambda: {"version": "1.0.0", "digest": "sha256:" + "a" * 64},
                            version="1", sleep=lambda s: w.clock.advance(seconds=s))


def _manifest(w, *names, version=1):
    from asmh.core.api import new_id
    w.eng.put_record("runtime_manifest", new_id("art"), {"record": {"project_id": w.prj, "manifest_version": version,
                     "manifest": {"dependencies": [{"name": n} for n in names]}}}, project_id=w.prj, actor=SVC, idempotency_key=f"m{version}")


def _why(w, rid):
    return w.read(lambda v: w.ops.resilience.refusals(v, w.prj, rid, w.clock.dt()))


def _candidate(w, n=1):
    from tests.dev.k5_fixtures import k5_release
    a = {**k5_release()["artifacts"][0], "digest": "sha256:" + f"{n:064x}"}
    return w.new("release", "PRODUCTION_APPROVED", artifacts=[a])


@pytest.fixture
def w():
    """A project with approved targets, a runtime manifest and one candidate that passed its drills."""
    w = World()
    _manifest(w, "db", "mail")
    w.answer(w.ops.declare(w.prj, DECL))
    w.tick()
    w.rid = _candidate(w)
    _drill(w, w.rid)
    return w


def test_the_honest_release_passes(w):
    """AT-FR-OP-06: every condition met."""
    assert _why(w, w.rid) == []  # AT-FR-OP-06: POSITIVE targets-budget-and-drills-hold
    assert {k: v[-1]["result"]["outcome"] for k, v in w.evidence.records.items()} == {
        RESTORE: "PASS", RECOVERY: "PASS", INTAKE: "PASS", fault_obligation("db"): "PASS"}


def test_nothing_goes_out_without_targets_the_owner_approved(w):
    """NEGATIVE: none, proposed only, refused by the owner, and another text than the approved one."""
    v = World()
    _manifest(v, "db")
    rid = _candidate(v)
    assert "no operations declaration" in _why(v, rid)[0]
    with pytest.raises(PreconditionFailed):
        _drill(v, rid)
    a = v.ops.declare(v.prj, DECL)
    v.tick()
    assert "no operations declaration" in _why(v, rid)[0]
    v.answer(a, yes=False)
    v.tick()
    assert "no operations declaration" in _why(v, rid)[0] and v.ops.declare(v.prj, DECL) is None       # a no is not asked again
    softer = {**DECL, "services": [{**DECL["services"][0], "objective": 0.5}]}
    w.ops.declare(w.prj, softer)
    w.tick()
    assert w.read(lambda x: w.ops.resilience.in_force(x, w.prj))["text"]["services"][0]["objective"] == 0.99


def test_a_revoked_or_altered_declaration_is_not_in_force(w):
    p = w.all("record:operations_declaration")[0]
    d = thaw(p.data)
    d["active"]["text"]["drills"]["interval_days"] = 366
    w.eng.put_record("operations_declaration", p.entity_id, d, project_id=w.prj, actor=SVC, idempotency_key="x", expected_version=p.version)
    assert "no operations declaration" in _why(w, w.rid)[0]


@pytest.mark.parametrize("edit", [
    lambda d: d.pop("services"), lambda d: d["services"].append(dict(d["services"][0])), lambda d: d["services"][0].update(objective=1.0),
    lambda d: d["services"][0].update(objective=float("nan")), lambda d: d["services"][0].update(window_days=True),
    lambda d: d["dependencies"].append({"name": "db", "critical": False, "reason": "no"}), lambda d: d["dependencies"][0].pop("without"),
    lambda d: d["dependencies"][1].pop("reason"), lambda d: d["dependencies"].append("cache"), lambda d: d.update(dependencies=None),
    lambda d: d["drills"].update(interval_days=0), lambda d: d.pop("drills"), lambda d: d["disclosure"].update(contact=""),
    lambda d: d.pop("disclosure"), lambda d: d.pop("runbook"), lambda d: d["runbook"].pop("db"), lambda d: d["runbook"].pop("expenses"),
    lambda d: d["runbook"]["db"].update(steps=[]), lambda d: d["runbook"]["db"].update(steps=["  "]), lambda d: d["runbook"]["db"].update(steps="restart"),
    lambda d: d["runbook"]["db"].update(seen_by=" "), lambda d: d["runbook"]["db"].update(steps=[None]),
    lambda d: d["runbook"].update(mail={"seen_by": "x", "steps": ["y"]})])
def test_a_declaration_that_leaves_something_out_is_refused(edit):
    from asmh.ops.resilience import checked_declaration
    d = copy.deepcopy(DECL)
    checked_declaration(d)
    edit(d)
    with pytest.raises(ValidationError):
        checked_declaration(d)


def test_a_dependency_nobody_declared_is_named(w):
    _manifest(w, "db", "mail", "payments", version=2)
    assert any("depends on payments" in x for x in _why(w, w.rid))


# ------------------------------------------------------------------------------------------------ the error budget
def _outage(w, seconds):
    r = w.serve()
    w.facts.answers[r] = "FAILED"
    for _ in range(int(seconds // 600)):
        w.tick(seconds=600)
    w.facts.answers[r] = "HEALTHY"
    w.tick(seconds=600)
    return r


def test_a_used_up_error_budget_refuses_until_the_owner_accepts_this_release(w):
    """AT-FR-OP-06, first half."""
    _outage(w, BUDGET_S * 0.9)
    assert _why(w, w.rid) == []
    _outage(w, BUDGET_S * 0.3)
    (why,) = _why(w, w.rid)
    assert "error budget is used up" in why  # AT-FR-OP-06: NEGATIVE an-exhausted-budget-refuses-promotion
    asked = [a for a in w.all("approval") if a.data["kind"] == "RISK_ACCEPTANCE"]
    assert len(asked) == 1 and w.rid in asked[0].data["scope"]["target"]
    w.answer(asked[0].entity_id)
    w.tick()
    assert _why(w, w.rid) == []
    other = _candidate(w, 2)
    _drill(w, other)
    assert any("error budget" in x for x in _why(w, other))                       # accepted for one release, not for the next
    _outage(w, BUDGET_S)
    assert any("error budget" in x for x in _why(w, w.rid))                       # and not for a budget used up twice


def test_an_accepted_risk_ends_with_its_approval_and_a_no_stays_a_no(w):
    _outage(w, BUDGET_S * 1.2)
    (a,) = [a for a in w.all("approval") if a.data["kind"] == "RISK_ACCEPTANCE"]
    w.answer(a.entity_id, yes=False)
    w.tick()
    assert _why(w, w.rid) and len([a for a in w.all("approval") if a.data["kind"] == "RISK_ACCEPTANCE"]) == 1


def test_an_old_acceptance_does_not_count(w):
    _outage(w, BUDGET_S * 1.2)
    (a,) = [a for a in w.all("approval") if a.data["kind"] == "RISK_ACCEPTANCE"]
    w.answer(a.entity_id)
    assert not any("error budget is used" in x for x in _why(w, w.rid))
    w.clock.advance(days=8)
    assert any("error budget is used" in x for x in _why(w, w.rid))


def test_failures_leave_the_window_with_time(w):
    _outage(w, BUDGET_S * 1.2)
    w.clock.advance(days=30)
    w.tick()
    assert not any("error budget" in x for x in _why(w, w.rid))


def test_silence_is_not_health(w):
    """A serving release nobody looked at for an hour: how much budget is left is not known."""
    w.serve()
    w.tick()
    assert _why(w, w.rid) == []
    w.clock.advance(hours=1)
    assert any("is not known" in x for x in _why(w, w.rid))
    w.facts.answers[w.facts.now] = OSError("no route")
    w.tick()
    assert any("is not known" in x for x in _why(w, w.rid))


def test_a_replaced_release_is_not_asked_for_its_budget_but_the_failures_it_had_count(w):
    """Nobody can look at a release without traffic. What it had used of the project's budget stays used."""
    w.serve()
    w.tick()
    w.clock.advance(hours=1)
    assert any("is not known" in x for x in _why(w, w.rid))                          # it still serves: its silence counts
    w.facts.replaced = True
    assert _why(w, w.rid) == []
    w.facts.replaced = False
    _outage(w, BUDGET_S * 1.2)
    w.facts.replaced = True
    assert any("error budget is used" in x for x in _why(w, w.rid))


# ------------------------------------------------------------------------------------------------ gate item OPS-3
def _built(w, version=1, **made):
    """The release manifest of `w.rid`, built with this registered runtime manifest."""
    p = next(p for p in w.all("record:runtime_manifest") if p.data["record"]["manifest_version"] == version)
    m = {**thaw(p.data["record"]["manifest"]), "readiness": {"ready_path": "/ready"}}
    w.eng.put_record("runtime_manifest", p.entity_id, {"record": {**thaw(p.data["record"]), "manifest": m}}, project_id=w.prj, actor=SVC,
                     idempotency_key=f"r{version}", expected_version=p.version)
    w.eng.put_record("release_manifest", w.rid, {"project_id": w.prj, "runtime_manifest": {"version": version, "digest": record_digest(m)}, **made},
                     project_id=w.prj, actor=SVC, idempotency_key="made")


def _ops3(w):
    return w.read(lambda v: w.ops.monitoring_answer(v, w.prj, w.rid))


def test_monitoring_alerts_and_runbook_are_there_for_each_component(w):
    _built(w)
    said, why, facts = _ops3(w)
    assert said == "PASS" and facts["components"] == ["expenses", "db"] and facts["seen_by"] == {"expenses": "health question", "db": "health question"}
    w.clock.advance(days=3)
    assert _ops3(w)[2] == facts                                           # the same answer another day


def test_without_an_approved_runbook_or_a_drill_nobody_can_say():
    v = World()
    _manifest(v, "db")
    v.rid = _candidate(v)
    assert _ops3(v)[0] is None and "with a manifest" in _ops3(v)[1]
    _built(v)
    v.ops.declare(v.prj, DECL)
    v.tick()
    assert _ops3(v)[0] is None and "no runbook" in _ops3(v)[1]           # written, but nobody approved it
    v.answer(next(a.entity_id for a in v.all("approval")))
    v.tick()
    assert _ops3(v)[0] is None and "it was never done on this release" in _ops3(v)[1]


def test_a_component_the_declaration_does_not_know_is_a_fail(w):
    """The components come from what the release was built with, not from what the declaration names or a later manifest says."""
    _manifest(w, "db", "mail", "queue", version=2)
    _built(w, version=2)
    _manifest(w, "db", version=3)
    said, why, _ = _ops3(w)
    assert said == "FAIL" and "says nothing about queue" in why


def test_a_runtime_manifest_that_is_not_the_builds_own_says_nothing(w):
    _built(w, runtime_manifest={"version": 1, "digest": "sha256:" + "0" * 64})
    assert _ops3(w)[0] is None and "not on record" in _ops3(w)[1]


def test_a_failure_that_the_health_question_does_not_show_needs_an_alert_that_arrived(w):
    from tests.dev.ops_world import alert
    _built(w)
    w.clock.advance(seconds=60)
    _drill(w, w.rid, Copy(w, without=WORKS))
    said, why, _ = _ops3(w)
    assert said == "FAIL" and "no alert about it ever arrived" in why
    w.ops.ingest_alert(w.prj, alert(w.clock, service="mail"))
    assert _ops3(w)[0] == "FAIL"
    w.ops.ingest_alert(w.prj, alert(w.clock, service="db"))
    assert _ops3(w)[0] == "PASS" and _ops3(w)[2]["seen_by"]["db"] == "alert"


def test_the_same_decision_from_what_another_verifier_read_itself():
    """`watch_answer` without the plane's records, as the separate verification service asks it; the tests above ask it through `watched`."""
    from asmh.ops.api import watch_answer
    runtime = {"readiness": {"ready_path": "/ready"}, "dependencies": [{"name": "mail"}, {"name": "db"}]}
    text, both = checked_declaration(DECL), {"expenses": "health question", "db": "health question"}
    for did in (REFUSES, DEAD):
        said, why, facts = watch_answer(runtime, text, {"db": (did, None)}, ())
        assert said == "PASS" and facts == {"components": ["expenses", "db"], "seen_by": both}
    assert watch_answer(runtime, text, {"db": (WORKS, None)}, {"mail"})[0] == "FAIL"
    assert watch_answer(runtime, text, {"db": (WORKS, None)}, {"db"})[2]["seen_by"]["db"] == "alert"
    for without in ({}, {"db": (None, "it was never done on this release")}, {"db": (None, None)}):          # NEGATIVE: no drill, and an alert is none
        assert watch_answer(runtime, text, without, {"db"})[0] is None
    assert watch_answer({**runtime, "readiness": None}, text, {"db": (REFUSES, None)}, ())[0] == "FAIL"
    assert watch_answer(runtime, {**text, "runbook": {"expenses": text["runbook"]["expenses"]}}, {}, ())[0] == "FAIL"          # what is known to lack wins


# ------------------------------------------------------------------------------------------------ the drills
def test_a_release_without_a_passing_restore_drill_in_the_interval_is_refused(w):
    """AT-FR-OP-06, second half."""
    held = w.evidence.records.pop(RESTORE)
    (why,) = _why(w, w.rid)
    assert "restore drill: it was never done" in why  # AT-FR-OP-06: NEGATIVE no-restore-drill-refuses-promotion
    w.evidence.records[RESTORE] = held
    w.clock.advance(days=91)
    assert len([x for x in _why(w, w.rid) if "the declared interval is 90 days" in x]) == 2


def test_the_latest_drill_decides(w):
    """OLDER COPY: a pass of yesterday does not outweigh the failure of today."""
    w.clock.advance(days=1)
    out = _drill(w, w.rid, Copy(w, keeps=False))
    assert out[RESTORE][0] == "FAIL" and any("restore drill" in x and "ended FAIL" in x for x in _why(w, w.rid))


@pytest.mark.parametrize("how,obligation", [({"restore_s": 700}, RESTORE), ({"keeps": False}, RESTORE), ({"loses": False}, RESTORE),
                                            ({"without": DEAD}, fault_obligation("db")), ({"mends": False}, fault_obligation("db"))])
def test_a_drill_that_shows_no_recovery_fails(how, obligation):
    w = World()
    w.answer(w.ops.declare(w.prj, DECL))
    w.tick()
    rid = _candidate(w)
    t = Copy(w, **how)
    out = _drill(w, rid, t)
    assert out[obligation][0] == "FAIL" and t.stopped == 4


@pytest.mark.parametrize("target, seen", [({"cuts": False}, "could still be reached"), ({"there": False}, "could not be reached before")])
def test_a_dependency_that_was_not_shown_to_be_cut_proves_nothing(w, target, seen):
    ob = fault_obligation("db")
    out = _drill(w, w.rid, Copy(w, without=WORKS, **target))
    assert out[ob][0] == "FAIL" and seen in w.evidence.records[ob][-1]["result"]["details"]
    assert any("db" in x for x in _why(w, w.rid))  # AT-FR-OP-06: NEGATIVE a-fault-that-was-never-injected-is-no-drill


def test_a_product_that_stores_nothing_loses_only_its_place(w):
    """CR-0133 (proposed). The recovery time is measured; there is no data, so no loss of it is claimed."""
    out = _drill(w, w.rid, Copy(w, stores=False))
    said = {ob: w.evidence.records[ob][-1]["result"]["details"] for ob in (RESTORE, RECOVERY)}
    assert out[RESTORE][0] == out[RECOVERY][0] == "PASS" and all('"stored": "NOTHING"' in x and '"rpo_s": "NOT_APPLICABLE"' in x for x in said.values())
    assert '"rto_s": 30' in said[RECOVERY] and _why(w, w.rid) == []
    # NEGATIVE: a drill that names no approved design shows nothing, whatever it saw
    _drill(w, w.rid, Copy(w, stores=False, rests_on={}))
    assert len([x for x in _why(w, w.rid) if "names no approved design" in x]) == 2
    _drill(w, w.rid, Copy(w, stores=False))
    assert _why(w, w.rid) == []
    # NEGATIVE: the promotion looks at the design in force now, not at the one the drill was made with (CR-0133)
    for current in ("sha256:" + "e" * 64, None):
        w.design = current
        assert len([x for x in _why(w, w.rid) if "the approved design in force is" in x]) == 2
    w.design = "sha256:" + "d" * 64
    assert _why(w, w.rid) == []
    # NEGATIVE: a recovery point that is only left out is not one that does not apply
    kept = w.evidence.records[RECOVERY][-1]
    w.evidence.records[RECOVERY][-1] = {**kept, "result": {**kept["result"], "details": kept["result"]["details"].replace('"rpo_s": "NOT_APPLICABLE", ', "")}}
    assert any("NOT_APPLICABLE" in x for x in _why(w, w.rid))
    w.evidence.records[RECOVERY][-1] = kept
    # NEGATIVE: that drill says nothing about a later release, which may store something
    other = _candidate(w, 2)
    _drill(w, other)
    for ob in (RESTORE, RECOVERY):
        w.evidence.records[ob].pop()
    assert len([x for x in _why(w, other) if "a release that stored nothing" in x]) == 2  # AT-FR-OP-06: NEGATIVE a-drill-without-data-does-not-count-for-another-release


@pytest.mark.parametrize("target", [{"loses": False}, {"restore_s": 700}, {"stores": None}, {"stores": None, "rests_on": {"keeps": True}}])
def test_without_data_the_place_must_still_go_and_come_back_in_time(w, target):
    out = _drill(w, w.rid, Copy(w, **{"stores": False, **target}))
    assert out[RECOVERY][0] == ("UNVERIFIABLE" if target == {"stores": None} else "FAIL") and any("disaster recovery" in x for x in _why(w, w.rid))


def test_a_drill_that_breaks_off_is_recorded_as_one(w):
    class Broken(Copy):
        def backup(self):
            raise OSError("disk full")
    t = Broken(w)
    out = _drill(w, w.rid, t)
    assert out[RESTORE][0] == "ERROR" and "disk full" in w.evidence.records[RESTORE][-1]["result"]["details"] and t.stopped == 4
    assert any("ended ERROR" in x for x in _why(w, w.rid))


def test_a_dependency_failure_is_injected_into_each_release(w):
    """AT-FR-OP-06, third part: the results belong to THIS release; the restore drill may be of an earlier one."""
    nxt = _candidate(w, 2)
    why, intake = _why(w, nxt)
    assert "failure of db injected: it was never done on this release" in why and "report a vulnerability" in intake
    _drill(w, nxt)
    assert _why(w, nxt) == []


def test_evidence_that_is_not_about_this_or_not_observed_by_the_controller_counts_for_nothing(w):
    good = copy.deepcopy(w.evidence.records[RESTORE][-1])
    for change in ({"project_id": "prj_other"}, {"obligation_id": RECOVERY}, {"observation": {"channel": "CANDIDATE_REPORTED"}},
                   {"subject": {**good["subject"], "artifact_digests": ["sha256:" + "f" * 64]}}, {"created_at": "yesterday"}):
        w.evidence.records[RESTORE] = [{**good, **change}]
        assert any("restore drill" in x for x in _why(w, w.rid)), change
    for details in ("fine", "[]", '{"rto_s": 1}', '{"rto_s": "1", "rpo_s": 0}', '{"rto_s": NaN, "rpo_s": 0}', '{"rto_s": 601, "rpo_s": 0}'):
        w.evidence.records[RESTORE] = [{**good, "result": {**good["result"], "details": details}}]
        assert any("restore drill" in x for x in _why(w, w.rid)), details
    w.evidence.records[RESTORE] = [{**good, "created_at": "2027-06-01T00:00:00.000Z"}]
    assert any("restore drill" in x for x in _why(w, w.rid))


def test_a_release_that_does_not_publish_where_to_report_is_refused(w):
    """AT-FR-OP-07, first part: a declared contact that nobody can read is no published intake."""
    _drill(w, w.rid, Copy(w, text="see our web site"))
    (why,) = _why(w, w.rid)
    assert "report a vulnerability" in why and "ended FAIL" in why


def test_below_phase_6_no_target_is_taken():
    v = World(phase=5)
    with pytest.raises(Unavailable):
        v.ops.declare(v.prj, DECL)
