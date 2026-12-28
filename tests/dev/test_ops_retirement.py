"""S6.1.5 (FR-OP-05, AT-FR-OP-05) and the second half of S6.1.2 (FR-OP-02, AT-FR-OP-02): a project reaches RETIRED only with an
archive (or the owner's no), nothing that still works or runs, and a signed proof of deletion for each class that held something.

Trusted: what is found after each step, the owner's decisions, the lifecycle manager's signature. Probed: ABSENT (no task, no
proof, no signature, no verifier), OLDER COPY (a stale statement, a statement of an earlier task), ALTERED (a record changed after it
was signed, another project's statement), ALTERNATE PATH (P18 without the round, a credential made after the look).

STAND-IN, by name: `Target` answers for the archive, the credentials and the infrastructure, which are the release pipeline's.
The drill on the plane's own data protection (`plane_drill`) deletes with the real ProtectedStore, KMS, ContentExpiry and signer.
"""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from asmh.core.api import PreconditionFailed, Unavailable, new_id, thaw
from asmh.ops.disposal import PlaneDisposal, PlaneRetirement, RetirementRound, WorkFolders
from asmh.ops.retirement import DELETED_CLASSES, RETIREMENT
from asmh.sched.composition import project_binds
from asmh.sched.predicates import ControlPredicates
from asmh.sched.project import ProjectLifecycle, fire_project
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.ops_world import OWNER, SVC, World, alert
from tests.dev.test_at_production_root import lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_project_lifecycle import _why
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

KEY = "lifecycle"


@pytest.fixture(autouse=True)
def _phase_6_data(monkeypatch):
    use_phase1_data_profile_for_later_phases(monkeypatch)       # governance names no data profile for phase 6 yet (CR-0029)


def _seal(payload: bytes, key=KEY):
    return {"payload": payload.decode(), "sig": hashlib.sha256(key.encode() + payload).hexdigest()}


def _open(env):
    p = str(env.get("payload")).encode()
    return p if env.get("sig") == _seal(p)["sig"] else None


class Target:
    """STAND-IN for the archive, credentials, infrastructure and stores of one project."""

    def __init__(self):
        self.creds, self.res = ["cred:registry", "token:run-1"], ["container:expenses", "volume:data"]
        self.data = {c: [f"{c}/d1"] for c in DELETED_CLASSES if c != "CUSTOMER_DATA"}
        self.held, self.made, self.did, self.archives = [], {}, [], set()
        self.stuck, self.unproved = set(), set()

    def export(self, project_id):
        self.did.append("export")
        self.archives.add("sha256:" + "a" * 64)
        return {"reference": "archive.tar", "digest": "sha256:" + "a" * 64}

    def archived(self, project_id, digest):
        return digest in self.archives

    def _take(self, what, things):
        self.did.append(what)
        things[:] = [x for x in things if x in self.stuck]

    def revoke(self, project_id):
        self._take("revoke", self.creds)

    def credentials(self, project_id):
        return list(self.creds)

    def decommission(self, project_id):
        self._take("decommission", self.res)

    def resources(self, project_id):
        return list(self.res)

    def holds(self, project_id):
        return list(self.held)

    def delete(self, project_id, data_class):
        self._take(f"delete {data_class}", self.data[data_class])
        if not self.data[data_class] and data_class not in self.unproved:
            self.made[data_class] = [{"proof_id": f"evd_{data_class}", "envelope_sha256": "b" * 64}]

    def left(self, project_id, data_class):
        return list(self.data.get(data_class, ()))

    def proofs(self, project_id, data_class):
        return list(self.made.get(data_class, ()))

    def sign(self, statement):
        return _seal(statement)


class Retiring(World):
    def __init__(self, store=None, verify=_open, start=True, by="P17", **kw):
        super().__init__(store, **kw)
        self.ops.retirement.verify = verify
        self.eng.effects.update(ProjectLifecycle(self.eng).effects())           # the real ones: cancel all, make the retirement task
        self.eng.guards.update({"retirement_complete": ControlPredicates(retirement_evidence=self.ops.retirement_evidence).retirement_complete})
        self.t = Target()
        self.set("project", self.prj, "DESIGN" if by == "P17" else "OPERATIONS", discovery_report_digest="sha256:" + "d" * 64,
                 planning_budget={"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 60})
        self.before = self.new("task", "RUNNING", kind="DESIGN", role="planner")
        self.by = by
        if start:
            self.start()

    def start(self):
        if self.by == "P16":
            self.end_by_the_owner()
        else:
            self.fire(self.by)
        self.task = self.retirement_task()

    def ask_end(self):
        return self.ops.ask_end(self.prj, "no users", target=self.t, binds=self.read(lambda v: project_binds(v, self.prj)))

    def end_by_the_owner(self):
        apr = self.ask_end()
        with pytest.raises(PreconditionFailed, match="has not agreed"):
            self.ops.begin_retirement(self.prj)
        self.answer(apr)
        self.ops.begin_retirement(self.prj)

    def retirement_task(self):
        (t,) = [t.entity_id for t in self.all("task") if (t.data.get("maintenance_item") or {}).get("kind") == "RETIREMENT_STEP"]
        return t

    def fire(self, transition):
        return fire_project(self.eng, self.prj, transition, actor=OWNER if transition != "P18" else SVC, key=new_id("evt"))

    def round(self, **advance):
        self.clock.advance(**(advance or {"seconds": 30}))
        return self.ops.retire(self.prj, self.t)

    def end_others(self):
        for t in self.all("task"):
            if t.data.get("cancel_requested") and t.state != "CANCELLED":
                self.set("task", t.entity_id, "CANCELLED")

    def state(self):
        return self.proj("project", self.prj).state

    def refused(self, why):
        with pytest.raises(PreconditionFailed) as e:
            self.fire("P18")
        assert "retirement records incomplete" in _why(e)
        said = self.read(lambda v: self.ops.retirement.problem(v, self.prj, {self.task}, self.clock.dt()))
        assert why in said, said


@pytest.fixture
def w():
    v = Retiring()
    v.end_others()
    return v


# ------------------------------------------------------------------------------------------------ the drill
@pytest.mark.parametrize("by", ["P16", "P17"])
def test_a_retirement_drill_reaches_retired(by):
    """Proves AT-FR-OP-05 (and the decommissioning half of AT-FR-OP-02) on the operations loop, the project machine and P18."""
    w = Retiring(by=by, start=False)
    ref = w.ops.ingest_alert(w.prj, alert(w.clock))                                 # open when the owner ends the project
    w.start()
    item = w.ops.report_vulnerability(w.prj, reporter="a", summary="s", severity="LOW")
    r = w.round()                                                                   # other work is stopped first, and waited for
    assert not r.complete and "tasks have not ended" in r.waits[0] and w.t.did == []
    assert all(t.data.get("cancel_requested") or t.entity_id == w.task for t in w.all("task"))
    w.refused("no signed statement")
    w.end_others()
    r = w.round()  # AT-FR-OP-05: POSITIVE archive-credentials-infrastructure-and-data-are-ended-in-this-order
    assert r.complete and r.waits == ()
    assert w.t.did == ["export", "revoke", "decommission", *(f"delete {c}" for c in DELETED_CLASSES if c != "CUSTOMER_DATA")]
    assert w.incident(ref.incident_id)["state"] == "CLOSED"
    assert thaw(w.proj("record:maintenance_item", item).data)["record"]["state"] == "DONE"
    says = json.loads(thaw(w.all(f"record:{RETIREMENT}")[0].data)["signed"]["payload"])["predicate"]["retirement"]
    assert says["deleted"]["CUSTOMER_DATA"] == {"outcome": "NOTHING_HELD", "proofs": []}
    assert all(says["deleted"][c]["proofs"] for c in DELETED_CLASSES if c != "CUSTOMER_DATA")
    w.fire("P18")
    assert w.state() == "RETIRED"
    with pytest.raises(PreconditionFailed, match="not RETIRING"):
        w.round()


# ------------------------------------------------------------------------------------------------ each step refuses
@pytest.mark.parametrize("break_, why, never", [
    (lambda t: t.stuck.add("cred:registry"), "credentials: still working: cred:registry", "decommission"),
    (lambda t: t.stuck.add("volume:data"), "infrastructure: still there: volume:data", "delete SOURCE_CODE"),
    (lambda t: t.stuck.add("TEST_DATA/d1"), "TEST_DATA is not deleted", None),
    (lambda t: t.unproved.add("SOURCE_CODE"), "SOURCE_CODE is gone, but no signed proof", None),
    (lambda t: t.held.append("class:SOURCE_CODE"), "SOURCE_CODE is under legal hold", "delete SOURCE_CODE"),
    (lambda t: t.held.append("project"), "TEST_DATA is under legal hold (project)", "delete SOURCE_CODE"),
    (lambda t: setattr(t, "archived", lambda *_: False), "cannot be read back", "revoke"),
    (lambda t: setattr(t, "resources", lambda *_: 1 / 0), "infrastructure: ZeroDivisionError", "delete SOURCE_CODE")])
def test_a_step_that_is_not_shown_to_be_done_keeps_the_project_retiring(w, break_, why, never):
    break_(w.t)
    for _ in range(2):
        r = w.round()
        assert not r.complete and why in r.waits[0], r  # AT-FR-OP-05: NEGATIVE a-step-not-shown-to-be-done-refuses-RETIRED
    assert never not in w.t.did
    w.refused("no signed statement")
    assert w.state() == "RETIRING"


def test_a_released_hold_lets_the_retirement_go_on_with_the_proof_of_that_class(w):
    w.t.held.append("class:TEST_DATA")
    assert "TEST_DATA is under legal hold" in w.round().waits[0]
    assert "delete SOURCE_CODE" in w.t.did and "delete TEST_DATA" not in w.t.did           # the others go on
    w.t.held.clear()
    assert w.round().complete


def test_a_class_deleted_in_an_earlier_round_still_needs_its_proof(w):
    """ABSENT: what a class held is written down before it goes, so that "nothing is there" does not later read as "nothing was there"."""
    w.t.unproved.add("SOURCE_CODE")
    w.round()
    assert w.t.left(w.prj, "SOURCE_CODE") == [] and "no signed proof" in w.round().waits[0]
    w.t.made["SOURCE_CODE"] = [{"proof_id": "evd_later", "envelope_sha256": "c" * 64}]
    assert w.round().complete


# ------------------------------------------------------------------------------------------------ when it may begin
def test_nothing_is_taken_away_from_a_project_that_is_not_retiring_or_has_no_retirement_task():
    w = Retiring(start=False)
    with pytest.raises(PreconditionFailed, match="is DESIGN, not RETIRING"):
        w.round()
    w.fire("P17")
    w.task = w.retirement_task()
    w.set("task", w.task, "CANCELLED")
    r = w.round()
    assert not r.complete and "no retirement task" in r.waits[0] and w.t.did == []
    w.refused("no signed statement")


def test_a_yes_to_another_question_about_the_project_ends_nothing():
    """ALTERNATE PATH: any granted escalation of the project satisfies K2 P16's approval_current; nothing is taken away on it."""
    w = Retiring(by="P16", start=False)
    apr = w.approvals.request(project_id=w.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION", "target": "go on although slow"},
                              binds=w.read(lambda v: project_binds(v, w.prj)), subject=("project", w.prj), requested_by=SVC)
    w.answer(apr)
    with pytest.raises(PreconditionFailed, match="has not agreed"):
        w.ops.begin_retirement(w.prj)
    w.fire("P16")                                                                   # the machine alone lets it through
    w.end_others()
    r = w.round()
    assert "in so many words" in r.waits[0] and w.t.did == []  # AT-FR-OP-05: NEGATIVE another-yes-of-the-owner-ends-no-project


def test_a_no_ends_nothing_and_the_question_lists_the_holds():
    w = Retiring(by="P16", start=False)
    w.t.held = ["class:SPEC"]  # the target finds it
    apr = w.ask_end()
    assert "Legal holds: class:SPEC" in w.approvals.record(apr)["scope"]["target"]
    w.answer(apr, yes=False)
    with pytest.raises(PreconditionFailed, match="has not agreed"):
        w.ops.begin_retirement(w.prj)
    assert w.state() == "OPERATIONS"


def _plane_round(w):
    r = RetirementRound(w.ops, lambda pid: None, None, None, None, _open)
    r.target = lambda pid: w.t                                                      # the target of these tests in place of the plane's stores
    return r


def test_the_planes_round_does_what_the_owner_decided_and_nothing_before():
    w = Retiring(by="P16", start=False)
    plane = _plane_round(w)
    assert plane.turn(w.prj) is None and w.state() == "OPERATIONS"
    apr = plane.ask(w.prj, "no users", w.read(lambda v: project_binds(v, w.prj)))
    assert plane.turn(w.prj) is None and w.state() == "OPERATIONS" and w.t.did == []  # AT-FR-OP-05: NEGATIVE asked-is-not-answered
    w.answer(apr)
    r = plane.turn(w.prj)
    assert w.state() == "RETIRING" and "tasks have not ended" in r.waits[0] and w.t.did == []
    w.end_others()
    w.t.stuck.add("key")
    w.t.creds.append("key")
    assert "still working: key" in plane.turn(w.prj).waits[0] and w.state() == "RETIRING"  # AT-FR-OP-05: NEGATIVE a-remaining-credential
    w.t.stuck.clear()
    assert plane.turn(w.prj).complete and w.state() == "RETIRED"  # AT-FR-OP-05: POSITIVE the-planes-own-round-retires
    did = list(w.t.did)
    assert plane.turn(w.prj) is None and w.t.did == did and plane.turn(new_id("prj")) is None


def test_the_planes_round_ends_nothing_on_a_no():
    w = Retiring(by="P16", start=False)
    plane = _plane_round(w)
    w.answer(plane.ask(w.prj, "no users", w.read(lambda v: project_binds(v, w.prj))), yes=False)
    assert plane.turn(w.prj) is None and w.state() == "OPERATIONS" and w.t.did == []


def test_below_phase_6_it_refuses(w):
    w.eng.enabled_phase = 5
    with pytest.raises(Unavailable):
        w.ops.retire(w.prj, w.t)
    with pytest.raises(Unavailable):
        w.ops.decline_archive(w.prj, "x")
    assert w.t.did == []


# ------------------------------------------------------------------------------------------------ the archive
def test_only_the_owner_declines_the_archive(w):
    w.t.archived = lambda *_: False
    ask = w.ops.decline_archive(w.prj, "a trial without value")
    assert "cannot be read back" in w.round().waits[0]                             # asked is not answered
    w.answer(ask)
    assert w.round().complete and w.t.did.count("export") == 1
    w.fire("P18")


def test_a_no_means_that_the_archive_is_made(w):
    w.answer(w.ops.decline_archive(w.prj, "x"), yes=False)
    assert w.round().complete and "export" in w.t.did


def test_an_archive_lost_while_data_is_being_deleted_stops_the_deletion(w):
    w.t.held.append("class:TEST_DATA")
    w.round()
    w.t.archives.clear()
    w.t.held.clear()
    assert "cannot be found any more" in w.round().waits[0]
    assert "delete TEST_DATA" not in w.t.did and w.t.did.count("export") == 1


# ------------------------------------------------------------------------------------------------ what P18 believes
def test_a_credential_made_after_the_look_is_found_by_the_next_one(w):
    assert w.round().complete
    w.t.creds.append("token:late")
    w.t.stuck.add("token:late")
    assert "token:late" in w.round().waits[0]  # AT-FR-OP-05: NEGATIVE a-remaining-credential-refuses-RETIRED
    w.refused("no signed statement")


def test_an_old_statement_says_nothing_about_now(w):
    assert w.round().complete
    w.clock.advance(minutes=20)
    w.refused("the last look was at")
    assert w.round().complete
    w.fire("P18")


@pytest.mark.parametrize("change, why", [
    (lambda d: d["signed"].update(payload=d["signed"]["payload"].replace("NOTHING_HELD", "DELETED")), "no signed statement"),
    (lambda d: d.update(signed=_seal(d["signed"]["payload"].encode(), "another key")), "no signed statement"),
    (lambda d: d.update(signed=None), "no signed statement"),
    (lambda d: d["had"].update(CUSTOMER_DATA=3), "not every class"),
    (lambda d: d["data_deleted"].update(CUSTOMER_DATA={"outcome": "DELETED", "proofs": []}), "not about this project's retirement"),
    (lambda d: d.update(signed=_seal(d["signed"]["payload"].replace(d["project_id"], new_id("prj")).encode())), "not about this project's retirement")])
def test_a_record_changed_after_it_was_signed_is_not_believed(w, change, why):
    assert w.round().complete
    p = w.all(f"record:{RETIREMENT}")[0]
    d = thaw(p.data)
    change(d)
    w.eng.put_record(RETIREMENT, p.entity_id, d, project_id=w.prj, actor=SVC, idempotency_key="forged", expected_version=p.version)
    w.refused(why)


def test_work_added_after_the_look_refuses(w):
    assert w.round().complete
    w.new("task", "PENDING", kind="OPERATIONS", role="planner")
    w.refused("tasks have not ended")


def test_without_a_verifier_nothing_is_ever_complete():
    w = Retiring(verify=None)
    w.end_others()
    assert "no signed statement" in w.round().waits[0]
    w.refused("no signed statement")


# ------------------------------------------------------------------------------------------------ on the plane's own data protection
@pytest.fixture
def plane_drill(lived_in, lifecycle_signer):  # noqa: F811
    """A retiring project on a composed plane with content in the state, the artifact store and the protected store."""
    from asmh.security.api import SignerKeyRegister, verify_envelope
    from tests.dev.test_cp23_fix_data import _install_owner_authorizer
    p, dp = lived_in, lived_in.dp
    p.p = SimpleNamespace(cp=p.cp, store=p.cp.store)
    _install_owner_authorizer(p)
    keys = SignerKeyRegister.from_records(lifecycle_signer.public_keys())

    def verify(env):
        got = verify_envelope(env, keys.keys())
        return got.payload if "asmh-lifecycle-manager" in {keys.identity(k) for k in got.keyids} else None
    w = Retiring(p.cp.store, verify=verify)
    w.end_others()
    w.trace = new_id("art")
    w.eng.put_record("run_context", w.trace, {"prompt": "SYNTHETIC-PROMPT"}, project_id=w.prj, actor=SVC, idempotency_key="t")
    w.code = dp.artifact_store(w.prj).put(b"SYNTHETIC-SOURCE", data_class="SOURCE_CODE")
    w.note = dp.store.write(w.prj, "PROJECT_MEMORY", b"SYNTHETIC-NOTE")

    def active(project, tag):
        return [r for (r,) in dp.store._c.execute("SELECT id FROM rec WHERE project=? AND class=? AND status='ACTIVE'", (project, tag)).fetchall()]

    class Real(PlaneDisposal, Target):
        def __init__(self):
            Target.__init__(self)
            PlaneDisposal.__init__(self, dp, dp.expiry, active, verify)
    w.t, w.plane = Real(), p
    return w


def test_the_drill_on_the_planes_own_data_protection_leaves_nothing_readable_and_real_proofs(plane_drill):
    """Proves AT-FR-OP-02 (decommissioning drill completes with proof-of-deletion records) and the deletion of AT-FR-OP-05."""
    from asmh.core.api import NotFound
    from asmh.security.api import KeyUnavailable
    from tests.dev.test_cp23_fix_data import hold
    w, dp = plane_drill, plane_drill.plane.dp
    hold(w.plane, "place", w.prj, "class:PROMPT_TRACE")                              # the owner's own signed hold
    r = w.round()
    assert not r.complete and "PROMPT_TRACE is under legal hold" in r.waits[0]  # AT-FR-OP-02: NEGATIVE held-data-is-not-deleted
    assert w.proj("record:run_context", w.trace).data["prompt"] == "SYNTHETIC-PROMPT"
    hold(w.plane, "release", w.prj, "class:PROMPT_TRACE")
    r = w.round()
    assert r.complete, r  # AT-FR-OP-02: POSITIVE decommissioning-ends-with-signed-proofs-of-deletion
    with pytest.raises(KeyUnavailable):
        w.proj("record:run_context", w.trace)
    with pytest.raises(NotFound):
        dp.artifact_store(w.prj).get(w.code)
    with pytest.raises(NotFound):
        dp.store.read(w.prj, w.note)
    says = json.loads(w.t.verify(thaw(w.all(f"record:{RETIREMENT}")[0].data)["signed"]))["predicate"]["retirement"]
    stored = {p["proof"]["proof_id"] for p in dp.store.proofs()}
    for c in ("PROMPT_TRACE", "SOURCE_CODE", "PROJECT_MEMORY"):
        assert says["deleted"][c]["outcome"] == "DELETED" and {p["proof_id"] for p in says["deleted"][c]["proofs"]} <= stored
    w.fire("P18")
    assert w.state() == "RETIRED" and w.plane.cp.store.verify_chain().ok
    assert dp.artifact_store(w.plane.trial).get(w.plane.artifact) == b"artifact body"      # the other project is as it was


def test_a_hold_on_one_artifact_keeps_what_lies_under_its_key(plane_drill):
    from tests.dev.test_cp23_fix_data import hold
    w = plane_drill
    hold(w.plane, "place", w.prj, w.code)
    r = w.round()
    assert not r.complete and "SOURCE_CODE is not deleted" in r.waits[0] and w.code in r.waits[0]
    assert w.plane.dp.artifact_store(w.prj).get(w.code) == b"SYNTHETIC-SOURCE"


def _status(w, scope):
    return w.plane.dp.expiry.records().get((w.prj, scope), {}).get("status")


def test_only_a_retiring_projects_content_ends_before_its_period(plane_drill):
    from asmh.core.api import PolicyDenied
    w, x = plane_drill, plane_drill.plane.dp.expiry
    for project in (w.plane.trial, w.plane.dp.project, new_id("prj")):               # a living one, the plane's own, and one that nobody knows
        with pytest.raises(PolicyDenied, match="only what a retiring project holds"):
            x.end(project, "SPEC")
    assert x.records() == {} and w.plane.dp.artifact_store(w.plane.trial).get(w.plane.artifact) == b"artifact body"
    w.round()
    reasons = {r["reason"] for r in x.records().values()}
    said = [p["proof"] for p in w.plane.dp.store.proofs()]
    assert reasons == {"the project is retired"} and said and {p["reason"] for p in said} == reasons       # not "its period expired": it had not
    assert x.problems() == [] and x.run() == []                                     # the daily job has nothing to finish or to complain about


@pytest.mark.parametrize("answers", ["silent", "not over there"])
def test_what_the_verification_controller_keeps_is_not_said_to_be_deleted(plane_drill, answers):
    """Its service ends a scope by its own clock only. Until then the retirement waits, and the plane's own key of that scope stays whole."""
    from asmh.core.api import PolicyDenied
    w, x = plane_drill, plane_drill.plane.dp.expiry
    w.test = w.plane.dp.artifact_store(w.prj).put(b"SYNTHETIC-TEST", data_class="TEST_DATA")
    (scope,) = x.left(w.prj, "TEST_DATA")

    def holdings():
        if answers == "silent":
            raise Unavailable("no connection")
        return {"keys": (scope,), "items": (), "undated": {}, "periods": {}, "status": None}

    def end_scope(scope, days, *, ask=False):
        raise PolicyDenied(f"the retention period of {scope} is not over by the clock of the service")

    def records():
        holdings()                                                                  # a service that does not answer notes nothing either
        return {"away": {}, "holds": []}
    x.service = SimpleNamespace(project=w.prj, holdings=holdings, end_scope=end_scope, deletion_records=records, record_end=lambda _record: records() and None)
    r = w.round()
    assert not r.complete and r.waits[0].startswith("data: ") and ("no connection" if answers == "silent" else "is not over") in r.waits[0], r
    assert w.plane.dp.artifact_store(w.prj).get(w.test) == b"SYNTHETIC-TEST" and _status(w, scope) is None
    x.service = None
    assert w.round().complete


def test_an_end_that_broke_off_is_finished_with_the_same_reason(plane_drill, monkeypatch):
    w, x = plane_drill, plane_drill.plane.dp.expiry
    monkeypatch.setattr(x, "_delete", lambda *a: (_ for _ in ()).throw(OSError("the disk is away")))
    assert "the disk is away" in w.round().waits[0]
    (scope,) = [s for p, s in x.records() if p == w.prj and s.startswith("SOURCE_CODE/")]
    assert _status(w, scope) == "PENDING" and scope in x.left(w.prj, "SOURCE_CODE")  # the key is gone, the deletion is not finished
    monkeypatch.undo()
    use_phase1_data_profile_for_later_phases(monkeypatch)
    assert w.round().complete and _status(w, scope) == "DONE"
    assert {r["reason"] for r in x.records().values()} == {"the project is retired"}


def test_a_backup_elsewhere_that_may_hold_the_key_keeps_the_project_retiring(plane_drill):
    w, dp = plane_drill, plane_drill.plane.dp
    dp.kms.note_away_copy("backup-on-another-computer", dp.kms.clock())
    r = w.round()
    assert not r.complete and "away from this computer may still hold its key" in r.waits[0], r  # AT-FR-OP-02: NEGATIVE no-proof-while-a-copy-of-the-key-may-exist
    assert not [p for p in dp.store.proofs() if p["proof"]["reason"] == "the project is retired" and "content:" in str(p["proof"])]
    dp.kms.away_copies_gone(["backup-on-another-computer"], "the owner signed that it is destroyed")
    dp.store.complete_pending(signer=dp.lifecycle.signer)                           # the plane's daily job: the proofs of the ProtectedStore's own records
    assert w.round().complete


# --------------------------------------------------------------------------------------------------- what the composed plane showed
def test_a_step_of_the_retirement_is_worked_by_no_run():
    """AT-FR-OP-05: a run would hold a token, and the retirement waits until none is left. The planner of a vulnerability keeps its run."""
    from tests.dev.test_cp24_changed_test_audit import OPS_OK, _auth
    item = {"kind": "MAINTENANCE", "maintenance_item": "mnt_1"}
    assert _auth({**OPS_OK, "authorization_basis": item}) == (True, "")
    ok, why = _auth({**OPS_OK, "authorization_basis": item, "maintenance_item": {"id": "mnt_1", "kind": "RETIREMENT_STEP"}})
    assert ok is False and "by no run" in why


def test_the_owners_statement_of_trust_has_a_data_class():
    """AT-FR-OP-05: without one, a plane with data protection refuses the statement, and no release of the project is ever built."""
    from asmh.security.data_protection import classify_write
    assert classify_write("record:project_trust", {}) == "EVIDENCE_AUDIT"


def test_only_the_taking_down_of_a_retiring_project_has_a_subject_for_the_policy():
    """AT-FR-OP-05, CR-0134 (proposed): I01 decides anew who asked. For a project it is the release controller, and for nothing but its end."""
    from asmh.sched.composition import ControlPlane
    machine = SimpleNamespace(subject=lambda: {"principal": "asmh-release-controller"})
    cp = SimpleNamespace(release_machine=machine, _trackers={}, _project_decision_part=lambda view, pid: {"project": pid})
    good = {"project_id": "prj_1", "origin": "project:prj_1", "kind": "ROLLBACK", "target": "production/prj_1", "params": {"restores": None, "ends": [], "removes": ["network n"]}}

    def said(state="RETIRING", **changed):
        view = SimpleNamespace(projection=lambda kind, i: SimpleNamespace(state=state) if (kind, i) == ("project", "prj_1") else None)
        return ControlPlane._intent_decision_context(cp, SimpleNamespace(view=view, entity=SimpleNamespace(data={**good, **changed}, entity_id="int_1")))
    assert said()["subject"] == machine.subject()
    for bad in ({"origin": "project:prj_2"}, {"project_id": "prj_2"}, {"state": "OPERATIONS"}, {"state": "RETIRED"}, {"params": {"restores": "rel_1"}},
                {"params": {}}, {"kind": "DEPLOY_FULL"}, {"target": "production/prj_2"}):
        assert said(**bad) is None, bad


@pytest.mark.parametrize("state", ["RETIRING", "RETIRED"])
def test_nothing_is_operated_or_repaired_once_the_project_is_ended(state):
    """AT-FR-OP-05: what is taken down does not answer; an incident about it would bring work that keeps the project from its end."""
    w = Retiring(by="P16", start=False)
    w.facts.answers[w.serve()] = "FAILED"
    w.set("project", w.prj, state)
    before = len(w.all("task"))
    said = w.tick()
    assert (said.looked, said.opened, said.problems) == ((), (), ())
    with pytest.raises(PreconditionFailed, match="its owner ended it"):
        w.ops.ingest_alert(w.prj, alert(w.clock))
    assert w.all("record:incident") == [] and len(w.all("task")) == before
    w.set("project", w.prj, "OPERATIONS")
    assert len(w.tick().opened) == 1                                                # the same product, for a project in operation


def test_the_release_path_rests_once_the_project_is_ended():
    """AT-FR-OP-05: no release goes on beside the taking down."""
    from asmh.sched.release_path import ReleasePath
    w = Retiring(by="P16", start=False)
    path = SimpleNamespace(cp=SimpleNamespace(store=w.store), project_id=w.prj)
    for state in ("RETIRING", "RETIRED"):
        w.set("project", w.prj, state)
        assert ReleasePath.work(path) == []
    w.set("project", w.prj, "OPERATIONS")
    with pytest.raises(AttributeError):                                             # it goes to its work, which this path has not got
        ReleasePath.work(path)


def test_the_same_question_is_asked_once_and_again_only_after_an_answer_or_a_change():
    w = Retiring(by="P16", start=False)
    first = w.ask_end()
    assert w.ask_end() == first
    w.t.held = ["class:SPEC"]
    second = w.ask_end()
    assert second != first and w.ask_end() == second                                # another text is another question
    w.answer(second, yes=False)
    third = w.ask_end()
    assert third not in (first, second)
    w.answer(third)
    w.ops.begin_retirement(w.prj)
    assert w.state() == "RETIRING"


# ---------------------------------------------------------------------------------------------------- the composed parts of a deployment
def _parts(**change):
    dp = SimpleNamespace(lifecycle=SimpleNamespace(signer=SimpleNamespace(sign=None)), store=SimpleNamespace(active=None), expiry=None)
    path = SimpleNamespace(target=None, file=None, envelope=None, store=None)
    cp = SimpleNamespace(engine=None, release_paths={"prj_1": path}, operations=SimpleNamespace(retirement=SimpleNamespace(verify=None)), data_protection=dp,
                         late=SimpleNamespace(retirement=None), repository_hosts={}, _trackers={})
    for k, v in change.items():
        setattr(cp, k, v)
    return cp


def _composed(cp, tmp_path, verify=_open):
    from asmh.sched.release_path import compose_retirement
    return compose_retirement(cp, "prj_1", archives=tmp_path / "a", state=tmp_path / "s", repository=tmp_path / "r", keys=lambda: [], verify=verify)


def test_the_retirement_is_composed_once_and_for_its_own_project(tmp_path):
    from asmh.core.api import Conflict
    cp = _parts()
    plane = _composed(cp, tmp_path)
    assert cp.late.retirement is plane and cp.operations.retirement.verify is _open
    with pytest.raises(PreconditionFailed, match="no release path"):
        plane.target("prj_2")
    with pytest.raises(Conflict):
        _composed(cp, tmp_path)


def test_an_access_elsewhere_that_nobody_can_ask_about_counts_as_one_that_still_works(tmp_path):
    """AT-FR-OP-05: the project's repository host and issue tracker accept a token of it, whether or not the deployment named one. A host that is
    composed after the retirement is seen too; another project's is not."""
    from asmh.core.api import InMemoryStateStore, k2, projection
    from asmh.release.api import Credential
    from asmh.sched.release_path import compose_retirement
    works = [True]
    cp = _parts(engine=SimpleNamespace(store=InMemoryStateStore()), repository_hosts={"prj_2": object()})
    end = compose_retirement(cp, "prj_1", archives=tmp_path / "a", state=tmp_path / "s", repository=tmp_path / "r", keys=lambda: [], verify=_open,
                             credentials=[Credential("app token", lambda: works[0], None, service="repository host")]).target("prj_1")
    works[0] = False
    assert end.credentials("prj_1") == []
    cp.repository_hosts["prj_1"] = object()
    assert end.credentials("prj_1") == []                                           # asked, and it does not work any more
    cp._trackers["prj_1"] = object()
    (left,) = end.credentials("prj_1")  # AT-FR-OP-05: NEGATIVE an-access-nobody-can-ask-about-refuses-RETIRED
    assert "issue tracker" in left and "no way to ask" in left
    works[0] = True
    assert len(end.credentials("prj_1")) == 2
    # and the token of an agent's run, until that run has ended
    with cp.engine.store.transaction() as u:
        for pid, state in (("prj_1", "RUNNING"), ("prj_1", min(k2().machines["execution_run"].terminal)), ("prj_2", "RUNNING")):
            u.projections.put(projection("execution_run", new_id("run"), state, 1, {"project_id": pid}))
        (mine,) = [p.entity_id for p in u.projections.list("execution_run") if (p.state, p.data["project_id"]) == ("RUNNING", "prj_1")]
    assert [x for x in end.credentials("prj_1") if "run" in x] == [f"token of run {mine}"]


@pytest.mark.parametrize("change, verify, why", [
    ({"release_paths": {}}, _open, "release path"), ({"operations": None}, _open, "operations of phase 6"), ({"data_protection": None}, _open, "no data protection"),
    ({"data_protection": SimpleNamespace(lifecycle=SimpleNamespace(signer=SimpleNamespace(absent=True)))}, _open, "signer"), ({}, None, "signer")])
def test_a_plane_that_could_not_prove_the_end_composes_no_retirement(tmp_path, change, verify, why):
    """AT-FR-OP-05: it says what is missing, and nothing can be ordered."""
    cp = _parts(**change)
    with pytest.raises(PreconditionFailed, match=why):
        _composed(cp, tmp_path, verify)
    assert cp.late.retirement is None


# ------------------------------------------------------------------------------------------- what lies on the disk outside the sealed stores
@pytest.fixture
def with_folders(plane_drill, tmp_path):
    """The drill's project with the real experiment workspaces: a repository of candidates, and the folders of one of its tasks and of another project."""
    from asmh.adapters.experiments import CANDIDATES, INPUTS, SCRATCH, ExperimentWorkspaces
    w = plane_drill
    x = ExperimentWorkspaces(w.eng, SimpleNamespace(rt=SimpleNamespace()), root=tmp_path / "experiments")
    w.other = new_id("prj")
    (task,) = [t.entity_id for t in w.all("task") if t.entity_id != w.task]
    for project in (w.prj, w.other):
        (x.candidates(project) / "product").write_text("SYNTHETIC-CANDIDATE")
    for part in (SCRATCH, INPUTS):
        (x.root / part / task).mkdir(parents=True)
        (x.root / part / task / "code.py").write_text("SYNTHETIC")
        (x.root / part / "tsk_of_another").mkdir()
    w.mine = [x.root / CANDIDATES / w.prj, x.root / SCRATCH / task, x.root / INPUTS / task]
    w.theirs = [x.root / CANDIDATES / w.other, x.root / SCRATCH / "tsk_of_another", x.root / INPUTS / "tsk_of_another"]
    assert set(x.folders_of(w.prj)) == set(w.mine)

    class End(Target):
        def data_left(self, _project):
            return []

        def delete_data(self, _project):
            pass
    dp, real = w.plane.dp, w.t
    w.folders = WorkFolders("SOURCE_CODE", "experiment-workspaces", x.folders_of, tmp_path / "end", dp)
    w.t = PlaneRetirement(End(), dp, dp.expiry, real.active, real.verify, (w.folders,))
    return w


def _of_folders(w):
    return [p["proof"] for p in w.plane.dp.store.proofs() if "experiment-workspaces" in str(p["proof"])]


def test_the_folders_of_the_projects_experiments_go_with_a_proof_and_nobody_elses(with_folders):
    """AT-FR-OP-05: products of paper contracts and workspaces of runs lie on the disk as they are, so no destroyed key ends them."""
    from tests.dev.test_cp23_fix_data import hold
    w = with_folders
    hold(w.plane, "place", w.prj, "class:SOURCE_CODE")
    assert "SOURCE_CODE is under legal hold" in w.round().waits[0] and all(p.exists() for p in w.mine)  # AT-FR-OP-05: NEGATIVE held-folders-stay
    with pytest.raises(Exception, match="under legal hold"):
        w.folders.delete(w.prj)
    hold(w.plane, "release", w.prj, "class:SOURCE_CODE")
    r = w.round()
    assert r.complete and not any(p.exists() for p in w.mine) and all(p.exists() for p in w.theirs), r  # AT-FR-OP-05: POSITIVE folders-deleted-with-a-proof
    (proof,) = _of_folders(w)
    assert w.folders.left(w.prj) == [] and proof["reason"] == "the project is retired"
    assert proof["proof_id"] in {p["proof_id"] for p in w.t.proofs(w.prj, "SOURCE_CODE")}


def test_a_deletion_of_folders_that_broke_off_still_gets_its_one_proof(with_folders, monkeypatch):
    """AT-FR-OP-05: the folders are gone and nothing is signed yet: that is owed, not forgotten."""
    w = with_folders
    monkeypatch.setattr(w.plane.dp.store, "place_proof", lambda *a: (_ for _ in ()).throw(Unavailable("no signer")))
    r = w.round()
    assert not r.complete and "no signer" in r.waits[0] and not any(p.exists() for p in w.mine)
    (owed,) = w.folders.left(w.prj)
    assert "without its proof" in owed
    monkeypatch.undo()
    use_phase1_data_profile_for_later_phases(monkeypatch)
    assert w.round().complete and len(_of_folders(w)) == 1 and w.folders.left(w.prj) == []


@pytest.mark.parametrize("content", [b"", b"{not json", b'{"folders": "all"}', b"[]"])
def test_a_damaged_note_of_a_deletion_stops_the_end_and_names_the_file(with_folders, content):
    """AT-FR-OP-05: what the note held cannot be proven, so nothing is signed over it and the folders stay for a person to look at."""
    w = with_folders
    note = w.folders._note(w.prj)
    note.parent.mkdir(parents=True, exist_ok=True)
    note.write_bytes(content)
    r = w.round()
    assert not r.complete and any("the note of a deletion" in x and note.name in x for x in r.waits), r.waits
    assert all(p.exists() for p in w.mine) and not _of_folders(w) and note.read_bytes() == content


def test_a_link_in_place_of_a_folder_is_taken_away_and_not_followed(with_folders, tmp_path):
    import shutil
    w = with_folders
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_text("x")
    shutil.rmtree(w.mine[1])
    w.mine[1].symlink_to(outside)
    assert w.round().complete and not w.mine[1].is_symlink() and (outside / "kept").exists()


def test_no_job_of_an_ended_project_writes_its_folders_again():
    from asmh.sched.late_phases import LatePhases
    w = Retiring(by="P16", start=False)
    late = SimpleNamespace(cp=SimpleNamespace(store=w.store))
    assert not LatePhases.ending(late, w.prj)
    for state in ("RETIRING", "RETIRED"):
        w.set("project", w.prj, state)
        assert LatePhases.ending(late, w.prj)
