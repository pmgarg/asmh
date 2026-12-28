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
from asmh.ops.disposal import PlaneDisposal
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
            if by == "P16":
                self.end_by_the_owner()
            else:
                self.fire(by)
            self.task = self.retirement_task()
            self.set("task", self.task, "SUCCEEDED")

    def ask_end(self):
        return self.ops.ask_end(self.prj, "no users", holds=["class:SPEC"], binds=self.read(lambda v: project_binds(v, self.prj)))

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
    w = Retiring(by=by)
    ref = w.ops.ingest_alert(w.prj, alert(w.clock))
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
def test_nothing_is_taken_away_from_a_project_that_is_not_retiring_or_whose_task_has_not_started():
    w = Retiring(start=False)
    with pytest.raises(PreconditionFailed, match="is DESIGN, not RETIRING"):
        w.round()
    w.fire("P17")
    w.task = w.retirement_task()
    r = w.round()
    assert not r.complete and "has not started" in r.waits[0] and w.t.did == []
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
    w.set("task", w.retirement_task(), "SUCCEEDED")
    w.end_others()
    r = w.round()
    assert "in so many words" in r.waits[0] and w.t.did == []  # AT-FR-OP-05: NEGATIVE another-yes-of-the-owner-ends-no-project


def test_a_no_ends_nothing_and_the_question_lists_the_holds():
    w = Retiring(by="P16", start=False)
    apr = w.ask_end()
    assert "Legal holds: class:SPEC" in w.approvals.record(apr)["scope"]["target"]
    w.answer(apr, yes=False)
    with pytest.raises(PreconditionFailed, match="has not agreed"):
        w.ops.begin_retirement(w.prj)
    assert w.state() == "OPERATIONS"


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
class Content:
    """STAND-IN for the two methods asked of asmh.sched.content_expiry.ContentExpiry (its owner adds them): everything is the
    present ContentExpiry's own work, scope by scope, only without waiting for the period."""

    def __init__(self, cp):
        self.x = cp.data_protection.expiry

    def left(self, project, tag):
        kms = self.x.dp.kms
        return [s for s in sorted(kms.scopes(project)) if s.split("/")[0] == tag and kms.scope_copies(project, s)]

    def end(self, project, tag):
        with self.x.one_answer():
            for s in self.left(project, tag):
                self.x._end(project, s, None)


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
            PlaneDisposal.__init__(self, dp, Content(p.cp), active, verify)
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
