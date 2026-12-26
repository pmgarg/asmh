"""CP33-IR01: every execution of a trial is judged for isolation one by one, the whole-product sessions included.

Before: both trial drivers looked for "run:" in the distinct isolation CLASSES, which never hold it, so a report with MICROVM next to a
container or an unauthenticated execution passed; and a whole-product session was no recorded attempt, so its signed CLI evidence was
"of no recorded attempt" and made the task's verification "bind another environment" (protected free run 51956599580).

Real components: A's engine, B's signer and evidence store, D's product validation on the Docker sandbox (tests/dev/
test_run32_cli_journey_evidence.World). MICROVM appears only as a label where a test says so."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import new_id, thaw
from asmh.evals import results
from asmh.evals.api import isolation_problems
from asmh.verify.attempts import RECORD, attempts_of
from asmh.verify.product_validation import SESSION_RECORD
from asmh.verify.product_vm import HostEngine
from asmh.verify.service import CONTROLLER, ExecutorUnavailable
from tests.dev import kvm_real_model_trial as K
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_run32_cli_journey_evidence import World
from tests.dev.test_verify_service import needs_grader

CONTAINER = "CONTAINER_NOT_MICROVM"


@pytest.fixture
def w(producer, verifier, tmp_path):  # noqa: F811
    x = World(producer, verifier, tmp_path)
    x.register()
    yield x
    x.evidence.close()


def detail(w, store=None) -> dict:
    cp = SimpleNamespace(engine=w.p.eng, store=w.p.eng.store, evidence_store_of=w.evidence.store)
    return results.verification_history(cp, w.p.prj, store or w.evidence.store(w.p.prj))["detail"]


def product(det) -> dict:
    return {k.partition(":")[0]: v for k, v in det.items() if k.startswith("product-")}


class Labelled(HostEngine):
    """This machine's Docker engine under another label: not a microVM."""

    def __init__(self, identity: dict, ran: str | None = None):
        self._says, self._ran = identity, ran

    def identity(self) -> dict:
        return dict(self._says)

    def open(self, images=()):
        s = super().open(images)
        facts = {**s.facts(), "isolation": self._ran or self._says.get("isolation")}
        s.facts = lambda: dict(facts)
        return s


def session_and_evidence(w):
    snap = w.snapshot()
    w.verified(snap)
    s = w.session(snap)
    assert s.verdict == "PASS", s.record["reasons"]
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert why == [] and ids
    return snap, s, ids


# ----------------------------------------------------------------------------------------- the product session is an attempt
@needs_grader
def test_the_product_session_and_its_evidence_are_recorded_attempts_with_the_isolation_they_ran_in(w):
    snap, s, ids = session_and_evidence(w)
    det = detail(w)
    assert product(det) == {"product-session": CONTAINER, "product-evidence": CONTAINER}, det
    assert not [k for k in det if k.startswith("evidence")], det             # was: evidence of no recorded attempt
    ses, pub = [a for a in attempts_of(w.p.eng, w.p.prj) if a["data"]["subject"]["kind"].startswith("product_")]
    assert ses["data"]["product_session"] == {"id": s.id, "evidence_digest": s.record["evidence_digest"], "verdict": "PASS"}
    assert ses["data"]["environment_digest"] == s.environment == pub["data"]["environment_digest"]
    assert sorted(pub["data"]["evidence_ids"].values()) == sorted(ids) and pub["data"]["candidate"] == snap.commit


@needs_grader
def test_the_registered_sandbox_decides_the_class_and_another_sandbox_is_another_environment(w):
    before = w.pv.environment(w.p.prj)
    w.pv.runs_on = Labelled({"isolation": "MICROVM", "kernel": "sha256:" + "1" * 64})
    after = w.pv.environment(w.p.prj)
    assert (before["isolation"], after["isolation"]) == (CONTAINER, "MICROVM") and after["sandbox"] == {"kernel": "sha256:" + "1" * 64}
    snap, s, _ids = session_and_evidence(w)
    assert product(detail(w)) == {"product-session": "MICROVM", "product-evidence": "MICROVM"}
    w.pv.runs_on = Labelled({})
    assert w.pv.environment(w.p.prj)["isolation"] == "UNDECLARED"
    assert w.pv.current_merge_session(w.p.prj, "tree-" + snap.commit[:12]) is None     # the session ran in another environment


@needs_grader
def test_a_session_that_ran_elsewhere_than_registered_is_no_session(w):
    snap = w.snapshot()
    w.verified(snap)
    w.pv.runs_on = Labelled({"isolation": "MICROVM"}, ran=CONTAINER)
    with pytest.raises(ExecutorUnavailable, match="ran as CONTAINER_NOT_MICROVM, not as the registered MICROVM"):
        w.session(snap)
    (a,) = [a for a in attempts_of(w.p.eng, w.p.prj) if a["data"]["subject"]["kind"] == "product_session"]
    assert a["status"] == "ABORTED"


@needs_grader
def test_a_session_that_broke_off_is_an_aborted_execution_and_never_current(w, monkeypatch):
    snap = w.snapshot()
    w.verified(snap)
    svc = w.pv.service(w.p.prj)

    def boom(*_a):
        raise RuntimeError("the sandbox died")
    svc.runner = boom
    with pytest.raises(RuntimeError):
        svc.validate(snap, "MERGE_CANDIDATE", w.pv.requirements(w.p.prj), environment=w.pv.environment(w.p.prj), subject="t",
                     candidate_alone=snap)
    (a,) = [a for a in attempts_of(w.p.eng, w.p.prj) if a["data"]["subject"]["kind"] == "product_session"]
    assert a["status"] == "ABORTED" and not a["problems"] and product(detail(w)) == {"product-session": CONTAINER}
    # the process ended between the session record and its attempt's end: the session does not stand for the tree
    from asmh.verify import product_validation as PV
    with monkeypatch.context() as m:
        def lost(*_a, **_k):
            raise SystemExit("killed")
        m.setattr(PV, "finish_attempt", lost)
        with pytest.raises(SystemExit):
            w.session(snap)
    svc = w.pv.service(w.p.prj)
    assert svc.sessions[-1].verdict == "PASS" and not svc.sessions[-1].executed
    assert w.pv.current_merge_session(w.p.prj, "tree-" + snap.commit[:12]) is None
    assert any("never finished" in v for v in detail(w).values())
    ids, why = w.pv.publish_cli_evidence(w.p.prj, svc.sessions[-1], candidate=snap.commit, task_id=w.task)
    assert ids == [] and any("no executed verification attempt" in x for x in why), why


# ----------------------------------------------------------------------------------------- forged or foreign records
@needs_grader
def test_forged_product_records_are_unauthenticated(w):
    snap, s, ids = session_and_evidence(w)
    good = {k: v for k, v in detail(w).items() if k.startswith("product-")}
    ses, pub = [a for a in attempts_of(w.p.eng, w.p.prj) if a["data"]["subject"]["kind"].startswith("product_")]

    def attempt(data, actor=CONTROLLER):
        rid = new_id("art")
        first = {k: data[k] for k in ("subject", "run_id", "candidate", "started_at")} | {"status": "STARTED"}
        w.p.eng.put_record(RECORD, rid, first, project_id=w.p.prj, actor=dict(actor), idempotency_key=rid + "1")
        w.p.eng.put_record(RECORD, rid, data, project_id=w.p.prj, actor=dict(actor), idempotency_key=rid + "2", expected_version=1)
        return next(v for k, v in detail(w).items() if k.endswith(rid))
    # a session attempt that names a session it did not record, one that names no session, one written by another service
    assert "is not of this attempt" in attempt(dict(ses["data"]))
    assert "no session record" in attempt(dict(ses["data"], product_session=dict(ses["data"]["product_session"], id="pvs-99")))
    assert "names no recorded session" in attempt({k: v for k, v in ses["data"].items() if k != "product_session"})
    assert "not the verification controller" in attempt(dict(ses["data"]), {"id": "builder", "kind": "agent_role"})
    # evidence of another attempt is never this one's
    assert attempt(dict(pub["data"])).startswith("UNAUTHENTICATED")
    assert good and all(v == CONTAINER for v in good.values())


@needs_grader
def test_a_session_record_another_service_touched_authenticates_nothing(w):
    session_and_evidence(w)
    with w.p.eng.store.read() as u:
        (p,) = [x for x in u.projections.list(f"record:{SESSION_RECORD}") if x.data.get("project_id") == w.p.prj]
    data = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
    w.p.eng.put_record(SESSION_RECORD, p.entity_id, data, project_id=w.p.prj, actor={"id": "builder", "kind": "agent_role"},
                       idempotency_key="touch", expected_version=p.version)
    got = product(detail(w))
    assert set(got) == {"product-session", "product-evidence"} and all("no session record" in v for v in got.values()), got


def test_a_job_that_observes_product_evidence_of_another_candidate_is_unauthenticated():
    store = {"evd_1": {"environment_digest": "sha256:env"}}
    job = {"environment_digest": "sha256:env", "candidate": "a" * 40}
    obs = {"observed": [{"evidence_id": "evd_1"}, {"evidence_id": "evd_cli"}]}

    def cls(product):
        return results._verification_isolation(SimpleNamespace(engine=None), "prj", store, job, obs, lambda *_a: "MICROVM", product)
    assert cls({"evd_cli": ("a" * 40, "MICROVM")}) == "MICROVM"
    assert "of candidate" in cls({"evd_cli": ("b" * 40, "MICROVM")})
    assert cls({"evd_cli": ("a" * 40, "UNAUTHENTICATED:x")}) == "UNAUTHENTICATED:x"
    assert cls({}) == "UNAUTHENTICATED:signed evidence binds another environment"      # no attempt published it


# ----------------------------------------------------------------------------------------- the check both drivers use
CLEAN = {"run:r1": "MICROVM", "attempt:a1": "MICROVM", "verification:t1": "MICROVM", "product-session:a2": "MICROVM"}


def report(det, outcome="DONE", **kw):
    return {"outcome": outcome, "isolation": sorted(set(det.values())), "isolation_detail": det, **kw}


def test_a_trial_whose_every_execution_ran_in_a_microvm_passes():
    assert K.microvm_problems(report(CLEAN)) == []


@pytest.mark.parametrize("key", sorted(CLEAN))
@pytest.mark.parametrize("cls", [CONTAINER, "UNAUTHENTICATED:signed evidence binds another environment", "UNDECLARED"])
def test_one_execution_outside_a_microvm_is_named_and_refused(key, cls):
    bad = report(dict(CLEAN, **{key: cls}))
    assert "MICROVM" in bad["isolation"]                       # what the old assertion looked at
    assert K.microvm_problems(bad) == [f"{key}: {cls}"]


def test_the_two_entries_of_the_protected_free_run_are_refused():
    det = dict(CLEAN, **{"evidence:evd_1": "UNAUTHENTICATED:verification evidence of no recorded attempt (environment sha256:0)",
                         "verification:t1": "UNAUTHENTICATED:signed evidence binds another environment"})
    assert len(K.microvm_problems(report(det))) == 2


@pytest.mark.parametrize("kind", ["run", "attempt", "verification", "product-session"])
def test_a_finished_trial_shows_every_kind_of_execution(kind):
    det = {k: v for k, v in CLEAN.items() if not k.startswith(kind + ":")}
    assert K.microvm_problems(report(det)) == [f"no {kind} execution is recorded"]
    assert K.microvm_problems(report(det, outcome="AWAITING_HUMAN")) == []          # judged on what it executed so far


def test_only_a_run_that_never_started_may_lack_an_isolation_record():
    det = dict(CLEAN, **{"run:r2": results.NO_ISOLATION_RECORD})
    assert K.microvm_problems(report(det, runs_unrecorded={"r2": "REQUESTED"})) == []
    assert K.microvm_problems(report(det)) and K.microvm_problems(report(det, runs_unrecorded={"r2": "RUNNING"}))
    assert isolation_problems(dict(CLEAN, **{"run:r2": CONTAINER}), not_started=["r2"]) == [f"run:r2: {CONTAINER}"]
