"""What happens to a build task whose candidate fails verification (K2 T13 / T10; LLD C13.5, C13.8, C13.10; FR-VR-03,
FR-VR-04; real-model run 19: a refused T12 left the task VERIFYING for good).

`route_failed_verification(engine, task_id, desk, clock)` runs, as the verification controller, after K2 T12 was refused
for the task's current run, on the obligation set the controller recorded for that run (never on caller data):

1. The controller's own record decides whether the CANDIDATE failed: a mandatory expected obligation observed FAIL
   (``failures`` carries the verifier's failure classes per obligation: TEST_FAILED, BUILD_ERROR, CRASH, TIMEOUT ...).
2. Candidate failure: the failure is diagnosed by rule labels (DiagnosisBook, persisted on the task, bound to the failure
   key task + attempt + candidate + observed classes) and ``last_failure`` / ``last_failure_class`` are recorded, which
   A's T14-T16 guards read. A repairable recovery class (LOCAL_DEFECT, REGRESSION) gets ONE sanitized defect report
   through `DefectReportDesk.deliver` (the only builder-facing path; minimal report: requirement, criterion, failure
   class, never test text) and then K2 T13 (VERIFYING -> FAILED_RETRYABLE, trigger verifier.done, failure class =
   the recovery class) whose outbox effect ``defect_report.deliver`` hands the report to the task's next run.
   At the cap the desk itself moves the task to FAILED_TERMINAL (T10, UNRECOVERABLE, escalation).
3. Anything else (no FAIL observation: missing or unverifiable obligations, unsupported-claim gaps, evidence that does
   not resolve; or a non-repairable diagnosis): K2 T10 to FAILED_TERMINAL with escalation (failure class POLICY for a
   policy diagnosis, INFRA_LIMIT for an environment or infrastructure diagnosis, UNRECOVERABLE otherwise), with the
   refusal recorded on the task. Nothing is retried around a guard and nothing passes: the owner decides (T17).

`DefectDelivery` owns the K2 outbox effect ``defect_report.deliver`` (C13.sanitizer): it records
``record:defect_report_delivery`` {task_id, report_id, attempt, digest} for the task's latest report, once per event.
The report itself is ``record:defect_report`` (K5 entities/defect-report), written by the desk.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import Command, NotFound, PreconditionFailed, ValidationError, thaw
from asmh.verify.enforcement import DEFECTS, DefectReportDesk
from asmh.verify.jobs import CONTROLLER
from asmh.verify.obligations import BUILD_TASK_KINDS, derive_obligations
from asmh.verify.recovery import DiagnosisBook, FailureFacts
from asmh.verify.sanitizer import CapReached, Observation, ProtectedMaterial

DELIVER_EFFECT, DELIVER_OWNER = "defect_report.deliver", "C13.sanitizer"
REPORT_RECORD, DELIVERY_RECORD = "defect_report", "defect_report_delivery"
REPAIRABLE_CLASSES = ("LOCAL_DEFECT", "REGRESSION")             # K5 recovery classes T13's repairable_class accepts
INFRA_CLASSES = ("ENVIRONMENT", "INFRASTRUCTURE")


def _task(engine: Any, task_id: str):
    with engine.store.read() as u:
        p = u.projections.get("task", task_id)
    if p is None:
        raise NotFound(f"task {task_id}")
    return p


def failed_obligations(obs: Mapping) -> list[dict]:
    """Mandatory expected obligations the controller observed FAIL on the run's candidate, with the verifier's failure
    classes (from the controller's own ``failures`` entries)."""
    d = derive_obligations(obs.get("expected") or [], obs.get("observed") or [])
    failing = set(d.failing)
    fails = [dict(f) for f in obs.get("failures") or [] if isinstance(f, Mapping) and f.get("obligation_id") in failing
             and f.get("outcome") == "FAIL"]
    by_ob = {e["id"]: e for e in obs.get("expected") or []}
    observed_fail = {o.get("obligation_id") for o in obs.get("observed") or [] if o.get("outcome") == "FAIL"}
    out = []
    for oid in sorted(failing & observed_fail):
        classes = sorted({str(f["failure_class"]) for f in fails if f["obligation_id"] == oid and f.get("failure_class")})
        crits = sorted({str(f["criterion"]) for f in fails if f["obligation_id"] == oid and f.get("criterion")}) \
            or sorted(c for c in str(by_ob.get(oid, {}).get("ref") or "").split(",") if c)
        facts = next((dict(f["facts"]) for f in fails if f["obligation_id"] == oid and isinstance(f.get("facts"), Mapping)),
                     None)
        out.append({"obligation_id": oid, "criteria": crits, "failure_classes": classes or ["TEST_FAILED"],
                    **({"facts": facts} if facts else {})})
    return out


def _requirement_ref(task: Mapping, criterion: str, obs: Mapping | None = None) -> dict:
    """The requirement version a defect report names: the task's own ref, else the version the run's evidence bound
    (run 31: the plan may verify a criterion of another APPROVED requirement that an expected obligation covers)."""
    rid = criterion.rsplit(".", 1)[0]
    for r in task.get("requirement_refs") or []:
        if isinstance(r, Mapping) and r.get("id") == rid:
            return {"id": rid, "version": int(r["version"])}
    bound = (obs or {}).get("requirement_versions") or {}
    if rid in bound:
        return {"id": rid, "version": int(bound[rid])}
    raise ValidationError(f"criterion {criterion} belongs to no requirement of the task")


def not_ready_observation(ref: Mapping, criterion: str, rclass: str, facts: Mapping) -> Observation:
    """Run 24: what the builder can act on when its service never became reachable on the test interface. Only
    builder-observable facts: how the controller started and probed the service, and the tail of the CANDIDATE's own
    output (the driver never connected, so nothing protected was ever sent to it; the driver's output is not used)."""
    cmd = " ".join(str(x) for x in facts.get("service_command") or [])
    msg = (f"service did not accept a TCP connection on port {facts.get('port')} within {facts.get('ready_s')} s; "
           f"it was started as `{cmd}` in its own sandbox (non-root, read-only workspace, no PORT variable) and "
           f"probed from another host as candidate:{facts.get('port')}, so it must listen on 0.0.0.0, not 127.0.0.1")
    log = str(facts.get("candidate_log") or "").strip()
    if log:
        msg += "; service output tail: " + log[-(560 - min(len(msg), 400)):].replace("\n", " | ")
    return Observation(ref, criterion, rclass, exception_message=msg, interface=f"candidate:{facts.get('port')}")


MAX_REVERIFY = 2      # verifications of one run that may end without a decision on an obligation before T10


def undecided_obligations(obs: Mapping) -> list[str]:
    """Mandatory expected obligations the run did not decide: never observed, or observed only UNVERIFIABLE (the
    verifier ran no test for it). Neither is a defect of the candidate."""
    seen = {o.get("obligation_id"): o.get("outcome") for o in obs.get("observed") or [] if isinstance(o, Mapping)}
    return sorted(e["id"] for e in obs.get("expected") or [] if isinstance(e, Mapping) and e.get("mandatory", True)
                  and seen.get(e["id"]) in (None, "UNVERIFIABLE"))


def _reverify(engine: Any, p: Any, obs: Mapping, undecided: list[str], clock: Callable[[], str]) -> dict | None:
    """Run 29: a verification that left mandatory obligations undecided (no test ran for them) is the verification
    side's gap, not the builder's: the run's obligation set is set aside (kept under ``superseded_obligation_sets``)
    so the pending verification request is served again on the same frozen candidate, at most MAX_REVERIFY times per
    run; then None (the caller ends the task by T10 as before)."""
    run_id = p.data.get("current_run_id")
    prior = [x for x in thaw(p.data.get("superseded_obligation_sets")) or [] if isinstance(x, Mapping)]
    n = sum(1 for x in prior if x.get("run_id") == run_id)
    if n >= MAX_REVERIFY:
        return None
    entry = dict(thaw(obs), superseded_at=clock(), undecided=list(undecided))
    engine.record_data("task", p.entity_id, {"obligation_set": None, "superseded_obligation_sets": prior + [entry]},
                       expected_version=p.version, project_id=p.data["project_id"], actor=dict(CONTROLLER),
                       note=f"verification controller: obligations {undecided} undecided; verify again ({n + 1} of "
                            f"{MAX_REVERIFY})")
    return {"task": p.entity_id, "action": "REVERIFY", "undecided": list(undecided), "attempt": n + 1}


def _t10(engine: Any, p: Any, failure_class: str, why: str, clock: Callable[[], str]) -> dict:
    engine.record_data("task", p.entity_id, {"verification_refusal": {
        "by": CONTROLLER["id"], "run_id": p.data.get("current_run_id"), "reason": why[:2000],
        "failure_class": failure_class, "at": clock()}}, expected_version=p.version, project_id=p.data["project_id"],
        actor=dict(CONTROLLER), note="verification controller: verification refused, task escalated")
    p = _task(engine, p.entity_id)
    engine.transition(Command("task", p.entity_id, "T10", p.version, dict(CONTROLLER),
                              f"T10:verify:{p.entity_id}:{p.data.get('current_run_id')}", p.data["project_id"],
                              guard_inputs={"failure_class": failure_class}))
    return {"task": p.entity_id, "action": "T10", "failure_class": failure_class, "reason": why}


def route_failed_verification(engine: Any, task_id: str, *, desk: DefectReportDesk, clock: Callable[[], str],
                              refusal: str = "") -> dict:
    p = _task(engine, task_id)
    d = thaw(p.data)
    run_id = d.get("current_run_id")
    obs = d.get("obligation_set")
    if p.state != "VERIFYING" or d.get("kind") not in BUILD_TASK_KINDS:
        return {"task": task_id, "action": "NONE", "reason": f"task is {p.state} ({d.get('kind')})"}
    if not isinstance(obs, dict) or obs.get("by") != CONTROLLER["id"] or obs.get("run_id") != run_id:
        return {"task": task_id, "action": "NONE", "reason": "no obligation set of the current run recorded by the "
                                                             "verification controller"}
    stop = d.get("verification_stop")
    if isinstance(stop, Mapping) and stop.get("run_id") == run_id:
        return {"task": task_id, "action": "NONE", "reason": "the verification job of this run was stopped (T19 decides)"}
    failed = failed_obligations(obs)
    if not failed:
        undecided = undecided_obligations(obs)
        if undecided:
            again = _reverify(engine, p, obs, undecided, clock)
            if again is not None:
                return again
        return _t10(engine, p, "UNRECOVERABLE", "verification refused without a failing obligation of the candidate "
                    f"(missing, unverifiable, unsupported claim or evidence not current): {refusal}", clock)
    attempt = int(d.get("attempt", 0) or 0)
    classes = tuple(sorted({c for f in failed for c in f["failure_classes"]}))
    facts = FailureFacts(task_id, attempt, obs.get("candidate"), classes, run_id)
    book = DiagnosisBook(project_id=d["project_id"], clock=clock, engine=engine)
    diag = book.current_for(facts) or book.record(facts)
    rclass = diag.recovery_class
    p = _task(engine, task_id)
    if not (isinstance(p.data.get("last_failure"), Mapping) and p.data["last_failure"].get("key") == facts.key):
        engine.record_data("task", task_id, {
            "last_failure": {"attempt": attempt, "candidate": obs.get("candidate"), "observed": list(classes),
                             "run_id": run_id, "key": facts.key, "source": "verification",
                             "obligations": [f["obligation_id"] for f in failed]},
            "last_failure_class": rclass if rclass != "UNKNOWN" else "UNKNOWN"},
            expected_version=p.version, project_id=d["project_id"], actor=dict(CONTROLLER),
            note=f"verification controller: candidate failed {len(failed)} obligation(s), {rclass}")
        p = _task(engine, task_id)
    if rclass not in REPAIRABLE_CLASSES or diag.action not in ("REPAIR", "RETRY"):
        fc = "POLICY" if rclass == "POLICY" else "INFRA_LIMIT" if rclass in INFRA_CLASSES else "UNRECOVERABLE"
        return _t10(engine, p, fc, f"candidate failed verification; diagnosis {rclass}/{diag.action} is not "
                    "repairable by the builder", clock)
    defects = thaw(p.data.get(DEFECTS)) or {}
    last = (defects.get("reports") or [{}])[-1]
    if last.get("attempt") != attempt + 1:
        own = {str(r.get("id")) for r in d.get("requirement_refs") or [] if isinstance(r, Mapping)}
        # prefer a failing criterion of the task's own requirements for the report
        crit = next((c for f in failed for c in f["criteria"] if c.rsplit(".", 1)[0] in own),
                    failed[0]["criteria"][0] if failed[0]["criteria"] else None)
        if crit is None:
            return _t10(engine, p, "UNRECOVERABLE", "a failing obligation names no criterion of the task", clock)
        try:
            # minimal observation: requirement, criterion, failure class. The verifier's detail text names protected
            # tests, so none of it reaches the builder (the sanitizer would degrade it anyway).
            nr = next((f for f in failed if "SERVICE_NOT_READY" in f["failure_classes"] and f.get("facts")), None)
            try:
                if nr is not None:
                    crit = nr["criteria"][0] if nr["criteria"] else crit
                    ob = not_ready_observation(_requirement_ref(d, crit, obs), crit, rclass, nr["facts"])
                else:
                    ob = Observation(_requirement_ref(d, crit, obs), crit, rclass)
            except ValidationError as e:
                # run 31: deterministic, so never a ROUTE_ERROR re-tried every round; the task ends with the reason
                return _t10(engine, p, "UNRECOVERABLE", f"no defect report can be built for the builder: {e}", clock)
            report = desk.deliver(task_id, ob, ProtectedMaterial.build(()))
        except CapReached:
            return {"task": task_id, "action": "T10", "failure_class": "UNRECOVERABLE",
                    "reason": "defect report cap reached (escalated)"}
        engine.put_record(REPORT_RECORD, report["id"], dict(report, failing_criteria=sorted(
            {c for f in failed for c in f["criteria"]})), project_id=d["project_id"], actor=dict(CONTROLLER),
            idempotency_key=f"defect_report:{report['id']}")
        p = _task(engine, task_id)
    try:
        engine.transition(Command("task", task_id, "T13", p.version, dict(CONTROLLER),
                                  f"T13:{task_id}:{run_id}", d["project_id"], guard_inputs={"failure_class": rclass}))
    except PreconditionFailed as e:
        return {"task": task_id, "action": "T13_REFUSED", "reason": str(e), "failed": thaw(e.extensions.get("failed"))}
    return {"task": task_id, "action": "T13", "failure_class": rclass, "obligations": [f["obligation_id"] for f in failed]}


class DefectDelivery:
    """Owner of the K2 outbox effect ``defect_report.deliver`` (C13.sanitizer): records the delivery of the task's
    latest defect report (the one T13 was guarded on) for the task's next run. Idempotent per event."""

    def __init__(self, engine: Any, clock: Callable[[], str]):
        self.engine, self.clock = engine, clock

    def deliver(self, item: Any) -> Mapping[str, Any] | None:
        a = thaw(item.args) or {}
        eid = a.get("entity_id")
        if a.get("machine") not in (None, "task") or not isinstance(eid, str):
            raise ValidationError("defect_report.deliver needs the task (fail closed)")
        rid = "art_" + str(item.event_id).split("_", 1)[-1]
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{DELIVERY_RECORD}", rid)
            t = u.projections.get("task", eid)
        if prior is not None:
            return thaw(prior.data)
        if t is None:
            raise NotFound(f"task {eid}")
        last = ((thaw(t.data.get(DEFECTS)) or {}).get("reports") or [None])[-1]
        if not isinstance(last, Mapping) or not last.get("report_id"):
            raise ValidationError(f"task {eid} has no defect report to deliver (fail closed)")
        data = {"task_id": eid, "report_id": last["report_id"], "report_no": last.get("report_no"),
                "attempt": last.get("attempt"), "digest": last.get("digest"), "event_id": item.event_id,
                "delivered_at": self.clock(), "by": CONTROLLER["id"]}
        self.engine.put_record(DELIVERY_RECORD, rid, data, project_id=t.data["project_id"], actor=dict(CONTROLLER),
                               idempotency_key=f"deliver:{item.event_id}")
        return data

    def register(self, dispatcher: Any) -> None:
        dispatcher.register(DELIVER_EFFECT, DELIVER_OWNER, self.deliver)


def delivered_reports(view: Any, task_id: str) -> list[dict]:
    """The defect reports delivered to a task, oldest first (K5 defect-report bodies): what C's context of the task's
    next run shows (sanitized; never test text)."""
    out = []
    for r in view.projections(f"record:{DELIVERY_RECORD}"):
        if r.data.get("task_id") != task_id:
            continue
        rep = view.projection(f"record:{REPORT_RECORD}", r.data.get("report_id"))
        if rep is not None:
            out.append(thaw(rep.data))
    return sorted(out, key=lambda x: (x.get("report_no") or 0, x.get("id")))


__all__ = ["not_ready_observation", "DELIVER_EFFECT", "DELIVER_OWNER", "DELIVERY_RECORD", "DefectDelivery", "REPORT_RECORD", "delivered_reports",
           "failed_obligations", "route_failed_verification"]
