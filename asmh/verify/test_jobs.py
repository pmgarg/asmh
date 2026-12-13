"""Protected-test authoring orders for the current design (SR-15, K2 P07 protected_suite_ready; LLD C13.3, C13.14; AUTH-4).

P07 needs a usable protected test for every tier-2 test obligation of the project's current design compilation. Nothing
else orders the authoring of those tests, so the verification controller does: :meth:`ProtectedTestJobs.order_missing`
is one idempotent worker step that compares the tier-2 obligations of the current design record with the project's
protected test store and orders ONE VERIFICATION_JOB (assurance type TEST_AUTHORING, role verifier, the test_author
profile: no workspace, product snapshot or candidate mounted) per obligation that has no usable test and no job yet. The
job's agent submits ``protected_test.submit`` through the proposal pipeline (D's committer); a test of a critical
requirement stays PROPOSED until a human TEST_REVIEW is granted (FR-VR-06), which the committer requests.

* Order key: (obligation id, design record digest, requirement versions of its criteria). A new design record or a new
  requirement version is a new key, so a test that went stale gets a new authoring job; the same key never orders twice.
* Reported, never ordered: obligations whose test awaits its TEST_REVIEW (human), obligations whose criteria name a
  requirement the project does not have (the design is wrong, not the suite), and keys whose job ended without a usable
  test (``JOB_ENDED_TEST_MISSING``: a person or a replanner decides; the controller does not loop).
* Fail closed: no current design record or no valid compilation -> nothing to order (P07 refuses anyway); no protected
  store composed -> ``NO_STORE`` and nothing ordered.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import ReadView, new_id, record_digest, thaw
from asmh.schemas import k5
from asmh.verify.jobs import CONTROLLER, order_verification_job

ORDER_KEY = "test_order"
ENDED = frozenset({"SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED"})
PURPOSE = "protected test authoring order (P07 protected_suite_ready)"


def _compilation(rec) -> tuple[dict | None, str]:
    if rec is None:
        return None, "no current design record"
    content = thaw(rec.data).get("content")
    if not isinstance(content, dict):
        return None, "the design record has no design-compilation content"
    errs = sorted(e.message for e in k5().validator("artifacts/design-compilation.schema.json").iter_errors(content))
    if errs:
        return None, f"the design record is not a K5 design-compilation: {errs[:3]}"
    return content, ""


def criterion_requirement(criterion: str) -> str:
    return str(criterion).split(".", 1)[0]


@dataclass
class ProtectedTestJobs:
    engine: Any
    clock: Callable[[], str]
    budget: Mapping[str, Any]
    protected_store_of: Callable[[str], Any]      # project id -> ProtectedTestStore | None
    risk_class: str = "MEDIUM"
    max_attempts: int = 2

    def _read(self, project_id: str):
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, project_id)
            reqs = {p.entity_id: p for p in view.projections("requirement") if p.data.get("project_id") == project_id}
            jobs = {}
            for t in view.projections("task"):
                o = t.data.get(ORDER_KEY)
                if t.data.get("project_id") == project_id and o is not None:
                    jobs[o["key"]] = t
        return rec, reqs, jobs

    def order_missing(self, project_id: str) -> list[dict]:
        rec, reqs, jobs = self._read(project_id)
        comp, why = _compilation(rec)
        if comp is None:
            return [{"action": "NO_COMPILATION", "reason": why}]
        tier2 = [o for o in comp["test_obligations"] if o.get("tier") == 2]
        if not tier2:
            return []
        store = self.protected_store_of(project_id)
        if store is None:
            return [{"action": "NO_STORE", "reason": "no protected test store composed for the project (fail closed)"}]
        status = store.obligation_status(CONTROLLER, purpose=PURPOSE, obligation_ids=[o["id"] for o in tier2])
        ddig = design_record_digest(rec.data)
        out = []
        for o in tier2:
            oid, st = o["id"], status.get(o["id"], "MISSING")
            if st == "READY":
                continue
            if st == "AWAITING_TEST_REVIEW":
                out.append({"obligation": oid, "action": "AWAITING_TEST_REVIEW",
                            "reason": "a critical requirement's test needs a human TEST_REVIEW (FR-VR-06)"})
                continue
            unknown = sorted({criterion_requirement(c) for c in o.get("criteria") or []} - set(reqs))
            if unknown or not o.get("criteria"):
                out.append({"obligation": oid, "action": "WAITING",
                            "reason": f"criteria name no requirement of the project: {unknown or 'none'}"})
                continue
            refs = sorted(({"id": r, "version": int(reqs[r].data.get("version", 1))}
                           for r in {criterion_requirement(c) for c in o["criteria"]}), key=lambda x: x["id"])
            key = record_digest({"obligation": oid, "design": ddig, "requirements": refs})
            prior = jobs.get(key)
            if prior is not None:
                ended = prior.state in ENDED
                out.append({"obligation": oid, "task": prior.entity_id,
                            "action": "JOB_ENDED_TEST_MISSING" if ended else "JOB_OPEN",
                            "reason": f"authoring job is {prior.state}"})
                continue
            out.append({"obligation": oid, "task": self._order(project_id, rec, ddig, o, refs, key), "action": "ORDERED"})
        return out

    def _order(self, project_id: str, rec, ddig: str, obligation: Mapping, refs: list, key: str) -> str:
        tid = new_id("tsk")
        oid = obligation["id"]
        task = order_verification_job(
            ordered_by=CONTROLLER, task_id=tid, project_id=project_id, assurance_type="TEST_AUTHORING",
            subject_ref={"artifact_id": rec.entity_id, "digest": ddig},
            request_ref={"artifact_id": rec.entity_id, "digest": key},
            objective=f"author the protected test for obligation {oid} (criteria {list(obligation['criteria'])}) of the "
                      f"current design compilation",
            completion_check="protected_test.submit accepted by the protected test store",
            requirement_refs=refs, risk_class=self.risk_class, budget=dict(self.budget), created_at=self.clock(),
            max_attempts=self.max_attempts)
        data = {k: v for k, v in task.items() if k not in ("id", "version", "state")}
        data[ORDER_KEY] = {"key": key, "obligation_id": oid, "design_record": rec.entity_id, "design_digest": ddig,
                           "criteria": list(obligation["criteria"]), "interfaces": list(obligation.get("interfaces") or [])}
        self.engine.create("task", tid, project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"test-order:{key}",
                           data=data)
        return tid


__all__ = ["ENDED", "ORDER_KEY", "ProtectedTestJobs", "criterion_requirement"]
