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
* TEST_REVIEW (FR-VR-06, human): :func:`review_request_port` is the committer's ``request_test_review`` port. It asks B's
  ApprovalService for a TEST_REVIEW (subject ("protected_test", handle), binds = the test body digest + its requirement at
  the version in force, decided by a reviewer). :meth:`ProtectedTestJobs.bind_reviews` is the worker step that binds a
  GRANTED review into the store (``record_review`` re-checks the binding and that a human decided), re-requests one when
  a critical test has no live request bound to it as it is now (requirement changed, request expired), and reports a
  DENIED review without asking again.
* Fail closed: no current design record or no valid compilation -> nothing to order (P07 refuses anyway); no protected
  store composed -> ``NO_STORE`` and nothing ordered.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import AsmhError, ReadView, Unavailable, new_id, record_digest, thaw
from asmh.policy.api import binds_digest
from asmh.schemas import k5
from asmh.verify.jobs import CONTROLLER, order_verification_job

REVIEW_SUBJECT = "protected_test"
REVIEW_EXPIRES_S = 7 * 86400


def review_binds(item: Mapping) -> dict:
    """What a TEST_REVIEW of an awaiting test must bind (ProtectedTestStore.review_binding_problems checks the same)."""
    return {"artifact_digests": [item["body_digest"]], "requirement_versions": [dict(item["requirement"])]}


def _request_review(approvals: Any, project_id: str, item: Mapping, requested_by: Mapping, required_role: str,
                    attempt: int = 0) -> str:
    h, r = item["handle"], item["requirement"]
    return approvals.request(project_id=project_id, kind="TEST_REVIEW",
                             scope={"action": "approve.TEST_REVIEW", "target": f"{REVIEW_SUBJECT}/{h}"},
                             binds=review_binds(item), subject=(REVIEW_SUBJECT, h), requested_by=dict(requested_by),
                             required_role=required_role, expires_in_s=REVIEW_EXPIRES_S,
                             idempotency_key=f"test-review:{h}:{r['id']}@{r['version']}:{item['body_digest']}:{attempt}")


def protected_test_binds(store_of: Callable[[str], Any]) -> Callable[[Any, str], dict | None]:
    """Binds provider for approval subject type ``protected_test`` (B's ApprovalGuards / make_effects, composed by A in
    ControlPlane.subject_binds): (view, handle) -> the binds a TEST_REVIEW of that test must carry NOW, read from the
    project's protected store (the project is the one whose TEST_REVIEW request names the handle). Unknown handle, no
    request, no store, or a non-critical test -> None (B's binds_digest_current fails closed)."""
    def binds(view: Any, handle: str) -> dict | None:
        pids = {p.data.get("project_id") for p in view.projections("approval")
                if (p.data.get("subject") or {}) == {"type": REVIEW_SUBJECT, "id": handle}}
        if len(pids) != 1:
            return None
        store = store_of(pids.pop())
        return None if store is None else store.review_binds_now(CONTROLLER, handle, purpose="TEST_REVIEW binds (FR-VR-06)")
    return binds


def review_request_port(approvals: Any, store_of: Callable[[str], Any], *, requested_by: Mapping = CONTROLLER,
                     required_role: str = "reviewer") -> Callable[[str, str, Mapping, Mapping], str]:
    """``request_test_review`` for :func:`asmh.verify.proposals.proposal_committers`: (project_id, handle, test, task) ->
    approval id of a REQUESTED TEST_REVIEW bound to the admitted test as it is now."""
    def request(project_id: str, handle: str, test: Mapping, task: Mapping) -> str:
        store = store_of(project_id)
        if store is None:
            raise Unavailable(f"no protected test store for project {project_id} (fail closed)")
        req = test["requirement"]
        item = {"handle": handle, "body_digest": test["body"]["content_digest"],
                "requirement": {"id": req["id"], "version": store.current_requirement_version(req["id"], req["version"])}}
        return _request_review(approvals, project_id, item, requested_by, required_role)
    return request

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
    approvals: Any = None                         # B's ApprovalService (bind_reviews re-requests through it)
    review_role: str = "reviewer"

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

    def bind_reviews(self, project_id: str) -> list[dict]:
        """Worker step for critical tests awaiting their TEST_REVIEW: bind a GRANTED review into the store (BOUND; the store
        re-checks binds and the human decision and may refuse: REFUSED), keep waiting on a live REQUESTED one bound to the
        test as it is now (REQUESTED), report a DENIED one (DENIED, never asked again for the same binding), and otherwise
        request a new one (REQUESTED_NEW: first request lost, expired, or the requirement version changed). Idempotent."""
        store = self.protected_store_of(project_id)
        if store is None:
            return [{"action": "NO_STORE", "reason": "no protected test store composed for the project (fail closed)"}]
        items = store.awaiting_review(CONTROLLER, purpose="TEST_REVIEW binding (FR-VR-06)")
        if not items:
            return []
        with self.engine.store.read() as u:
            aps = [(p.entity_id, p.state, thaw(p.data)) for p in ReadView(u).projections("approval")
                   if p.data.get("project_id") == project_id and p.data.get("kind") == "TEST_REVIEW"
                   and (p.data.get("subject") or {}).get("type") == REVIEW_SUBJECT]
        out = []
        for it in items:
            h = it["handle"]
            mine = [(rid, st, d) for rid, st, d in aps if (d.get("subject") or {}).get("id") == h
                    and d.get("binds_digest") == binds_digest(review_binds(it))]
            by = {st: rid for rid, st, d in sorted(mine, key=lambda x: x[2].get("created_at", ""))}
            if "GRANTED" in by:
                rid = by["GRANTED"]
                d = next(d for r, _, d in mine if r == rid)
                view = {k: v for k, v in d.items() if k != "subject"}
                view.update({"id": rid, "state": "GRANTED"})
                try:
                    store.record_review(CONTROLLER, h, view)
                    out.append({"handle": h, "approval": rid, "action": "BOUND"})
                except AsmhError as e:
                    out.append({"handle": h, "approval": rid, "action": "REFUSED", "reason": str(e)})
            elif "REQUESTED" in by:
                out.append({"handle": h, "approval": by["REQUESTED"], "action": "REQUESTED"})
            elif "DENIED" in by:
                out.append({"handle": h, "approval": by["DENIED"], "action": "DENIED",
                            "reason": "the reviewer denied this test; it needs a new test or a person's decision"})
            elif self.approvals is None:
                out.append({"handle": h, "action": "WAITING", "reason": "no approval service composed to request a review"})
            else:
                rid = _request_review(self.approvals, project_id, it, CONTROLLER, self.review_role, attempt=len(mine))
                out.append({"handle": h, "approval": rid, "action": "REQUESTED_NEW"})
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


__all__ = ["ENDED", "ORDER_KEY", "ProtectedTestJobs", "criterion_requirement", "protected_test_binds", "review_binds",
           "review_request_port"]
