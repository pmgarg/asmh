"""System-level verification of a project in VERIFICATION (K2 P10 effect ``verification.enqueue(system)``, P12
``system_evidence_current``, P11 ``system_verification_failed``; LLD C13.2, C13.4).

* :class:`SystemVerification` serves the controller's project-subject verification requests (recorded by
  ``VerificationController.enqueue``; ``pending`` there lists task requests only). ``work(project_id, system_job=...)``
  runs, for each open request of a project that is still in VERIFICATION, the protected suite of EVERY in-scope criterion
  (all criteria of the project's APPROVED, non-stale requirements) against the integrated candidate, in the same isolated
  verifier as task verification, signs the evidence into B's store through the controller's publisher (K5 has no SYSTEM
  evidence scope: the records are CRITERION scope, one per obligation, bound to the integrated candidate), and records
  ``record:system_verification`` {request, candidate, candidate digest, environment and suite digests, evidence ids per
  obligation, criteria, outcome} as the controller. One record per request: a served request is never run twice.
* :func:`system_jobs` derives the run from committed state: candidate = the latest ``record:verified_baseline`` of the
  project (the merge commit the integration controller reconciled), else the candidate of the latest SUCCEEDED build task's
  verification job; repo, product configuration and protected store from the same ports as ``build_jobs``.
* :func:`system_evidence` is the reader for A's ``system_evidence_current`` port: ``(view, project_id) -> [outcome, ...]``
  from the LATEST system verification record, each evidence record re-read from B's store and kept as its signed outcome
  only while CURRENT for that candidate (otherwise its status: STALE, REVOKED, NOT_FOUND ...); no record -> [] (the guard
  refuses). A FAIL outcome on the latest record is what ``system_verification_failed`` reads (``system_failed``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Conflict, ReadView, new_id, record_digest, thaw
from asmh.verify.attempts import executor_of, finish_attempt, recover_attempts, start_attempt
from asmh.verify.build_jobs import SUITE_ID
from asmh.verify.environments import record_environment
from asmh.verify.jobs import CONTROLLER
from asmh.verify.service import VerificationPlan

SYSTEM_RECORD = "system_verification"
REQUEST_RECORD = "verification_request"
BASELINE_RECORD = "verified_baseline"
SYSTEM_BUILDER = {"id": "integration", "kind": "agent_role"}      # the integrated candidate is nobody's single run


def in_scope_criteria(view: Any, project_id: str) -> tuple[tuple[str, ...], dict[str, int]]:
    crits, versions = set(), {}
    for p in view.projections("requirement"):
        d = p.data
        if d.get("project_id") == project_id and p.state == "APPROVED" and not d.get("stale"):
            crits.update(c for c in d.get("criteria") or [] if isinstance(c, str))
            versions[p.entity_id] = int(d.get("version", 1))
    return tuple(sorted(crits)), versions


def integrated_candidate(view: Any, project_id: str) -> str | None:
    base = [thaw(p.data) for p in view.projections(f"record:{BASELINE_RECORD}") if p.data.get("project_id") == project_id]
    if base:
        return max(base, key=lambda d: d["sequence"]).get("commit")
    done = [thaw(t.data) for t in view.projections("task") if t.data.get("project_id") == project_id
            and t.state == "SUCCEEDED" and t.data.get("kind") in ("IMPLEMENTATION", "REPAIR")]
    jobs = [d["verification_job"] for d in done if isinstance(d.get("verification_job"), Mapping)
            and d["verification_job"].get("candidate") and d["verification_job"].get("verified_at")]
    return max(jobs, key=lambda j: j["verified_at"])["candidate"] if jobs else None


def system_jobs(engine: Any, *, repo_of: Callable[[str], Any], product_of: Callable[[str], Mapping | None],
                protected_store_of: Callable[[str], Any]) -> Callable[[Mapping], dict | None]:
    """``fn(request) -> SystemVerification.verify kwargs | None`` (None: an input is missing; the request waits)."""
    def job(request: Mapping) -> dict | None:
        pid = request["subject"]["id"]
        with engine.store.read() as u:
            view = ReadView(u)
            criteria, versions = in_scope_criteria(view, pid)
            candidate = integrated_candidate(view, pid)
            prj = view.projection("project", pid)
        repo, product, store = repo_of(pid), product_of(pid), protected_store_of(pid)
        if not criteria or not candidate or repo is None or not product or not product.get("build_command") or store is None:
            return None
        plan = VerificationPlan(
            task_id=request["request_id"], task_kind="SYSTEM", risk_class=(prj.data.get("risk_class") if prj else None) or "MEDIUM",
            criteria=criteria, build_command=tuple(product["build_command"]),
            pythonpath=tuple(product.get("pythonpath") or (".",)), timeout_s=int(product.get("timeout_s", 300)),
            service_command=tuple(product.get("service_command") or ()), service_port=int(product.get("service_port", 8080)))
        return {"candidate": candidate, "repo": repo, "plan": plan, "requirement_versions": versions,
                "suite": {"suite_id": SUITE_ID, "digest": store.suite_digest()}}
    return job


@dataclass
class SystemVerification:
    engine: Any
    verifier: Any                 # VerifierService (the controller's)
    publisher: Any                # EvidencePublisher of the project
    clock: Callable[[], str]
    _live: set = field(default_factory=set, init=False, repr=False)

    def _records(self, view: Any, project_id: str) -> list[dict]:
        return [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
                if p.data.get("project_id") == project_id]

    def pending(self, project_id: str) -> list[dict]:
        """Open system requests: subject is the project, the project is still in VERIFICATION, no record serves it."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            if prj is None or prj.state != "VERIFICATION":
                return []
            served = {r["request_id"] for r in self._records(view, project_id)}
            out = [{"request_id": r.entity_id, **thaw(r.data)} for r in view.projections(f"record:{REQUEST_RECORD}")
                   if r.data.get("project_id") == project_id and (r.data.get("subject") or {}).get("machine") == "project"
                   and r.entity_id not in served]
        return sorted(out, key=lambda x: (x["enqueued_at"], x["request_id"]))

    def verify(self, project_id: str, request_id: str, *, candidate: str, repo: Any, plan: VerificationPlan,
               requirement_versions: Mapping[str, int], suite: Mapping[str, str]) -> dict:
        with self.engine.store.read() as u:
            if any(r["request_id"] == request_id for r in self._records(ReadView(u), project_id)):
                raise Conflict(f"system verification request {request_id} is already served")
        aid = start_attempt(self.engine, project_id, subject={"kind": "system_request", "id": request_id},
                            run_id=None, candidate=candidate, clock=self.clock)          # review CP16-01
        self._live.add(aid)
        run, ids = None, None
        try:
            run = self.verifier.verify(repo=repo, commit=candidate, plan=plan, builder=SYSTEM_BUILDER,
                                       candidate_run=None, verifying_run=new_id("run"))
            ids = self.publisher.publish(run, requirement_versions=requirement_versions, suite=suite,
                                         attempt_id=aid)
        except BaseException as e:
            finish_attempt(self.engine, project_id, aid, "ABORTED", clock=self.clock, reason=f"{type(e).__name__}: {e}",
                           executor=executor_of(run), evidence_ids=ids)
            raise
        finally:
            self._live.discard(aid)
        record_environment(self.engine, project_id, dict(run.executor))
        finish_attempt(self.engine, project_id, aid, "EXECUTED", clock=self.clock, executor=dict(run.executor),
                       evidence_ids=ids, outcome=run.outcome)
        missing = sorted(set(plan.criteria) - {r.criterion for r in run.results if r.level == 2 and r.obligation_id})
        data = {"project_id": project_id, "request_id": request_id, "by": CONTROLLER["id"], "candidate": run.candidate.commit,
                "candidate_digest": run.candidate.digest, "environment_digest": record_digest(dict(run.executor)),
                "suite": dict(suite), "criteria": list(plan.criteria), "requirement_versions": dict(requirement_versions),
                "evidence": dict(sorted(ids.items())), "criteria_without_evidence": missing, "gaps": list(run.gaps),
                "outcome": "PASS" if run.outcome == "PASS" and not missing and ids else
                           "FAIL" if run.outcome == "FAIL" else "UNVERIFIABLE",
                "verified_at": self.clock(), "attempt_id": aid}
        rid = "art_" + request_id.split("_", 1)[-1]
        self.engine.put_record(SYSTEM_RECORD, rid, data, project_id=project_id, actor=dict(CONTROLLER),
                               idempotency_key=f"system:{request_id}")
        return data | {"id": rid}

    def recover(self, project_id: str) -> list[str]:
        """ABORT the project's STARTED system attempts that this controller does not run (crash recovery)."""
        return recover_attempts(self.engine, project_id, kind="system_request", live=set(self._live), clock=self.clock)

    def work(self, project_id: str, *, system_job: Callable[[Mapping], dict | None]) -> list[dict]:
        out = []
        self.recover(project_id)
        for r in self.pending(project_id):
            kw = system_job(r)
            if kw is None:
                out.append({"request": r["request_id"], "action": "WAITING", "reason": "an input of the system run is missing"})
                continue
            try:
                rec = self.verify(project_id, r["request_id"], **kw)
            except AsmhError as e:
                out.append({"request": r["request_id"], "action": "WAITING", "reason": f"{type(e).__name__}: {e}"})
                continue
            out.append({"request": r["request_id"], "action": "VERIFIED", "outcome": rec["outcome"], "record": rec["id"]})
        return out


def _latest(view: Any, project_id: str) -> dict | None:
    recs = [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
            if p.data.get("project_id") == project_id and p.data.get("by") == CONTROLLER["id"]]
    return max(recs, key=lambda d: (d["verified_at"], d["id"]), default=None)


def system_versions(view: Any, project_id: str, rec: Mapping, store: Any, policy_digest: str | None,
                    environment_digest: str | None = None):
    from asmh.thread.api import CurrentVersions
    _crit, versions = in_scope_criteria(view, project_id)
    return CurrentVersions(requirements=versions, source_commit=rec["candidate"],
                           artifact_digests=frozenset([rec["candidate_digest"]]),
                           suites={SUITE_ID: store.suite_digest()} if store is not None else {},
                           environment_digest=environment_digest or rec["environment_digest"],
                           policy_bundle_digest=policy_digest)


def system_evidence(*, evidence_store_of: Callable[[str], Any], protected_store_of: Callable[[str], Any],
                    evidence_status: Callable[..., str], policy_digest_of: Callable[[str], str | None],
                    environment_digest_of: Callable[[], str] | None = None) -> Callable[[Any, str], list[str]]:
    """Reader for A's ``system_evidence_current`` port: (view, project_id) -> outcomes of the latest system verification.
    Each cited evidence record counts with its signed outcome only while it verifies, is CURRENT (requirements in force,
    the integrated candidate, the protected suite and policy in force) and names that candidate; otherwise its status.
    A record whose criteria do not cover every in-scope criterion now, or that is not PASS itself, adds its outcome."""
    def outcomes(view: Any, project_id: str) -> list[str]:
        rec = _latest(view, project_id)
        store = evidence_store_of(project_id)
        if rec is None or store is None:
            return []
        crit, _v = in_scope_criteria(view, project_id)
        out = [] if rec["outcome"] == "PASS" else [rec["outcome"]]
        if set(crit) - set(rec["criteria"]):
            out.append("SCOPE_CHANGED")
        cur = system_versions(view, project_id, rec, protected_store_of(project_id), policy_digest_of(project_id),
                              environment_digest_of() if environment_digest_of else None)
        revoked = store.revoked_ids()
        for eid in rec["evidence"].values():
            try:
                e = store.get(eid)
            except AsmhError:
                out.append("NOT_FOUND")
                continue
            st = evidence_status(e, cur, revoked)
            out.append(e["result"]["outcome"] if st == "CURRENT" and e["subject"]["source_commit"] == rec["candidate"]
                       else st)
        return out if rec["evidence"] else out + ["NO_EVIDENCE"]
    return outcomes


def system_failed(view: Any, project_id: str) -> bool:
    """For A's ``system_verification_failed`` (P11): the latest system verification FAILED (a repairable result)."""
    rec = _latest(view, project_id)
    return rec is not None and rec["outcome"] == "FAIL"


__all__ = ["SYSTEM_RECORD", "SystemVerification", "in_scope_criteria", "integrated_candidate", "system_evidence",
           "system_failed", "system_jobs", "system_versions"]

