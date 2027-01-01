"""Signed verification evidence from verifier runs, and rubric citations backed by the evidence store (S1.9.1, S1.9.8
wiring with workstream B; FR-VR-10, FR-VR-11; K3 sections 1 to 4; LLD C13.2, C13.3, C13.7).

* `EvidencePublisher.publish` turns one `VerificationRun` into K5 `verification-evidence` records, one per obligation
  (its worst level 2 result), signs each through B's `EvidenceProducer` (DSSE, signer identity
  asmh-verification-controller) and appends it to B's append-only `EvidenceStore`, which re-verifies on write and read.
  It returns obligation id -> evidence id for `VerificationRun.observations`, so the obligation outcome and the merge
  decision only ever see evidence that exists, signed, in the store.
  Observation channel by execution profile (LLD C13.3): black-box results are CONTROLLER_OBSERVED; results produced in
  the candidate's process are CANDIDATE_REPORTED with integrity CANARY_AND_COUNT (the verifier plants canaries and
  checks the declared test count, asmh.verify.service); an obligation whose results mix both is CANDIDATE_REPORTED.
  A result the controller decided without running candidate code (the candidate did not build) is `static`.
* `StoreHeldEvidence` is the rubric scorer's citable evidence: an `evd_` reference resolves through the store (signature
  re-verified, status derived from the versions in force now, never taken from the record); trace links and job inputs
  stay in the controller's `HeldEvidence`. A reference the store does not hold, or a record it rejects, is not citable.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, Unavailable, ValidationError, bytes_digest, new_id, record_digest
from asmh.verify.attempts import attempt_mutation, evidence_id_for
from asmh.verify.disk import obligation_disk
from asmh.verify.launch import DEFAULT_LAUNCH, run_launch
from asmh.verify.rubrics import EvidenceFact, HeldEvidence

VERIFIER_ID = "asmh-verification-controller"
PRODUCT_SUITE_ID = "asmh-product-validation"   # the QA manifest's journeys, run in the product sandbox (CR-0018)
WORST = {"PASS": 0, "UNVERIFIABLE": 1, "ERROR": 2, "FAIL": 3}
OBSERVATION = {"candidate_blackbox": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"},
               "static": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"},
               "candidate_in_process": {"channel": "CANDIDATE_REPORTED", "integrity": "CANARY_AND_COUNT"}}


def criterion_requirement(criterion: str) -> str:
    """`req_<ULID>.AC<n>` -> `req_<ULID>` (criterion ids are scoped by their requirement, workstream C)."""
    req, sep, ac = criterion.partition(".")
    if not sep or not req.startswith("req_") or not ac:
        raise ValidationError(f"criterion id {criterion!r} is not <requirement id>.<criterion>")
    return req


def tree_subject(commit: str, tree: str, gate_item: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The subject of evidence about the merge tree ``tree`` of ``commit``."""
    return {"source_commit": commit, "artifact_digests": [record_digest({"git_tree": tree})], **({"gate_item": dict(gate_item)} if gate_item else {})}


@dataclass
class EvidencePublisher:
    producer: Any                                  # asmh.thread.api.EvidenceProducer (signs as the controller)
    store: Any                                     # asmh.thread.api.EvidenceStore
    project_id: str
    clock: Callable[[], str]                       # -> RFC 3339 UTC time with milliseconds
    # {"version", "digest"} of the policy bundle in force, or a port returning it at each record (FR-POL-04: the
    # composed plane passes ControlPlane.policy_bundle_in_force, so a record binds the bundle in force when it is made)
    policy_bundle: Mapping[str, str] | Callable[[], Mapping[str, str] | None]
    verifier_version: str

    def bundle_in_force(self) -> dict[str, str]:
        """The {version, digest} every record made now binds; none in force: no record (fail closed)."""
        b = self.policy_bundle() if callable(self.policy_bundle) else self.policy_bundle
        if not isinstance(b, Mapping) or not b.get("version") or not str(b.get("digest", "")).startswith("sha256:"):
            raise Unavailable("no verified policy bundle in force: no evidence record (fail closed)")
        return {"version": b["version"], "digest": b["digest"]}

    def records(self, run: Any, *, requirement_versions: Mapping[str, int], suite: Mapping[str, str],
                attempt_id: str | None = None, executed: Mapping[str, str] | None = None) -> list[dict]:
        """The K5 records for a run (unsigned); `suite` = {"suite_id", "digest"} of the protected suite in force.
        `attempt_id`: the verification attempt this run is (CP18-07): each record's id is then
        attempts.evidence_id_for(attempt_id, obligation). The verification controller always passes it; a record
        published without one is bound to no attempt and no reader qualifies it.
        `executed` (DEC28-02): per obligation what the verification controller's service says about the exact tests behind it; it stands
        first in the signed details, so that no record can be read as more of the suite than ran."""
        per: dict[str, list] = {}
        for r in run.results:
            if r.obligation_id and r.level == 2:
                per.setdefault(r.obligation_id, []).append(r)
        env = record_digest(dict(run.executor))
        out = []
        for ob, rs in sorted(per.items()):
            if any(not r.criterion for r in rs):
                raise ValidationError(f"obligation {ob}: a result names no criterion")
            by = {c: [r for r in rs if r.criterion == c] for c in sorted({r.criterion for r in rs})}
            # E2E-04: one CRITERION record per criterion a test of the obligation exercised, with that criterion's own
            # result; a criterion it covers in the design but no test here exercised gets none (never the result of a
            # test of something else). The obligation's own id and key belong to the criterion of its worst result, so
            # that record says what the obligation's observation says
            first = max(by, key=lambda c: max(WORST.get(r.outcome, 3) for r in by[c]))
            launch = run_launch(ob, {getattr(r, "launch", None) or DEFAULT_LAUNCH for r in rs})
            note = _mutation_note(run)                       # owner decision 8: the signed record names the level 3 scope
            for c in [first, *(c for c in by if c != first)]:
                req = criterion_requirement(c)
                if req not in requirement_versions:
                    raise ValidationError(f"no current version for requirement {req} (fail closed)")
                key, mine = (ob if c == first else f"{ob}#{c}"), by[c]
                worst = max(mine, key=lambda r: WORST.get(r.outcome, 3))
                profiles = {r.profile or "static" for r in mine}
                profile = "candidate_in_process" if "candidate_in_process" in profiles else \
                    "candidate_blackbox" if "candidate_blackbox" in profiles else "static"
                details = "; ".join(([executed.get(ob, f"no test of {ob} ran")] if executed is not None else []) + [
                                    f"{r.check}: {r.outcome}{' ' + r.failure_class if r.failure_class else ''} {r.detail}"
                                    for r in mine])[:2000 - len(note)] + note
                eid = evidence_id_for(attempt_id, key) if attempt_id is not None else new_id("evd")
                # CR-0022: the disk observation, bound to this evidence id (attempt) and the candidate; the obligation's
                # own record holds that of all its tests, as its observation does
                dsk = obligation_disk(ob, rs if c == first else mine, evidence_id=eid, candidate=run.candidate.commit)
                rec = self._record(eid, run, req, int(requirement_versions[req]), c, suite, env, profile, worst, details,
                                   list(run.gaps), ob)
                if launch != DEFAULT_LAUNCH:       # CR-0020: binds the exact configuration (absent = default launch)
                    rec["launch_configuration_digest"] = launch
                if dsk:                            # CR-0022: binds the expectation, both snapshots and the diff
                    rec.update({k: dsk[k] for k in ("disk_expectation_digest", "disk_observation_digest",
                                                    "disk_snapshots")})
                out.append(rec)
        return out

    def _record(self, eid, run, req, version, crit, suite, env, profile, worst, details, gaps, ob) -> dict:
        return {
                "id": eid, "version": 1, "project_id": self.project_id, "data_class": "EVIDENCE_AUDIT",
                "created_at": self.clock(), "created_by": {"id": VERIFIER_ID, "kind": "service"},
                "scope": "CRITERION",
                "subject": {"requirement": {"id": req, "version": version, "criterion_id": crit},
                            "source_commit": run.candidate.commit, "artifact_digests": [run.candidate.digest]},
                "test_suite": {"tier": 2, "suite_id": suite["suite_id"], "digest": suite["digest"]},
                "environment_digest": env, "policy_bundle": self.bundle_in_force(),
                "verifier": {"kind": "service", "identity": VERIFIER_ID, "version": self.verifier_version},
                "execution_profile": profile, "level": 2,
                "result": {"outcome": worst.outcome, "details": details or worst.outcome,
                           "logs_digest": bytes_digest(details.encode()), "gaps": gaps},
                "observation": dict(OBSERVATION[profile]), "obligation_id": ob}

    def publish(self, run: Any, *, requirement_versions: Mapping[str, int], suite: Mapping[str, str],
                attempt_id: str | None = None, obligation_criteria: Mapping[str, Iterable[str]] | None = None
                ) -> dict[str, str]:
        """{key: evidence id}: key = obligation id for the record of its worst result's criterion, "<obligation>#<criterion>"
        for each other criterion a test of it exercised (observations read only the obligation keys).
        ``obligation_criteria``, the criteria each obligation covers in the approved design, signs nothing by itself."""
        return {key: self.store.append_evidence(envelope) for key, envelope in self.signed(
            run, requirement_versions=requirement_versions, suite=suite, attempt_id=attempt_id)}

    def signed(self, run: Any, *, requirement_versions: Mapping[str, int], suite: Mapping[str, str],
               attempt_id: str | None = None, executed: Mapping[str, str] | None = None) -> Iterable[tuple[str, dict]]:
        """(key, signed envelope) of every record of the run, as ``publish`` stores them."""
        seen: set[str] = set()
        for rec in self.records(run, requirement_versions=requirement_versions, suite=suite, attempt_id=attempt_id, executed=executed):
            ob = rec["obligation_id"]      # signed with the record (K5 obligation_id; CP17-02 ties attempts to it)
            crit = rec["subject"]["requirement"]["criterion_id"]
            yield (ob if ob not in seen else f"{ob}#{crit}"), self.producer.produce(rec)
            seen.add(ob)

    def publish_journey(self, *, requirement: Mapping[str, Any], candidate: str, candidate_digest: str,
                        suite: Mapping[str, str], environment_digest: str, obligation_id: str, logs_digest: str,
                        details: str, attempt_id: str, manifest: Any = None, merged: str | None = None) -> str:
        """:meth:`signed_journey`, stored. ``manifest`` (the registered one) and ``merged`` (the validated merge tree): what the verification
        controller's service checks its own runs against before it signs (asmh/verify/controller_product.py)."""
        return self.store.append_evidence(self.signed_journey(
            requirement=requirement, candidate=candidate, candidate_digest=candidate_digest, suite=suite, environment_digest=environment_digest,
            obligation_id=obligation_id, logs_digest=logs_digest, details=details, attempt_id=attempt_id))

    def signed_journey(self, *, requirement: Mapping[str, Any], candidate: str, candidate_digest: str, suite: Mapping[str, str],
                       environment_digest: str, obligation_id: str, logs_digest: str, details: str, attempt_id: str) -> dict:
        """Run 32 (CR-0018): the signed PASS record of one CLI-only criterion that a PASSing MERGE_CANDIDATE product
        validation session verified (asmh.verify.product_loop.ProductValidation.publish_cli_evidence decides when).
        Black-box and controller-observed: the controller ran the QA journey in the product sandbox. Bound to the verified
        candidate and its digest, the manifest suite and the product-validation environment it ran in (B's
        CurrentVersions.suite_environments), and to the ``product_evidence`` attempt that publishes it (CP33-IR01): its id is
        that attempt's for "<obligation>#<criterion>"."""
        eid = evidence_id_for(attempt_id, f"{obligation_id}#{requirement['criterion_id']}")
        rec = {"id": eid, "version": 1, "project_id": self.project_id, "data_class": "EVIDENCE_AUDIT",
               "created_at": self.clock(), "created_by": {"id": VERIFIER_ID, "kind": "service"}, "scope": "CRITERION",
               "subject": {"requirement": dict(requirement), "source_commit": candidate,
                           "artifact_digests": [candidate_digest]},
               "test_suite": {"tier": 2, "suite_id": suite["suite_id"], "digest": suite["digest"]},
               "environment_digest": environment_digest, "policy_bundle": self.bundle_in_force(),
               "verifier": {"kind": "service", "identity": VERIFIER_ID, "version": self.verifier_version},
               "execution_profile": "candidate_blackbox", "level": 2,
               "result": {"outcome": "PASS", "details": details[:2000], "logs_digest": logs_digest, "gaps": []},
               "observation": dict(OBSERVATION["candidate_blackbox"]), "obligation_id": obligation_id}
        return self.producer.produce(rec)

    def tree_record(self, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str], environment_digest: str, details: str, logs_digest: str,
                    gate_item: Mapping[str, str] | None = None, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The K5 record (unsigned) of a check that the controller made of the merge tree ``tree`` of ``commit`` without running it."""
        return {"id": new_id("evd"), "version": 1, "project_id": self.project_id, "data_class": "EVIDENCE_AUDIT",
                "created_at": self.clock(), "created_by": {"id": VERIFIER_ID, "kind": "service"}, "scope": scope, "subject": tree_subject(commit, tree, gate_item),
                "test_suite": {"tier": 2, "suite_id": suite["suite_id"], "digest": suite["digest"]},
                "environment_digest": environment_digest, "policy_bundle": self.bundle_in_force(),
                "verifier": {"kind": "service", "identity": VERIFIER_ID, "version": self.verifier_version},
                "execution_profile": "static", "level": 1,
                "result": {"outcome": outcome, "details": details[:2000], "logs_digest": logs_digest, "gaps": []},
                "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}, **dict(extra or {})}

    def holds(self, evidence_id: str) -> bool:
        """The store holds this record, verified and not revoked, made under the policy bundle in force by this verifier version."""
        try:
            r = self.store.get(evidence_id)
        except AsmhError:
            return False
        return (evidence_id not in self.store.revoked_ids() and r["policy_bundle"] == self.bundle_in_force()
                and r["verifier"]["version"] == self.verifier_version)


def _mutation_note(run: Any) -> str:
    """The scope level 3 mutated on an existing repository, as text of the signed record (its full form is the attempt's
    ``mutation``, at the digest given here); "" when the run has none."""
    m = attempt_mutation(run)
    if m is None:
        return ""
    s = m["scope"]
    said = s.get("reason") or "changed lines and the code the impact report names"
    if s.get("completeness", "COMPLETE") != "COMPLETE":
        said += f"; the impact analysis is {s['completeness']}: {sorted({u['kind'] for u in s.get('uncertainty') or ()})}"
    return f"; level 3 mutation scope {s['mode']} ({said}) " \
           f"{record_digest(m)}"


class StoreHeldEvidence:
    """Citable evidence for the rubric scorer (same interface as HeldEvidence: lookup, facts)."""

    def __init__(self, store: Any, current: Callable[[], Any], evidence_status: Callable[[Mapping, Any, Iterable[str]], str],
                 *, subjects: Iterable[Mapping[str, Any]] = (), held: HeldEvidence | None = None):
        self.store, self.current, self.status = store, current, evidence_status
        self.subjects = [dict(s) for s in subjects]          # record-like {"scope", "subject"} keys the job may cite
        self.held = held or HeldEvidence()

    @staticmethod
    def digest_of(record: Mapping[str, Any]) -> str:
        return record_digest(dict(record))

    def _fact(self, rec: Mapping[str, Any], revoked: set[str]) -> EvidenceFact:
        req = rec["subject"].get("requirement") or {}
        status = self.status(rec, self.current(), revoked)
        return EvidenceFact(rec["id"], "OBSERVED", self.digest_of(rec), current=status == "CURRENT", signed=True,
                            outcome=rec["result"]["outcome"], candidate=rec["subject"]["source_commit"],
                            criteria=(req["criterion_id"],) if req.get("criterion_id") else (), etype=self.etype_of(rec))

    @staticmethod
    def etype_of(rec: Mapping[str, Any]) -> str | None:
        """The exact evidence type a verification-evidence record is: a test-suite run is TEST_RESULT; rubric scores, replays
        and trace reports are not observations a rubric item can cite as such (None: never matches a citation)."""
        if rec.get("test_suite") and not any(rec.get(k) for k in ("rubric_score", "replay_record", "trace_report")):
            return "TEST_RESULT"
        return None

    def lookup(self, ref) -> EvidenceFact | None:
        if not isinstance(ref, str):
            return None
        if not ref.startswith("evd_"):
            return self.held.lookup(ref)
        try:
            rec = self.store.get(ref)
        except AsmhError:
            return None                      # not held, or rejected on re-verification: never citable
        return self._fact(rec, self.store.revoked_ids())

    def facts(self) -> tuple[EvidenceFact, ...]:
        revoked = self.store.revoked_ids()
        seen, out = set(), list(self.held.facts())
        for s in self.subjects:
            for rec in self.store.by_subject(s):
                if rec["id"] not in seen:
                    seen.add(rec["id"])
                    out.append(self._fact(rec, revoked))
        return tuple(out)


__all__ = ["EvidencePublisher", "OBSERVATION", "PRODUCT_SUITE_ID", "StoreHeldEvidence", "VERIFIER_ID", "criterion_requirement"]
