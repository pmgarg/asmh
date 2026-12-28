"""S4.2.1: the release path, one step per call (LLD C15). It proposes the transitions L01 to L17 and nothing else: every state change is the
engine's, every effect on a target an intent. Calling it again after a stop goes on where the records say it stopped.

The pipeline decides nothing about a release: each transition's guards do, in the transaction that commits it. What it does itself is the work
between two of them (build, rescan, the checks in staging, the health readings) and reading from a refusal which way the release goes:

* a guard that waits (a person, an intent, the observation window) leaves the release where it is, and `waiting` says for what;
* before production, a release whose authorisation went stale goes back to CANDIDATE (L04), and one whose file or source is refused for good
  ends (L16): a new release is composed;
* in production every refused promotion of a canary rolls it back (L12): a release that may not go on does not stay (R31, CAN-a)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import Command, Conflict, NotFound, PreconditionFailed, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.release import health
from asmh.release.build import REPORT, newest_report
from asmh.release.deploy_verifier import CHECKS, REPORT_AGE, level5_records
from asmh.release.deployments import record_deployments
from asmh.release.guards import confirmed_intent, intents_of
from asmh.release.model import CONTROLLER, MANIFEST, PRODUCTION, STAGING, Composition, Unsigned, manifest_digest, manifest_of, manifest_record
from asmh.release.people import makers

RESCAN_AFTER = REPORT_AGE / 2
STAGING_TRIES = 3                              # of a check that could not be established, before a person is waited for
# a refusal of these checks cannot go away for this file: everything the build and the source say, and what the scanner finds in it
FOR_GOOD = frozenset(CHECKS[:CHECKS.index("vulnerabilities.record")]) - {"trust.project_record"} | {"vulnerabilities.findings"}
NEXT = {"DRAFT": "L01", "CANDIDATE": "L02", "PRE_STAGING_CHECKS": "L03", "STAGING_AUTHORIZED": "L05", "DEPLOYING_STAGING": "L06",
        "STAGING_VERIFYING": "L07", "STAGING_VERIFIED": "L08", "READY_FOR_PRODUCTION_APPROVAL": "L09", "PRODUCTION_APPROVED": "L10",
        "CANARY": "L11", "PROMOTING": "L14", "ROLLING_BACK": "L13"}
BACK = {"PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED"}       # L04
VERIFIED = {"PRE_STAGING_CHECKS": STAGING, "STAGING_AUTHORIZED": STAGING, "PRODUCTION_APPROVED": PRODUCTION}
INTENT_OF = {"DEPLOYING_STAGING": "DEPLOY_STAGING", "CANARY": "DEPLOY_CANARY", "PROMOTING": "DEPLOY_FULL", "ROLLING_BACK": "ROLLBACK"}
# the guards of L11 and L14 that only take time; any other refusal there ends the canary
TIME = ("intent_confirmed", "health_ok")


class ReleasePipeline:
    """`build`: asmh.release.build.BuildService. `runtime_manifest(composition)`: (version, content) of the registered manifest of its source.
    `verifier`, `watch`, `staging`: DeploymentVerifier, HealthWatch, StagingChecks. `validate_staging(release id)`: has the STAGING product
    validation session run on the release file. `evaluate_gates(release id)`: evaluates and records the gates now, after `gate_evidence` (asmh.release.gate_evidence.
    ReleaseGateEvidence) had the items judged that the release itself decides. `evidence`, `current`: as in
    `release_guards`. `copied(tree)`: the licensed code in a source tree (asmh.release.merge_licences MergeLicences.copied); it cannot be said now: nothing is built."""

    def __init__(self, engine: Any, *, build: Any, runtime_manifest: Callable[[Composition], tuple[int, Mapping[str, Any]]], verifier: Any,
                 watch: health.HealthWatch, staging: Any, validate_staging: Callable[[str], None], evidence: Callable[[str], Any],
                 current: Callable[[Any, str], Any], evaluate_gates: Callable[[str], None] = lambda rid: None,
                 gate_evidence: Any = None, copied: Callable[[str], Mapping[str, Any]] = lambda tree: {"found": ()},
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.engine, self.build, self.runtime_manifest, self.verifier, self.watch, self.staging = engine, build, runtime_manifest, verifier, watch, staging
        self.gate_evidence, self.copied = gate_evidence, copied
        self.validate_staging, self.evidence, self.current, self.evaluate_gates, self.clock = validate_staging, evidence, current, evaluate_gates, clock
        self._why: dict[str, str] = {}

    # ------------------------------------------------------------------------------------------------ one release
    def create(self, composition: Composition, *, name: str) -> str:
        """Builds, writes the manifest record and the release entity (DRAFT, then L01); the release's id. One composition, one release:
        asked again for the same one, it goes on with the release that has it."""
        of = record_digest({"composition": [composition.project_id, composition.sequence, composition.branch, composition.source_commit,
                                            composition.source_tree, list(composition.merges)]})
        with self.engine.store.read() as u:
            known = next((p for p in ReadView(u).projections(f"record:{MANIFEST}") if p.data.get("composition") == of), None)
        if known is None:
            version, runtime = self.runtime_manifest(composition)
            built = self.build.build(composition, runtime, self.copied(composition.source_tree)["found"])
            rid = new_id("rel")
            m = manifest_of(rid, name, composition, built, {"version": version, "digest": record_digest(dict(runtime))})
            known = self.engine.put_record(MANIFEST, rid, {**m, "composition": of}, project_id=composition.project_id, actor=CONTROLLER,
                                           idempotency_key=f"manifest:{of}")
        m = thaw(known.data)
        rid = m["release_id"]
        if self._release(rid, missing=True) is None:
            self.engine.create("release", rid, project_id=m["project_id"], actor=CONTROLLER, idempotency_key=f"release:{rid}", data=self._entity(m))
        if self._release(rid).state == "DRAFT":
            self._fire(rid, "L01")
        return rid

    def step(self, release_id: str) -> str:
        """`_step`, and the deployment records follow what is so now (also what an earlier, broken off step left behind)."""
        record_deployments(self.engine, release_id, self.clock())
        try:
            state = self._step(release_id)
        except Unsigned as e:
            state, self._why[release_id] = self._release(release_id).state, e.detail
        record_deployments(self.engine, release_id, self.clock())
        return state

    def _step(self, release_id: str) -> str:
        """The next step the records allow now; the release's state afterwards. A step that waits (a person, an intent, an observation
        window) changes nothing and `waiting` says for what."""
        self._why.pop(release_id, None)
        p = self._release(release_id)
        if p.state not in NEXT:
            return p.state
        if p.state in INTENT_OF and (ended := self._ended(release_id, INTENT_OF[p.state])):
            if p.state == "ROLLING_BACK":
                return self._fire(release_id, "L15", trigger=ended)
            return self._back(release_id, "deploy.failed", f"the {INTENT_OF[p.state]} intent is {ended}")
        if p.state in VERIFIED:
            self._fresh_report(release_id)
        if p.state in ("PRE_STAGING_CHECKS", "STAGING_VERIFIED"):
            if self.gate_evidence is not None:
                self.gate_evidence.supply_chain(release_id)
                self.gate_evidence.security(release_id)
                if p.state == "STAGING_VERIFIED":
                    self.gate_evidence.staging(release_id)
            self.evaluate_gates(release_id)
        if p.state == "STAGING_VERIFYING" and (failed := self._staged(release_id)):
            return self._back(release_id, "staging.checks_failed", failed)
        if p.state in ("CANARY", "PROMOTING") and self._confirmed(release_id, INTENT_OF[p.state]):
            seen = self.watch.observe(release_id)
            if seen.verdict == health.FAILED:
                return self._back(release_id, "health.breach", seen.reason)
        try:
            return self._fire(release_id, NEXT[p.state])
        except PreconditionFailed as e:
            return self._refused(release_id, p.state, list(e.extensions.get("failed") or [e.detail]))

    def waiting(self, release_id: str) -> str | None:
        """What the last step of this release waited for; None: it went on, or none was taken here yet."""
        return self._why.get(release_id)

    def run(self, release_id: str) -> str:
        """Steps until one waits, the release has ended, or it comes back to a state of this run: what sent it back is there still, and the
        next run looks again."""
        state = self._release(release_id).state
        seen = {state}
        while (after := self.step(release_id)) != state:
            state = after
            if state in seen:
                break
            seen.add(state)
        return state

    def roll_back(self, release_id: str, *, trigger: str, reason: str) -> None:
        """L12 (before DEPLOYED) or L17 (DEPLOYED: its guard wants the open incident). A release that already rolls back stays as it is."""
        p = self._release(release_id)
        if p.state in ("ROLLING_BACK", "ROLLED_BACK"):
            return
        self._fire(release_id, "L17" if p.state == "DEPLOYED" else "L12", trigger="incident.rollback" if p.state == "DEPLOYED" else trigger, reason=reason)

    def abandon(self, release_id: str, *, by: Mapping[str, str]) -> None:
        """L16 for a person: the guard wants a human of the project with the right to."""
        self._fire(release_id, "L16", trigger="human.abandon", actor=dict(by))

    # ------------------------------------------------------------------------------------------------ which way a refusal goes
    def _refused(self, release_id: str, state: str, failed: list[str]) -> str:
        why = "; ".join(failed)[:900]
        if state in VERIFIED:
            with self.engine.store.read() as u:
                view = ReadView(u)
                d, digest = self.verifier.verify_for_deploy(view, release_id, VERIFIED[state]), manifest_digest(view, release_id)
            if d.first_failing_check in FOR_GOOD:
                p = self._release(release_id)
                self.engine.record_data("release", release_id, {"verify_refused": {"manifest_digest": digest, "decision_id": d.decision_id,
                                                                                  "check": d.first_failing_check, "reason": d.reason}},
                                        expected_version=p.version, project_id=p.data["project_id"], actor=CONTROLLER, note="deployment verifier refused")
                return self._fire(release_id, "L16", trigger="verify.refused")
        if state in BACK:
            try:
                return self._fire(release_id, "L04")
            except PreconditionFailed:
                pass                                            # nothing went stale: it waits
        if state in ("CANARY", "PROMOTING") and any(not f.startswith(TIME) for f in failed):
            return self._back(release_id, "authorization.revoked", why)
        self._why[release_id] = why
        return state

    def _back(self, release_id: str, trigger: str, reason: str) -> str:
        try:
            return self._fire(release_id, "L12", trigger=trigger, reason=reason)
        except (Conflict, PreconditionFailed) as e:             # a deploy on this target is still going on: the reconciler ends it first
            self._why[release_id] = f"it is to be rolled back ({trigger}: {reason}), and {e.detail}"[:900]
            return self._release(release_id).state

    # ------------------------------------------------------------------------------------------------ the work between two transitions
    def _staged(self, release_id: str) -> str | None:
        """Has the missing checks run; what failed, or None."""
        for n in range(STAGING_TRIES):
            why, outcomes = self._level5(release_id)
            if why is None or "FAIL" in outcomes.values():
                break
            if outcomes and n == 0 and sum(self._tried(release_id).values()) >= STAGING_TRIES * len(outcomes):
                break                                          # it could not be established before, in as many tries: a person looks
            self.staging.run(release_id)
        failed = sorted(c for c, o in outcomes.items() if o == "FAIL")
        if failed:
            return f"the staging checks {failed} failed"
        self.validate_staging(release_id)
        return None

    def _records(self, release_id: str) -> tuple[dict[str, Any], list[Mapping[str, Any]], Any]:
        with self.engine.store.read() as u:
            view = ReadView(u)
            m = manifest_record(view, release_id)
            current = self.current(view, release_id)
        store = self.evidence(m["project_id"])
        mine = [r for r in store.by_subject({"scope": "STAGING_LEVEL5", "subject": {"source_commit": m["source_commit"]}})
                if {a["digest"] for a in m["artifacts"]} <= set(r["subject"]["artifact_digests"])]
        return m, mine, (store, current)

    def _level5(self, release_id: str) -> tuple[str | None, dict[str, str]]:
        m, mine, (store, current) = self._records(release_id)
        latest = {r["test_suite"]["suite_id"]: r["result"]["outcome"] for r in sorted(mine, key=lambda r: (r["created_at"], r["id"]))}
        return level5_records(store, current, m)[0], latest

    def _tried(self, release_id: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self._records(release_id)[1]:
            out[r["test_suite"]["suite_id"]] = out.get(r["test_suite"]["suite_id"], 0) + 1
        return out

    def _fresh_report(self, release_id: str) -> None:
        """A new vulnerability report before the last one is too old for the verifier; kept as the release's newest."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            m, p = manifest_record(view, release_id), view.projection(f"record:{REPORT}", release_id)
            refs = {a["digest"]: newest_report(view, release_id, a) for a in m["artifacts"]}
        old = [d for d, ref in refs.items() if self._age(ref, m["project_id"]) > RESCAN_AFTER]
        if old:
            refs.update({d: self.build.rescan(m["project_id"], d) for d in old})
            self.engine.put_record(REPORT, release_id, {"reports": refs}, project_id=m["project_id"], actor=CONTROLLER,
                                   idempotency_key=record_digest(refs), expected_version=p.version if p else 0)

    def _age(self, ref: str, project_id: str) -> timedelta:
        import json
        st = self.build.records.statement(json.loads(self.build.store.get(ref)), project_id)
        return self.clock() - datetime.fromisoformat(st["predicate"]["metadata"]["scanFinishedOn"].replace("Z", "+00:00"))

    # ------------------------------------------------------------------------------------------------ records
    def _confirmed(self, release_id: str, kind: str) -> str | None:
        with self.engine.store.read() as u:
            return confirmed_intent(ReadView(u), release_id, kind)

    def _ended(self, release_id: str, kind: str) -> str | None:
        """intent.mismatch or intent.aborted, when the intent of this kind came to nothing."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            mine = intents_of(view, release_id, kind)
            if not mine or confirmed_intent(view, release_id, kind) or any(p.state not in ("MISMATCH", "ABORTED", "RECONCILED") for p in mine):
                return None
        return "intent.aborted" if all(p.state == "ABORTED" for p in mine) else "intent.mismatch"

    def _release(self, release_id: str, *, missing: bool = False) -> Any:
        with self.engine.store.read() as u:
            p = ReadView(u).projection("release", release_id)
        if p is None and not missing:
            raise NotFound(f"no release {release_id}")
        return p

    def _fire(self, release_id: str, tid: str, *, trigger: str | None = None, reason: str | None = None, actor: Mapping[str, str] = CONTROLLER) -> str:
        p = self._release(release_id)
        payload: dict[str, Any] = {k: v for k, v in (("trigger", trigger), ("reason", reason and reason[:900])) if v}
        if tid == "L08":                                       # it asks for the RELEASE approval: whom FR-POL-06 keeps from giving it
            with self.engine.store.read() as u:
                payload["approval"] = makers(view := ReadView(u), manifest_record(view, release_id))
        return self.engine.transition(Command("release", release_id, tid, p.version, actor, f"{tid}:{release_id}:{p.version}", p.data["project_id"],
                                              payload=payload)).state

    def _entity(self, m: Mapping[str, Any]) -> dict[str, Any]:
        """The K5 release entity; its ten gate rows start PENDING."""
        from asmh.release.deploy_verifier import STAGE_OF_GATE
        if len(m["artifacts"]) != 1:
            raise ValidationError("a release of this build service has exactly one file")
        now = self.clock().strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"name": m["name"], "source_commit": m["source_commit"], "data_class": "EVIDENCE_AUDIT", "created_at": now, "created_by": dict(CONTROLLER),
                "artifacts": [{k: a[k] for k in ("name", "digest", "signature_ref", "provenance_ref", "sbom_ref")} for a in m["artifacts"]],
                "gates": [{"gate": g, "stage": "PRE_STAGING" if s == STAGING else PRODUCTION, "state": "PENDING", "evidence_ids": [],
                           "evaluated_at": now} for g, s in STAGE_OF_GATE.items()]}
