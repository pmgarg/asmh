"""The release path of a project on the running control plane (phase 4, C15): the parts of asmh.release put together with the plane's gates,
evidence, approvals and executor, and the turn that takes the project from VERIFICATION to OPERATIONS and every release from its composition
to its end.

`compose` is called once per project by the deployment, with what only it has: the session with the build service, the running environments,
the trust policy, the owner's register and the signing session of the verification controller. A project without it has no release path: P12 is
not proposed, no adapter deploys for it, and every guard of a release refuses by name.

A turn (`work`) proposes; the guards decide. It composes a new release only for a tree nobody tried yet: one that was rolled back or refused goes
back to the project's work first (K2 P14), and the same tree does not come again."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, Command, Conflict, OutcomeUnknown, PolicyDenied, PreconditionFailed, ReadView, ValidationError, record_digest, thaw
from asmh.release.api import (CONTROLLER, DatasetBook, DeployDoor, DeploymentVerifier, DrillCopy, HealthRule, HealthWatch, ReleaseFacts, ReleaseGateEvidence, ReleaseJudge, ServiceJudge,
                              ReleasePipeline, ServiceStaging, StagingChecks, StagingController, deciding, deployed_to_staging, gate_suites, level5_records, level5_suites, release_adapters,
                              release_guards, staging_environment, order_of, rehearsal_admitted, UNSIGNED, Unsigned)
from asmh.release.api import merge_licences
from asmh.arch.api import manual_design_reviewed
from asmh.policy.api import SOURCE_HISTORY
from asmh.sched.design_stage import compilation_of, current_design_record
from asmh.sched.integration.source_signing import SourceSigning, own_records, statements
from asmh.sched.release_gates import ReleaseGates
from asmh.sched.release_permits import ReleasePermits
from asmh.sched.release_tree import manifest_of, order_problem, releases, sequence_of, serving_release
from asmh.verify.api import CONTROLLER as VERIFIER, SourceSigner, evidence_tests, product_guards, release_run

DEPLOYS = ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK")
ENDED_BADLY = ("ROLLED_BACK", "FAILED")
LIVE = ("DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "DEPLOYING_STAGING", "STAGING_VERIFYING", "STAGING_VERIFIED",
        "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED", "CANARY", "PROMOTING", "ROLLING_BACK")
ON_STAGING = ("STAGING_AUTHORIZED", "DEPLOYING_STAGING", "STAGING_VERIFYING")
BEFORE_STAGING = ("DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS")
LATE = ("STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED")
APPROVAL_S = 7 * 86400
DRILLS, DRILL_TRIES = "asmh-operations-drills", 3
OPEN = ("ERROR", "UNVERIFIABLE")                # outcomes of a drill that decided nothing: it is tried again


class Deployer:
    """The plane's target adapter of one deploy kind: hands an intent to the target of its own project; without one nothing was done, which the
    executor and the reconciler treat as an unknown outcome."""

    def __init__(self, kind: str, paths: Mapping[str, "ReleasePath"]):
        self.kind, self.paths = kind, paths

    def _of(self, intent: Mapping[str, Any]) -> Any:
        path = self.paths.get(str(intent.get("project_id")))
        return None if path is None else path.adapters.get(self.kind)

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        if (a := self._of(intent)) is None:
            raise OutcomeUnknown(f"no deployment target is composed for project {intent.get('project_id')}")
        return a.perform(intent, idempotency_key=idempotency_key)

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        if (a := self._of(intent)) is None:
            return "INDETERMINATE", {"reason": "no deployment target is composed for the project"}
        return a.observe(intent)


NO_RELEASE_WAIT, NO_STAGING_WAIT, GATE_WAIT = "release-composition", "release-staging", "release-gate:"
REFUSED_TURNS = 3


class ReleasePath:
    """`build`: asmh.release BuildService; `records`: BuildRecords; `envelope(ref)`: the bytes of a stored signed statement; `trust`: the trust
    policy; `licences`: (approved dependency policy, the project's licence profile); `owner`: asmh.evals ReviewerTrust; `target`: a DeployTarget, or
    the project's entry {"socket", "uid"} of the deployer in the deployment file (CR-0137, proposed): then nothing of this process holds the containers; `producer`: the verification controller's signing session; `runtime(project
    id)`: (version, content) of the runtime manifest in force."""

    def __init__(self, cp: Any, project_id: str, *, build: Any, records: Any, envelope: Callable[[str], bytes], trust: Mapping[str, Any],
                 licences: tuple[Mapping[str, Any], str], owner: Any, target: Any, producer: Any, runtime: Callable[[str], tuple[int, Mapping[str, Any]]], rule: HealthRule = HealthRule()):
        if isinstance(target, Mapping):
            if cp.verification_service is None:
                raise PreconditionFailed("under the deployer's own user nobody but the verification service sees staging, and this plane has none")
            target = DeployDoor(project_id, target, file=build.file, provenance=lambda digest: self._provenance(digest), order=lambda e, r, operation: self._order(e, r, operation))
        self.cp, self.project_id, self.target, self.runtime = cp, project_id, target, runtime
        self.permits, self.signed_only = ReleasePermits(cp, project_id), isinstance(target, DeployDoor)      # there a yes counts with the person's signature alone (CR-0137)
        self.why: str | None = None
        self._licences: Any = None
        self._failed: dict[str, tuple[tuple[str, ...], int]] = {}               # {release: (its failed gates before staging, for how many turns)}
        if cp.verification_service is not None:                 # then the controller is that service, and no session of this process is its own
            producer = None
        self._refused = ("", 0)                                 # why nothing could be composed, and for how many turns in a row
        clock: Callable[[], datetime] = cp.clock.dt
        gates = self.gates = ReleaseGates(cp, file=build.file, more=self._more, targets=lambda pid: {
            f"{e}/{pid}" for e in ("staging", "production")} if pid == project_id else (), envelope=lambda ref: json.loads(envelope(ref)))
        ports = gates._ports(project_id)
        store, machine = ports["publisher"].store, cp.release_machine
        self.verifier = DeploymentVerifier(policy=trust, owner=owner, records=records, envelope=lambda ref: json.loads(envelope(ref)),
                                           gates=self._gates, evidence=self._evidence, current=gates.current, staging_allowed=self._staging_allowed,
                                           clock=clock)
        self.watch = HealthWatch(cp.engine, target, rule=rule, clock=clock)
        pv = cp.products.get(project_id)
        if pv is None:
            raise PreconditionFailed("no product validation is composed for the project: its releases could never pass")
        pv.deployed = deployed_to_staging(cp.engine)
        self.datasets = DatasetBook(cp.engine, human_roles=cp.directory.human_roles, clock=cp.clock.iso)
        self.controller = StagingController(target, producer=producer, policy_bundle=ports["publisher"].bundle_in_force(), records=records,
                                            clock=cp.clock.iso, rule=rule, admitted=self._data_admitted, design=self._approved_design)
        by_service = cp.verification_service is not None        # it sees staging itself where the owner gave it the way (CR-0137, proposed)
        controller = self.controller.run if not by_service else ServiceStaging(
            lambda **what: cp.phase2.gates.gate_signer(project_id)(**what), envelope=lambda ref: json.loads(envelope(ref)), admission=self._statement).run
        self.judge = ReleaseJudge(producer=producer, owner=owner, records=records, policy=trust, dependency_policy=licences[0], profile=licences[1],
                                  environment=ports["environment"].current_digest, policy_bundle=ports["publisher"].bundle_in_force(), clock=clock) if cp.verification_service is None else ServiceJudge(
            lambda **what: cp.phase2.gates.gate_signer(project_id)(**what), profile=licences[1], clock=clock)
        judged = ReleaseGateEvidence(cp.engine, judge=self.judge, envelope=lambda ref: json.loads(envelope(ref)), file=build.file, evidence=self._evidence,
                                     admitted=self._admitted, copied=self._copied, current=gates.current, adversarial=gates.adversarial)
        self.sources = SourceSigning(cp.engine, project_id, sign=self._sign_merge, records=records, policy=trust)               # CR-0131, proposed
        self._signs_itself = None if producer is None else SourceSigner(
            project_id, producer.signer, store=store, policy=trust, now=clock, before=self.sources.signed,
            held=lambda claim, facts, repo: own_records(cp, project_id, claim, facts, repo, publisher=gates._ports(project_id)["publisher"]))
        self.adapters = release_adapters(cp.engine, target, self.verifier, self.watch)
        self.pipeline = ReleasePipeline(
            cp.engine, build=build, runtime_manifest=lambda c: runtime(c.project_id), verifier=self.verifier, watch=self.watch,
            staging=StagingChecks(cp.engine, controller=controller, file=build.file, evidence=self._evidence, serving=serving_release,
                                                 stated=self.datasets.stated),
            validate_staging=lambda rid: gates.validate(rid, "STAGING"), evidence=self._evidence, current=gates.current,
            evaluate_gates=self._evaluate, gate_evidence=judged, copied=self._copied, clock=clock)
        self.facts = ReleaseFacts(cp.engine, records=records, envelope=envelope, watch=self.watch, pipeline=self.pipeline, rescan=build.rescan,
                                  clock=clock, **self._looks())
        cp.compose_release(guards={
            **release_guards(verifier=self.verifier, evidence_of=self._evidence, current_of=gates.current, rule=rule, clock=clock),
            **product_guards(lambda pid: cp.products[pid].service(pid), self._product_inputs)}, verifier=self.verifier)
        machine.level5, machine.deciding = self._level5, self._deciding
        if getattr(build, "packed", False):
            build.proof, build.newest = self.source_proof, self._newest_merge
        machine.unsigned = self.permits.missing if self.signed_only else None
        self.store, self.producer, self.file, self.envelope = store, producer, build.file, envelope
        self.copy = lambda: DrillCopy(project_id, manifest=self._manifest_of, file=build.file, design=self._approved_design)

    def _sign_merge(self, claim: Mapping[str, Any]) -> Mapping[str, Any]:
        ports = self.gates._ports(self.project_id)
        if self._signs_itself is not None:
            return self._signs_itself.merge(ports["host"].repo, claim)
        return ports["publisher"].sign_merge(ports["host"].repo, claim, self.cp.phase2.constraints.signed_acceptances(self.project_id)[0])

    def source_proof(self) -> dict[str, Any]:
        """For the build service under its own user (CR-0130): the owner's trust record, the signed statements of the merges and the owner's newest word on the
        service's history, as they are stored. It checks all of them itself, and asks for the newest merge before it signs (`_newest_merge`)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            row = view.projection("record:project_trust", self.project_id)
            merges = statements(view, self.project_id)
            begun = [(str(d.get("at")), p.entity_id, d["envelope"]) for p in view.projections("record:owner_operation") for d in (thaw(p.data),)
                     if (d.get("project_id"), d.get("capability"), d.get("operation")) == (self.project_id, SOURCE_HISTORY, "begin")]
        if row is None:
            raise PolicyDenied(f"OWNER: {self.project_id} has no signed trust record, so nothing says which source its releases are built from")
        return {"trust": thaw(row.data), "merges": merges, "history": max(begun, key=lambda b: b[:2])[2] if begun else None}

    def _newest_merge(self, question: Mapping[str, str]) -> Mapping[str, Any]:
        """The verification controller's signed answer to the build service's question, made for this one signature."""
        ask = getattr(self.gates._ports(self.project_id)["publisher"], "latest_merge", None) if self._signs_itself is None else self._signs_itself.latest
        if ask is None:
            raise PolicyDenied("this plane has no verification controller that answers which merge is the newest")
        return ask(question["branch"], question["repository"], question["operation"])

    @staticmethod
    def _looks() -> dict[str, Any]:
        from asmh.ops.api import Finding, HealthLook, Scan
        return {"look_type": HealthLook, "scan_type": Scan, "finding_type": Finding}

    # ------------------------------------------------------------------------------------------------ what the parts ask
    def _evidence(self, project_id: str) -> Any:
        return self.gates._ports(project_id)["publisher"].store

    def _more(self, view: Any, _man: Mapping[str, Any]) -> tuple[Mapping[str, str], Mapping[str, str]]:
        suites = level5_suites()
        # what the service signs of staging is bound to its own verification environment, as all that it signs
        return {**suites, **gate_suites()}, {} if self.producer is None else dict.fromkeys(suites, staging_environment(self.target))

    def _admitted(self, man: Mapping[str, Any]) -> list[tuple[str, str, str]]:
        """The packages of the released commit whose admission holds now, asked of the project's dependency controller; the others are left out."""
        raw = self.gates._ports(self.project_id)["host"].file_reader(man["source_tree"])("asmh.deps.json")
        listed = [] if raw is None else json.loads(raw).get("dependencies", [])
        ctl, out = self.cp._dependencies.get(self.project_id), []
        for admission in sorted({str(d.get("admission_id")) for d in listed}) if ctl is not None else ():
            try:
                out += [(a.name, a.version, a.sha256) for a in ctl.current(admission, subject=dict(CONTROLLER)).artifacts]
            except AsmhError:
                pass                                            # refused or not answered now: not shown to be admitted, and SUP-2 says so
        return out

    def _copied(self, tree: str) -> Mapping[str, Any]:
        """The licensed code in a source tree, by all that was fetched for the project."""
        if self._licences is None:
            self._licences = merge_licences(self.cp, self.project_id, host=self.gates._ports(self.project_id)["host"], target="")       # of a merge alone
        return self._licences.copied(tree)

    def _gates(self, _view: Any, release_id: str) -> dict[str, Any]:
        svc = self.cp.phase2.gates._service(self.project_id)
        with self.gates.one_look():
            return {g: svc.evaluate(release_id, g) for g in svc.catalogue.gates}

    def _evaluate(self, release_id: str) -> None:
        bad = self.gates.evaluate(release_id)
        self.why = "; ".join(bad) or None

    def _seen_on_staging(self) -> bool:
        return self.producer is not None or self.cp.verification_service.staging_way()

    def _staging_allowed(self, view: Any, release_id: str) -> bool:
        if not self._seen_on_staging():                         # nobody could sign what it does there (asmh.release signer)
            return False
        return self.cp.release_machine.policy_allows_staging(view, view.projection("release", release_id))[0]

    def _product_inputs(self, view: Any, release_id: str) -> tuple[str, Any, Mapping[str, Any]]:
        man, pv = self.gates._manifest(view, release_id), self.cp.products[self.project_id]
        return man["artifacts"][0]["digest"], pv.requirements(self.project_id), pv.environment(self.project_id)

    def _level5(self, view: Any, release_id: str) -> list[str]:
        """The staging evidence a RELEASE approval has to bind (the deployment verifier asks for it)."""
        return sorted(level5_records(self.store, self.gates.current(view, release_id), self.gates._manifest(view, release_id))[1])

    def _deciding(self, view: Any, release_id: str, ids: Any) -> list[str]:
        """What the deployment verifier takes of a gate's evidence: a record that a newer one of the same suite replaced is bound by no approval, or
        a release that was looked at again could never be approved."""
        return deciding(self.store, self.gates.current(view, release_id), ids)

    def release_due(self, view: Any, release_id: str) -> bool:
        """Whether the release waits for the verification of the whole product at its commit (its L02 request is served then)."""
        rel = view.projection("release", release_id)
        if rel is None or rel.state != "PRE_STAGING_CHECKS":
            return False
        man = self.gates._manifest(view, release_id)
        return self.gates._verified(view, self.project_id, man)["FUNCTIONALITY", "FUN-1"].outcome is None

    # ------------------------------------------------------------------------------------------------ a turn
    def work(self) -> list[dict[str, Any]]:
        with self.cp.store.read() as u:
            if ReadView(u).projection("project", self.project_id).state in ("RETIRING", "RETIRED"):
                return []                                       # its owner ended it: no release goes on beside the taking down
        self.controller.policy_bundle = self.judge.policy_bundle = dict(self.gates._ports(self.project_id)["publisher"].bundle_in_force())
        out: list[dict[str, Any]] = [{"action": "PROJECT", "transition": t} for t in self._project()]
        out += self.sources.work()
        with self.cp.store.read() as u:
            view = ReadView(u)
            rows = [r for r in releases(view, self.project_id) if r.state in LIVE]
        live = [r.entity_id for r in rows]
        # one release at a time from staging on; before it, a release of an older tree does not keep the newer tree from being tried
        if all(r.state in BEFORE_STAGING for r in rows) and (rid := self._compose(out)) is not None:
            live.append(rid)
        self.cp.release_machine.tree.check_constraints(self.project_id)
        for rid in live:
            state = self.pipeline.run(rid)
            if state == "PRE_STAGING_CHECKS":
                self._ask_staging(rid)
            elif state in LATE:
                try:
                    if drilled := self._drill(rid):
                        out.append({"action": "DRILLS", "release": rid, "outcomes": drilled})
                except Unsigned as e:
                    out.append({"action": "DRILLS", "release": rid, "reason": e.detail})
            self._tell_gates(rid, state)
            out.append({"action": "RELEASE", "release": rid, "state": state, "waiting": self.pipeline.waiting(rid)})
        for key in self.cp.waits.escalated(self.project_id, GATE_WAIT):
            if not self._failed.get(key.removeprefix(GATE_WAIT)):               # it passed, or the release ended
                self.cp.waits.settle(self.project_id, key)
        return out + [{"action": "PROJECT", "transition": t} for t in self._project()]

    def _manifest_of(self, release_id: str) -> Mapping[str, Any]:
        with self.cp.store.read() as u:
            return self.gates._manifest(ReadView(u), release_id)

    def _provenance(self, digest: str) -> Mapping[str, Any]:
        """The build service's signed statement about a release file of this project, for the deployer, which checks it itself."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            for r in releases(view, self.project_id):
                for a in self.gates._manifest(view, r.entity_id)["artifacts"]:
                    if a["digest"] == digest:
                        return json.loads(self.envelope(a["provenance_ref"]))
        raise ValidationError(f"no release of the project has the file {digest}")

    def _order(self, environment: str, revision: Any, operation: str) -> dict[str, Any]:
        """What the deployer asks for beside the file: the release intent that is executed now, the verification service's evidence and its answer under
        `operation` which of it stands, and the person's signed approval (CR-0137)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            intent = view.projection("side_effect_intent", revision.key)
            if intent is None:
                raise PolicyDenied(f"no release intent {revision.key} orders this deployment")
            m = thaw(self.gates._manifest(view, revision.release_id))
            order = order_of(thaw(intent.data), intent.state, m, environment, self.store)
            kind, back = "STAGING_DEPLOY" if environment == "STAGING" else "RELEASE", intent.data["kind"] == "ROLLBACK"
            if not back:
                order["approval"] = self.permits.of(view, revision.release_id, kind)
            ids = self.permits.bound(view, revision.release_id, kind) if back else [str(e) for e in ((order["approval"] or {}).get("binds") or {}).get("evidence_ids") or ()]
        if not ids:
            return order                                         # nobody approved it: the deployer says so
        try:
            order["standing"] = self.cp.verification_service.release_standing(
                operation=operation, environment=environment, commit=m["source_commit"], tree=m["source_tree"], file=m["artifacts"][0]["digest"], evidence=ids,
                policy_bundle=dict(self.gates._ports(self.project_id)["publisher"].bundle_in_force()))
        except AsmhError:
            if not back or intent.data["params"].get("remains") is None:
                raise                                            # asked for again; what serves everybody stays until something can take its place
        return order                                             # the failed release has to leave now (CR-0112 point 5): without the answer the deployer starts nothing

    def _statement(self) -> dict[str, Any]:
        """The owner's signed data statement of the project, when it holds now (CR-0029); refused otherwise."""
        self.cp.data_admission(self.project_id)
        with self.cp.store.read() as u:
            return thaw(ReadView(u).projection("record:data_admission", self.project_id).data)["statement"]

    def _data_admitted(self) -> str:
        return rehearsal_admitted(self._statement(), self.cp.reviewer_trust, project_id=self.project_id)

    def _approved_design(self) -> dict[str, Any] | None:
        """{"digest", "interfaces"} of the design in force, when its exact content is approved (CR-0133: it says whether the product keeps something)."""
        with self.cp.store.read() as u:
            return self.design_in(ReadView(u))

    def design_in(self, view: Any) -> dict[str, Any] | None:
        """The digest is that of the content, which is what the verification service holds as approved too: both name one design by one digest."""
        design = current_design_record(view, self.project_id) if manual_design_reviewed(view, self.project_id) else None
        content, _why = compilation_of(design)
        return None if design is None or content is None else {"digest": record_digest(content), "interfaces": content["interfaces"]}

    def _drill(self, release_id: str) -> dict[str, str]:
        """S6.2.2: the drills that the owner's operations declaration asks of a release, on an isolated copy, once it is on staging: OPS-3 and
        the promotion rest on them. Once per release and declaration; one that broke off is tried again, `DRILL_TRIES` times in all."""
        ops = self.cp.operations
        with self.cp.store.read() as u:
            declared = None if ops is None else ops.resilience.in_force(ReadView(u), self.project_id)
        if declared is None:
            return {}
        files, tries, design = sorted(a["digest"] for a in self._manifest_of(release_id)["artifacts"]), {}, (self._approved_design() or {}).get("digest")
        for r in self.store.all_evidence():
            if r["test_suite"]["suite_id"] == DRILLS and r["test_suite"]["digest"] == declared["digest"] and sorted(r["subject"]["artifact_digests"]) == files:
                other = json.loads(r["result"]["details"]).get("design", design) != design          # it rests on a design that is not in force: made again (CR-0133)
                tries.setdefault(r["obligation_id"], []).append((r["created_at"], r["id"], "OTHER_DESIGN" if other else r["result"]["outcome"]))
        if tries and all((last := max(t)[2]) != "OTHER_DESIGN" and (last not in OPEN or sum(x[2] in OPEN for x in t) >= DRILL_TRIES) for t in tries.values()):
            return {}
        if self.producer is None:
            m = thaw(self._manifest_of(release_id))             # the service makes the copy and the drills itself (asmh/verify/controller_release_drills.py)
            try:
                return dict(self.cp.phase2.gates.gate_signer(self.project_id)(
                    gate="RELEASE_DRILLS", commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", about={
                        "manifest": m, "file": self.file(files[0]), "provenance": json.loads(self.envelope(m["artifacts"][0]["provenance_ref"])),
                        "declaration": declared["text"], "admission": self._statement()})["outcomes"])
            except (PolicyDenied, ValidationError) as e:
                raise Unsigned(f"the verification service made no drills of this release: {e.detail}"[:900]) from None
        self._data_admitted()                                   # a drill stores the examples of the project's own journeys
        produce = self.producer.produce
        done = ops.run_drills(self.project_id, release_id, self.copy(), sign=lambda r: self.store.append_evidence(produce(r)),
                              bundle=lambda: self.judge.policy_bundle, version="1")
        return {k: v[0] for k, v in done.items()}

    def _compose(self, out: list[dict[str, Any]]) -> str | None:
        """A release of what is merged and was never tried, while the project is releasing or operating."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            state = view.projection("project", self.project_id).state
            newest = self.newest(view)
            # one that lost its number to another composed at the same time never leaves DRAFT: its commit is composed again (REL-b)
            tried = {r.data.get("source_commit") for r in releases(view, self.project_id)
                     if r.state != "DRAFT" or order_problem(view, self.project_id, r.entity_id) is None}
        if state not in ("RELEASE", "OPERATIONS"):
            return None
        try:
            c = self.cp.release_machine.tree.compose(self.project_id)
            # None: it serves already, or it was tried and refused
            rid = None if c.source_commit in tried else self.pipeline.create(c, name=f"release {c.sequence}")
        except AsmhError as e:
            why = f"{e.detail} {e.extensions.get('failed') or ''}".strip()[:900]
            out.append({"action": "NO_RELEASE", "reason": why, "after": newest and newest.entity_id})
            n = self._refused[1] + 1 if self._refused[0] == why else 1
            if n == REFUSED_TURNS:                              # no passing fault: the owner is told once. It holds nothing, so that the cause can be repaired
                self.cp.waits.escalate(self.project_id, NO_RELEASE_WAIT, f"what is merged cannot be released: {why}", hold=False)
            self._refused = (why, n)
            return None
        self._refused = ("", 0)
        self.cp.waits.settle(self.project_id, NO_RELEASE_WAIT)
        if rid is None:
            return None
        out.append({"action": "COMPOSED", "release": rid, "commit": c.source_commit})
        return rid

    def newest(self, view: Any) -> Any:
        return max(releases(view, self.project_id), key=lambda r: (sequence_of(view, r.entity_id) or 0, r.state != "DRAFT"), default=None)

    def _project(self) -> list[str]:
        """P12 (not again for a tree whose release already ended badly), P13, P14: about the newest release, never an old one."""
        fired = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            p, newest = view.projection("project", self.project_id), self.newest(view)
            row = self.cp.release_machine.tree._merged(view, self.project_id)
        head = row[-1]["commit"] if row else None
        ended = newest is not None and newest.state in ENDED_BADLY and newest.data.get("source_commit") == head
        tid = {"VERIFICATION": None if ended else "P12",
               "RELEASE": None if newest is None or newest.data.get("source_commit") != head else "P13" if newest.state == "DEPLOYED" else "P14" if ended else None
               }.get(p.state)
        if tid is None:
            return fired
        cmd = Command("project", self.project_id, tid, p.version, dict(CONTROLLER), f"{tid}:{self.project_id}:{p.version}", self.project_id)
        if not self.cp.engine.check(cmd):
            try:
                self.cp.engine.transition(cmd)
                fired.append(tid)
            except (Conflict, PreconditionFailed):
                pass                                            # it changed meanwhile: the next turn looks again
        return fired

    def _tell_gates(self, release_id: str, state: str) -> None:
        """A gate before staging that stays failed is told to the owner by its name with its reasons, once for the same gates. It holds nothing: what is
        repaired meanwhile goes on by itself. A gate that is only not decided yet is told by whoever is asked for it."""
        said: dict[str, Any] = {}
        if state == "PRE_STAGING_CHECKS":
            with self.cp.store.read() as u:
                said = {g: e for g, e in sorted(self._gates(ReadView(u), release_id).items()) if e.stage == "PRE_STAGING" and e.state == "FAIL"}
        if not said:
            self._failed.pop(release_id, None)
            return
        was, n = self._failed.get(release_id, ((), 0))
        n = n + 1 if was == tuple(said) else 1
        self._failed[release_id] = (tuple(said), n)
        if n == REFUSED_TURNS:
            self.cp.waits.settle(self.project_id, GATE_WAIT + release_id)       # told about other gates before
            why = "; ".join(f"{g}: {', '.join(e.reasons) or 'failed'}" for g, e in said.items())
            self.cp.waits.escalate(self.project_id, GATE_WAIT + release_id, f"release {release_id} does not pass before staging: {why}"[:900], hold=False)

    def _ask_staging(self, release_id: str) -> None:
        """One STAGING_DEPLOY question to the owner about exactly these files and this evidence, once the gates before staging pass and K6 does
        not already allow the deploy."""
        machine = self.cp.release_machine
        with self.cp.store.read() as u:
            view = ReadView(u)
            rel = view.projection("release", release_id)
            if machine.gate_problems(rel, "PRE_STAGING"):
                return
            if not self._seen_on_staging():                     # the owner is not asked for a deploy after which nothing could go on
                self.cp.waits.escalate(self.project_id, NO_STAGING_WAIT, f"release {release_id} passed its gates before staging and cannot go there: {UNSIGNED}", hold=False)
                return
            self.cp.waits.settle(self.project_id, NO_STAGING_WAIT)
            if machine.policy_allows_staging(view, rel)[0]:
                return
            binds = machine.binds(view, release_id)
            digest = record_digest(binds)
            asked = [a for a in view.projections("approval") if a.data.get("kind") == "STAGING_DEPLOY" and (a.data.get("subject") or {}).get("id") == release_id
                     and a.state in ("REQUESTED", "GRANTED") and a.data.get("binds_digest") == self.cp.approval_guards.current_digest(view, ("release", release_id))]
        if not asked:
            self.cp.approvals.request(project_id=self.project_id, kind="STAGING_DEPLOY", scope={"action": "approve.STAGING_DEPLOY", "target": f"release/{release_id}"},
                                      binds=binds, subject=("release", release_id), requested_by=dict(CONTROLLER), required_role="owner",
                                      expires_in_s=APPROVAL_S, idempotency_key=f"staging-deploy:{release_id}:{digest}")


def compose(cp: Any, project_id: str, **parts: Any) -> ReleasePath:
    """The project's release path, once; from enabled phase 4."""
    if cp.engine.enabled_phase < 4:
        raise PreconditionFailed("the release path is phase 4 work and this plane does not enable it")
    if cp.release_paths:
        raise Conflict("this control plane has its release path already")       # the guards of the path are the plane's: one project per plane for now
    if project_id not in cp._integration:
        raise ValidationError(f"project {project_id} has no integration controller: nothing says what was merged")
    cp.release_paths[project_id] = path = ReleasePath(cp, project_id, **parts)
    if cp.engine.enabled_phase >= 6:                            # below phase 6 no incident can be opened, so a deploy that fails refuses to end (R31)
        from asmh.ops.api import Operations
        cp.compose_operations(Operations(cp.engine, design=lambda view, _pid: (path.design_in(view) or {}).get("digest"), facts=cp.serving_facts(path.facts), evidence=VerifiedEvidence(path._evidence), clock=cp.clock,
                                         waits=cp.waits, approvals=cp.approvals, tests=ObligationTests(cp, path._evidence),
                                         roles=cp.directory.human_roles))
    return path


def services_of(cp: Any, project_id: str) -> tuple[str, ...]:
    """The services outside the plane that hold an access of the project: its repository host (S3.1.1) and its issue tracker (S3.1.2)."""
    return tuple(what for what, of in (("repository host", cp.repository_hosts), ("issue tracker", cp._trackers)) if project_id in of)


def compose_retirement(cp: Any, project_id: str, *, archives: Path, state: Path, repository: Path, keys: Callable[[], Sequence[Mapping[str, Any]]],
                       verify: Callable[[Mapping[str, Any]], bytes | None], credentials: Sequence[Any] = ()) -> Any:
    """The end of a project (S6.1.5) as the job "retirement" of the plane runs it, once. `archives`: the folder that outlives the project; `state`:
    a folder of the plane; `repository`: the project's host repository; `keys()`: the public register of the signer; `verify(envelope)`: the payload that
    the lifecycle manager's key signed, or None; `credentials`: what else of the project works outside the plane (asmh.release.api Credential), one
    for each name in `services_of` at least: without it the retirement waits, because nobody could say that the access has ended."""
    from asmh.ops.api import RetirementRound, WorkFolders
    from asmh.release.api import ProjectEnd
    path, dp = cp.release_paths.get(project_id), cp.data_protection
    if path is None or cp.operations is None:
        raise PreconditionFailed("a project ends through its release path and the operations of phase 6: they are not composed on this plane")
    if dp is None:
        raise PreconditionFailed("no data protection is composed on this plane: nothing could delete a project's content or prove it")
    if getattr(dp.lifecycle.signer, "absent", False) or verify is None:
        raise PreconditionFailed("the lifecycle manager's signer and the check of its signature are needed: a retirement ends with its signed proofs")
    if cp.late.retirement is not None:
        raise Conflict("the retirement is already composed on this control plane")
    end = ProjectEnd(cp.engine, project_id, target=path.target, archives=archives, repository=repository, file=path.file, envelope=path.envelope,
                     evidence=path.store, keys=keys, holds=lambda pid: [h["scope"] for h in dp.store.holds(pid)], proofs=dp.store,
                     signer=dp.lifecycle.signer, state=state, credentials=credentials, services=lambda: services_of(cp, project_id))

    def end_of(pid: str) -> Any:
        if pid != project_id:
            raise PreconditionFailed(f"project {pid} has no release path on this plane, through which it could be ended")
        return end

    def experiments(pid: str) -> list[Path]:
        of = getattr(cp.phase2_research, "experiments", None)       # set when a runtime is bound to the plane
        return [] if of is None else of.folders_of(pid)
    cp.late.retirement = RetirementRound(cp.operations, end_of, dp, dp.expiry, dp.store.active, verify,
                                         (WorkFolders("SOURCE_CODE", "experiment-workspaces", experiments, state, dp),))
    return cp.late.retirement


class VerifiedEvidence:
    """asmh.ops EvidenceReader: the project's verified, unrevoked records of an obligation, whatever their outcome."""

    def __init__(self, store_of: Callable[[str], Any]):
        self.store_of = store_of

    def verified(self, project_id: str, obligation_id: str) -> list[Mapping[str, Any]]:
        store = self.store_of(project_id)
        gone = store.revoked_ids()
        return [r for r in store.all_evidence() if r["id"] not in gone and r.get("obligation_id") == obligation_id]


class ObligationTests:
    """asmh.ops ProtectedTests: the protected tests of one obligation, and the verification controller's signed evidence of it on a release."""

    def __init__(self, cp: Any, store_of: Callable[[str], Any]):
        self.cp, self.store_of = cp, store_of
        self._read: dict[tuple[Any, ...], dict[str, Any] | None] = {}

    def obligation(self, view: Any, project_id: str, obligation_id: str) -> dict[str, Any] | None:
        design = current_design_record(view, project_id)
        content, _why = compilation_of(design)
        row = next((o for o in (content or {}).get("test_obligations") or () if o["id"] == obligation_id), None)
        store = None if self.cp.protected_store_of is None else self.cp.protected_store_of(project_id)
        if row is None or store is None:
            return None
        parts = store.suite_parts(VERIFIER, purpose="the tests that show a reported vulnerability").get(obligation_id) or {}
        return {"design": {"id": design.entity_id, "version": design.version}, "digest": record_digest(thaw(row)),
                "tests": sorted({t["body_digest"] for t in parts.values() if t["state"] == "USABLE"})}

    def ran(self, view: Any, project_id: str, release_id: str, obligation_id: str) -> dict[str, Any] | None:
        """Read from the run of the whole product at the release's own commit, each record as it was signed: about this obligation, this commit,
        not revoked, and tied by the controller's attempt to the bodies of the tests that ran."""
        man, rel = manifest_of(view, release_id), view.projection("release", release_id)
        if man is None or rel is None or {man["project_id"], rel.data.get("project_id")} != {project_id} \
                or sorted(a["digest"] for a in man["artifacts"]) != sorted(a["digest"] for a in rel.data["artifacts"]):
            return None
        run = release_run(view, project_id, man["source_commit"])
        ids = sorted({e for k, e in run["evidence"].items() if k.split("#", 1)[0] == obligation_id}) if run is not None else []
        if not ids or set(ids) & set((store := self.store_of(project_id)).revoked_ids()):
            return None
        key = (project_id, release_id, obligation_id, *ids)           # signed records and an ended attempt never change; reading them goes through the log
        if key not in self._read:
            self._read[key] = self._signed(store, project_id, man["source_commit"], obligation_id, ids)
        return self._read[key]

    def _signed(self, store: Any, project_id: str, commit: str, obligation_id: str, ids: Sequence[str]) -> dict[str, Any] | None:
        tests, said = dict[str, str](), set[str]()
        for eid in ids:
            rec = store.get(eid)
            if rec["obligation_id"] != obligation_id or rec["project_id"] != project_id or rec["subject"]["source_commit"] != commit \
                    or rec["observation"]["channel"] != "CONTROLLER_OBSERVED":
                return None
            got = evidence_tests(self.cp.engine, project_id, rec)
            if got["problems"]:
                return None
            said.add(rec["result"]["outcome"])
            for t in got["tests"]:
                if tests.get(t["test_digest"], "PASS") == "PASS":     # the same body run twice: the worse answer counts
                    tests[t["test_digest"]] = t["outcome"]
        return {"commit": commit, "outcome": "PASS" if said == {"PASS"} else "FAIL" if "FAIL" in said else "UNVERIFIABLE", "evidence": ids, "tests": tests}


__all__ = ["DEPLOYS", "Deployer", "ObligationTests", "ReleasePath", "VerifiedEvidence", "compose", "compose_retirement", "services_of"]
