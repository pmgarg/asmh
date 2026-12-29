"""Integration controller: merge requests, authorise_merge and the I01 MERGE recheck (LLD C03.10, C03.13; FR-TG-12,
FR-TG-15; S1.17.1 with S1.17.12).

A builder may only REQUEST integration (`request`): the merge request binds task, requested commit, source and target
branch and the target revision seen at request time; it never creates an intent. The controller (never an agent)
verifies the exact merge tree (asmh.verify.integration), then `authorise` runs the complete `merge_decision` and, if
it is clean, records the MERGE intent through asmh.core `submit_intent` with the binding {task, commit, evidence ids +
digest, target branch + revision, tested tree, integration record digest, policy version}. The side-effect executor's
claim (I01) calls `intent_authorization_guard`, which re-runs the SAME merge_decision and requires the same binding,
so a moved head, retired evidence, a new mandatory obligation, a revoked dependency or a policy change between
authorisation and the call stops the merge. After the call `reconcile` compares the merged tree with the tested tree.

Facts come from their owners through `MergeChecks` (every check is required; a missing one refuses, fail closed):
task state and frozen candidate (scheduler), the obligation outcome (asmh.verify verification_outcome over current
evidence), the evidence records (evidence store), open trajectory violations (monitor), undeclared dependencies
(dependency admission), the constraint graph over the merge tree, product validation of the merge tree (C13.24, K04),
and the policy decision and version.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Conflict, Outage, PolicyDenied, TreeRefused, ValidationError, new_id, record_digest, submit_intent, thaw
from asmh.schemas import k5
from asmh.sched.integration import intake
from asmh.sched.nversion import unselected
from asmh.security.api import FOREIGN_MANIFESTS, foreign_manifest
from asmh.security.api import INTEGRATION_CONTROLLER as SOURCE_CONTROLLER
from asmh.verify.api import CONTROLLER as VERIFY_CONTROLLER
from asmh.verify.api import IntegrationVerification, Reason, Reconciliation, integration_status, reconcile
from asmh.core.api import workdirs

# One identity for the controller everywhere: the actor of its records and intents is the identity B's protected
# branch guard accepts as the writer of source provenance.
INTEGRATION_CONTROLLER = {"id": SOURCE_CONTROLLER, "kind": "service"}
REQUIRED_CHECKS = ("task", "obligations", "evidence", "trajectory_open", "undeclared_dependencies",
                   "constraint_graph", "product_validation", "policy_allows", "policy_version")


DEPS_FILE = "asmh.deps.json"           # B's product dependency declaration (asmh-deps/1)
# review CP16-04: any of these in a merge tree declares product dependencies that need admission (the fallback when no
# dependency controller is composed refuses them all; B's controller decides otherwise). One list, B's (SEC-12: this
# module kept its own copy of the names and the pattern).
DEPENDENCY_MANIFESTS = (DEPS_FILE, "pyproject.toml", *sorted(FOREIGN_MANIFESTS))


def is_dependency_manifest(path: str, read: Callable[[str], bytes | None] | None = None) -> bool:
    return path.rsplit("/", 1)[-1] in (DEPS_FILE, "pyproject.toml") or foreign_manifest(path, read)


@dataclass
class MergeChecks:
    task: Callable[[str], Mapping]                        # -> {"state", "candidate"}
    obligations: Callable[[str], Any]                     # -> VerificationOutcome (outcome, reasons)
    evidence: Callable[[str], list]                       # -> [{"id", "outcome", "current", "candidate", ...}]
    trajectory_open: Callable[[str], list]                # -> open MANDATORY trajectory violations
    undeclared_dependencies: Callable[[str], list]        # -> imports never admitted
    # (task, tree, candidate commit, target revision) -> "PASS" | other | None (no constraints)
    constraint_graph: Callable[[str, str, str, str], str | None]
    product_validation: Callable[[str, str], tuple]       # (task, tree) -> (ok: bool, reason, session ref | None)
    policy_allows: Callable[[str, str], bool]             # (kind, target branch)
    policy_version: Callable[[], str]
    # the isolation class the task's verification ran under (review D7; recorded, not yet a requirement): optional
    isolation: Callable[[str], str] | None = None
    # review CP16-04 (with B): problems of the product dependencies declared in the EXACT merge tree, given as
    # (task id, directory holding that tree's files) (asmh.deps.json covered by current product-scope admissions;
    # foreign manifests refused); [] = OK. None = no dependency controller
    # composed: then only a merge tree that declares no dependency at all (no asmh.deps.json, no package manifest)
    # may merge, since it has nothing to admit; any declaration is refused (fail closed)
    dependencies: Callable[[str, str], list] | None = None
    # S2.2.3 (FR-AC-03): (task, tree, merge request) -> coded Reasons why a target the QUALITY gate measures is not met on the tree
    quality_targets: Callable[..., list] | None = None
    # S3.1.1 (FR-IN-02): (task, candidate, target revision) -> coded Reasons (HOST_*) why the repository host's pull request may not be merged
    # yet; [] = nothing speaks against it. None = the project has no repository host
    host: Callable[[str, str, str], list] | None = None
    # S4.5.4 (FR-AD-05): (task, candidate, merge tree) -> coded Reasons (LICENSED_CODE_COPIED, LICENCE_CHECK_ERROR) why what the change adds or
    # changes against its target may copy code of a licence the approved policy does not permit; [] = nothing. None = before phase 4;
    # from phase 4 on it refuses every merge
    licences: Callable[[str, str, str], list] | None = None

    def missing(self) -> list[str]:
        return [n for n in REQUIRED_CHECKS if not callable(getattr(self, n, None))]


@dataclass
class MergeRequest:
    id: str
    task: str
    requested_commit: str
    source_branch: str
    target_branch: str
    target_revision_at_request: str
    status: str = "AWAITING_VERIFICATION"     # AUTHORISED | REFUSED | MERGED | MISMATCH | EVIDENCE_NOT_CURRENT |
    #                                           SUPERSEDED | INTENT_ABORTED (cp22 Fverify-02: bound of aborted intents)
    intent: str | None = None
    binding: dict | None = None
    refusal: list = field(default_factory=list)
    integration: IntegrationVerification | None = None
    reconciliation: Any = None
    version: int = 0                          # version of the stored record (0: not stored yet)
    fetched: dict | None = None               # the candidate commit brought into the host {branch, commit, created, source}
    owner_rounds: int = 0                     # SW3-04: how often the owner's GRANT opened this stopped request again

    def as_data(self) -> dict:
        rc = self.reconciliation
        return {"task": self.task, "requested_commit": self.requested_commit, "source_branch": self.source_branch,
                "target_branch": self.target_branch, "target_revision_at_request": self.target_revision_at_request,
                "status": self.status, "intent": self.intent, "binding": self.binding, "refusal": list(self.refusal),
                "integration": None if self.integration is None else
                {"record": self.integration.record, "run_outcome": self.integration.run_outcome,
                 # CR-0030: the integration verification attempt (per-test identities, signed evidence) and the
                 # prospective merge commit it ran on; absent when none was recorded
                 **({"attempt_id": self.integration.attempt_id, "commit": self.integration.commit}
                    if self.integration.attempt_id else {})},
                "reconciliation": None if rc is None else {"status": rc.status, "tested_tree": rc.tested_tree,
                                                           "merged_tree": rc.merged_tree,
                                                           "merge_commit": rc.merge_commit,
                                                           "problems": list(rc.problems)},
                "fetched": self.fetched, **({"owner_rounds": self.owner_rounds} if self.owner_rounds else {})}

    @classmethod
    def from_record(cls, rid: str, version: int, d: Mapping) -> "MergeRequest":
        iv = d.get("integration")
        rc = d.get("reconciliation")
        return cls(rid, d["task"], d["requested_commit"], d["source_branch"], d["target_branch"],
                   d["target_revision_at_request"], d["status"], d.get("intent"),
                   thaw(d["binding"]) if d.get("binding") else None, list(d.get("refusal") or []),
                   IntegrationVerification(thaw(iv["record"]), iv["run_outcome"], attempt_id=iv.get("attempt_id"),
                                           commit=iv.get("commit")) if iv else None,
                   Reconciliation(**dict(thaw(rc), problems=tuple((rc or {}).get("problems") or ())))
                   if rc else None, version,
                   thaw(d["fetched"]) if d.get("fetched") else None, int(d.get("owner_rounds") or 0))


BASELINE_RECORD = "verified_baseline"
OPEN_INTENT_STATES = frozenset({"INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH"})   # not CONFIRMED/RECONCILED/ABORTED
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"           # git's empty tree (sha1)


# Cold review N3-07 / N4-03: which merge_decision reasons are inherent to the candidate (the task must go back to
# planning: a new candidate is needed) and which wait for something outside it (a human review, the target or an intent
# to settle, the re-integration the worker redoes, evidence or policy currency). Decided by each reason's CODE
# (asmh.verify.api Reason), never by its wording; a reason without a code, or with a code not named here, is a WAIT
# (fail closed: nothing merges, nothing is rebuilt; the worker reports it every round). A WAIT on a reason that never
# clears (for example "policy denies MERGE to this branch") stays a wait the worker reports every round; the trial
# classifies such a project STALLED and the owner decides (cold review 4 notes).
PLAN, WAIT = "PLAN", "WAIT"
REASON_KINDS: Mapping[str, str] = {
    "TASK_NOT_SUCCEEDED": WAIT,
    "CANDIDATE_NOT_CURRENT": WAIT,          # superseded requests are closed before (supersession); never planning
    "OBLIGATIONS_FAIL": PLAN,
    "OBLIGATIONS_INCOMPLETE": WAIT,
    "TARGET_MISSING": WAIT,
    "TARGET_MOVED": WAIT,
    "TRAJECTORY_OPEN": WAIT,
    "POLICY_DENIES": WAIT,
    "J03_FAILED": PLAN,
    "J03_MISSING": WAIT, "J03_OTHER_CANDIDATE": WAIT, "J03_STALE": WAIT, "J03_NOT_PASS": WAIT,
    "J03_TREE_DIFFERS": WAIT,
    "J03_UNDECIDED": WAIT,                  # cp22 Fverify-05: the verifier's gap; the worker re-verifies (bounded)
    "UNDECLARED_DEPENDENCIES": PLAN,
    "DEPENDENCIES_NOT_ADMITTED": PLAN,
    "DEPENDENCY_CHECK_ERROR": WAIT,
    "NO_DEPENDENCY_CONTROLLER": WAIT,
    "CONSTRAINT_GRAPH_FAIL": PLAN,
    "CONSTRAINT_GRAPH_NOT_PASS": WAIT,
    "CONSTRAINT_TREE_UNREADABLE": PLAN,      # a rule covers what the merge tree only points at (a dangling link, a submodule)
    "PV_SESSION_FAILED": PLAN,
    "PV_NOT_PASS": WAIT, "PV_NO_SESSION": WAIT, "PV_NO_MANIFEST": WAIT, "PV_MANIFEST_NOT_CURRENT": WAIT,
    "PV_SIGNERS_UNAVAILABLE": WAIT,          # EV2-01: the protected QA signer register cannot be read now
    "PV_ENVIRONMENT_UNAVAILABLE": WAIT,      # checkpoint 23 Fverify-04: an image of the PV environment cannot be inspected
    "PV_NO_TREE": WAIT,
    "QUALITY_TARGET_MISSED": PLAN,
    "ARCHITECTURE_RULE_BROKEN": PLAN,        # CR-0078: by this change, not what the target branch already broke
    "ARCHITECTURE_NOT_CHECKED": WAIT,
    "QUALITY_NOT_MEASURED": WAIT,
    "QUALITY_TREE_NOT_MEASURABLE": PLAN,     # S2.2.3: this tree has no value for the target, whoever counts it again
    "GATE_NOT_SIGNED": WAIT,                 # the verification controller's service signed no evaluation of the merge tree yet
    "EVIDENCE_NOT_PASS": PLAN,
    "NO_EVIDENCE": WAIT,
    "INTENTS_UNRECONCILED": WAIT,
    # S3.1.1: what the repository host says about the pull request (asmh.api.integrations HOST_REASONS; a test holds both equal)
    "HOST_PR_MISSING": WAIT, "HOST_PR_CLOSED": PLAN, "HOST_HEAD_MOVED": WAIT, "HOST_BEHIND": WAIT, "HOST_CONFLICT": PLAN,
    "HOST_AUTOMATION_CHANGED": PLAN, "HOST_PROTECTION": WAIT, "HOST_CHECK_WAITING": WAIT, "HOST_CHECK_FAILED": PLAN,
    "HOST_CHECK_UNDECIDED": WAIT, "HOST_OWNERS_UNREADABLE": WAIT, "HOST_APPROVAL_MISSING": WAIT, "HOST_CHANGES_REQUESTED": PLAN,
    "HOST_UNREACHABLE": WAIT,
    "LICENSED_CODE_COPIED": PLAN,            # S4.5.4: the candidate itself holds the copy
    "LICENCE_CHECK_ERROR": WAIT,             # the index cannot be built now, or no approved policy is there to judge
    "NVERSION_NOT_SELECTED": WAIT,           # FR-TG-11: a candidate of an N-version group before, or without, its selection
}
# reasons that wait for a named person on the repository host: such a round is not counted as one without progress
HOST_HUMAN_WAITS = frozenset({"HOST_APPROVAL_MISSING", "HOST_PROTECTION", "HOST_OWNERS_UNREADABLE"})
# cp22 Fverify-02: MERGE intents of one merge request that may end ABORTED (nothing merged) before the request is closed
# INTENT_ABORTED with an incident (project held, owner escalation) instead of being authorised again
MAX_ABORTED_INTENTS = 3
# a task in one of these states will never be verified again: its open merge requests are superseded
TASK_ENDED_UNMERGED = frozenset({"CANCELLED", "INVALIDATED", "FAILED_TERMINAL"})


class MergeNotReady(PolicyDenied):
    """Not authorised YET (N3-07): every reason is a WAIT; the merge request stays AWAITING_VERIFICATION."""


class MergeSuperseded(PolicyDenied):
    """N4-03: the request is no longer for its task's current candidate (a newer candidate replaced it, or the task
    ended unmerged): it is closed SUPERSEDED. Nothing goes back to planning and no integration return is counted."""


def refusal_kind(reason: str) -> str:
    """PLAN (inherent to the candidate: back to planning) or WAIT, by the reason's code (REASON_KINDS)."""
    return REASON_KINDS.get(getattr(reason, "code", None) or "", WAIT)


@dataclass(frozen=True)
class BaselineSources:
    """What a verified baseline needs beyond the merge itself (composed by A): the project's config digest, the capability
    register digest, and the candidate's build artifacts {ref: digest}."""
    config_digest: Callable[[str], str]                           # project id -> sha256 digest
    capability_register_digest: Callable[[str], str]              # project id -> sha256 digest
    build_artifacts: Callable[[str, str], Mapping[str, str]]      # (task id, candidate commit) -> {ref: digest}
    # checkpoint 24 round 4 (S1.17.5, FR-POL-13): (project id, merge commit, merge binding) -> the configuration
    # baseline recorded for the merge (code, requirements, compilation, dependency lock, policy, environments, tools
    # together; B's ConfigurationBaselines). None: not composed (the verified baseline then names none)
    configuration: Callable[[str, str, Mapping], Mapping] | None = None


def latest_verified_baseline(engine, project_id: str) -> dict | None:
    """The project's most recent record:verified_baseline (highest sequence), or None (no verified increment yet)."""
    with engine.store.read() as u:
        recs = [thaw(p.data) | {"id": p.entity_id} for p in u.projections.list(f"record:{BASELINE_RECORD}")
                if p.data.get("project_id") == project_id]
    last = max(recs, key=lambda d: d["sequence"], default=None)
    first = next((r for r in recs if r.get("intake") == intake.KIND), None)
    return last if last is None or first is None else last | {"begins": first["commit"]}      # CR-0151: what came before it is no part of the product


class IntegrationController:
    def __init__(self, host, checks: MergeChecks, *, engine, project_id: str,
                 open_incident: Callable[[dict], None], baseline: BaselineSources | None = None):
        if checks.missing():
            raise ValidationError(f"merge checks missing: {checks.missing()} (fail closed)")
        self.host, self.checks, self.engine, self.project_id = host, checks, engine, project_id
        self.open_incident = open_incident
        self.baseline = baseline
        self.waits: Any = None                       # CR-0151: the owner's questions, composed by the verification plane
        self.repository_host_of: Callable[[str], Any] | None = None      # CR-0151: project -> its code host, which says what repository it is
        self._cache: dict[str, MergeRequest] = {}

    @property
    def blocked_promotion(self) -> set[str]:
        """Target branches with a MISMATCH reconciliation: promotion stays blocked (derived from stored records)."""
        return {m.target_branch for m in self.requests.values() if m.status == "MISMATCH"}

    # ------------------------------------------------------------------ storage (event log via put_record)
    @property
    def requests(self) -> dict[str, MergeRequest]:
        """Merge requests by id; with an engine they are read from the store (the event log is the truth)."""
        if self.engine is None:
            return self._cache
        with self.engine.store.read() as u:
            return {p.entity_id: MergeRequest.from_record(p.entity_id, p.version, thaw(p.data))
                    for p in u.projections.list("record:merge_request")}

    def project_requests(self) -> dict[str, MergeRequest]:
        """This controller's project's merge requests (the stored record carries the project)."""
        if self.engine is None:
            return dict(self._cache)
        with self.engine.store.read() as u:
            return {p.entity_id: MergeRequest.from_record(p.entity_id, p.version, thaw(p.data))
                    for p in u.projections.list("record:merge_request") if p.data.get("project_id") == self.project_id}

    def _get(self, mr_id: str) -> MergeRequest | None:
        if self.engine is None:
            return self._cache.get(mr_id)
        with self.engine.store.read() as u:
            p = u.projections.get("record:merge_request", mr_id)
        return None if p is None else MergeRequest.from_record(mr_id, p.version, thaw(p.data))

    def _put(self, mr: MergeRequest, note: str) -> None:
        if self.engine is None:
            self._cache[mr.id] = mr
            return
        p = self.engine.put_record("merge_request", mr.id, mr.as_data(), project_id=self.project_id,
                                   actor=INTEGRATION_CONTROLLER, idempotency_key=f"{note}:{mr.version}",
                                   expected_version=mr.version)
        mr.version = p.version
        if mr.integration is not None and note == "integration":
            r = mr.integration.record
            self.engine.put_record("integration_verification", new_id("art"),
                                   {"record": r, "digest": mr.integration.digest, "merge_request": mr.id,
                                    **({"attempt_id": mr.integration.attempt_id, "commit": mr.integration.commit}
                                       if mr.integration.attempt_id else {})},
                                   project_id=self.project_id,
                                   actor=INTEGRATION_CONTROLLER, idempotency_key=mr.integration.digest)

    # ------------------------------------------------------------------ builder side: request only
    def request(self, task_id: str, proposal: Mapping, *, requester: Mapping) -> str:
        k5().validate("proposals/merge-request.schema.json", dict(proposal))
        if requester.get("kind") != "agent_role":
            raise PolicyDenied("merge.request is a builder proposal (agent role); controllers authorise instead")
        head = self.host.head(proposal["target_branch"])
        if head is None:
            raise ValidationError(f"target branch {proposal['target_branch']!r} does not exist on the host")
        problems = self.request_problems(proposal)
        if problems:
            raise PolicyDenied("merge.request refused: " + "; ".join(problems), issues=problems)
        mr = MergeRequest(new_id("art"), task_id, proposal["commit"], proposal["source_branch"],
                          proposal["target_branch"], head)
        self._put(mr, "request")
        return mr.id

    def request_problems(self, proposal: Mapping) -> list[str]:
        """Run 29: what ``bring_candidate`` would refuse deterministically, refused when the builder proposes (its run is
        still live and can fix it) instead of after the task SUCCEEDED. The workspace's own content is checked only at
        bring_candidate (the controller does not read the builder's workspace here)."""
        src, tgt, sha = proposal.get("source_branch"), proposal.get("target_branch"), proposal.get("commit")
        if src == tgt:
            return [f"the source branch is the target branch {tgt!r}: commit the work on a branch of its own (for "
                    f"example task/<task id>) and request merging that branch into {tgt!r}"]
        if not hasattr(self.host, "branch_name_ok"):
            return []
        if not self.host.branch_name_ok(src):
            return [f"{src!r} is not a valid git branch name"]
        cur = self.host.head(src)
        if cur is not None and cur != sha:
            return [f"branch {src!r} already exists on the repository host at {cur[:12]}, not the requested commit "
                    f"{str(sha)[:12]}: use a new branch name"]
        head = self.host.head(tgt)
        if head is not None and self.host.is_commit(sha) and self.host.is_ancestor(sha, head):
            return [f"commit {str(sha)[:12]} is in {tgt!r} already, so there is nothing to merge: commit the change of this task first"]
        return []

    # ------------------------------------------------------------------ candidate commit into the host
    def bring_candidate(self, mr_id: str, source: Any) -> dict:
        """Fetch exactly the requested commit from the builder's workspace repository ``source`` into the host as the
        request's source branch (GitHost.fetch_commit) and record it on the merge request. A request whose source branch
        is its target is refused; a refused fetch (commit missing, branch at another commit) refuses the request."""
        mr = self._get(mr_id)
        if mr is None:
            raise ValidationError(f"unknown merge request {mr_id}")
        try:
            problems = self.request_problems({"source_branch": mr.source_branch, "target_branch": mr.target_branch,
                                              "commit": mr.requested_commit})
            if problems:
                raise PolicyDenied(problems[0])
            got = dict(self.host.fetch_commit(source, mr.requested_commit, mr.source_branch))
        except (Conflict, ValidationError, PolicyDenied) as e:
            mr.status, mr.refusal = "REFUSED", [f"candidate commit not brought into the host: {e.detail}"]
            self._put(mr, "refused")
            raise PolicyDenied("merge request refused", issues=mr.refusal) from e
        mr.fetched = dict(got, source=str(source))
        self._put(mr, "fetched")
        return mr.fetched

    # ------------------------------------------------------------------ integration verification (J03)
    def record_integration(self, mr_id: str, iv: IntegrationVerification) -> None:
        mr = self._get(mr_id)
        if mr is None:
            raise ValidationError(f"unknown merge request {mr_id}")
        r = iv.record
        if (r["merge_request"], r["task"], r["candidate"], r["target_branch"]) != \
                (mr_id, mr.task, mr.requested_commit, mr.target_branch):
            raise ValidationError("integration verification is for another merge request")
        if r["produced_by"]["principal"] != VERIFY_CONTROLLER:
            raise PolicyDenied("integration verification must come from the verification controller")
        mr.integration = iv
        self._put(mr, "integration")

    # ------------------------------------------------------------------ the decision (authorise and I01)
    def _declarations(self, tree: str) -> list[str]:
        """Dependency declarations (asmh.deps.json, package manifests) anywhere in the exact merge tree."""
        read = self.host.file_reader(tree)
        return [p for p in self.host.tree_paths(tree) if is_dependency_manifest(p, read)]

    def _dependency_problems(self, c: MergeChecks, task_id: str, tree: str) -> tuple[list, bool]:
        """The composed dependency check on a fresh export of the exact merge tree: (problems, whether the check itself
        failed to run); any failure is a problem (a failed check waits, it says nothing about the candidate)."""
        d = Path(workdirs.make("merge-tree"))
        try:
            self.host.export_tree(tree, d / "tree")
            return list(c.dependencies(task_id, d / "tree")), False
        except Outage:              # SW2-04: the package index is down: no decision on this request is taken now
            raise
        except TreeRefused as e:    # V-RD-04: what the tree holds, so a finding about the candidate and no failed check
            return [f"the merge tree is refused: {e}"], False
        except (AsmhError, OSError) as e:
            return [f"the dependency check of the merge tree failed ({type(e).__name__}: {e}) (fail closed)"], True
        finally:
            workdirs.remove_tree(d)

    def merge_decision(self, mr_id: str) -> tuple[list[str], dict]:
        mr = self._get(mr_id)
        if mr is None:
            return [f"unknown merge request {mr_id}"], {}
        c, E = self.checks, []
        t = c.task(mr.task) or {}
        if t.get("state") != "SUCCEEDED":
            E.append(Reason("TASK_NOT_SUCCEEDED", f"candidate task {mr.task} is {t.get('state')}, not SUCCEEDED after "
                                                  "independent verification"))
        if mr.requested_commit != t.get("candidate"):
            E.append(Reason("CANDIDATE_NOT_CURRENT", "requested commit is not the frozen, verified candidate"))
        if self.engine is not None and (why := unselected(self.engine, self.project_id, mr.task)):
            E.append(Reason("NVERSION_NOT_SELECTED", why))
        ob = c.obligations(mr.task)
        if getattr(ob, "outcome", None) != "PASS":
            # inherent only when current evidence of a mandatory obligation is not PASS; missing or no-longer-current
            # evidence (revoked, stale) waits for re-verification
            E.append(Reason("OBLIGATIONS_FAIL" if getattr(ob, "failing", ()) else "OBLIGATIONS_INCOMPLETE",
                            f"verification evidence incomplete or failing for the candidate: "
                            f"{list(getattr(ob, 'reasons', []))}"))
        head = self.host.head(mr.target_branch)
        if head is None:
            E.append(Reason("TARGET_MISSING", f"target branch {mr.target_branch!r} does not exist on the repository host"))
        # A's cp21 composed multi-task test: a target that moved since the request is fine once the integration
        # verification (J03) was redone on the CURRENT head (integration_current below checks its revision and Git's
        # merge tree); the binding names that head and reconcile checks it is the merge's first parent
        iv_rev = mr.integration.record.get("target_revision") if mr.integration is not None else None
        if head != mr.target_revision_at_request and iv_rev != head:
            E.append(Reason("TARGET_MOVED", f"target branch moved ({mr.target_revision_at_request[:12]} -> "
                                            f"{str(head)[:12]}); re-integrate and re-verify against the current revision"))
        open_v = c.trajectory_open(mr.task)
        if open_v:
            E.append(Reason("TRAJECTORY_OPEN", f"MANDATORY trajectory constraint failed and is not reviewed: {open_v} "
                                               "(SR-26)"))
        if not c.policy_allows("MERGE", mr.target_branch):
            E.append(Reason("POLICY_DENIES", "policy denies MERGE to this branch"))
        ok, why = integration_status(mr.integration, self.host, candidate=mr.requested_commit)
        if not ok:
            E.append(why)
        tree = mr.integration.record["tree"] if ok else None
        und = c.undeclared_dependencies(mr.task)
        if und:
            # checkpoint 24 (AT-FR-TG-12, AU7-H08n2): when the check could not run (no frozen candidate yet, no reader,
            # the changes unreadable: the port marks those DEPENDENCY_CHECK_ERROR) it is a wait, never a refusal
            # inherent to the candidate (N3-07); only packages found undeclared refuse it
            errored = not t.get("candidate") or all(getattr(u, "code", None) == "DEPENDENCY_CHECK_ERROR" for u in und)
            E.append(Reason("DEPENDENCY_CHECK_ERROR" if errored else "UNDECLARED_DEPENDENCIES",
                            f"C19.5/P17: the candidate imports packages never admitted as product dependencies: {und}"))
        if tree and c.dependencies is not None:
            dep, errored = self._dependency_problems(c, mr.task, tree)
            if dep:
                E.append(Reason("DEPENDENCY_CHECK_ERROR" if errored else "DEPENDENCIES_NOT_ADMITTED",
                                f"C19.5/FR-RL-01: dependencies of the merge tree are not admitted: {dep}"))
        elif tree:
            E += [Reason("NO_DEPENDENCY_CONTROLLER", f"C19.5/FR-RL-01: {p} declares dependencies but no dependency "
                                                     "controller is composed (fail closed)")
                  for p in self._declarations(tree)]
        cg = c.constraint_graph(mr.task, tree, mr.requested_commit, mr.integration.record["target_revision"]) if tree else None
        if cg is not None and cg != "PASS":
            E.append(Reason("CONSTRAINT_GRAPH_FAIL" if cg == "FAIL" else "CONSTRAINT_GRAPH_NOT_PASS" if not str(cg).startswith("UNREADABLE")
                            else "CONSTRAINT_TREE_UNREADABLE",
                            f"P13/FR-RQ-09: constraint graph over the merge tree is {cg}"))
        if tree and c.quality_targets is not None:
            E += c.quality_targets(mr.task, tree, mr_id)
        if tree and c.host is not None:
            E += c.host(mr.task, mr.requested_commit, head)
        if tree and c.licences is not None:
            E += c.licences(mr.task, mr.requested_commit, tree)
        elif tree and self.engine is not None and self.engine.enabled_phase >= 4:
            E.append(Reason("LICENCE_CHECK_ERROR", "FR-AD-05: no licence check of the change is composed (fail closed)"))
        pv_ok, pv_why, pv_ref = c.product_validation(mr.task, tree) if tree else (False, "no tested tree", None)
        if tree and not pv_ok:
            E.append(Reason(getattr(pv_why, "code", None) or "PV_NOT_PASS", f"FR-VR-37/K04: {pv_why}"))
        ev = sorted((e for e in c.evidence(mr.task) if e.get("current") and e.get("candidate") == t.get("candidate")),
                    key=lambda e: e["id"])
        bad = sorted(e.get("obligation_id", e["id"]) for e in ev if e.get("outcome") != "PASS")
        if bad:
            E.append(Reason("EVIDENCE_NOT_PASS", f"C13.2/G22: current evidence of the candidate is not PASS: {bad}"))
        if not ev:
            E.append(Reason("NO_EVIDENCE", "no current evidence for the candidate"))
        unrec = self.unreconciled_intents(mr.target_branch, mr_id)
        if unrec != 0:
            E.append(Reason("INTENTS_UNRECONCILED", f"{unrec if unrec > 0 else 'an unknown number of'} side-effect "
                                                    f"intents on {mr.target_branch} are not reconciled (merge policy: "
                                                    "reconcile first)"))
        ctx = {"task": mr.task, "commit": mr.requested_commit, "evidence": [e["id"] for e in ev],
               "evidence_digest": record_digest([thaw(e) for e in ev]), "target_branch": mr.target_branch,
               "target_revision": head, "policy_version": c.policy_version(), "tree": tree,
               "integration": {"digest": mr.integration.digest, **({"attempt_id": mr.integration.attempt_id, "commit": mr.integration.commit}
                                                                       if mr.integration.attempt_id and mr.integration.commit else {})} if ok else None, "product_validation": pv_ref,
               "isolation": (c.isolation(mr.task) if c.isolation else None) or "UNDECLARED",
               "unreconciled_intents": unrec, "merge_request": mr_id}
        return E, ctx

    def unreconciled_intents(self, target: str, mr_id: str) -> int:
        """B's merge policy input (P01): this project's side-effect intents on ``target`` that are not settled
        (INTENDED, EXECUTING, UNKNOWN, MISMATCH), from committed state. The intent of this merge request itself is not
        counted (it is INTENDED between authorisation and its I01 claim). No engine: unknown -> refused by authorise."""
        if self.engine is None:
            return -1
        mine = f"merge-request:{mr_id}"
        with self.engine.store.read() as u:
            rows = list(u.projections.list("side_effect_intent"))
        return sum(1 for p in rows if p.state in OPEN_INTENT_STATES and p.data.get("project_id") == self.project_id
                   and p.data.get("target") == target and p.data.get("origin") != mine)

    def superseded(self, mr_id: str) -> str | None:
        """N4-03: why the request is no longer for its task's current candidate, or None. Superseded when the task now
        holds another candidate (a rebuild produced a newer commit: only a request of the CURRENT candidate can go to
        planning) or the task ended without merging (CANCELLED, INVALIDATED, FAILED_TERMINAL). A task with no
        candidate recorded yet is not decided here (the request waits)."""
        mr = self._get(mr_id)
        if mr is None:
            return None
        t = self.checks.task(mr.task) or {}
        if t.get("state") in TASK_ENDED_UNMERGED:
            return f"task {mr.task} is {t.get('state')}: it will not be verified again"
        cand = t.get("candidate")
        if cand and cand != mr.requested_commit:
            return (f"task {mr.task}'s current candidate is {str(cand)[:12]}, not the requested commit "
                    f"{str(mr.requested_commit)[:12]}")
        return None

    def supersede(self, mr_id: str, why: str) -> None:
        """Close an AWAITING_VERIFICATION request as SUPERSEDED (see ``superseded``); recorded with the reason."""
        mr = self._get(mr_id)
        if mr is None or mr.status != "AWAITING_VERIFICATION":
            return
        mr.status, mr.refusal = "SUPERSEDED", [why]
        self._put(mr, "superseded")

    def authorise(self, mr_id: str) -> str:
        """The trusted controller's authorisation; returns the MERGE intent id. Refused for good (REFUSED,
        PolicyDenied) only when a reason is inherent to the candidate (refusal_kind PLAN); otherwise MergeNotReady (a PolicyDenied)
        with the reasons and the request stays AWAITING_VERIFICATION (N3-07)."""
        mr = self._get(mr_id)
        if mr is None:
            raise ValidationError(f"unknown merge request {mr_id}")
        if mr.status == "AUTHORISED":
            raise Conflict(f"merge request {mr_id} is already authorised ({mr.intent})")
        why = self.superseded(mr_id)
        if why:
            self.supersede(mr_id, why)
            raise MergeSuperseded("merge request superseded", issues=[why])
        E, bind = self.merge_decision(mr_id)
        if E and all(refusal_kind(e) == WAIT for e in E):
            # N3-07: nothing inherent to the candidate: the request stays open and the worker waits
            raise MergeNotReady("merge not authorised yet", issues=E)
        if E:
            mr.status, mr.refusal = "REFUSED", E
            self._put(mr, "refused")
            raise PolicyDenied("merge not authorised", issues=E)
        # cp22 Fverify-02: the idempotency key carries how many MERGE intents of this request were ABORTED (counted
        # from committed intents, so a restart counts the same): an authorisation after an aborted intent is a NEW
        # intent, never the dead one again (crash between submit_intent and the AUTHORISED record: the drained intent
        # is refused at I01 and aborted; the next round must not bind the request to it)
        aborted = self.aborted_intents(mr_id)
        key = record_digest(bind) if not aborted else record_digest({"binding": bind, "after_aborted": aborted})
        iid = submit_intent(self.engine, "MERGE", mr.target_branch, bind, project_id=self.project_id,
                            actor=INTEGRATION_CONTROLLER, origin=f"merge-request:{mr_id}", idempotency_key=key)
        mr.status, mr.intent, mr.binding = "AUTHORISED", iid, bind
        self._put(mr, "authorised")
        return iid

    def aborted_intents(self, mr_id: str) -> list[str]:
        """The MERGE intents of request ``mr_id`` that ended ABORTED (I05 observed not done, I08 refused at the I01
        claim): nothing merged for them. From committed state; no engine: none."""
        if self.engine is None:
            return []
        mine = f"merge-request:{mr_id}"
        with self.engine.store.read() as u:
            return sorted(p.entity_id for p in u.projections.list("side_effect_intent")
                          if p.state == "ABORTED" and p.data.get("origin") == mine
                          and p.data.get("project_id") == self.project_id)

    def intent_aborted(self, mr_id: str) -> dict:
        """cp22 Fverify-02: the AUTHORISED request's MERGE intent ended ABORTED, so nothing merged (the I01 recheck
        refused the claim: evidence retired, policy changed, head moved; or the reconciler saw the call not done).
        The request goes back to AWAITING_VERIFICATION (binding and intent cleared, the abort kept in ``refusal``), so
        the worker integrates and authorises it again under a new intent. Bounded: once MAX_ABORTED_INTENTS intents of
        the request were aborted, the request is closed INTENT_ABORTED and an incident holds the project and escalates
        to the owner (nothing is retried around the I01 check). Returns {"action", "intent", "reason"}."""
        mr = self._get(mr_id)
        if mr is None or mr.status != "AUTHORISED":
            raise Conflict(f"merge request {mr_id} is not AUTHORISED")
        n = len(self.aborted_intents(mr_id))
        why = (f"MERGE intent {mr.intent} ABORTED: nothing merged ({n} of "
               f"{MAX_ABORTED_INTENTS * (1 + mr.owner_rounds)} aborted intents)")
        if n >= MAX_ABORTED_INTENTS * (1 + mr.owner_rounds):       # SW3-04: each owner GRANT allows one more round
            self.open_incident({"kind": "MERGE_INTENT_ABORTED", "target_branch": mr.target_branch,
                                "merge_request": mr_id, "intent": mr.intent, "aborted_intents": n})
            mr.status, mr.refusal = "INTENT_ABORTED", [why, "the bound of aborted MERGE intents is spent; the owner "
                                                       "decides"]
            self._put(mr, "intent-aborted")
            return {"action": "ESCALATED", "intent": mr.intent, "reason": "; ".join(mr.refusal)}
        prior = mr.intent
        mr.status, mr.intent, mr.binding, mr.refusal = "AWAITING_VERIFICATION", None, None, [why]
        self._put(mr, f"reauthorise-{n}")
        return {"action": "REAUTHORISE", "intent": prior, "reason": why}

    def reopen(self, mr_id: str, *, approval: str) -> None:
        """SW3-04, V-H2-02: the owner GRANTED the escalation (``approval``) of a stopped request: it goes back to
        AWAITING_VERIFICATION without intent, binding or integration verification, so the worker integrates, verifies and
        authorises it from the start on the current target. Every check of the merge decision is made again; the grant
        only allows the round, it never stands in for one."""
        mr = self._get(mr_id)
        if mr is None or mr.status not in ("REFUSED", "INTENT_ABORTED", "MISMATCH", "EVIDENCE_NOT_CURRENT"):
            raise Conflict(f"merge request {mr_id} is not stopped")
        mr.refusal = [f"opened again by the owner's decision {approval}", *mr.refusal][:10]
        mr.status, mr.intent, mr.binding, mr.integration = "AWAITING_VERIFICATION", None, None, None
        mr.owner_rounds += 1
        self._put(mr, f"owner-round-{approval}")

    def outside_commit(self, mr: "MergeRequest") -> str | None:
        """CORE2-10: the head of the target branch when it is a commit this controller did not put there (neither a
        verified baseline, the accepted intake state included, nor a merge it reconciled), else None. No baseline
        recorded: nothing to compare with, None."""
        if self.engine is None:
            return None
        with self.engine.store.read() as u:
            known = {p.data.get("commit") for p in u.projections.list(f"record:{BASELINE_RECORD}")
                     if p.data.get("project_id") == self.project_id
                     and p.data.get("target_branch", mr.target_branch) == mr.target_branch}
        if not known:
            return None
        known |= {r.reconciliation.merge_commit for r in self.project_requests().values() if r.reconciliation is not None}
        head = self.host.head(mr.target_branch)
        return head if head is not None and head not in known else None

    def recheck(self, binding: Mapping) -> list[str]:
        """I01 intent_authorization_current for MERGE: the whole decision again, and the same binding."""
        mr_id = binding.get("merge_request")
        mr = self._get(mr_id) if isinstance(mr_id, str) else None
        if mr is None or mr.status != "AUTHORISED" or mr.binding is None:
            return ["MERGE intent not created by the integration controller for an authorised merge request"]
        if record_digest(thaw(binding)) != record_digest(mr.binding):
            return ["MERGE intent parameters differ from the controller's authorisation"]
        try:
            E, now = self.merge_decision(mr_id)
        except Outage as e:
            return [f"the merge decision cannot be taken again now: {e.detail}"]
        changed = [k for k in mr.binding if k != "merge_request" and record_digest(thaw(now.get(k))) !=
                   record_digest(mr.binding[k])]
        return E + [f"binding changed since authorisation: {changed}"] * bool(changed)

    def intent_authorization_guard(self, others: Callable | None = None) -> Callable:
        """Guard `intent_authorization_current` for the K2 I01 claim: MERGE intents are rechecked here; other kinds
        go to `others` (the release path's checker) or are refused when none is given."""
        def pred(ctx):
            data = thaw(ctx.entity.data)
            if data.get("kind") != "MERGE":
                return others(ctx) if others else (False, f"no authorisation checker for {data.get('kind')}")
            E = self.recheck(data.get("params") or {})
            return (not E), "; ".join(E) or "current"
        pred.__name__ = "intent_authorization_current"
        return pred

    # ------------------------------------------------------------------ after the call
    def reconcile(self, mr_id: str):
        """After the MERGE call (checkpoint 12 review D6): the merge commit carries exactly the tested tree and has
        exactly the authorised parents, and the evidence the authorisation bound is STILL current, signed and PASS
        (re-read from B's store now, never from the binding). Only then MERGED and a verified baseline; a tree or
        parent mismatch is MISMATCH, evidence revoked or stale since authorisation is EVIDENCE_NOT_CURRENT; both open
        an incident (the plane holds the project and escalates) and record no baseline."""
        mr = self._get(mr_id)
        b = mr.binding
        rc = reconcile(self.host, target_branch=mr.target_branch, tested_tree=b["tree"], intent_id=mr.intent,
                       open_incident=self.open_incident, parents=(b["target_revision"], b["commit"]))
        if rc.status == "MATCH":
            stale = self.evidence_problems(mr)
            if stale:
                rc = replace(rc, status="EVIDENCE_NOT_CURRENT", problems=tuple(stale))
                self.open_incident({"kind": "MERGED_EVIDENCE_NOT_CURRENT", "target_branch": mr.target_branch,
                                    "intent": mr.intent, "merge_commit": rc.merge_commit, "problems": stale})
        mr.reconciliation = rc
        mr.status = {"MATCH": "MERGED"}.get(rc.status, rc.status)
        self._put(mr, "reconciled")
        if mr.status == "MERGED" and self.baseline is not None and self.engine is not None:
            self.record_baseline(mr)
        return rc

    def evidence_problems(self, mr: MergeRequest) -> list[str]:
        """Why the evidence bound at authorisation is not current, authenticated PASS evidence of the candidate now."""
        b = mr.binding or {}
        rows = {e["id"]: e for e in self.checks.evidence(mr.task)}
        out = [] if b.get("evidence") else ["the authorisation bound no evidence"]
        for eid in b.get("evidence") or ():
            e = rows.get(eid)
            if e is None:
                out.append(f"{eid}: no longer among the candidate's evidence")
            elif not e.get("current"):
                out.append(f"{eid}: {e.get('status') or e.get('resolution') or 'not current'}")
            elif e.get("outcome") != "PASS" or e.get("candidate") != b.get("commit"):
                out.append(f"{eid}: outcome {e.get('outcome')} for {e.get('candidate')}")
        if not out and record_digest([thaw(rows[i]) for i in sorted(b["evidence"])]) != b.get("evidence_digest"):
            out.append("the bound evidence changed since authorisation (evidence digest)")
        return out

    @staticmethod
    def _integration_of(mr: MergeRequest) -> dict | None:
        """CR-0030: what the verified baseline names of the merge's integration verification (see record_baseline):
        the bound digest, plus the attempt and prospective commit when the bound record is the one recorded with them."""
        bound = (mr.binding or {}).get("integration")
        if not isinstance(bound, Mapping):
            return bound
        iv = mr.integration
        if iv is not None and iv.attempt_id and iv.commit and iv.digest == bound.get("digest") \
                and iv.record.get("tree") == (mr.reconciliation.tested_tree if mr.reconciliation else None):
            return dict(thaw(bound), attempt_id=iv.attempt_id, commit=iv.commit)
        return dict(thaw(bound))

    def record_intake_baseline(self, approval_id: str, *, approvals: Any, approval_problems: Callable[[Mapping], list],
                               target_branch: str = "main", delegate: Mapping[str, Any] | None = None) -> dict:
        """CR-0010 baseline 0: the repository state the OWNER accepted at intake, recorded as `record:verified_baseline`
        with sequence 0 (the first increment's warm start, FR-CX-05), as the integration controller.

        `approval_id` names the project's DISCOVERY approval; `approvals.record(id)` returns it (B's K5 approval view) and
        `approval_problems(record)` is B's currency check (composed by A; any problem refuses). The approval must be a
        GRANTED DISCOVERY approval of THIS project, decided by a human, whose binds hold the digest of the project's
        current discovery report. The commit is the brownfield report's `brownfield_baseline.repo_commit` (bound through
        the report digest) or, for greenfield, the head of `target_branch` in the project repository, which must be the
        control plane's empty initial commit (no parents, empty tree). evidence = [], basis = {kind OWNER_ACCEPTED_INTAKE,
        approval_id}. Idempotent (one sequence-0 record per project); refused once any baseline with sequence >= 1 exists.

        `delegate` (checkpoint 29; CR-0012 items 3 and 6, C1): the owner-delegated evaluation operator principal, passed
        by the composition ONLY when its CR-0012 check holds for this project (an evaluation project on the owner-approved
        protocol and rule). Its DISCOVERY decision is then the owner's decision for baseline 0 of this project, exactly as
        B's approver_authorised accepts it for the DISCOVERY approval itself; on every other project nothing but a human
        decision is accepted."""
        from asmh.policy.api import binds_digest
        with self.engine.store.read() as u:
            mine = [thaw(p.data) | {"id": p.entity_id} for p in u.projections.list(f"record:{BASELINE_RECORD}")
                    if p.data.get("project_id") == self.project_id]
            pj = u.projections.get("project", self.project_id)
        if any(int(d.get("sequence", 0)) >= 1 for d in mine):
            raise Conflict("a verified increment baseline exists: baseline 0 can no longer be written (CR-0010)")
        zero = [d for d in mine if d.get("sequence") == 0]
        if zero:
            return zero[0]
        if pj is None:
            raise ValidationError(f"project {self.project_id} not found")
        rec = thaw(approvals.record(approval_id))
        report, rdigest = thaw(pj.data.get("discovery_report")), pj.data.get("discovery_report_digest")
        E = []
        if rec.get("kind") != "DISCOVERY" or rec.get("state") != "GRANTED":
            E.append(f"approval {approval_id} is not a GRANTED DISCOVERY approval ({rec.get('kind')}, {rec.get('state')})")
        if rec.get("project_id") != self.project_id or (rec.get("scope") or {}).get("target") != f"project/{self.project_id}":
            E.append("the DISCOVERY approval is for another project")
        approver = dict(rec.get("approver") or {})
        if approver.get("kind") != "human" and not (delegate is not None and approver == dict(delegate)):
            E.append("the DISCOVERY approval was not decided by a human")
        b = rec.get("binds") if isinstance(rec.get("binds"), Mapping) else {}
        if not isinstance(report, Mapping) or rdigest != record_digest(report):
            E.append("the project has no intact discovery report")
        elif rdigest not in (b.get("artifact_digests") or []):
            E.append("the DISCOVERY approval does not bind the current discovery report")
        if rec.get("binds_digest") != binds_digest(b):
            E.append("the DISCOVERY approval's binds_digest does not match its binds")
        E += [f"approval not current: {x}" for x in approval_problems(rec)]
        if E:
            raise PolicyDenied("baseline 0 refused (CR-0010)", issues=E)
        more: dict[str, Any] = {}
        bf = report.get("brownfield_baseline") if isinstance(report, Mapping) else None
        if bf:
            commit, kind = bf["repo_commit"], "BROWNFIELD_BASELINE_INDEX"
            try:
                tree = self.host.tree_of(commit)
            except Exception as e:                    # not in the project repository: fail closed
                raise PolicyDenied(f"baseline 0 refused: repository baseline commit {commit} not found ({e})")
        else:
            commit, kind = self.host.head(target_branch), "GREENFIELD_EMPTY_INITIAL_COMMIT"
            if commit is None:
                raise PolicyDenied(f"baseline 0 refused: {target_branch} has no initial commit")
            tree = self.host.tree_of(commit)
            if self.host.parents_of(commit) or tree != EMPTY_TREE:
                yes, why = intake.accepted(self.engine, self.waits, self.host, self.project_id, commit, branch=target_branch,        # CR-0151
                                           adapter=None if self.repository_host_of is None else self.repository_host_of(self.project_id))
                if yes is None:
                    raise PolicyDenied(f"baseline 0 refused: {why}")
                kind, more = intake.KIND, yes
        data = {"commit": commit, "tree": tree, "verified_commit": commit, "target_branch": target_branch,
                "evidence": [], "sequence": 0, "intake": kind,
                **({"config_digest": self.baseline.config_digest(self.project_id),
                    "capability_register_digest": self.baseline.capability_register_digest(self.project_id),
                    "build_artifacts": {}} if self.baseline is not None else {}),
                "basis": {"kind": "OWNER_ACCEPTED_INTAKE", "approval_id": approval_id,
                          "binds_digest": rec["binds_digest"], "discovery_report_digest": rdigest, **more}}
        rid = "art_" + approval_id.split("_", 1)[-1]
        p = self.engine.put_record(BASELINE_RECORD, rid, data, project_id=self.project_id, actor=INTEGRATION_CONTROLLER,
                                   idempotency_key=f"baseline0:{approval_id}")
        return thaw(p.data) | {"id": rid}

    def baseline_missing(self, mr: MergeRequest) -> bool:
        """FR-02-1: the merge is reconciled and its baseline was not written (a stop, or a failed write, between the two): still to do."""
        if mr.reconciliation is None or mr.binding is None or self.baseline is None or self.engine is None:
            return False
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{BASELINE_RECORD}", self._baseline_id(mr)) is None

    @staticmethod
    def _baseline_id(mr: MergeRequest) -> str:
        return "art_" + str(mr.intent).split("_", 1)[-1]

    def record_baseline(self, mr: MergeRequest) -> dict:
        """After a reconciled (MATCH) merge onto the protected branch: the project's verified baseline for the next
        increment's warm start (FR-CX-05, C's S1.17.8), written as the integration controller. One record per merge
        (id from the MERGE intent, so a repeated reconcile writes nothing new); the latest sequence wins.

        `commit` is the merge commit now at the head of the target branch; its tree is `tree`, the merge tree that
        integration verification ran on. The signed gate evidence binds `verified_commit` (the candidate), so a reader
        checks the evidence against `verified_commit` and the checkout's tree against `tree`.

        CR-0030: `integration` = {digest of the integration verification record the authorisation bound, attempt_id of
        its verification attempt, commit: the prospective merge commit (same tree, same parents as `commit`) that the
        attempt's signed per-test evidence binds}: the verified integration baseline of a task leased on this merge
        tree (asmh.verify.regression integration_history). No attempt recorded: only the digest (no such baseline)."""
        if mr.status != "MERGED" or mr.reconciliation is None or mr.binding is None:
            raise ValidationError(f"merge request {mr.id} is not a reconciled merge")
        rc, b = mr.reconciliation, mr.binding
        rid = self._baseline_id(mr)
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{BASELINE_RECORD}", rid)
        if prior is not None:
            return thaw(prior.data)
        latest = latest_verified_baseline(self.engine, self.project_id)
        src = self.baseline
        data = {"commit": rc.merge_commit, "tree": rc.merged_tree, "verified_commit": b["commit"],
                "target_branch": mr.target_branch, "merge_request": mr.id, "intent": mr.intent,
                "config_digest": src.config_digest(self.project_id),
                "build_artifacts": dict(src.build_artifacts(mr.task, b["commit"])),
                "evidence": sorted(b["evidence"]), "integration": self._integration_of(mr),
                "capability_register_digest": src.capability_register_digest(self.project_id),
                "isolation": b.get("isolation") or "UNDECLARED",
                "sequence": (latest["sequence"] + 1) if latest else 1}
        if not data["evidence"]:
            raise ValidationError("a verified baseline needs the evidence it rests on")
        if src.configuration is not None:          # S1.17.5: the whole configuration, baselined together (fail closed)
            data["configuration_baseline"] = src.configuration(self.project_id, rc.merge_commit, b)["digest"]
        p = self.engine.put_record(BASELINE_RECORD, rid, data, project_id=self.project_id, actor=INTEGRATION_CONTROLLER,
                                   idempotency_key=f"baseline:{mr.id}")
        return thaw(p.data)
