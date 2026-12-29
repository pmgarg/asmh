"""Integration verification of the exact merge tree (LLD C03.13; FR-TG-15; final audit J03; S1.17.12).

Branch verification is not merge evidence. For a merge request the controller asks the host for Git's own merge of
(current target revision, candidate). A conflict is recorded as CONFLICT. Otherwise the tree is materialised as a
dangling prospective merge commit (parents: target revision, candidate; no branch moves) and verified like a
candidate (asmh.verify.service): clean rebuild, the full suite of the merged tree, and level 2 protected tests of the
task's criteria. The K5 `integration-verification` record binds target revision, candidate and tree.

CR-0030 (FR-VR-09 integration baseline): with the controller's evidence publisher (``publisher``, composed by the
verification plane) the run on the prospective merge commit is a verification ATTEMPT like a task's (asmh.verify.attempts,
subject {kind merge_request, id}, candidate = the prospective merge commit, STARTED before the verifier is called): its
signed evidence is published bound to that attempt and its terminal EXECUTED version records per obligation the
protected tests the run executed (handle, body digest, outcome; CP20-04). The IntegrationVerification carries the
attempt id and the prospective commit; the integration controller writes them on the merge request and, once merged and
reconciled, on the verified baseline, so a task leased on that merge tree regresses against it (asmh.verify.regression
integration_history). Without a publisher nothing is recorded per test (no integration baseline: fail closed). A
publication the controller itself refuses ends the attempt ABORTED and the merge-tree record stands without per-test
evidence (``attempt_problem``): the merge decision never depends on it.

`integration_current` is what authorise_merge and the I01 recheck read: the record still names the live head, the
candidate, and the tree Git computes now. `reconcile` compares the merged result with the tested tree after the MERGE
(MATCH, or MISMATCH which blocks promotion and opens an incident).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, record_digest
from asmh.schemas import k5
from asmh.verify.obligations import derive_obligations
# Reason: a refusal reason's text plus a stable ``code`` that decisions read (cold review 4 N4-03); shared with the
# capability register (CP22 C1-08) and re-exported here for its existing importers
from asmh.verify.reason import Reason  # noqa: F401
from asmh.verify.service import CONTROLLER, VerificationPlan, VerifierService, without_level4


@dataclass(frozen=True)
class IntegrationVerification:
    record: dict              # K5 integration-verification
    run_outcome: str | None   # VerifierService run outcome (None on conflict)
    results: tuple = ()
    # CR-0030: the verification attempt of the merge tree (per-test identities, signed evidence) and the prospective
    # merge commit it ran on; None when none was recorded (no publisher composed, a conflict, or ``attempt_problem``)
    attempt_id: str | None = None
    commit: str | None = None
    attempt_problem: str | None = None

    @property
    def outcome(self) -> str:
        return self.record["outcome"]

    @property
    def digest(self) -> str:
        return record_digest(self.record)


def verify_merge_tree(host, service: VerifierService, *, project_id: str, version: int, created_at: str,
                      merge_request: str, task_id: str, candidate: str, target_branch: str, plan: VerificationPlan,
                      builder: Mapping, candidate_run: str | None, verifying_run: str,
                      expected: Iterable[Mapping] | None = None, engine: Any = None, publisher: Any = None,
                      clock: Callable[[], str] | None = None, requirement_versions: Mapping[str, int] | None = None,
                      suite: Mapping[str, str] | None = None,
                      obligation_criteria: Mapping[str, Iterable[str]] | None = None,
                      mutation_scope_of: Callable[[str, str, Any], Mapping | None] | None = None,
                      approved_inputs: str | None = None) -> IntegrationVerification:
    """CR-0030: with ``engine``, ``publisher`` (the verification controller's EvidencePublisher of the project), ``clock``,
    ``requirement_versions`` and ``suite`` (the task's verification job inputs) the run is a recorded attempt with
    signed, per-test evidence (module docstring). ``mutation_scope_of(task, commit, repo)`` (owner decision 8 of 2026-12-24):
    what level 3 mutates in the merge tree of an existing repository; it never narrows the test suite. ``approved_inputs`` (P2-IR03): the digest of what is
    approved as the job was made; the attempt keeps it, so that a measurement counts only under the same."""
    head = host.head(target_branch)
    if head is None:
        raise ValueError(f"target branch {target_branch!r} does not exist on the host")
    mt = host.merge_tree(head, candidate)
    base = {"artifact_type": "IntegrationVerification", "schema_version": "1.0.0-draft.3", "project_id": project_id,
            "version": version, "created_at": created_at, "produced_by": {"principal": dict(CONTROLLER)},
            "merge_request": merge_request, "task": task_id, "candidate": candidate, "target_branch": target_branch,
            "target_revision": head, "parents": [head, candidate]}
    if mt.tree is None:
        rec = dict(base, tree=None, outcome="CONFLICT")
        k5().validate("artifacts/integration-verification.schema.json", rec)
        return IntegrationVerification(rec, None)
    prospective = host.commit_tree(mt.tree, [head, candidate], f"prospective merge of {candidate[:12]} into "
                                   f"{target_branch} at {head[:12]} (integration verification)\n")
    full = VerificationPlan(**{**plan.__dict__, "task_kind": "IMPLEMENTATION", "start_commit": head, "merge_request": merge_request,
                               "mutation_scope": None if mutation_scope_of is None else
                               mutation_scope_of(task_id, prospective, host.repo)})
    attest = None not in (engine, publisher, clock, requirement_versions, suite)
    aid = None
    if attest:
        from asmh.verify.attempts import start_attempt
        aid = start_attempt(engine, project_id, subject={"kind": "merge_request", "id": merge_request},
                            run_id=verifying_run, candidate=prospective, clock=clock, approved_inputs=approved_inputs)
    try:
        run = service.verify(repo=host.repo, commit=prospective, plan=full, builder=builder,
                             candidate_run=candidate_run, verifying_run=verifying_run,
                             impact_report=None)                             # no impact report: FULL_SUITE
    except BaseException as e:
        if aid is not None:
            _end_attempt(engine, project_id, aid, clock, None, None, f"{type(e).__name__}: {e}")
        raise
    rec = dict(base, tree=mt.tree, outcome="PASS" if merge_tree_passes(run, expected) else "FAIL")
    k5().validate("artifacts/integration-verification.schema.json", rec)
    if aid is None:
        return IntegrationVerification(rec, run.outcome, run.results)
    ids = None
    try:
        ids = publisher.publish(run, requirement_versions=requirement_versions, suite=suite, attempt_id=aid,
                                obligation_criteria=obligation_criteria)
    except AsmhError as e:
        # the controller refused to publish (e.g. no policy bundle in force): the attempt is ABORTED and the merge-tree
        # record carries no per-test evidence (no integration baseline; the merge decision does not read it)
        why = f"integration evidence not published: {type(e).__name__}: {e}"[:500]
        _end_attempt(engine, project_id, aid, clock, run, None, why)
        return IntegrationVerification(rec, run.outcome, run.results, attempt_problem=why)
    except BaseException as e:
        _end_attempt(engine, project_id, aid, clock, run, ids, f"{type(e).__name__}: {e}")
        raise
    from asmh.verify.attempts import attempt_mutation, attempt_tests, finish_attempt, level_selection
    from asmh.verify.environments import record_environment
    from asmh.verify.own_coverage import attempt_coverage
    record_environment(engine, project_id, dict(run.executor))
    finish_attempt(engine, project_id, aid, "EXECUTED", clock=clock, executor=dict(run.executor), evidence_ids=ids,
                   outcome=run.outcome, tests=attempt_tests(run), coverage=attempt_coverage(run), mutation=attempt_mutation(run),
                   levels=level_selection(run))
    return IntegrationVerification(rec, run.outcome, run.results, attempt_id=aid, commit=prospective)


def _end_attempt(engine: Any, project_id: str, aid: str, clock: Callable[[], str], run: Any, ids: Any,
                 reason: str) -> None:
    """ABORTED terminal version of an integration attempt (the verifier was called; no per-test history recorded)."""
    from asmh.verify.attempts import executor_of, finish_attempt
    finish_attempt(engine, project_id, aid, "ABORTED", clock=clock, reason=reason,
                   executor=executor_of(run) if run is not None else None, evidence_ids=ids)


def merge_tree_passes(run, expected: Iterable[Mapping] | None) -> bool:
    """J03 on the prospective merge (run 30). With the task's ``expected`` obligation set: the rule T12 applies to the
    candidate (SR-10: every mandatory expected obligation observed PASS on this tree, through the channel it requires),
    and in addition nothing in the run FAILed (clean rebuild, the merged tree's own full suite, any protected test or
    mutation run) and no gap is unresolved (unsupported claims; a selected level 3 or 5 not PASS, checkpoint 19). Level 4
    is decided by the human semantic review of the task's own candidate at T12, so it is not asked again here. Without
    ``expected`` the whole run must PASS (the strict rule)."""
    if expected is None:
        return run.outcome == "PASS"
    exp = [dict(e) for e in expected]
    if not exp:
        return False                                          # INV-14: a build candidate's set is never empty
    if any(r.outcome in ("FAIL", "ERROR") for r in run.results) or without_level4(run.gaps):
        return False
    if not any(r.level == 1 and r.check == "build" and r.outcome == "PASS" for r in run.results):
        return False
    ids = {r.obligation_id: f"merge-tree:{r.obligation_id}" for r in run.results if r.obligation_id}
    d = derive_obligations(exp, run.observations(ids))
    return d.complete and d.mandatory_pass


def j03_undecided(iv: IntegrationVerification) -> bool:
    """cp22 Fverify-05 (N3-07/N4-03: only reasons inherent to the candidate go back to planning): a merge-tree record
    written FAIL although the verifier's run had no FAIL or ERROR result (run outcome PASS or UNVERIFIABLE: an obligation
    left unobserved or UNVERIFIABLE, such as a CR-0022 DISK_UNOBSERVED observation or a NOT_RUN test, or an unresolved
    gap) is the verifier's gap, as T12 reads the same observation (failure_route.undecided_obligations). The K5 record
    has no UNVERIFIABLE outcome, so the run outcome kept with it decides. A run with a FAIL or ERROR result, a CONFLICT,
    and an old record without the run outcome stay J03_FAILED."""
    return iv.record.get("outcome") == "FAIL" and iv.run_outcome in ("PASS", "UNVERIFIABLE")


def integration_status(iv: IntegrationVerification | None, host, *, candidate: str) -> tuple[bool, Reason]:
    """``integration_current`` with a coded reason: J03_MISSING, J03_OTHER_CANDIDATE, J03_STALE (target moved),
    J03_UNDECIDED (``j03_undecided``: the verifier's gap, a WAIT the integration worker re-verifies, bounded),
    J03_FAILED (the merge tree's verification is FAIL, CONFLICT or ERROR: inherent to the candidate), J03_NOT_PASS (any
    other outcome), J03_TREE_DIFFERS; J03_CURRENT when current."""
    if iv is None:
        return False, Reason("J03_MISSING", "J03: no integration verification of the exact merge tree (current target "
                                            "revision + candidate)")
    r = iv.record
    head = host.head(r["target_branch"])
    if r["candidate"] != candidate:
        return False, Reason("J03_OTHER_CANDIDATE", "J03: integration verification is for another candidate")
    if r["target_revision"] != head:
        return False, Reason("J03_STALE", f"J03: target branch moved ({r['target_revision'][:12]} -> "
                                          f"{str(head)[:12]}); the integration evidence is stale, re-integrate")
    if r["outcome"] == "FAIL" and j03_undecided(iv):
        return False, Reason("J03_UNDECIDED", f"J03: the merge tree's verification decided nothing against the "
                                              f"candidate (run {iv.run_outcome}: an obligation unobserved or "
                                              "UNVERIFIABLE, or a gap); verify the merge tree again")
    if r["outcome"] != "PASS":
        code = "J03_FAILED" if r["outcome"] in ("FAIL", "CONFLICT", "ERROR") else "J03_NOT_PASS"
        return False, Reason(code, f"J03: integration verification of the merge tree is {r['outcome']}")
    now = host.merge_tree(head, candidate).tree
    if now is None or now != r["tree"]:
        return False, Reason("J03_TREE_DIFFERS", "J03: Git's merge tree differs from the tested tree")
    return True, Reason("J03_CURRENT", "current")


def integration_current(iv: IntegrationVerification | None, host, *, candidate: str) -> tuple[bool, str]:
    ok, why = integration_status(iv, host, candidate=candidate)
    return ok, why


@dataclass(frozen=True)
class Reconciliation:
    status: str                  # MATCH | MISMATCH | EVIDENCE_NOT_CURRENT (set by the integration controller)
    tested_tree: str
    merged_tree: str | None
    merge_commit: str | None
    problems: tuple = ()         # why it is not MATCH (empty for MATCH)


def _authorised_parents(host, got: list[str], want: list[str], tested_tree: str) -> bool:
    """[target revision, candidate], or in the candidate's place the merge of exactly these two with the tested tree: the commit the
    integration verification ran on, which a pull request shows when the target moved on (S3.1.1)."""
    return got == want or (len(got) == 2 and got[0] == want[0] and host.parents_of(got[1]) == want and host.tree_of(got[1]) == tested_tree)


def reconcile(host, *, target_branch: str, tested_tree: str, intent_id: str,
              open_incident: Callable[[dict], None], parents: tuple[str, str] | None = None) -> Reconciliation:
    """After the MERGE: the merge commit named by the intent trailer must carry exactly the tested tree and, when
    ``parents`` (authorised target revision, verified candidate) is given, exactly those two parents in that order, so
    the protected branch holds the merge of the bound commits and nothing else (checkpoint 12 review D6)."""
    mc = host.merge_commit_for(target_branch, intent_id)
    merged = host.tree_of(mc) if mc else None
    problems = []
    if mc is None:
        problems.append(f"no merge commit on {target_branch} names intent {intent_id}")
    elif merged != tested_tree:
        problems.append(f"merged tree {merged} is not the tested tree {tested_tree}")
    if mc is not None and parents is not None and not _authorised_parents(host, host.parents_of(mc), list(parents), tested_tree):
        problems.append(f"merge commit parents {host.parents_of(mc)} are not the authorised target revision and "
                        f"verified candidate {list(parents)}")
    st = "MISMATCH" if problems else "MATCH"
    rec = Reconciliation(st, tested_tree, merged, mc, tuple(problems))
    if st == "MISMATCH":
        open_incident({"kind": "MERGE_TREE_MISMATCH", "target_branch": target_branch, "intent": intent_id,
                       "tested_tree": tested_tree, "merged_tree": merged, "merge_commit": mc,
                       "problems": list(problems)})
    return rec
