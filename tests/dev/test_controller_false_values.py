"""One false value for every argument of every call of the verification controller's service, and what it does to a signed PASS (external
review of 2026-12-28, DEC28-01 and DEC28-02: the service believed its caller in more places than the two that were found).

The table is complete by construction: an argument without a row fails `test_every_argument_has_a_row`. A row is
  (false value, pattern)   the call is made with it and refused with these words;
  "SHOWN: ..."             the caller's word by design (HLD Z1); the signed record or the service's own log says it, so no PASS hides it;
  "ANSWER: ..."            it changes only what the caller is told, and `test_reading_changes_nothing` shows that nothing else changes;
  "OWNER: ..."             the owner's signature covers it (tests named there)."""
from __future__ import annotations

import dataclasses
import inspect
import re

import pytest

from asmh.core.api import AsmhError, new_id
from asmh.verify import controller_service as CS
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from asmh.verify.service import ExecutorUnavailable, VerificationPlan
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.test_controller_authority import OLIVIA, _session, admit, approval, checked, signature
from tests.dev.test_controller_constraints import asked, constraint  # noqa: F401 (fixture)
from tests.dev.test_controller_gates import decision, gate  # noqa: F401 (fixture)
from tests.dev.test_controller_service import CRIT, NOW, PRJ, RUN, TASKS, product, verified, zone  # noqa: F401 (fixtures)
from tests.dev.test_source_statements import gate, merged, steps, v4  # noqa: F401 (fixtures)

WHO = ({"id": "olivia-owner", "kind": "human"}, "as the controller or the evaluation operator only")
LOG = "SHOWN: the purpose stands in the store's own access log and decides nothing"
TOLD = "ANSWER: only which of its tests the caller hears about"
HANDLE = ("t_000000000000", "t_000000000000|no such|unknown")
OTHER_PROJECT = (new_id("prj"), "own project only")
NO_REPOSITORY, NO_COMMIT = ("none-such", "commit|repository|git"), ("0" * 40, "commit|git")


def CLOSED(**arguments):  # noqa: E302, N802
    """Arguments that the service took once and takes from nobody now: it reads them from what was signed."""
    return {k: (v, "no such call.*unexpected keyword argument") for k, v in arguments.items()}


ORDER = "OWNER: asmh.verify.controller_orders verifies the signed order; tests/dev/test_controller_orders.py changes each of its parts"

TABLE: dict[str, dict[str, object]] = {
    "session": {
        "project": "SHOWN: every signature names its project, and the ledger lists the projects of a scope; one session at a time holds one",
        "harness_version": "SHOWN: the version stands in every record and in the environment digest that the run is pinned to",
        "protocol": "OWNER: tests/dev/test_controller_authority.py, test_a_scope_that_the_owner_did_not_sign_opens_no_session"},
    "candidate": {"pack": (b"no pack", "the candidate's pack is refused")},
    "start": {"kind": ("sign", "no job sign"), "args": ({"protected_handles": ["t"]}, "no such call")},
    "poll": {"job": ("job_0", "no such job"), "stop": "ANSWER: a stopped job has no result", "answer":
             "OWNER: a PASS counts with the person's signature, test_a_semantic_pass_counts_with_the_persons_signature_only"},
    "store": {"method": ("read_body", "does not answer read_body"), "args": "SHOWN: by the rows of each method", "kwargs": "SHOWN: by the rows of each method"},
    "store.admit": {
        "principal": WHO, "test": ({**TVS.ptest(TVS.C1, TVS.PROT2, "TO-NEW"), "project_id": PRJ}, "TO-NEW is no obligation of the approved design"),
        "body": (TVS.PROT2, "protected test refused"), "purpose": LOG,
        "authored_by": "SHOWN: who wrote the test is known to the control plane alone; the ledger holds what it said, by digest, and CR-0093 says so",
        **CLOSED(obligation={"id": "TO-X", "criteria": [TVS.C1]}, approved_criteria=[TVS.C1], critical=False, configuration=[])},
    "store.analyse_test": {"principal": WHO, "handle": HANDLE, "purpose": LOG,
                           "timing": "SHOWN: its calibrations count only under the service's own register (asmh/verify/controller_phase2.py)",
                           **CLOSED(phase=1, obligation={"id": "TO-X"}, compilation={}, criteria_texts={}, values=["1"], polarity="ERROR")},
    "store.record_review": {
        "principal": WHO, "handle": HANDLE, "approval": (lambda s, h: approval(s, h, {"kind": "human", "id": "x"}), "signed by olivia-owner"),
        "purpose": LOG, "signed": (None, "own signature only")},
    "store.dispute": {
        "principal": WHO, "obligation_id": "SHOWN: only tests that failed here go; the details count those set aside",
        "reason": ({"candidates": ["a" * 40, "b" * 40]}, "did not fail here"), "criteria": ([TVS.C1], "did not fail here")},
    "approved_now": {}, "staging_way": {},
    "approve_requirements": {
        "packet": ({"format": "x"}, "comes as the packet"), "signed": ({}, "decision|signed|signature"),
        "derived": "SHOWN: what stays within a signed requirement by this service's own check, and is then fixed; it takes no test away "
                   "(tests/dev/test_controller_approved.py)"},
    "approve_design": {"compilation": ({"project_id": PRJ}, "does not keep the operator's rule")},
    "approve_methods": {"packet": ({"format": "x"}, "no signed answer"), "signed": ({}, "not a signed approval decision"),
                        "timing": "SHOWN: its calibrations count only under the service's own register (asmh/verify/controller_phase2.py)"},
    "end_methods": {"approval": ("apr_x", "no signed verification methods of approval apr_x")},
    "retire_test": {"signed": ({}, "does not count")}, "tests_set_aside": {},
    "store.record_qualification_evidence": {
        "principal": WHO, "handle": HANDLE, "evidence_ids": (["evd_0"], "signed no such evidence"), "candidate": ("d" * 40, "signed no such evidence"),
        "evidence_problems": "SHOWN: the service puts its own check in this place, whatever the caller sends", "purpose": LOG},
    "store.manifest": {"principal": WHO, **dict.fromkeys(("suite_id", "version", "created_at"), TOLD), "purpose": LOG},
    "store.obligation_status": {"principal": WHO, "purpose": LOG, "obligation_ids": TOLD},
    "store.obligation_readiness": {"principal": WHO, "purpose": LOG, "obligation_ids": TOLD},
    "store.criterion_status": {"principal": WHO, "purpose": LOG, "obligation_ids": TOLD},
    "store.usable_tests": {"principal": WHO, "obligation_id": TOLD, "purpose": LOG},
    **{f"store.{m}": {"principal": WHO, "purpose": LOG} for m in ("awaiting_review", "disputes", "inventory")},
    **{f"store.{m}": {"principal": WHO, "handle": HANDLE, "purpose": LOG} for m in ("review_facts",)},
    "store.review_binds_now": {"principal": WHO, "handle": TOLD, "purpose": LOG},
    **{f"store.{m}": {"handle": HANDLE} for m in ("qualification_evidence", "reference", "semantic_review", "status", "usable_for_pass", "vacuity_verified")},
    "store.handle_of": {"ref": ("art_0", "no admitted protected test")}, "store.review_binding_problems": {"handle": HANDLE, "approval": TOLD},
    "store.current_requirement_version": {"requirement_id": TOLD, "default": TOLD}, "store.suite_grew_from": {"digest": TOLD}, "store.suite_digest": {},
    "verify": {
        **dict.fromkeys(("repository", "commit"), "SHOWN: a candidate that is not there passes nothing (tried in test_a_false_value_for_a_run)"), "plan": "SHOWN: by the rows of its fields",
        "builder": (dict(CONTROLLER), "separat|builder|same"), "candidate_run": ("run_v", "separat|run"), "verifying_run": (RUN, "separat|run"),
        "impact_report": "SHOWN: it chooses the candidate's own tests of level 1 alone; no protected test and no signed record rests on it",
        "test_components": "SHOWN: as impact_report", "release_scope": "SHOWN: as impact_report; false makes the regression smaller, never the protected tests",
         "tasks": "SHOWN: how the build is cut into tasks is signed by nobody; every obligation must belong to one, and the record names what is left to a later "
                  "one (test_an_obligation_left_to_another_task_is_named_and_the_whole_product_needs_it)",
         "refused": "SHOWN: counts only without a repository, and then nothing can pass (UNVERIFIABLE)",
         "deployed": ({"phase": 0}, "names the phase")},      # another phase is another environment in the evidence: test_controller_phase2.py
    "verify.plan": {
        "project_id": (new_id("prj"), "another project"), "service_command": (("python", "-c", "print(1)"), "start command"),
        **dict.fromkeys(("criteria", "obligations"), "SHOWN: they can only make the run smaller, and then it gives no evidence "
                                                     "(test_a_mandatory_obligation_that_a_run_leaves_out_gives_no_evidence)"), "obligation_criteria": "SHOWN: the service puts the approved design's in this place",
        **dict.fromkeys(("task_id", "claims", "security_reason", "start_commit"), "SHOWN: the plan's digest stands in the record, the plan in the sealed log"),
         "security_relevant": "SHOWN: the service sets it where the signed answers ask for it (test_the_signed_answers_choose_the_checks_for_security)",
         **dict.fromkeys(("task_kind", "risk_class", "max_mutants", "min_mutation_score"),
                         "SHOWN: they choose further levels; the details list those that ran, and a K5 record is of level 2 only"),
         "mutation_scope": "SHOWN: as max_mutants (level 3)", "native": "SHOWN: as build_command, and the toolchain stands in the environment digest",
         "merge_request": "SHOWN: told before any result is known and kept with the run; a gate counts a run for the request it was ordered for alone, and only "
                          "when the run's commit merges that candidate into that target (tests/dev/test_controller_gates.py)",
         "target_obligations": "SHOWN: it only adds tests to the run; a quality target counts what ran for it",
         **dict.fromkeys(("build_command", "pythonpath", "timeout_s", "service_port", "service_port_setting"),
                         "SHOWN: how the candidate is built and started: the plan's digest stands in the record; a wrong one makes its tests fail"),
         **dict.fromkeys(("configuration", "obligation_contracts"), "SHOWN: the service puts the approved design's in this place")},
    "vacuity": {"principal": ({"id": "x", "kind": "human"}, "only the controller"), "handle": HANDLE, **dict.fromkeys(("port", "timeout_s", "launch_env", "pythonpath"),
                "SHOWN: a check that cannot run is UNAVAILABLE, which the rule refuses; every null candidate must fail the test whatever these say")},
    "record_vacuity": {"number": ("vac_0", "ran no such vacuity check")},
    "publish": {
        "number": ("vrun_0", "no such run"), "requirement_versions": ({TVS.REQ: 7}, "version 1, not 7"),
        "suite": ({"suite_id": "asmh-protected", "digest": "sha256:" + "0" * 64}, "the named suite"), "attempt_id": ("", "belongs to a verification attempt"),
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "under the policy bundle"),
        "created_at": "SHOWN: the plane's time; the ledger's line of the same evidence has the service's own"},
    "publish_journey": {
        "record": ({"project_id": PRJ, "requirements_digest": "x", "manifest": {"journeys": []}}, "no mandatory journey"),
        "signed": "OWNER: the QA person's signature, test_with_a_register_only_a_signed_manifest_runs",
        "requirement": ({"id": TVS.REQ, "version": 1, "criterion_id": "req_other.AC1"}, "no mandatory journey"), "candidate": ("0" * 40, "was not shown the commit"),
        "candidate_digest": ("sha256:0", "digest is another one"), "merged": ("0" * 40, "no passing product session of the merge tree"),
        "suite": ({"suite_id": "asmh-protected", "digest": "sha256:0"}, "not this manifest"), "environment_digest": ("sha256:0", "another environment"),
        "obligation_id": ("TO-ADD", "TO-ADD"),
        "attempt_id": ("", "attempt of its own"), "policy_bundle": ({"version": "1", "digest": "sha256:" + "0" * 64}, "under the policy bundle"),
        "created_at": "SHOWN: as for publish"},
    "product": {
        "repository": ("none-such", "commit|repository|git"), "commit": ("0" * 40, "commit|git"), "record": ({"project_id": new_id("prj"), "manifest": {}}, "this session's project"),
        "signed": "OWNER: as for publish_journey", **dict.fromkeys(("packaged", "replay"), "SHOWN: such a run never counts for evidence (counts false in the ledger)"),
        "browser": "SHOWN: another environment digest than the one the evidence names", "judged": "SHOWN: nobody is asked, so the check stays undecided",
        "phase2": "SHOWN: another environment digest than the one the evidence names, test_a_product_session_is_bound_to_what_it_explores; its time "
                  "calibrations count only under the service's own register, test_a_product_sessions_time_check_counts_by_the_services_own_records",
        "release": ({"digest": "sha256:" + "0" * 64, "file": b"x", "provenance": {}}, "installs"),      # each part of it: test_controller_release.py
        "installs": "SHOWN: without it a product that needs an admitted dependency does not start; the files are those the candidate's commit lists by sha256"},
    "commit": {"repository": ("none-such", "commit|repository|git"), "commit": ("0" * 40, "commit|git")},
    "product_environment": {"browser": TOLD}, "acceptance": {"sha256": ("0" * 64, "suite")},
    "qa_answer": {"packet": "OWNER: the QA person's signature covers the packet (tests/dev/test_cp33_independent_qa.py)",
                  "sha256": "ANSWER: no answer, when the owner gave none for this suite"},
    "holdings": {"project": OTHER_PROJECT},
    "end_scope": {"project": OTHER_PROJECT, "scope": ("nothing", "scope|kept"), "days": (0, "whole number of days"), "ask": "ANSWER: nothing ends"},
    "project_key": dict.fromkeys(("project", "operation", "envelope", "plane", "prior", "reason", "verified_at"), ORDER),
    "revoke_evidence": dict.fromkeys(("envelope", "evidence_id", "reason"), ORDER),
    "deletion_records": {}, "record_end": {"record": "SHOWN: a false one leaves more out of a restoration, never less, and ends no key of this service"},
    "legal_hold": dict.fromkeys(("project", "operation", "scope", "reason", "plane", "envelope", "verified_at"), ORDER),
    "backups_gone": dict.fromkeys(("project", "envelope", "demonstration"), ORDER),
    # what these tell a caller about the protected tests is the matter of tests/dev/test_controller_bodies.py; none of them writes anything that a PASS rests on
    # and of tests/dev/test_controller_contexts.py
    "context_inventory": {},
    "check_context": {"run": ("run_0", "for a run and its task"), "task": ("any text", "for a run and its task"), "items": ({}, "each by its reference")},
    "approver_words": {"signed": ({"packet": {}, "decision": {}}, "signed source review")},
    "review_packet": {"packet": ({"project_id": PRJ, "suite_digest": "sha256:0"}, "another project or suite")}, "owner_questions": {"asked": TOLD, "keep": TOLD},
    "review_bodies": {"handles": (["t_000000000000"], "is of no protected test")},
    # phase 2 (asmh.verify.controller_phase2, tests/dev/test_controller_phase2.py): each runs in the service and has its own line in the ledger
    "native_identity": {}, "abi_identity": {}, "session_digests": {}, "repository_toolchain": {"kind": "ANSWER: which toolchain it names; nothing runs"},
    "profile_checks": {
        "repository": NO_REPOSITORY, "commit": NO_COMMIT, "plan": (TVS.plan(project_id=new_id("prj")), "of another project"), "deployed": ({"phase": 0}, "names the phase"),
        "accepted": "SHOWN: with which accepted commit the candidate is compared is the control plane's word; the ledger's line PROFILE names the commit"},
    "repository_commands": {
        "repository": NO_REPOSITORY, "commit": NO_COMMIT, "argvs": "SHOWN: the result holds the exit code of each command; the control plane binds it to the command",
        "timeout_s": "SHOWN: a command that does not end in it has not passed"},
    "library_change": {
        "repository": NO_REPOSITORY, "old": NO_COMMIT, "new": NO_COMMIT, "interface_id": "SHOWN: the record names it", "at": "SHOWN: the plane's time, in the record",
        **dict.fromkeys(("old_manifest", "new_manifest"), "SHOWN: the approved designs' build of each side; the ledger's line names both commits and the verdict")},
    "abi_qualification": {"at": "SHOWN: the plane's time, in the record"},
    # phases 4 and 5 (asmh.verify.controller_science): tried in tests/dev/test_controller_science.py, test_a_false_value_is_refused_and_nothing_is_signed.
    # Which phase the service runs is its own (ControllerService.enabled_phase): no argument names one.
    "calibrate": {
        "family": ("requirement_review", "are of claim_check"), "examples": ({"family": "claim_check", "question": "Another one?", "examples": [
            {"content": {"Statement": "x"}}]}, "other examples"),
        "files": ([], "names the files"), "attestations": ([], "has not attested"), "item_sets": (["art_one", "art_one"], "two item sets"), "thresholds": ({"max_fpr": 9.0}, "the run is not valid"),
        "judge": "SHOWN: its answers come through the control plane, and the signed report says so (judge_asked_through); it counts for the judge it names alone",
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "policy bundle")},
    "paper_runtime": {
        "repository": NO_REPOSITORY, "commit": NO_COMMIT, "held": ({"contract": {}, "rubric": [], "digest": "sha256:0"}, "."), "timeout_s": (10 ** 6, "at most 3600"),
        "datasets": ([{"name": "d", "digest": "sha256:" + "0" * 64, "substituted": False, "there": True}], "did not hand over")},
    "scientific_replay": {
        "repository": NO_REPOSITORY, "commit": NO_COMMIT, "held": ({"contract": {}, "rubric": [], "digest": "sha256:0"}, "."), "timeout_s": (10 ** 6, "at most 3600"),
        "contract_id": "SHOWN: a name of the control plane for the contract; the replay's id, record and signature rest on the contract's digest",
        "units": "SHOWN: the verdicts of the requirement review; the signed record says that they are the control plane's (from_control_plane), and one that is "
                 "missing or too many is refused (test_at_fr_vr_20_what_does_not_belong_together_is_not_run)",
        "datasets": ([{"name": "d", "digest": "sha256:" + "0" * 64, "substituted": False, "there": True}], "did not hand over"),
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "policy bundle")},
    "replay_decision": {"envelope": ({}, "not an owner operation file"), "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "policy bundle")},
    "decisions_stand": {"files": ([{}], "signed files come as")},      # what is false inside one of them: test_controller_science.py, ..._a_signed_file_stands_only_while
    "gate_evidence": {                                              # and tests/dev/test_controller_gates.py, by gate what `about` names
        "gate": ("RELEASE", "evaluates no gate"), "repository": NO_REPOSITORY, "commit": ("0" * 40, "was not handed over"), "tree": ("0" * 40, "is the tree .* here, not"),
        "task": (new_id("tsk"), "none of the build tasks"), "tasks": (None, "none of the build tasks"), "about": ({"outcome": "PASS"}, "asked about with exactly"),
        "environment_digest": ("sha256:0", "the verification environment here is"), "phase": (1, "the verification environment here is"),
        "native": "SHOWN: the toolchain stands in the environment digest",
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "no evidence for the gate"), "created_at": "SHOWN: as for publish"},
    "source_provenance": {                                          # CR-0131; and tests/dev/test_source_statements.py
        "repository": NO_REPOSITORY, "claim": (lambda claim: {**claim, "tree": "c" * 40}, "another tree or other parents"), "evidence": ([], "rested on"),
        "tasks": ({}, "none of the build tasks"), "accepted": ([{"packet": {}, "signed": {}}], "comes as the packet")},
    "latest_source": {**dict.fromkeys(("branch", "repository"), "SHOWN: the signed answer names the branch and the repository it is about"),
                      "operation": ("bld_1", "one operation of the asker")},
    "release_standing": {                                           # CR-0137; and tests/dev/test_controller_release_gates.py
        "operation": ("bld_" + "0" * 32, "asked for by the number"), "environment": ("TEST", "asked for by the number"), "commit": ("HEAD", "asked for by the number"),
        "tree": ("", "asked for by the number"), "file": ("sha256:0", "asked for by the number"), "evidence": ([], "asked for by the number"),
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "nothing is said about the evidence")},
    "constraint_evidence": {                                        # and tests/dev/test_controller_constraints.py
        "repository": NO_REPOSITORY, "commit": ("0" * 40, "was not handed over"), "target": ("0" * 40, "was not handed over"), "tree": ("0" * 40, "is the tree .* here, not"),
        "task": (new_id("tsk"), "none of the build tasks"), "accepted": ([], "were accepted and are not shown"),
        "tasks": "SHOWN: how the build is cut into tasks is signed by nobody; the signed text names every constraint in force that does not apply by it",
        "checks": ([{"packet": {}, "signed": {}}], "does not count"), "evaluated": ([], "apply to this task and were not evaluated"),
        "calls": "SHOWN: what the task's runs called is known to the control plane alone; the signed text says so and names them by digest",
        "said": ({"outcome": "FAIL", "suite": {}, "details": ""}, "this service finds PASS"), "environment_digest": ("sha256:0", "the verification environment here is"),
        "phase": (2, "the verification environment here is"), "native": "SHOWN: the toolchain stands in the environment digest",
        "policy_bundle": ({"version": "1.0.0", "digest": "sha256:" + "0" * 64}, "no evidence for these constraints"), "created_at": "SHOWN: as for publish",
        "shipped": ("0" * 40, "was not handed over")},
}
SCIENCE = ("calibrate", "paper_runtime", "scientific_replay", "replay_decision", "decisions_stand")
READS = sorted(CS.STORE - {"admit", "analyse_test", "record_review", "dispute", "record_qualification_evidence"})


def the_calls() -> dict[str, set[str]]:
    """Every call of the service and its arguments, read from the code."""
    def names(fn, *own):
        return {p for p in inspect.signature(fn).parameters if p not in ("self", *own)}
    s = CS.ControllerSession
    out = {"candidate": names(s._candidate), "start": names(s._start), "poll": names(s._poll), "store": names(s._store), "verify": names(s._verify, "job"),
           "vacuity": names(s._run_vacuity, "job"), "record_vacuity": names(s._record_vacuity), "publish": names(s._publish),
           "verify.plan": {f.name for f in dataclasses.fields(VerificationPlan)}, "session": names(s.__init__, "service", "number"),
           **{f"store.{m}": names(getattr(ProtectedTestStore, m)) for m in CS.STORE}, **{n: names(f, "session") for n, f in CS.CALLS.items()},
           **{n: names(f, "session", "job") for n, f in CS.JOBS.items()}}
    return out


def test_every_argument_has_a_row():
    assert {c: set(rows) for c, rows in TABLE.items()} == the_calls()
    said = [r for rows in TABLE.values() for r in rows.values() if isinstance(r, str)]
    assert all(re.match(r"(SHOWN|ANSWER|OWNER): \S", r) for r in said)
    # every call that the service answers is in the_calls: the names of ControllerSession.call and _start themselves
    code = inspect.getsource(CS.ControllerSession.call) + inspect.getsource(CS.ControllerSession._start)
    assert set(re.findall(r'"(\w+)": self', code)) == {"store", "candidate", "start", "poll", "identity", "publish", "record_vacuity", "verify", "vacuity"}


def _false(call):
    return [(arg, *row) for arg, row in TABLE[call].items() if not isinstance(row, str)]


@pytest.mark.parametrize("call", sorted(c for c in TABLE if c.startswith("store.") and _false(c)))
def test_a_false_value_for_the_store_is_refused(zone, call):  # noqa: F811
    store, method = zone.service.store(), call.removeprefix("store.")
    if method == "dispute":                                           # where a test runs without a review
        SA.show(zone.service, SA.requirement(TVS.REQ))
    h, body = admit(store), TVS.PROT1 + b"\n"
    good = {"principal": CONTROLLER, "handle": h, "purpose": "t", "ref": store.reference(h), "obligation_id": "TO-ADD", "reason": {}, "criteria": None,
            "test": {**TVS.ptest(TVS.C1, body, "TO-ADD"), "project_id": PRJ}, "body": body, "authored_by": None,
            "approval": approval(store, h, OLIVIA), "signed": signature(store, h), "evidence_ids": ["evd_1"], "candidate": "c" * 40, "obligations": [],
            "requirement_id": TVS.REQ, "new_version": 1, "obligation_ids": ["TO-ADD"], "suite_id": "s", "version": 1, "created_at": NOW}
    if method == "record_qualification_evidence":
        checked(zone, h)
    if method == "dispute":
        admit(store, body=TVS.PROT1 + b"\n\n")
    names = [p for p in inspect.signature(getattr(ProtectedTestStore, method)).parameters if p in good and p != "self"]
    given = {n: good[n] for n in names}
    before = _state(zone)
    for arg, false, why in _false(call):
        ask = {**given, arg: false(store, h) if callable(false) else false}
        first = [ask.pop(names[0])] if names[0] == "principal" else []
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("store", method=method, args=first, kwargs=ask)
    assert _state(zone) == before


def test_a_false_value_for_the_provenance_of_a_merge_is_refused(v4, zone, merged):  # noqa: F811
    good = {"repository": merged.held, "claim": merged.claim, "evidence": merged.shown, "tasks": merged.tasks, "accepted": []}
    for arg, false, why in _false("source_provenance"):
        with pytest.raises(AsmhError, match=why):
            zone.service.job("source_provenance", {**good, arg: false(good[arg]) if callable(false) else false})
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] == "SOURCE"] and zone.service.job("source_provenance", good)["signatures"]
    asked = {"branch": "main", "repository": "shop", "operation": "bld_" + "0" * 32}
    for arg, false, why in _false("latest_source"):
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("latest_source", **{**asked, arg: false})
    assert zone.service.ask("latest_source", **asked)["signatures"]


def test_a_false_value_for_the_standing_of_a_release_is_refused(zone):  # noqa: F811
    good = {"operation": "dpl_" + "0" * 32, "environment": "STAGING", "commit": "1" * 40, "tree": "2" * 40, "file": "sha256:" + "3" * 64, "evidence": [new_id("evd")], "policy_bundle": Z.BUNDLE}
    before = _state(zone)
    for arg, false, why in _false("release_standing"):
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("release_standing", **{**good, arg: false})
    assert _state(zone) == before and zone.service.ask("release_standing", **good)["signatures"]


def _state(zone):  # noqa: F811
    store = _session(zone).store
    return store.suite_digest(), store.suite_parts(CONTROLLER, purpose="t"), [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]


def test_reading_changes_nothing(zone):  # noqa: F811
    """What the rows ANSWER say of the store: whatever is asked, its tests, their states and their reviews stay as they are."""
    store = zone.service.store()
    admit(store)
    before = _state(zone)
    odd = {"obligation_ids": ["TO-X"], "obligation_id": "TO-X", "handle": "t_0", "ref": "x", "digest": "sha256:0", "approval": {}, "requirement_id": "req_x",
           "default": 9, "suite_id": "x", "version": -1, "created_at": "never", "purpose": "whatever"}
    for method in READS:
        names = [p for p in inspect.signature(getattr(ProtectedTestStore, method)).parameters if p != "self"]
        try:
            zone.service.ask("store", method=method, args=[CONTROLLER] if "principal" in names else [], kwargs={n: odd[n] for n in names if n != "principal"})
        except AsmhError:
            continue
    assert _state(zone) == before


def test_a_false_value_for_a_run_or_its_evidence_is_refused(zone, verified, tmp_path):  # noqa: F811
    from asmh.verify.controller_client import commit_pack
    repo, sha = TVS.make_repo(tmp_path / "x")
    good = {"repository": zone.service.candidate(commit_pack(repo, sha, None)), "commit": sha, "plan": TVS.plan(project_id=PRJ), "builder": TVS.BUILDER,
            "candidate_run": RUN, "verifying_run": "run_v", "impact_report": None, "test_components": None, "release_scope": False, "refused": None,
            "deployed": {"phase": 1}, "tasks": TASKS}
    for wrong in ({"repository": "none-such"}, {"commit": "0" * 40}):
        try:
            got = zone.service.job("verify", {**good, **wrong})["run"]
            assert got.outcome != "PASS" and not [r for r in got.results if r.level == 2 and r.outcome == "PASS"]
        except AsmhError as e:
            assert "git" in str(e) or "commit" in str(e)
    for arg, false, why in _false("verify"):
        with pytest.raises(AsmhError, match=why):
            zone.service.job("verify", {**good, arg: false})
    for field, false, why in _false("verify.plan"):
        with pytest.raises(AsmhError, match=why):
            zone.service.job("verify", {**good, "plan": dataclasses.replace(good["plan"], **{field: false})})
    vacuity = {"principal": CONTROLLER, "handle": verified.store.inventory(CONTROLLER, purpose="t")[0]["handle"], "port": 1, "timeout_s": 1, "launch_env": None,
               "pythonpath": ["."]}
    for arg, false, why in _false("vacuity"):
        with pytest.raises((AsmhError, ExecutorUnavailable), match=why):
            zone.service.job("vacuity", {**vacuity, arg: false})
    run = zone.service.job("verify", good)
    evidence = {"number": run["number"], "requirement_versions": {TVS.REQ: 1}, "suite": verified.suite, "attempt_id": new_id("art"), "policy_bundle": Z.BUNDLE,
                "created_at": NOW}
    for arg, false, why in _false("publish"):
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("publish", **{**evidence, arg: false})
    assert not _state(zone)[2] and zone.service.ask("publish", **evidence)


def test_a_false_value_for_a_product_or_its_evidence_is_refused(zone, product):  # noqa: F811
    from asmh.verify.controller_client import commit_pack
    from asmh.verify.manifest import digest
    from asmh.verify.product_validation import digest as env_digest
    for c in (product.merge, product.alone):
        product.run(c)
    repository = zone.service.candidate(commit_pack(product.repo, product.alone, None))
    run = {"repository": repository, "commit": product.alone, "record": product.record, "signed": None, "packaged": False, "replay": False, "browser": False, "judged": False}
    for arg, false, why in _false("product"):
        with pytest.raises(AsmhError, match=why):
            zone.service.job("product", {**run, arg: false})
    for arg, false, why in _false("commit"):
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("commit", **{"repository": repository, "commit": product.alone, arg: false})
    facts = {}
    for c in (product.merge, product.alone):
        facts[c] = zone.service.ask("commit", repository=zone.service.candidate(commit_pack(product.repo, c, None)), commit=c)
    good = {"record": product.record, "signed": None, "requirement": {"id": TVS.REQ, "version": 1, "criterion_id": CRIT}, "candidate": product.alone,
            "candidate_digest": facts[product.alone]["digest"], "merged": facts[product.merge]["tree"], "obligation_id": "TO-CLI", "attempt_id": new_id("art"),
            "suite": {"suite_id": "asmh-product-validation", "digest": digest(product.record)}, "created_at": NOW, "policy_bundle": Z.BUNDLE,
            "environment_digest": env_digest(zone.service.ask("product_environment", browser=False))}
    for arg, false, why in _false("publish_journey"):
        with pytest.raises(AsmhError, match=why):
            zone.service.ask("publish_journey", **{**good, arg: false})
    _session(zone).protocol, protocol = None, _session(zone).protocol
    with pytest.raises(AsmhError, match="no execution scope that an owner signed"):
        zone.service.ask("publish_journey", **good)
    _session(zone).protocol = protocol
    assert not _state(zone)[2] and zone.service.ask("publish_journey", **good)


def test_a_false_value_for_any_other_call_is_refused(zone):  # noqa: F811
    good = {"start": {"kind": "verify", "args": {}}, "poll": {"job": "x"}, "store": {"method": "suite_digest"}, "record_vacuity": {"number": "x"},
            "acceptance": {"sha256": "0"}, "holdings": {"project": PRJ}, "review_packet": {"packet": {}}, "review_bodies": {"handles": []},
            "approve_requirements": {"packet": SA.packet(PRJ, SA.requirement(TVS.REQ)), "signed": {}, "derived": []}, "approve_design": {"compilation": {}},
            "approve_methods": SA.methods(SA.design(PRJ, {"TO-ADD": [TVS.C1, TVS.C2], "TO-MUL": [TVS.C2]}, {TVS.REQ: 1}), SA.requirement(TVS.REQ)),
            "end_methods": {"approval": "apr_methods"}, "retire_test": {"signed": {}}, "end_scope": {"project": PRJ, "scope": "x", "days": 30}, "approver_words": {"signed": {}},
            "check_context": {"run": new_id("run"), "task": new_id("tsk"), "items": {"objective": "Add two numbers."}}}
    admit(zone.service.store())
    left = {c for c in TABLE if _false(c) and not c.startswith("store.")} - {"verify", "verify.plan", "vacuity", "publish", "product", "publish_journey", "commit",
                                                                                 "profile_checks", "repository_commands", "library_change", *SCIENCE,
                                                                                 "constraint_evidence", "gate_evidence", "source_provenance", "latest_source", "release_standing"}
    assert left == {*good, "candidate"}
    with pytest.raises(AsmhError, match=TABLE["candidate"]["pack"][1]):
        zone.service.candidate(TABLE["candidate"]["pack"][0])
    for call, base in good.items():
        for arg, false, why in _false(call):
            with pytest.raises(AsmhError, match=why):
                zone.service.ask(call, **{**base, arg: false})


def test_a_false_value_for_a_job_of_phase_2_is_refused(zone, tmp_path):  # noqa: F811
    from asmh.verify.controller_client import commit_pack
    repo, sha = TVS.make_repo(tmp_path / "x")
    here = {"repository": zone.service.candidate(commit_pack(repo, sha, None)), "commit": sha}
    library = {"build": {"command": ["true"], "artifact": "lib.a"}}
    good = {"profile_checks": {**here, "plan": TVS.plan(project_id=PRJ, native={"build_command": ["true"]}), "accepted": None, "deployed": {"phase": 2}},
            "repository_commands": {**here, "argvs": [["true"]], "timeout_s": 5},
            "library_change": {"repository": here["repository"], "old": sha, "new": sha, "old_manifest": library, "new_manifest": library, "interface_id": "IF-1", "at": NOW}}
    for call, base in good.items():
        for arg, false, why in _false(call):
            with pytest.raises((AsmhError, ExecutorUnavailable), match=why):
                zone.service.job(call, {**base, arg: false})
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] in ("PROFILE", "COMMANDS", "LIBRARY_CHANGE")]


def test_a_false_value_for_the_evidence_of_constraints_is_refused(zone, asked, monkeypatch):  # noqa: F811
    seen, job = [], zone.service.job
    monkeypatch.setattr(zone.service, "job", lambda kind, args, **kw: seen.append((kind, dict(args))) or job(kind, args, **kw))
    assert asked([constraint()])["result"]["outcome"] == "PASS"
    ((kind, base),) = seen
    before = [e for e in zone.controller.entries(PRJ) if e["kind"] in ("EVIDENCE", "CONSTRAINTS")]
    for arg, false, why in _false(kind):
        with pytest.raises((AsmhError, ExecutorUnavailable), match=why):
            job(kind, {**base, arg: false})
    assert [e for e in zone.controller.entries(PRJ) if e["kind"] in ("EVIDENCE", "CONSTRAINTS")] == before


def test_a_false_value_for_the_evidence_of_a_gate_is_refused(zone, gate, monkeypatch):  # noqa: F811
    seen, job = [], zone.service.job
    monkeypatch.setattr(zone.service, "job", lambda kind, args, **kw: seen.append((kind, dict(args))) or job(kind, args, **kw))
    assert gate.architecture(gate.candidate(), decision())["outcomes"]["ARC-1"] == "PASS"
    ((kind, base),) = seen
    before = [e for e in zone.controller.entries(PRJ) if e["kind"] in ("EVIDENCE", "GATE")]
    for arg, false, why in _false(kind):
        with pytest.raises((AsmhError, ExecutorUnavailable), match=why):
            job(kind, {**base, arg: false})
    assert [e for e in zone.controller.entries(PRJ) if e["kind"] in ("EVIDENCE", "GATE")] == before
