"""Data-class tagging at the write boundary of the control plane's stores and the at-rest encryption check
(cp22d Fpolicy-05, owner decision 2026-12-18 "Modified Option A"; S1.13.1, NFR-PR-01/NFR-PR-04).

* `classify_write(entity_type, data)`: the K5 data class of one state-store write. An explicit `data_class` in the
  record must be a K5 class (SECRET is never stored in a plane store: it lives in the vault); otherwise the class comes
  from the registered class of the record's type (a K2 machine or a `record:<type>`). A write whose type has no
  registered class and that carries no tag is REFUSED (unclassified writes are rejected, fail closed). The control
  plane installs it as its state store's `write_classifier`: every event then carries its class in its payload
  (`data_class`, inside the hash chain) and every projection write is checked.
* `encryption_status(path)`: whether `path` is ACTUALLY on an encrypted block device. On Linux the mount holding the
  path is found in /proc/self/mountinfo (longest mount point prefix of its real path) and its block device, or a
  device below it (LVM on LUKS), must be a device-mapper crypt target (/sys/dev/block/<maj:min>/dm/uuid starting
  "CRYPT-", as cryptsetup names LUKS and plain dm-crypt mappings). A configuration flag, an environment variable or a
  deployment note never counts: a path whose mount cannot be resolved to a dm-crypt device is NOT encrypted.

Phase 1 limitation (owner decision 2026-12-18): the plane stores rely on ONE encrypted volume per deployment for
controlled development with synthetic or public data; per-project keys are applied to ProtectedStore content only
(AES-256-GCM, KMS data keys). S1.13.1 and AT-NFR-PR-01/02/04/07 stay OPEN until per-project encryption is shown.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.privacy import DATA_CLASSES

# K2 machines (design/baseline/05-contracts/state-machines.yaml)
MACHINE_CLASSES: Mapping[str, str] = {
    "project": "SPEC", "task": "SPEC", "requirement": "SPEC", "execution_run": "EVIDENCE_AUDIT",
    "gate": "EVIDENCE_AUDIT", "approval": "EVIDENCE_AUDIT", "waiver": "EVIDENCE_AUDIT",
    "side_effect_intent": "EVIDENCE_AUDIT", "release": "EVIDENCE_AUDIT", "effect_registry": "EVIDENCE_AUDIT"}

_SPEC = ("architecture_comparison", "architecture_assessment", "architecture_alternative_request", "architecture_decision", "adr_acceptance", "adr_refusal", "architecture_checks", "change_request",
         "constraint", "design_compilation", "design_refusal", "elicitation_report", "increment_exclusion", "interface_contract",
         "project_request", "refused_constraint", "request_resolution", "research_plan", "threat_model",
         "stage_rework", "context_scan", "risk", "risk_assessment", "supplier", "config_baseline",
         # checkpoint 23 fix Fcold-01: the C06.7 requirement review and its stakeholder map (cp23 B2)
         "stakeholder_map", "requirement_review", "withdrawal_proposal",
         "stack_citation", "operations_declaration",      # phase 3 (S3.3.1) the approved stack a design cites; phase 6 (S6.2.2)
         "requirement_review_settlement")   # CP23-04: the recorded-not-yet-settled row of a review decision
# V-UB-01: what the model was shown, answered and did, sealed by day of writing (it ends with its period, project in use or not).
_PROMPT_TRACE = ("run_context", "run_context_strategy", "run_result", "run_trajectory", "arm_session_history", "loop_warning")
_PROJECT_MEMORY = ("memory_entry", "note", "knowledge_entry", "engineer_feedback")
_TEST_DATA = ()                 # the tests themselves are in the protected test store; a record that holds test data says so itself
_EVIDENCE_AUDIT = (
    "content_expiry",      # SEC-01: the deletion of content at the end of its retention period (asmh.sched.content_expiry)
    "ai_model", "backup", "budget_account", "budget_reservation", "capability_register", "checkpoint", "claim_ledger",
    "credential_revocation", "defect_ticket", "deletion_proof", "dependency_admission",
    "dependency_admission_revocation", "dependency_proposal", "dependency_version", "gate_status",
    "increment_workspace", "integration_return", "integration_verification", "judge_calibration", "judge_revocation",
    "judged_review", "last_good", "legal_hold", "maintenance_job", "merge_request", "obligation_attestation", "operator_decision",
    "replacement_request",
    "owner_operation", "policy_bundle_high_water", "product_validation_session", "proposal_ack", "qualification_evidence",
    "qualification_review",
    "restore_drill", "kms_custody_backup", "project_key_status", "rubric_score", "runtime_manifest", "sandbox", "source_provenance", "source_statement",
    "system_verification", "trace_link", "trial_authorization", "trial_execution", "trial_limits",
    "verification_attempt", "verification_request", "verified_baseline", "verifier_capability_gap",
    # checkpoint 23 fix Fcold-01: B7 bounded waits, the Fverify-07 environment pin, the failure route's defect report
    # and its delivery (every type written in asmh/ is classified: tests/dev/test_cp23_fix_data.py static scan)
    "persistent_wait", "verification_environment_pin", "defect_report", "defect_report_delivery",
    "organisation_administration", "organisation_change", "organisation_member", "organisation_override", "organisation_person", "organisation_policy", "organisation_quota", "organisation_transfer", "pending_orders", "quota_account")   # phase 7
# V-UB-01 (CR-0086 clause 3): the machine state and the figures of runs, and the controller's decisions about tests: ids, states, digests,
# figures and reasons, never a prompt, an answer or a test's body. Later guards, the cost ledger and the evidence rest on them, so
# they are records of the audit, not traces (LLD C19.4 "keep digests and metadata for retained evidence").
_EVIDENCE_AUDIT += ("run_isolation", "run_model", "run_route", "arm_session", "arm_trial", "model_routing", "usage_record",
                    "test_dispute", "test_rework", "verification_environment", "protected_inputs", "calibration_item_set")
# events appended without a projection (the subject type is the written entity type): checkpoint 23 fix Fcold-01
# (policy/engine.py's decision log was refused on every protected plane, so every proposal failed closed)
EVENT_SUBJECT_CLASSES: Mapping[str, str] = {"policy_decision": "EVIDENCE_AUDIT"}
# checkpoint 23 F-core-01 / Fcold-02: the store's genesis (its identity) and the owner's parked-effect disposition
_EVIDENCE_AUDIT += ("store_genesis", "parked_effect_disposition")
# checkpoint 26 CR-0027 (FR-POL-08): the rejection limit bound to a run (asmh.sched.rejection_limit) and the deadline
# of a run cancelled by a task's own failure (asmh.sched.cancellation, K2 R09 coupled to T10/T20)
_EVIDENCE_AUDIT += ("rejection_limit", "run_cancel")
# DEC28-06: the gate items that a project's configuration closes to waivers (asmh.core.plane_config)
_EVIDENCE_AUDIT += ("gate_restrictions",)
# checkpoint 27 CP26-02 (CR-0025): a project owner's write-once attestation of the provenance of the project's data
_EVIDENCE_AUDIT += ("data_admission",)
# phase 2 (CR-0057): the facts of a source archive the owner is asked to decide
_EVIDENCE_AUDIT += ("dependency_view",)
# checkpoint 27 (CP26-05, FR-VR-09): the tree a task was leased on, recorded by C02.checkpoints (asmh.core.checkpoints)
_EVIDENCE_AUDIT += ("start_tree",)
# checkpoint 27 cold review: the run admission barrier's write-once stop record (asmh.sched.run_admission, written with
# the DENY that reaches a run's limit), C's acknowledgement of an applied signed owner decision (asmh.req.service) and
# the gateway settlement of a forwarded model call (asmh.api.usage): unclassified, each was refused on a protected
# plane (the stop record's refusal rolled the limit-reaching DENY back, so the run never reached its limit)
_EVIDENCE_AUDIT += ("run_admission_stop", "owner_decision_ack", "usage_settlement")
# CR-0028: a reserved model call the usage producer could not record as a K5 usage record, and why (asmh.api.usage);
# record:usage_settlement above stays classified for the stores the checkpoint 27 interim wrote it to
_EVIDENCE_AUDIT += ("usage_gap",)
# phase 3 (S3.1.1): the pull request of a task and the repository of a project: names, numbers, commits and digests (asmh.api.integrations)
_EVIDENCE_AUDIT += ("pull_request", "repository_host")
# phase 3 (S3.3.2): who accepted an increment, what was read of its outcome measures, whether the report still holds (asmh.discovery.acceptance)
_EVIDENCE_AUDIT += ("stakeholder_acceptance", "obligation_evaluation", "outcome_reading", "discovery_report_standing", "discovery_report_update")
# phase 6 (C16): incidents, health, error budgets, maintenance and the end of a project (asmh.ops)
_EVIDENCE_AUDIT += ("incident", "incident_evidence", "production_health", "error_budget_risk", "maintenance_item", "vulnerability_scan",
                    "vulnerability_notice", "expiry_date", "project_retirement")
# checkpoint 30 (FR-RT-02, lane L3a): the scheduler's record of a task refused at runtime selection (no compliant
# runtime for its required policies; asmh.sched.scheduler). Unclassified, it was refused on every protected plane, so the
# rejection was never logged there (found by the Fcold-01 scan in the checkpoint 30 precheck CI)
_EVIDENCE_AUDIT += ("runtime_rejection",)
# phase 2 (C09, S2.3.1, S2.6.1): the research controller's and broker's records. Unclassified, each write was refused on
# a protected plane, so no research could run there
_EVIDENCE_AUDIT += ("research_control", "research_proposal", "research_depth", "research_depth_request", "research_repeat", "research_catalog", "research_fetch", "claim_check",
                    "experiment_budget", "experiment_workspace", "spike_replay", "constraint_check")      # constraint_check: S2.1 consistency check results
# phase 2 composition: design (C10), repository (C08), constraint, trace, package and product-defect records. Unclassified,
# each write was refused on every protected plane (found by the Fcold-01 scan once runtime phase 2 ran the suite)
_SPEC += ("design_catalogue", "verifier_gap_attempt", "design_coverage_report", "design_implementation_state", "source_extraction",
          "source_extraction_confirmation", "architecture_basis", "architecture_rule_spec", "feasibility_check",
          "environment_registry", "product_package", "package_change_proposal", "code_symbols", "repository_index",
          "trace_gap", "implementation_provenance", "design_in_force")
_TEST_DATA += ("regression_scenario",)
_EVIDENCE_AUDIT += ("constraint_evaluation", "constraint_check_request", "sign_in_review_request", "impact_analysis", "trace_validation_report",
                    "defect_route", "library_compat", "analyzer_qualification", "quality_evaluation", "architecture_evaluation", "quality_route", "gate_statement",
                    "performance_calibration", "performance_measurement", "http_timing_calibration")     # decision 9: the bound and the candidate it was used for
_SPEC += ("spike_report", "research_report", "research_evidence", "research_source")
_EVIDENCE_AUDIT += ("signed_approval",)            # what a person signed about a constraint: shown to the verification controller's service
_EVIDENCE_AUDIT += ("signed_design_review",)       # a person's signed approval of a design, with its packet (CR-0077)
# V-TA-02 (CR-0081): a further run that waited for an open approval request (asmh.policy.approvals.wait_for)
_EVIDENCE_AUDIT += ("approval_waiter",)
# V-VB-03: the limits an owner stated for a failed task before granting its escalation (asmh.sched.lapsed)
_EVIDENCE_AUDIT += ("reopen_limits",)
# phase 4 (asmh.release) and phase 6 (asmh.ops): digests, references, decisions and readings; the declaration and the notes are texts
_EVIDENCE_AUDIT += ("project_trust", "deployment", "release_manifest", "release_vulnerability_report", "release_health", "release_rollback_request",
                    "incident", "incident_evidence", "production_health", "error_budget_risk", "maintenance_item", "vulnerability_scan",
                    "vulnerability_notice", "expiry_date", "project_retirement")
_SPEC += ("operations_declaration", "product_dataset")
# phase 5 (S5.2.3, S5.2.4, S5.3.4, S5.4.2): what a paper reproduction has to show, and what its builds and replays showed
_SPEC += ("paper_contract", "scientific_rubric")
_EVIDENCE_AUDIT += ("paper_build", "scientific_replay")
# phase 5 (S5.4.2, S5.4.3) and the calibration of the judges: a group's frozen criteria; who was selected and why; a judge's labels by content digest;
# the reservation a paid run used up
_SPEC += ("nversion_group", "paper_provenance")
_EVIDENCE_AUDIT += ("nversion_selection", "judge_calibration_run", "paid_slice_run", "paper_review")
_PROJECT_MEMORY += ("engineer_feedback",)
_PROJECT_MEMORY += ("coordination_notice",)            # S5.4.3 (CR-0150): what one builder says to another, an agent's words
RECORD_CLASSES: Mapping[str, str] = {
    **{n: "SPEC" for n in _SPEC}, **{n: "PROMPT_TRACE" for n in _PROMPT_TRACE},
    **{n: "PROJECT_MEMORY" for n in _PROJECT_MEMORY}, **{n: "TEST_DATA" for n in _TEST_DATA},
    **{n: "EVIDENCE_AUDIT" for n in _EVIDENCE_AUDIT}}


# checkpoint 23 fix Fpolicy-08 (reviewer B1: "refuse ... any sensitive project data when protection cannot be
# proved"; owner decision 2026-12-18: synthetic or public data only until then): the classes a plane accepts only
# while ControlPlane.data_protection_problems() is empty
SENSITIVE_CLASSES = frozenset({"CUSTOMER_DATA"})


def require_data_class(tag: Any, *, what: str = "write") -> str:
    """A K5 data-class tag that a plane store may hold: a K5 class other than SECRET. Anything else is refused."""
    if not isinstance(tag, str) or tag not in DATA_CLASSES:
        raise ValidationError(f"{what} refused: data-class tag {tag!r} is not a K5 data class (NFR-PR-01)")
    if tag == "SECRET":
        raise PolicyDenied(f"{what} refused: SECRET is stored only in the vault, never in a control-plane store")
    return tag


def classify_write(entity_type: str, data: Mapping[str, Any] | None) -> str:
    """The data class of a write of `entity_type` holding `data` (see the module doc). Raises when unclassified."""
    explicit = data.get("data_class") if isinstance(data, Mapping) else None
    if explicit is not None:
        return require_data_class(explicit, what=f"{entity_type} write")
    if entity_type in MACHINE_CLASSES:
        return MACHINE_CLASSES[entity_type]
    if entity_type in EVENT_SUBJECT_CLASSES:
        return EVENT_SUBJECT_CLASSES[entity_type]
    if isinstance(entity_type, str) and entity_type.startswith("record:") and entity_type[7:] in RECORD_CLASSES:
        return RECORD_CLASSES[entity_type[7:]]
    raise ValidationError(f"unclassified write refused: {entity_type!r} has no registered data class and the record "
                          f"carries no data_class tag (NFR-PR-01, fail closed)")


# ------------------------------------------------------------------------------------------- at-rest encryption
def _unescape(field: str) -> str:
    """mountinfo octal escapes (\\040 space, \\011 tab, \\012 newline, \\134 backslash)."""
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and len(field[i + 1:i + 4]) == 3 and field[i + 1:i + 4].isdigit():
            out.append(chr(int(field[i + 1:i + 4], 8)))
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def _mounts(mountinfo: str) -> list[tuple[str, str, str, str]]:
    """[(mount point, maj:min, fs type, source)] from a mountinfo file."""
    out = []
    for line in Path(mountinfo).read_text().splitlines():
        left, sep, right = line.partition(" - ")
        f = left.split()
        if not sep or len(f) < 5:
            continue
        r = right.split()
        out.append((_unescape(f[4]), f[2], r[0] if r else "", r[1] if len(r) > 1 else ""))
    return out


def _existing(path: Path) -> Path:
    p = Path(os.path.abspath(path))
    while not p.exists() and p != p.parent:
        p = p.parent
    return p.resolve()


def _crypt_below(sys_root: Path, majmin: str, seen: set[str]) -> str | None:
    """The CRYPT- dm uuid of `majmin` or of a device below it (LVM/RAID on dm-crypt), else None."""
    if majmin in seen:
        return None
    seen.add(majmin)
    dev = sys_root / "dev" / "block" / majmin
    try:
        uuid = (dev / "dm" / "uuid").read_text().strip()
    except OSError:
        uuid = ""
    if uuid.startswith("CRYPT-"):
        return uuid
    try:
        slaves = sorted(os.listdir(dev / "slaves"))
    except OSError:
        slaves = []
    for s in slaves:
        try:
            below = (dev / "slaves" / s / "dev").read_text().strip()
        except OSError:
            continue
        found = _crypt_below(sys_root, below, seen)
        if found:
            return found
    return None


def encryption_status(path: str | os.PathLike, *, mountinfo: str = "/proc/self/mountinfo",
                      sys_root: str = "/sys") -> dict[str, Any]:
    """{"path", "mount", "device", "fstype", "encrypted", "mechanism", "reason"} of the mount holding `path`."""
    real = _existing(Path(path))
    out: dict[str, Any] = {"path": os.fspath(path), "mount": None, "device": None, "fstype": None,
                           "encrypted": False, "mechanism": None, "reason": None}
    try:
        mounts = _mounts(mountinfo)
    except OSError as e:
        out["reason"] = f"mount table unreadable ({e.__class__.__name__}): encryption cannot be verified"
        return out
    best = None
    for mp, majmin, fstype, source in mounts:          # the LAST longest match is the visible (top) mount
        mpp = Path(mp)
        if real == mpp or mpp in real.parents:
            if best is None or len(mp) >= len(best[0]):
                best = (mp, majmin, fstype, source)
    if best is None:
        out["reason"] = "no mount holds this path"
        return out
    out["mount"], out["device"], out["fstype"] = best[0], best[1], best[2]
    uuid = _crypt_below(Path(sys_root), best[1], set())
    if uuid:
        out.update(encrypted=True, mechanism=f"dm-crypt ({uuid.split('-')[1] if '-' in uuid else 'crypt'})")
    else:
        out["reason"] = (f"mount {best[0]} ({best[2]} on device {best[1]}, source {best[3] or '-'}) is not on a "
                         f"dm-crypt device")
    return out


def unencrypted_paths(paths: Mapping[str, Any], *, status: Any = None, **kw) -> list[str]:
    """Problems for every (role -> path) of the data-protection boundary that is not declared or not encrypted.
    `status` is the check port (default `encryption_status`)."""
    check = status or encryption_status
    out = []
    for role, p in sorted(paths.items()):
        if p is None:
            out.append(f"{role}: no path declared in the data-protection boundary")
            continue
        st = check(p, **kw)
        if not st["encrypted"]:
            out.append(f"{role} ({os.fspath(p)}): storage encryption not verified: {st['reason']}")
    return out
