"""Real-model run 9 (CR-0016 revision 2 class): identifier fields of agent proposals. The DESIGN run's adr.draft put
free text in options[].evidence_claims; the body schema it was shown has no pattern there but the committed
ArchitectureDecision does. Every id-pattern field of every offered kind is now stated in context with the ids the run
may cite (or that there are none), checked on submit, and the refusal names the allowed ids."""
from __future__ import annotations

import glob
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.adapters.api import (COMMITTED_SCHEMAS, ID_CLASSES, STAGE_OBLIGATIONS, id_findings, id_paths,
                               id_reference_text, proposal_kinds_for, submission_findings)
from asmh.adapters.id_refs import FIXED, REFERENCE_ULID, ULID, schema_paths
from asmh.adapters.stages import _schema

ROOT = Path(__file__).resolve().parents[2]
PID, TID, RID = "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV", "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
REQ = "req_01ARZ3NDEKTSV4RRFFQ69G5FAW"
DESIGN = {"id": TID, "project_id": PID, "kind": "DESIGN", "role": "planner", "current_run_id": RID}
GENERIC = {ULID, "^sha256:[0-9a-f]{64}$", "^[0-9a-f]{40}$", "^(sha256|sha384|sha512)[-:].+", "^[0-9]+-[0-9]+$",
           "^unit_[0-9]{3,}$", "^wp_[a-z0-9_]+$"}


class View:
    def __init__(self, **by_type):
        self.by_type = by_type

    def projections(self, t):
        return list(self.by_type.get(t, ()))


def ledger(*claims):
    return SimpleNamespace(entity_id="art_1", state="RECORDED", data={
        "project_id": PID, "ledger": {"claims": [{"id": c, "status": "SUPPORTED", "statement": f"claim {c}"}
                                                for c in claims]}})


def requirement(rid=REQ, n=2):
    return SimpleNamespace(entity_id=rid, state="APPROVED", data={
        "project_id": PID, "title": "approve expenses", "criteria": [{"id": f"{rid}.AC{i}"} for i in range(1, n + 1)]})


def adr(*claims):
    return {"title": "t", "context": "c", "choice": "a", "evidence_refs": [], "unresolved_limitations": [],
            "options": [{"name": "a", "pros": [], "cons": [], "evidence_claims": list(claims)},
                        {"name": "b", "pros": [], "cons": []}]}


def _title_map():
    """kind -> committed schema whose title the body schema's description names (the equivalent-defect search)."""
    root = str(ROOT / "asmh/schemas/k5") + "/"
    titles = {}
    for g in glob.glob(root + "entities/*.json") + glob.glob(root + "artifacts/*.json"):
        rel = g[len(root):]
        titles[str(_schema(rel).get("title", "")).replace(" ", "").lower()] = rel
    out = {}
    for f in glob.glob(root + "proposals/*.schema.json"):
        rel = f[len(root):]
        desc = str(_schema(rel).get("description") or "")
        name = desc.split(" in ")[0].split(" ")[0].lower()
        if name in titles:
            out[Path(f).name.replace(".schema.json", "").replace("-", "_", 1).replace("-", "_")] = (rel, titles[name])
    return out


def test_every_body_field_looser_than_its_committed_schema_is_in_the_committed_map():
    """Equivalent-defect search over all proposal kinds: a body string field with no pattern whose committed
    entity/artifact field has one must be listed, so its id rule is stated and checked."""
    found = {}
    for _, (body_rel, target_rel) in _title_map().items():
        body, target = schema_paths(body_rel), schema_paths(target_rel)
        loose = [p for p, pats in body.items() if not pats and target.get(p)]
        if loose:
            found[body_rel] = (target_rel, loose)
    assert found == {"proposals/adr-draft.schema.json": ("entities/architecture-decision.schema.json",
                                                         ["/options/*/evidence_claims/*"])}
    assert COMMITTED_SCHEMAS == {"adr.draft": "entities/architecture-decision.schema.json"}
    assert id_paths("adr.draft")["/options/*/evidence_claims/*"] == "^CLM-[0-9]+$"


def test_every_stage_checks_ids_and_every_id_pattern_it_offers_is_classified():
    known = {c.pattern for c in ID_CLASSES} | GENERIC
    for key, ob in STAGE_OBLIGATIONS.items():
        if not ob.enabled:
            continue
        assert "id_refs" in ob.submission_checks, key
        kind = key.split("/")[0]
        role = {"RESEARCH": "research", "IMPLEMENTATION": "builder", "REPAIR": "builder",
                "VERIFICATION_JOB": "verifier"}.get(kind, "planner")
        for k in proposal_kinds_for(role, kind):
            for path, pat in id_paths(k).items():
                assert pat in known, (key, k, path, pat)


def test_free_text_in_evidence_claims_is_refused_and_the_refusal_says_there_are_no_claims_to_cite():
    (f,) = id_findings(View(), DESIGN, RID, "adr.draft", adr("req_55YS AC3-AC5"))
    assert f.startswith("/options/0/evidence_claims/0: 'req_55YS AC3-AC5' is not one of the research claim ids")
    assert "There are none in this project: omit the field or leave the list empty." in f
    assert id_findings(View(), DESIGN, RID, "adr.draft", adr()) == []
    # through the stage table, as the run's sink calls it
    assert any("evidence_claims" in x for x in
               submission_findings(View(), DESIGN, "adr.draft", adr("Feasibility notes in discovery report"), run_id=RID))


def test_a_claim_is_accepted_only_when_the_project_has_it_and_the_refusal_lists_the_allowed_ids():
    v = View(**{"record:claim_ledger": [ledger("CLM-1", "CLM-2")]})
    assert id_findings(v, DESIGN, RID, "adr.draft", adr("CLM-1", "CLM-2")) == []
    (f,) = id_findings(v, DESIGN, RID, "adr.draft", adr("CLM-1", "CLM-9"))
    assert "'CLM-9'" in f and "Allowed: CLM-1, CLM-2." in f
    other = SimpleNamespace(**{**vars(ledger("CLM-9")), "data": {**ledger("CLM-9").data, "project_id": "prj_other"}})
    assert id_findings(View(**{"record:claim_ledger": [other]}), DESIGN, RID, "adr.draft", adr("CLM-9"))  # not ours


def test_criterion_references_requirement_references_and_fixed_ids_are_checked_with_what_is_allowed():
    v = View(requirement=[requirement()])
    body = {"kind": "QUESTION", "question": "q", "requirement_ref": {"id": REQ, "version": 1},
            "criterion_ref": f"{REQ}.AC3"}
    fs = id_findings(v, DESIGN, RID, "consultation.request", body)
    assert any(f"{REQ}.AC3" in f and f"Allowed: {REQ}.AC1, {REQ}.AC2." in f for f in fs), fs
    fs = id_findings(v, DESIGN, RID, "consultation.request", {**body, "criterion_ref": f"{REQ}.AC1",
                                                            "requirement_ref": {"id": "req_01ARZ3NDEKTSV4RRFFQ69G5FAX"}})
    assert fs and "not a requirement of this project" in fs[0] and REQ in fs[0]
    comp = {"compilation": {"project_id": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAX", "produced_by": {"run_id": RID}}}
    (f,) = id_findings(v, DESIGN, RID, "design_compilation.submit", comp)
    assert f == f"/compilation/project_id: 'prj_01ARZ3NDEKTSV4RRFFQ69G5FAX' must be this project's id {PID}"
    (f,) = id_findings(v, DESIGN, RID, "design_compilation.submit",
                       {"compilation": {"nodes": [{"id": "node one"}]}})
    assert "requirement-node ids" in f and "^RN-[0-9]+$" in f


def test_a_test_author_reads_and_may_name_only_the_criteria_it_was_ordered_for():
    """One job per criterion (E2E-04): with 35 criteria each of 33 authors read all 35 ids, and could name another one's."""
    v = View(requirement=[requirement(n=35)])
    job = {**DESIGN, "kind": "VERIFICATION_JOB", "assurance_type": "TEST_AUTHORING", "role": "verifier",
           "test_order": {"obligation_id": "TO-A", "criteria": [f"{REQ}.AC7"]}}
    text = id_reference_text(v, job, RID, ["protected_test.submit"])
    assert f"Allowed: {REQ}.AC7." in text and f"{REQ}.AC8" not in text
    assert id_findings(v, job, RID, "protected_test.submit", {"test": {"criterion": f"{REQ}.AC7"}}) == []
    (f,) = id_findings(v, job, RID, "protected_test.submit", {"test": {"criterion": f"{REQ}.AC8"}})
    assert f"Allowed: {REQ}.AC7." in f


def test_the_design_context_states_each_id_field_and_the_ids_the_run_may_cite():
    kinds = proposal_kinds_for("planner", "DESIGN")
    text = id_reference_text(View(), DESIGN, RID, kinds)
    claim_line = next(x for x in text.splitlines() if "adr.draft options[].evidence_claims[]" in x)
    assert "research claim ids" in claim_line and "There are none in this project now: omit the field" in claim_line
    assert f"project_id = {PID}, run_id = {RID}, task_id = {TID}" in text
    v = View(**{"record:claim_ledger": [ledger("CLM-1")]}, requirement=[requirement(n=1)])
    text = id_reference_text(v, DESIGN, RID, kinds)
    assert "Allowed: CLM-1." in text and '"CLM-1": "SUPPORTED: claim CLM-1"' in text and f"{REQ}.AC1" in text


@pytest.mark.parametrize("leaf", sorted(FIXED))
def test_fixed_and_reference_tables_name_real_schema_leaves(leaf):
    leaves = {p.rsplit("/", 1)[-1] for k in ("design_compilation.submit", "protected_test.submit",
                                             "implementation_provenance.submit") for p in id_paths(k)}
    assert leaf in leaves
    tails = {"/".join(p.split("/")[-2:]) for k in ("consultation.request", "protected_test.submit",
                                                    "requirement.draft") for p in id_paths(k)}
    assert set(REFERENCE_ULID) <= tails


def test_a_test_author_must_name_the_obligation_it_was_ordered_for_and_its_own_task_as_the_job():
    """Run 11: a test-authoring job's protected test names the obligation of its test_order and the job's own task."""
    job = {"id": TID, "project_id": PID, "kind": "VERIFICATION_JOB", "assurance_type": "TEST_AUTHORING",
           "current_run_id": RID, "test_order": {"obligation_id": "TO-3"}}
    body = {"test": {"obligation_id": "TO-4", "authoring": {"job_task_id": "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAX"}}}
    fs = id_findings(View(), job, RID, "protected_test.submit", body)
    assert "/test/obligation_id: 'TO-4' must be this job's obligation TO-3" in fs
    assert f"/test/authoring/job_task_id: 'tsk_01ARZ3NDEKTSV4RRFFQ69G5FAX' must be this task's id {TID}" in fs
    ok = {"test": {"obligation_id": "TO-3", "authoring": {"job_task_id": TID}}}
    assert not [f for f in id_findings(View(), job, RID, "protected_test.submit", ok)
                if "obligation_id" in f or "job_task_id" in f]
