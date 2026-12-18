"""Checkpoint 24: frozen acceptance tests (design/baseline/09-acceptance-tests.md) of the S1.7 requirements / spec
sign-off and S1.9 / S1.10 verification epics, each proven on the composed control plane (asmh.sched.composition
ControlPlane through tests.dev.test_integration_flow.Platform, memory and durable SQLite stores) or on the real
verification components. Each test names the AT it proves and the clauses it asserts; an AT that an existing test
already proves is named in that test instead (see the checkpoint 24 report)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from asmh.core.api import Command, PreconditionFailed, Unavailable, ValidationError, new_id, thaw
from asmh.req.api import lint_criterion
from tests.dev.test_integration_flow import OWNER, crit, quality_review, run_task, to_requirements
from tests.dev.test_integration_flow import store  # noqa: F401 (memory/sqlite store fixture)
from tests.dev.test_req_proposals import ctx, draft_body, p, report  # noqa: F401 (composed plane fixture)

ROOT = Path(__file__).resolve().parents[2]
CRITERION_ID = re.compile(r"^req_[0-9A-Z]{26}\.AC[1-9][0-9]*$")
REVIEW_CRITERIA = ("unambiguity", "completeness", "consistency")


def _requirements(p):
    return [r for r in p.listing("requirement") if r.data.get("project_id") == p.prj]


# ============================================================================================== S1.7 requirements

def _recorded_generations():
    """The acceptance criteria real-model ELICITATION runs generated for the evaluation trial request, approved
    through the spec gate and recorded by the source reviews (evals/source-reviews, one file per GitHub run)."""
    out = []
    for f in sorted((ROOT / "evals/source-reviews").glob("run-*-requirements.txt")):
        lines = f.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            m = re.match(r"^- (\S+)$", line)
            if m and i + 3 < len(lines) and lines[i + 1].strip().startswith("given "):
                g, w, t = (lines[i + k].strip().split(None, 1)[1] for k in (1, 2, 3))
                assert lines[i + 2].strip().startswith("when ") and lines[i + 3].strip().startswith("then ")
                out.append((f.name, m.group(1), {"given": g, "when": w, "then": t}))
    return out


def test_at_fr_rq_01_every_generated_criterion_has_an_id_and_is_classified_testable(p):
    """Proves AT-FR-RQ-01: for the eval requests, every generated criterion (a) has an ID and (b) is classified
    testable by the criterion linter.
    (1) Every criterion real-model ELICITATION runs generated for the evaluation trial request (recorded per run in
        evals/source-reviews) carries a stable `<requirement id>.AC<n>` ID and the linter finds nothing in it.
    (2) The guarantee for any request: on the composed control plane an agent's requirement.draft gets one stable ID
        per criterion, and a draft with any criterion the linter does not classify testable is refused with the
        linter's finding and nothing is recorded, so no untestable or unnumbered criterion can be generated."""
    gens = _recorded_generations()
    assert len(gens) >= 30 and len({f for f, *_ in gens}) >= 2           # 19 + 17 criteria of runs 43 and 45
    for f, cid, c in gens:
        assert CRITERION_ID.match(cid), (f, cid)
        assert lint_criterion(c) == [], (f, cid, lint_criterion(c))
    per_req = {}
    for _, cid, _c in gens:
        rid, n = cid.rsplit(".AC", 1)
        per_req.setdefault(rid, []).append(int(n))
    assert all(sorted(ns) == list(range(1, len(ns) + 1)) for ns in per_req.values())   # numbered AC1..ACn

    elic = to_requirements(p).entity_id
    two = [crit(), {"given": "a manager with a pending expense of 120 EUR", "when": "the manager rejects it",
                    "then": "the expense status is REJECTED and an audit entry is recorded"}]
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(acceptance_criteria=two),
                                       key="d1"))["id"]
    d = thaw(p.proj("requirement", rid).data)
    assert d["criteria"] == [f"{rid}.AC1", f"{rid}.AC2"] and all(CRITERION_ID.match(c) for c in d["criteria"])
    assert [c["id"] for c in d["acceptance_criteria"]] == d["criteria"] and not d["lint_errors"]
    assert all(lint_criterion({k: c[k] for k in ("given", "when", "then")}) == [] for c in d["acceptance_criteria"])
    before = len(_requirements(p))
    for bad, why in (({"given": "a user", "when": "they open the page", "then": "it is user-friendly"}, "vague"),
                     ({"given": "a pending expense", "when": "the manager approves it", "then": "it works"},
                      "observable outcome")):
        with pytest.raises(ValidationError, match=why):
            p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                         draft_body(title="Other", acceptance_criteria=[crit(), bad])))
    assert len(_requirements(p)) == before                                 # nothing recorded


def test_at_fr_rq_02_requirements_without_priority_or_criteria_cannot_be_submitted(p):
    """Proves AT-FR-RQ-02: (a) schema validation of the requirement (priority MANDATORY/PREFERRED/OPTIONAL, version,
    acceptance criteria, approver on the approved record); (b) a requirement without a priority or without criteria
    cannot be submitted for approval: the draft is refused by schema, and a DRAFT entity that lost its priority or
    its criteria is refused at Q01 on the composed plane (by the service and by a direct engine transition) with no
    SPEC approval requested."""
    elic = to_requirements(p).entity_id
    task = {**thaw(p.proj("task", elic).data), "id": elic}
    nopri = draft_body()
    nopri.pop("priority")
    for body, why in ((nopri, "priority"), (draft_body(priority="HIGH"), "priority|HIGH|enum"),
                      (draft_body(acceptance_criteria=[]), "criteria|minItems|non-empty|too short")):
        with pytest.raises(ValidationError, match=why):
            p.req.draft(task, body, idempotency_key=new_id("evt"))
    assert _requirements(p) == []

    for i, drop in enumerate(("priority", "acceptance_criteria")):
        rid = p.req.draft(task, draft_body(title=f"Approve expense {i}"), idempotency_key=f"d{i}")
        p.req._put("requirement", rid, {drop: None} if drop == "priority" else {drop: [], "criteria": []},
                   "test: a DRAFT that lost its priority or criteria")
        with pytest.raises(ValidationError, match="FR-RQ-02|criteria missing"):
            p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                              idempotency_key=f"s{i}")
        cur = p.proj("requirement", rid)
        with pytest.raises((ValidationError, PreconditionFailed, Unavailable)):   # a direct Q01: the SPEC binds
            # provider (requirement_binds, in every Q01 transaction) binds nothing, so approval.request fails
            p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements",
                                                                              "kind": "service"}, f"q{i}", p.prj))
        assert p.state("requirement", rid) == "DRAFT" and not p.proj("requirement", rid).data.get(
            "pending_spec_approval")
        p.req._put("requirement", rid, {"withdrawn_by_test": True}, "test: marker")
    keep = p.req.draft(task, draft_body(title="Approve expense"), idempotency_key="d-keep")
    # the approved record carries priority, version, criteria and its approver
    rid = keep
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                             idempotency_key="s") == "PROPOSED"
    quality_review(p)
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"
    assert thaw(p.proj("approval", apr).data)["approver"] == OWNER
