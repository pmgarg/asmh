"""P7-IR07, third external review: every place of the product that reads what a person may do from the plane's directory, or who owns a project, with the
written decision about it. A new place, or one more in a listed function, fails here until somebody decides: does a person act in a project there? Then it
asks the project (`ControlPlane.roles_in`, `ControlPlane.people`, `quotas.roles_for`, `quotas.roles_there`, `project_owners`), and needs no line here."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

import asmh

ROLES = ("human_roles", "person_roles")
RIGHT = {"roles_for", "roles_there"}                      # asked with the project: what they are given is not read as it stands
FIELDS = {"owners": "the project's own owners", "former_owners": "the membership record", "owner": "an owner field"}

GIVEN = "is given the roles of its one project by who composes it (`ControlPlane.people.of`, or `roles_for` in the plane-wide service that makes it)"
PAST = "reads a decision that was made, not a new act: what an owner decided stays for exactly what it names (CR-0191 point 5)"
ENGINE = "a guard: counts the roles in the project, by the view of the transaction (`roles_there`)"
OTHER = "no project's owner: "
HOME = "the one reading itself"
DECIDED = {
    # the directory, the port and the record of the owner
    "asmh/policy/approvals.py::Directory.human_roles": HOME, "asmh/policy/approvals.py::Directory.is_human": "a person or not; no role",
    "asmh/policy/approvals.py::Directory.is_eval_operator": "the evaluation operator holds no human role",
    "asmh/policy/approvals.py::Directory.is_platform_person": "the platform grant, which is of no project",
    "asmh/policy/approvals.py::Directory.person_roles": "separation of duties: refuses who also holds the owner's role anywhere, so more roles refuse more",
    "asmh/sched/composition.py::ControlPlane.__post_init__": "hands the directory to the port `people` and to the separation of duties (`person_roles`)",
    "asmh/core/ownership.py::project_owners": HOME, "asmh/core/quotas.py::withheld_roles": HOME, "asmh/core/quotas.py::owned_before": HOME,
    "asmh/policy/organisation.py::Organisations.apply.write": "writes the membership, with the former owner beside the new one",
    "asmh/policy/organisation.py::Organisations._check_member": "the owner that a change proposes: a person of the receiving organisation",
    "asmh/policy/organisation.py::Organisations._check_person": "who owns a project does not leave the organisation",
    "asmh/policy/organisation.py::_terms": "the proposed owner, bound by both approvals of a transfer",
    "asmh/sched/composition.py::ControlPlane._member_owner": "the recorded owner, readable while the project's key is revoked",
    # guards and services that count the roles in the project themselves
    "asmh/policy/approvals.py::ApprovalGuards._roles_there": ENGINE, "asmh/sched/predicates.py::ControlPredicates._roles_there": ENGINE,
    "asmh/core/intents.py::intent_guards.mismatch_resolution_recorded": ENGINE, "asmh/sched/release_machine.py::ReleaseMachine.abandon": ENGINE,
    "asmh/policy/risk.py::RiskRegister.update": "counts them in the project (`roles_there`); the risk's named owner counts while they have business there and "
                                                "are no former owner of the project",
    "asmh/sched/budget_raise.py::BudgetRaise._owns": "counts them in the project (`roles_there`)",
    "asmh/req/service.py::RequirementsService._held": "counts them in the project (`withheld_roles`)",
    "asmh/req/service.py::RequirementsService._authenticated_human": "only whether a directory is composed; the roles come from `_held`",
    "asmh/sched/research_decisions.py::ResearchDecisions.apply": "verifies the file, then asks again inside `ControlPlane.acting` of the project",
    "asmh/sched/composition.py::ControlPlane.require_project_owner": "the role, and then the owners of this project (`_recorded_owners`)",
    "asmh/sched/owner_operations.py::OwnerOperations._change_requirement": "goes over the people and asks `roles_in` of the project for each",
    "asmh/security/dep_install.py::EngineDependencyAdmissions.revoke": GIVEN,
    # what was decided before
    "asmh/policy/approvals.py::ApprovalGuards.owner_resolution_current": PAST, "asmh/policy/approvals.py::ApprovalGuards.test_review_semantic": PAST,
    "asmh/sched/phase2_reviews.py::standing_approval": PAST, "asmh/sched/phase2_constraints.py::ConstraintControl.step": PAST,
    "asmh/sched/composition.py::ControlPlane._verified_statement": PAST + "; who signs a new statement: `admit_project_data`, the present owner",
    "asmh/sched/research_decisions.py::owner_catalog": PAST, "asmh/sched/research_decisions.py::verify_decision": "the form and the signer of a file; who acts: `apply`",
    "asmh/sched/research_decisions.py::verify_api_catalog": PAST,
    "asmh/release/data_checks.py::DatasetBook._may": PAST + "; a new statement (`declare`) asks the project",
    # services of one project
    **dict.fromkeys(("asmh/verify/env_currency.py::EnvironmentCurrency.repin", "asmh/verify/env_currency.py::EnvironmentChange._recover",
                     "asmh/verify/judged_review.py::HumanJudgedReview._check_human", "asmh/verify/judges.py::JudgeRegistry._roles",
                     "asmh/verify/manifest.py::RuntimeManifestRegistry._roles", "asmh/verify/product_loop.py::ProductValidation.registry",
                     "asmh/verify/product_loop.py::ProductValidation.service", "asmh/verify/product_store.py::ProductEvidenceStore._role",
                     "asmh/verify/product_validation.py::ProductValidationService.close_ticket", "asmh/verify/protected_store.py::ProtectedTestStore._role",
                     "asmh/verify/recovery.py::canonical_labels", "asmh/verify/recovery.py::DiagnosisBook.record",
                     "asmh/verify/regression_scenarios.py::RegressionSuite._human", "asmh/verify/regression_scenarios.py::RegressionSuite.review",
                     "asmh/verify/rubrics.py::RubricScorer.human_decide", "asmh/verify/threat_model.py::ThreatModelRegistry._human"), GIVEN),
    **dict.fromkeys(("asmh/research/paper/stage.py::PaperStage.builds", "asmh/research/paper/stage.py::PaperStage.replays"),
                    "hands the plane's port on; PaperBuilds and ScientificReplays ask it for their project (`roles_for`)"),
}
NAMED = OTHER + "the person whom the risk register names for this one risk"
DECIDED |= {
    "asmh/api/human_tokens.py::OidcHumanTokens.__call__": "who signed in; what they may do in a project is asked at the door (`authz.withheld`)",
    "asmh/api/server.py::ApiApp.h_post_v1_projects": "writes the owners of a project that is being created",
    "asmh/api/server.py::ApiApp.h_post_v1_projects_projectid_requests_id_accept": "the name written at the acceptance; of a project in an organisation the present owner's",
    "asmh/evals/requirement_review.py::SignedRequirementReview.step": "the name in the map that the owner is asked to confirm: the present owner's, and only where nobody "
                                                                      "is recorded the one of the project",
    "asmh/evals/cross_project.py::_project": "shows the recorded owner; of a project of no organisation its own",
    "asmh/evals/cross_project.py::cross_project_report": "a report over projects, for org_admin and auditor; no owner's act",
    "asmh/sched/project.py::ProjectLifecycle.request_accepted": "only whether an owner was written",
    "asmh/evals/approval_review.py::ApprovalReviewPort.__init__": "makes the people of a trial's directory from the register of keys",
    "asmh/evals/current_deletions.py::owners": OTHER + "the public keys in the machine's deployment file",
    "asmh/policy/risk.py::acceptance_grant_problem": PAST, "asmh/policy/risk.py::acceptance_current": PAST, "asmh/policy/risk.py::RiskRegister.accept": PAST +
    ": writes what a GRANTED approval said; the grant itself is asked of the project (`ApprovalGuards._roles_there`)",
    "asmh/policy/risk.py::RiskRegister.accept_signed": NAMED + "; the signed file comes in by `OwnerOperations.apply`, inside `ControlPlane.acting`",
    **dict.fromkeys(("asmh/policy/risk.py::RiskRegister._check", "asmh/policy/risk.py::RiskRegister.needs", "asmh/policy/risk.py::assessment_problem"), NAMED),
    "asmh/core/outbox.py::OutboxDispatcher.register": OTHER + "the component that owns an effect", "asmh/core/transitions.py::TransitionEngine._apply": OTHER +
    "the component that owns an effect", "asmh/discovery/report.py::approval_summary": OTHER + "who looks after an assumption",
    "asmh/discovery/validation_plan.py::parse_plan": OTHER + "the stakeholder role of a measure", "asmh/sched/phase2_product.py::ProductDefects._route": OTHER +
    "the step a defect goes to", "asmh/security/ai_governance.py::validate_profile": OTHER + "who looks after an AI system",
    "asmh/security/tools.py::ToolEntry.from_record": OTHER + "who looks after a tool",
}
MORE = {"asmh/api/server.py::ApiApp.h_post_v1_projects_projectid_requests_id_accept": 2,
        "asmh/core/outbox.py::OutboxDispatcher.register": 2,
        "asmh/core/ownership.py::project_owners": 3,
        "asmh/core/quotas.py::owned_before": 2,
        "asmh/discovery/validation_plan.py::parse_plan": 3,
        "asmh/evals/approval_review.py::ApprovalReviewPort.__init__": 2,
        "asmh/evals/cross_project.py::_project": 2,
        "asmh/policy/approvals.py::Directory.person_roles": 2,
        "asmh/policy/organisation.py::Organisations.apply.write": 3,
        "asmh/policy/risk.py::RiskRegister.accept": 2,
        "asmh/policy/risk.py::RiskRegister.accept_signed": 2,
        "asmh/policy/risk.py::RiskRegister.update": 6,
        "asmh/release/data_checks.py::DatasetBook._may": 2,
        "asmh/req/service.py::RequirementsService._held": 3,
        "asmh/sched/composition.py::ControlPlane.__post_init__": 2,
        "asmh/sched/research_decisions.py::ResearchDecisions.apply": 2,
        "asmh/sched/research_decisions.py::owner_catalog": 2,
        "asmh/security/dep_install.py::EngineDependencyAdmissions.revoke": 2,
        "asmh/verify/product_loop.py::ProductValidation.service": 2}                                                 # how many a listed function reads, where it is not one


def readers(root: Path) -> dict[str, list[str]]:
    """{"file::function": what it reads}."""
    found: dict[str, list[str]] = {}
    for f in sorted(root.rglob("*.py")):
        rel = str(f.relative_to(root.parent))
        if "/schemas/" in rel:
            continue
        tree = ast.parse(f.read_text(encoding="utf-8"))
        asked = {id(x) for n in ast.walk(tree) if isinstance(n, ast.Call) and (getattr(n.func, "attr", None) or getattr(n.func, "id", "")) in RIGHT
                 for a in n.args for x in ast.walk(a) if not isinstance(x, ast.Call)}

        def reads(c: ast.AST) -> str | None:
            if isinstance(c, ast.Attribute) and isinstance(c.ctx, ast.Load):
                own_port = c.attr in ROLES and id(c) in asked and not ast.unparse(c.value).endswith("directory")
                return None if own_port else "roles" if c.attr in ROLES else "people" if c.attr == "principals" else None
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in ROLES:
                return "roles"
            if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "getattr" and any(getattr(a, "value", None) in ROLES for a in c.args):
                return "roles"
            key = c.slice if isinstance(c, ast.Subscript) and isinstance(c.ctx, ast.Load) else c.args[0] if isinstance(c, ast.Call) and getattr(
                c.func, "attr", "") == "get" and c.args else None
            return f"field {key.value}" if isinstance(key, ast.Constant) and key.value in FIELDS else None

        def walk(n: ast.AST, where: str) -> None:
            for c in ast.iter_child_nodes(n):
                inside = f"{where}.{c.name}".lstrip(".") if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else where
                if (what := reads(c)) is not None:
                    found.setdefault(f"{rel}::{inside}", []).append(what)
                walk(c, inside)
        walk(tree, "")
    return found


def test_every_reader_of_the_roles_or_of_an_owner_is_decided():
    now = {k: len(v) for k, v in readers(Path(asmh.__file__).parent).items()}
    want = {k: MORE.get(k, 1) for k in DECIDED}
    assert {k: n for k, n in now.items() if want.get(k) != n} == {}, "decide each in DECIDED: does a person act in a project there?"
    assert set(want) - set(now) == set(), "decided, and not there any more"
    assert all(why.strip() for why in DECIDED.values()) and set(MORE) <= set(DECIDED)


@pytest.mark.parametrize("line", ['"owner" in self.cp.directory.human_roles(who)', "self.directory.human_roles(who)", "self.human_roles(who)", "human_roles(who)",
                                  "self.directory.person_roles(who)", "Service(human_roles=cp.directory.human_roles)", "roles_for(cp.directory.human_roles, p)",
                                  'getattr(d, "human_roles")(who)', 'self.cp.directory.principals[who]["roles"]', 'who in p.data["owners"]',
                                  'who == p.data.get("owner")', 'who in m.data.get("former_owners", ())'])
def test_the_scan_catches_a_planted_reader(tmp_path, line):
    """The reviewer's fault, and every other way to write it down."""
    f = tmp_path / "asmh" / "sched" / "new.py"
    f.parent.mkdir(parents=True)
    f.write_text(f"class S:\n    def act(self, who):\n        return {line}\n")
    assert list(readers(tmp_path / "asmh")) == ["asmh/sched/new.py::S.act"]


@pytest.mark.parametrize("line", ['"owner" in self.cp.roles_in(project, who)', "roles_for(self.human_roles, project)(who)", "Service(human_roles=self.cp.people)",
                                  "self.cp.people.of(project)(who)", "who in project_owners(view, project)", 'p["owner"] = who'])
def test_asking_the_project_needs_no_decision(tmp_path, line):
    f = tmp_path / "asmh" / "new.py"
    f.parent.mkdir(parents=True)
    f.write_text(f"def act(self, who, p, project, view):\n    {line}\n")
    assert readers(tmp_path / "asmh") == {}
