"""Cold review 2 N2-13, A's part: every production caller of D's capability routing passes the APPROVED criteria texts.

D's capability register (asmh/verify/capabilities.py, cp78) refuses a route that cannot restart the candidate for an
obligation covering a criterion whose text needs a restart, but only when the caller gives it ``criteria_texts``
(default None keeps the old, contract-only behaviour). A wires it where A calls the register:

* the design stage (P07 design_coverage_complete and the design stage controller's capability-gap escalation):
  ``capability_gaps(comp, criteria_texts=approved_criterion_texts(view, pid))``;
* protected_test.submit: A's composition routes the submitted test against the current design's obligation with the
  project's APPROVED criteria texts before D's committer runs (D's committer reaches the register through the
  compilation_of port alone);
* the real-model trial's design report (tests/dev/kvm_real_model_trial.py), so it shows what P07 refuses.

Composed: the scripted trial (the model is the only double) with a criterion whose Then needs a restart and a design
whose only route is a BLACK_BOX test (no restart) is refused at design (P07 escalates the capability gap) and every
protected test for it is refused at submit, naming the restart; the same design with the trial's own criterion texts
has no capability gap and its tests are admitted. Structural: no production caller omits ``criteria_texts``."""
from __future__ import annotations

import ast
import inspect
from pathlib import Path

from asmh.arch.api import current_design_record
from asmh.core.api import ReadView, new_id
from asmh.sched import design_stage as DS

from tests.dev.test_design_stage import NOW, World, _no_request_in_these_fixtures, preds  # noqa: F401
from tests.dev.test_integration_flow import store  # noqa: F401  (fixture)
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS, NeutralTexts  # CP23 setup: approved, needless criterion texts

ROOT = Path(__file__).resolve().parents[2]
RESTART_THEN = "the response is HTTP 200, also after the service is restarted"


def _texts(w: World, then: str) -> None:
    """The World's APPROVED requirement with given/when/then for both its criteria (AC1's Then as given)."""
    ac = [{"id": w.crit[0], "given": "the service is running", "when": "a client sends POST /submit", "then": then},
          {"id": w.crit[1], "given": "the service is running", "when": "a client sends POST /submit",
           "then": "the response is HTTP 201"}]
    w.patch("requirement", w.rid, acceptance_criteria=ac)


class _Approvals:
    def request(self, **kw):
        return new_id("apr")


def _gap_records(w: World) -> list:
    with w.store.read() as u:
        return list(ReadView(u).projections(f"record:{DS.CAPABILITY_GAP_RECORD}"))


def test_design_stage_refuses_a_restart_criterion_on_a_route_that_cannot_restart():
    w = World()
    _texts(w, RESTART_THEN)
    w.patch("project", w.prj, state="DESIGN")
    rid, p = w.design(w.compilation())                    # BLACK_BOX route: a protected test cannot restart the product
    ok, why = preds().design_coverage_complete(w.ctx())
    assert not ok and "verifier capability gap" in why and "TO-1" in why and "restart" in why, why
    esc: list = []
    DS.DesignStageController(w.engine, _Approvals(), lambda: NOW,
                             escalate=lambda pid, payload: esc.append(payload) or new_id("apr")).step(w.prj)
    (rec,) = _gap_records(w)
    assert rec.data["cause"] == "VERIFIER_CAPABILITY_GAP" and any("restart" in g for g in rec.data["gaps"])
    assert len(esc) == 1 and any("criterion it covers needs a restart" in g for g in esc[0]["gaps"])
    # the restart is written only in the criterion: the same design with needless (neutral) approved texts of the
    # same requirement version routes (CP23: texts are never absent now; an absent text is itself refused)
    with w.store.read() as u:
        comp = DS.compilation_of(current_design_record(ReadView(u), w.prj))[0]
    assert DS.capability_gaps(comp, criteria_texts=NeutralTexts.bound(comp)) == []


def test_the_same_design_without_the_restart_text_has_no_capability_gap():
    w = World()
    _texts(w, "the response is HTTP 200")
    w.patch("project", w.prj, state="DESIGN")
    w.design(w.compilation())
    ok, why = preds().design_coverage_complete(w.ctx())
    assert "capability gap" not in why, why
    esc: list = []
    DS.DesignStageController(w.engine, _Approvals(), lambda: NOW,
                             escalate=lambda pid, payload: esc.append(payload) or new_id("apr")).step(w.prj)
    assert esc == [] and _gap_records(w) == []


def test_approved_criterion_texts_are_the_approved_non_stale_criteria_of_the_project():
    w = World()
    _texts(w, RESTART_THEN)
    with w.store.read() as u:
        texts = DS.approved_criterion_texts(ReadView(u), w.prj)
        assert DS.approved_criterion_texts(ReadView(u), "prj_other") == {}
    assert sorted(texts) == sorted(w.crit) and texts[w.crit[0]]["then"] == RESTART_THEN
    w.patch("requirement", w.rid, stale=True)
    with w.store.read() as u:
        assert DS.approved_criterion_texts(ReadView(u), w.prj) == {}
    w.patch("requirement", w.rid, stale=False, state="DRAFT")
    with w.store.read() as u:
        assert DS.approved_criterion_texts(ReadView(u), w.prj) == {}


# ------------------------------------------------------------------------------------------------ composed (trial)
def _restart_elicitation(p, t):
    """TRIAL_SCRIPT's elicitation of the trial request, with the health criterion's Then needing a restart (the Health
    and Scope requirements share it: one Given/When, one Then)."""
    from tests.dev import test_integration_flow as IF
    out = []
    for kind, target, body, *rest in IF.TRIAL_SCRIPT["ELICITATION"](p, t):
        if kind == "requirement.draft" and body.get("title") in ("Health", "Scope"):
            body = dict(body, acceptance_criteria=[dict(c, then=RESTART_THEN) if "/health" in c["when"] else c
                                                   for c in body["acceptance_criteria"]])
            if body["title"] == "Health":        # E07: asked once whether the request means it; it does, so the same draft again
                out.append((kind, target, body, *rest))
        out.append((kind, target, body, *rest))
    return out


def _p07_design_coverage(p) -> tuple[bool, str]:
    """P07's design_coverage_complete guard (A's design stage predicate) on the trial project's committed state."""
    from asmh.core.statemachines import k2
    from asmh.core.transitions import Command, GuardContext
    from tests.dev.test_design_stage import SVC
    with p.store.read() as u:
        view = ReadView(u)
        ent = view.projection("project", p.prj)
        ctx = GuardContext(view, Command("project", p.prj, "P07", ent.version, SVC, "k", p.prj), "project", ent,
                           k2().transition("P07"), None)
        return preds().design_coverage_complete(ctx)


def _submits(agents, status):
    return [e for _k, kind, st, e in agents.acks if kind == "protected_test.submit" and st == status]


def test_composed_trial_a_restart_criterion_is_refused_at_design_and_at_submit(store):  # noqa: F811
    from tests.dev import test_integration_flow as IF
    p, rec, _op, agents = IF.trial(store, script={**IF.TRIAL_SCRIPT, "ELICITATION": _restart_elicitation}, rounds=25,
                                 plane_kw={"deployed_phase": 1})
    with p.store.read() as u:
        view = ReadView(u)
        texts = DS.approved_criterion_texts(view, p.prj)
        comp = DS.compilation_of(current_design_record(view, p.prj))[0]
        gaps = [g for r in view.projections(f"record:{DS.CAPABILITY_GAP_RECORD}")
                if r.data.get("project_id") == p.prj for g in r.data.get("gaps") or ()]
        project = view.projection("project", p.prj)
    restart = {c for c, t in texts.items() if t.get("then") == RESTART_THEN}
    covering = sorted(o["id"] for o in comp["test_obligations"] if restart & set(o["criteria"]))
    others = [o["id"] for o in comp["test_obligations"] if o["id"] not in covering]
    assert restart and covering
    # the elicitation agent was told once, while it worked
    asked = [str(e) for _k, kind, st, e in agents.acks if kind == "requirement.draft" and st == "REJECTED"]
    assert len(asked) == 1 and "restart" in asked[0], agents.acks
    # E07: no test is ordered for an obligation covering the restart criterion (its submission would be refused: route_problem_for_test,
    # tests/dev/test_capability_register_limits.py); the obligation that does not cover it (the $PORT launch) has its test as before
    ordered = {t.data["test_order"]["obligation_id"] for t in p.listing("task") if t.data.get("test_order")}
    assert not ordered & set(covering) and _submits(agents, "REJECTED") == [], (ordered, agents.acks)
    assert len(_submits(agents, "ACCEPTED")) <= len(others), agents.acks
    # at design: P07 refuses and the design stage escalates the verifier capability gap; the project stays in DESIGN
    assert gaps and all(any(o in g and "criterion it covers needs a restart" in g for g in gaps) for o in covering), gaps
    ok, why = _p07_design_coverage(p)
    assert not ok and "verifier capability gap" in why and "restart" in why, why
    assert project.state == "DESIGN" and rec.outcome != "DONE"


def test_composed_trial_the_same_design_without_the_restart_text_passes_design_and_submit(store):  # noqa: F811
    from tests.dev import test_integration_flow as IF
    p, _rec, _op, agents = IF.trial(store, script=IF.TRIAL_SCRIPT, rounds=25, plane_kw={"deployed_phase": 1})
    with p.store.read() as u:
        view = ReadView(u)
        comp = DS.compilation_of(current_design_record(view, p.prj))[0]
        assert not [r for r in view.projections(f"record:{DS.CAPABILITY_GAP_RECORD}")
                    if r.data.get("project_id") == p.prj]
    # the same design (one interface, the same obligations, the same BLACK_BOX route): every obligation's test is
    # admitted at submit, and P07's design coverage has no capability gap (the trial then waits for the human
    # TEST_REVIEW of protected_suite_ready, which is not this test's subject)
    assert len(_submits(agents, "ACCEPTED")) == sum(o["tier"] == 2 for o in comp["test_obligations"]) > 0 and not _submits(agents, "REJECTED"), \
        agents.acks
    ok, why = _p07_design_coverage(p)
    assert ok, why


# ------------------------------------------------------------------------------------------------ structural
ROUTING = {"design_routes", "unroutable", "route_problem_for_test", "obligation_route", "capability_gaps",
           "route_needs", "analyse_test"}


def _production_files() -> list[Path]:
    """Every production module outside D's asmh/verify, plus the real-model trial's design report."""
    out = [f for f in sorted((ROOT / "asmh").rglob("*.py")) if "verify" not in f.relative_to(ROOT / "asmh").parts[:1]]
    return out + [ROOT / "tests/dev/kvm_real_model_trial.py"]


def _routing_calls(path: Path) -> list[tuple[int, str, bool]]:
    """(line, name, passes criteria_texts=) for each call of a routing function in `path` (plain or attribute call)."""
    out = []
    for node in ast.walk(ast.parse(path.read_text(), str(path))):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if name in ROUTING:
                out.append((node.lineno, name, any(k.arg == "criteria_texts" for k in node.keywords)))
    return out


def test_no_production_caller_of_capability_routing_omits_criteria_texts():
    calls = {str(f.relative_to(ROOT)): _routing_calls(f) for f in _production_files()}
    missing = [f"{f}:{ln} {n}" for f, cs in calls.items() for ln, n, ok in cs if not ok]
    assert not missing, f"capability routing called without criteria_texts (cold review N2-13): {missing}"
    found = {(f, n) for f, cs in calls.items() for _, n, _ in cs}
    # not vacuous: the callers A wired are seen by the scan
    assert {("asmh/sched/design_stage.py", "capability_gaps"), ("asmh/sched/design_stage.py", "design_routes"),
            ("asmh/sched/composition.py", "analyse_test"),
            ("tests/dev/kvm_real_model_trial.py", "design_routes")} <= found, found


def test_ds_submit_committer_and_the_replay_analysis_get_the_criteria_texts():
    """Cold review 4 N4-04: D's protected_test.submit committer routes with the texts from A's `criteria_texts_of`
    port (A's own duplicate submit wrapper is gone), and the replay gate's CR-0024 analysis passes them too."""
    comp = (ROOT / "asmh/sched/composition.py").read_text()
    assert '"criteria_texts_of": self._criteria_texts' in comp
    assert "_criteria_route_check" not in comp
    tree = ast.parse((ROOT / "asmh/evals/run_archive.py").read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id == "analyse"]
    assert calls and all(any(k.arg == "criteria_texts" for k in c.keywords) for c in calls)


def test_capability_gaps_requires_criteria_texts():
    p = inspect.signature(DS.capability_gaps).parameters["criteria_texts"]
    assert p.kind is inspect.Parameter.KEYWORD_ONLY and p.default is inspect.Parameter.empty
