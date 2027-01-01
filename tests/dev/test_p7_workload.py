"""S7.2.1 (FR-MR-05, AT-FR-MR-05; LLD C05.3): routing per workload class with fallback chains. Every model here is a script: the tests show that the
routing, the report per class and the refusals work, and say nothing of a real model."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from asmh.adapters.api import ROUTE_RECORD, routing_gate
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.core.transitions import ReadView
from asmh.router import workload as W
from asmh.router.api import BY_WORKLOAD_CLASS, ModelProfiles, WorkloadModels, class_usage, evaluate_classes
from tests.dev import test_model_routing as MR
from tests.dev.test_integration_flow import Clock
from tests.dev.test_router import PROFILE
from tests.dev.test_runflow import RunPlatform, _workspace

ROOT = Path(__file__).resolve().parents[2]
# name: (provider, price of input and output per million tokens, inputs)
MODELS = {"small": ("anthropic", 1.0, ["TEXT"]), "middle": ("openai", 4.0, ["TEXT", "IMAGE"]), "large": ("anthropic", 20.0, ["TEXT", "IMAGE"])}
NO_PROBLEM = lambda e, project: None  # noqa: E731


@pytest.fixture(scope="module")
def profiles():
    store = ModelProfiles()
    for name, (provider, price, inputs) in MODELS.items():
        store.add(f"art_{name}", {**copy.deepcopy(PROFILE), "provider": provider, "model_id": name, "model_version": "2026-10-01", "inputs": inputs, "pricing": {
            **PROFILE["pricing"], "input_per_mtok": price, "output_per_mtok": price * 5}})
    return store


def entry(store, name, *more):
    e = {"provider": MODELS[name][0], "model_id": name, "model_version": "2026-10-01",
         "model_profile": {"ref": f"art_{name}", "digest": store.digest(f"art_{name}")}, "params": {}}
    return {**e, "alternatives": [entry(store, m) for m in more]} if more else e


def answer(e, request, *, lazy=()):
    """A script that solves each check from what is asked; a model named in `lazy` answers nothing useful."""
    text, cost = request["text"], {"cost_usd": {"small": .001, "middle": .004, "large": .02}[e["model_id"]]}
    if e["model_id"] in lazy:
        return {"text": "Done.", **cost}
    if request.get("tools"):
        path, content = re.search(r"write the file (\S+) with exactly this content: (.+)", text).groups()
        return {"tool_calls": [{"name": "write_file", "input": {"path": path, "content": content}}], **cost}
    if "before it: " in text:
        needs, order = json.JSONDecoder().raw_decode(text.split("before it: ")[1])[0], []
        while len(order) < len(needs):
            order += [n for n in needs if n not in order and set(needs[n]) <= set(order)]
        return {"text": json.dumps(order), **cost}
    if "Two versions" in text:
        shown = json.JSONDecoder().raw_decode(text.split("Two versions: ")[1])[0]
        return {"text": json.dumps({k: "PASS" if "+" in v else "FAIL" for k, v in shown.items()}), **cost}
    if request.get("images"):
        import base64
        import zlib
        raw = base64.b64decode(request["images"][0]["data"])
        px = tuple(zlib.decompress(raw[raw.index(b"IDAT") + 4:raw.index(b"IEND") - 8])[1:4])
        return {"text": {(220, 20, 20): "Red.", (20, 160, 40): "green", (20, 40, 220): "blue", (240, 220, 20): "yellow"}[px], **cost}
    return {"text": "\n".join(x for x in text.splitlines() if x.startswith("KEEP")), **cost}


def class_report(store, call=answer, chains=None, **kw):
    every = {c: [entry(store, m) for m in MODELS] for c in W.CLASSES}
    return evaluate_classes(chains or every, call, scripted=kw.pop("scripted", True), **kw)


def table(store, report, **chains):
    chains = {"ACTION": ("large", "middle"), "THINKING": ("large",), "CRITIQUE": ("large", "middle"), "VISION": ("middle",), "COMPACTION": ("small", "middle"), **chains}
    return {"by": BY_WORKLOAD_CLASS, "entries": {c: entry(store, *names) for c, names in chains.items() if names},
            "data_class_providers": {"SOURCE_CODE": ["anthropic", "openai"], "CUSTOMER_DATA": ["openai"]},
            "eval_report_ref": "sha256:" + "0" * 64, "class_report_ref": report["digest"]}


def models(store, report, tbl=None, **kw):
    args = {"data_classes_of": lambda t: ["SOURCE_CODE"], "profiles": store, "class_report": {report["digest"]: report}.get,
            "usable": NO_PROBLEM, "allow_scripted": True, **kw}
    return WorkloadModels(tbl or table(store, report), **args)


# ------------------------------------------------------------------------------------------------ AT-FR-MR-05: the report per class
def test_the_report_gives_cost_and_success_of_every_model_per_class(profiles):
    """AT-FR-MR-05 (with scripts for models: the report's form and its counting, no statement on any model)."""
    def call(e, request):
        if e["model_id"] == "middle" and request.get("tools"):
            raise TimeoutError
        return answer(e, request, lazy=() if "log" in request["text"] else ("small",))
    r = class_report(profiles, call)
    assert set(r["classes"]) == set(W.CLASSES) and r["scripted"] is True
    for c, rows in r["classes"].items():
        assert len(rows) == 3 and all(x["trials"] == 5 for x in rows.values()), c
    small, middle, large = (f"{MODELS[m][0]}/{m}@2026-10-01" for m in MODELS)
    act, short = r["classes"]["ACTION"], r["classes"]["COMPACTION"]
    assert (act[large]["success"], act[large]["passed"], act[large]["cost_per_success_usd"]) == (1.0, True, .02)
    assert (act[small]["succeeded"], act[small]["passed"], act[small]["cost_usd"], act[small]["cost_per_success_usd"]) == (0, False, .005, None)
    assert act[middle]["errors"] == {"TimeoutError": 5} and not act[middle]["passed"]
    assert short[small]["passed"] and short[small]["cost_usd"] < short[large]["cost_usd"]
    assert not W.report_problems(r, r["digest"]) and r == class_report(profiles, call)


def test_every_trial_asks_something_new_so_a_remembered_answer_fails(profiles):
    first = {}
    r = class_report(profiles, lambda e, q: first.setdefault((e["model_id"], bool(q.get("tools")), q["text"][:12]), answer(e, q)))
    assert not any(row["passed"] for c in ("ACTION", "THINKING", "COMPACTION") for row in r["classes"][c].values())


@pytest.mark.parametrize("cls", W.CLASSES)
@pytest.mark.parametrize("bad", [{"text": None}, {"text": "[1, 2]"}, {"text": "{}"}, {"text": '["a", ["b"]]'}, {"tool_calls": [{}]}, {}, {"cost_usd": "x"}, None])
def test_a_wrong_or_broken_answer_is_a_failed_trial_and_stops_nothing(profiles, cls, bad):
    r = class_report(profiles, lambda e, q: bad and {"cost_usd": 0, **bad}, {cls: [entry(profiles, "small")]})
    assert [x["succeeded"] for x in r["classes"][cls].values()] == [0]


def test_too_few_trials_and_unknown_classes_are_refused(profiles):
    with pytest.raises(ValidationError, match="5 trials"):
        class_report(profiles, trials=4)
    with pytest.raises(ValidationError, match="no workload class"):
        class_report(profiles, chains={"TALKING": []})


# ------------------------------------------------------------------------------------------------ the table
def test_a_chain_holds_only_models_that_passed_its_class(profiles):
    r = class_report(profiles, lambda e, q: answer(e, q, lazy=("middle",) if "Two versions" in q["text"] else ()))
    with pytest.raises(ValidationError, match="openai/middle@2026-10-01 did not pass the checks of CRITIQUE"):
        models(profiles, r)
    models(profiles, r, table(profiles, r, CRITIQUE=("large",)))


@pytest.mark.parametrize("cls", W.CLASSES)
def test_a_table_without_every_class_is_refused_and_a_class_without_a_model_is_reported_unavailable(profiles, cls):
    """P7-IR08: all five classes, or no table; a class that loses its models refuses and says so, and borrows no other class's."""
    r = class_report(profiles)
    with pytest.raises(ValidationError, match=f"no chain for {cls}"):
        models(profiles, r, table(profiles, r, **{cls: ()}))
    partly = class_report(profiles, chains={c: [entry(profiles, "large")] for c in W.CLASSES if c != cls})
    assert partly["availability"] == {c: "UNAVAILABLE" if c == cls else "AVAILABLE" for c in W.CLASSES}
    with pytest.raises(ValidationError, match=f"large@2026-10-01 did not pass the checks of {cls}"):
        models(profiles, partly, table(profiles, partly, **dict.fromkeys(W.CLASSES, ("large",))))
    alone = {"small": "COMPACTION", "middle": "VISION"}
    chains = {**dict.fromkeys(W.CLASSES, ("large",)), **{c: (m,) for m, c in alone.items()}}
    gone = [m for (m,) in [chains[cls]]]
    m = models(profiles, r, table(profiles, r, **chains), usable=lambda e, p: "REVOKED" if e["model_id"] in gone and p == "prj" else None)
    now = m.availability("prj", ["SOURCE_CODE"])
    assert {c for c, x in now.items() if x["state"] == "UNAVAILABLE"} == {c for c in W.CLASSES if chains[c] == chains[cls]} and "REVOKED" in now[cls]["why"]
    assert all(x["state"] == "AVAILABLE" and x["model"] for x in m.availability("other", ["SOURCE_CODE"]).values())
    assert {x["state"] for x in m.availability("other", []).values()} == {"UNAVAILABLE"}                # no data class is no permission
    with pytest.raises(PolicyDenied, match=f"{cls} is UNAVAILABLE"):
        m.for_class(cls, ["SOURCE_CODE"], {"project_id": "prj", "kind": "IMPLEMENTATION"})


def test_shortening_does_not_begin_with_the_dearest_model_when_a_cheaper_one_passed(profiles):
    r = class_report(profiles)
    with pytest.raises(ValidationError, match="COMPACTION begins with the dearest model although"):
        models(profiles, r, table(profiles, r, COMPACTION=("large", "small")))
    only = class_report(profiles, lambda e, q: answer(e, q, lazy=("small", "middle") if "log" in q["text"] else ()))
    models(profiles, only, table(profiles, only, COMPACTION=("large",)))            # no cheaper one passed: allowed


@pytest.mark.parametrize("change, why", [
    (lambda t, r: t["entries"].pop("CRITIQUE"), "no chain for CRITIQUE"),
    (lambda t, r: t["entries"].update(TALKING=t["entries"]["ACTION"]), "'TALKING' is no workload class"),
    (lambda t, r: t.update(class_report_ref="sha256:" + "1" * 64), "there is no class report"),
    (lambda t, r: t.pop("class_report_ref"), "there is no class report"),
    (lambda t, r: r["classes"]["ACTION"]["anthropic/large@2026-10-01"].update(success=.2), "not the one the table names"),
    (lambda t, r: t["entries"]["ACTION"]["alternatives"].append(t["entries"]["ACTION"]["alternatives"][0]), "stands twice"),
    (lambda t, r: t.pop("by"), "by: WORKLOAD_CLASS")])
def test_a_table_that_does_not_hold_together_is_refused(profiles, change, why):
    r = class_report(profiles)
    t = table(profiles, r)
    change(t, r)
    with pytest.raises(ValidationError, match=why):
        models(profiles, r, t)


def test_a_model_without_images_serves_no_vision_and_scripted_reports_serve_no_real_model(profiles):
    r = class_report(profiles)
    with pytest.raises(ValidationError, match="small@2026-10-01 takes no images"):
        models(profiles, r, table(profiles, r, VISION=("small",)))
    with pytest.raises(ValidationError, match="scripted answers"):
        models(profiles, r, allow_scripted=False)


# ------------------------------------------------------------------------------------------------ the route
@pytest.mark.parametrize("kind, needs, cls", [
    ("IMPLEMENTATION", [], "ACTION"), ("REPAIR", ["LONG_CONTEXT"], "ACTION"), ("DESIGN", [], "THINKING"), ("RESEARCH", [], "THINKING"),
    ("VERIFICATION_JOB", [], "CRITIQUE"), ("IMPLEMENTATION", ["IMAGES"], "VISION"), ("VERIFICATION_JOB", ["IMAGES"], "VISION")])
def test_a_task_goes_to_the_chain_of_its_class(profiles, kind, needs, cls):
    d = models(profiles, class_report(profiles)).decision({"id": "t", "kind": kind, "required_model_features": needs})
    assert d.task_type == cls


def test_every_kind_of_task_has_a_class():
    kinds = json.loads((ROOT / "asmh/schemas/k5/common.schema.json").read_text())["$defs"]["taskKind"]["enum"]
    assert set(kinds) | {"TEST_AUTHORING"} == set(W.CLASS_OF_KIND)          # the routing table knows that one beside the schema
    with pytest.raises(ValidationError, match="no workload class"):
        W.class_of({"kind": "SINGING"})


def test_the_chain_falls_back_and_says_why_and_refuses_when_nobody_is_left(profiles):
    down = {"large"}
    m = models(profiles, class_report(profiles), usable=lambda e, p: "REQUALIFICATION_REQUIRED" if e["model_id"] in down else None)
    d = m.decision({"id": "t", "kind": "REPAIR", "project_id": "p"})
    assert (d.model_id, d.passed_over) == ("middle", ("anthropic/large@2026-10-01: REQUALIFICATION_REQUIRED",))
    down.add("middle")
    with pytest.raises(PolicyDenied, match="no model of its chain may be used now.*large.*middle"):
        m.decision({"id": "t", "kind": "REPAIR", "project_id": "p"})
    down.clear()
    assert m.decision({"id": "t", "kind": "REPAIR", "project_id": "p"}).model_id == "large"


@pytest.mark.parametrize("cls, task", [
    ("ACTION", {"kind": "IMPLEMENTATION"}), ("THINKING", {"kind": "DESIGN"}), ("CRITIQUE", {"kind": "VERIFICATION_JOB"}),
    ("VISION", {"kind": "IMPLEMENTATION", "required_model_features": ["IMAGES"]}), ("COMPACTION", None)])
def test_at_fr_mr_05_every_class_has_a_fallback_that_serves_and_ends_in_a_refusal(profiles, cls, task):
    """AT-FR-MR-05 (fallback chains, each of the five classes): the first model serves; while it may not be used the second does and the decision
    says why; with neither there is no call; and the first serves again once it may."""
    down, chain = set(), ("middle", "large")
    r = class_report(profiles)
    m = models(profiles, r, table(profiles, r, **dict.fromkeys(W.CLASSES, chain)), usable=lambda e, p: "REVOKED" if e["model_id"] in down else None)
    t = {"id": "t", "project_id": "p", **(task or {"kind": "IMPLEMENTATION"})}

    def route():
        return m.for_class(cls, ["SOURCE_CODE"], t) if task is None else m.decision(t)
    first = route()
    assert first.task_type == cls and first.passed_over == ()
    name = {"openai": "openai/middle", "anthropic": "anthropic/large"}
    down.add(first.model_id)
    second = route()
    assert {first.model_id, second.model_id} == set(chain) and second.passed_over == (f"{name[first.provider]}@2026-10-01: REVOKED",)
    down.add(second.model_id)
    with pytest.raises(PolicyDenied, match=f"workload class {cls} is UNAVAILABLE: no model of its chain may be used now"):
        route()
    down.clear()
    assert route().model_id == first.model_id


def test_the_reviewer_prefers_another_family_than_the_builder_of_now(profiles):
    down = set()
    m = models(profiles, class_report(profiles), usable=lambda e, p: "away" if e["model_id"] in down else None)
    d = m.decision({"id": "t", "kind": "VERIFICATION_JOB"})
    assert (d.provider, d.diversity) == ("openai", "DIFFERENT_FAMILY")
    t = table(profiles, r := class_report(profiles), ACTION=("large", "middle"), CRITIQUE=("middle", "small"))
    m = models(profiles, r, t, usable=lambda e, p: "away" if e["model_id"] in down else None)
    down.add("large")                                                       # now the other family builds
    assert m.decision({"id": "t", "kind": "VERIFICATION_JOB"}).provider == "anthropic"


def test_data_classes_and_the_organisation_bind_every_class_shortening_too(profiles):
    class Org:
        def provider_allowed(self, project, classes, provider):
            return provider != "anthropic" or project != "strict"
    m = models(profiles, class_report(profiles), organisation=Org())
    task = {"id": "t", "kind": "REPAIR", "project_id": "free"}
    assert m.for_class("COMPACTION", ["SOURCE_CODE"], task).model_id == "small"
    assert m.for_class("COMPACTION", ["CUSTOMER_DATA"], task).model_id == "middle"
    assert m.for_class("COMPACTION", ["SOURCE_CODE"], {**task, "project_id": "strict"}).model_id == "middle"
    with pytest.raises(PolicyDenied):
        m.decision({"id": "t", "kind": "DESIGN", "project_id": "strict"})


def test_a_repeated_failure_moves_the_task_along_its_chain(profiles):
    """FR-MR-02 as from phase 5: the chain of the class is the list it moves along."""
    failures = []
    m = models(profiles, class_report(profiles), failures_of=lambda t: failures, needs_of=lambda t: t.get("required_model_features", ()))
    assert m.decision({"id": "t", "kind": "REPAIR"}).escalation == ""
    from tests.dev.test_p5_escalation import F
    failures += [F(), F()]
    d = m.decision({"id": "t", "kind": "REPAIR"})
    assert (d.model_id, d.escalation) == ("middle", "ESCALATED_1")


# ------------------------------------------------------------------------------------------------ on the run path
def test_a_real_run_path_starts_on_the_class_chain_and_its_usage_is_reported_per_class(profiles, tmp_path):
    """The run path itself with a scripted runtime: the route is recorded before the start, and the class report reads the run."""
    store = ModelProfiles()
    doc = {**copy.deepcopy(PROFILE), "inputs": ["TEXT", "IMAGE"]}
    store.add(MR.PROFILE, {**doc, **MR.MODEL})
    e = {**MR.entry(), "model_profile": {"ref": MR.PROFILE, "digest": store.digest(MR.PROFILE)}}
    gone = {**copy.deepcopy(e), "model_id": "gone", "model_profile": {"ref": "art_gone", "digest": ""}}
    store.add("art_gone", {**doc, **MR.MODEL, "model_id": "gone"})
    gone["model_profile"]["digest"] = store.digest("art_gone")
    report = evaluate_classes({c: [e, gone] for c in W.CLASSES}, lambda x, q: answer({"model_id": "small"}, q), scripted=True)
    tbl = {**MR.table(), "by": BY_WORKLOAD_CLASS, "class_report_ref": report["digest"],
           "entries": {c: {**gone, "alternatives": [e]} for c in W.CLASSES}}
    held = {}

    def routing(p):
        held["m"] = m = WorkloadModels(tbl, data_classes_of=lambda t: ["SOURCE_CODE"], profiles=store, class_report=lambda ref: report,
                                       usable=lambda x, p: "not in the model inventory" if x["model_id"] == "gone" else None, allow_scripted=True)
        return m, routing_gate(p.eng, m, accepted=tbl, reports=lambda ref: None, verify_report=MR.verify)
    clock = Clock()
    s = InMemoryStateStore(clock=clock.dt)
    p = RunPlatform(s, clock, _workspace(tmp_path), routing=routing)
    run, _state = MR.attempt(p)
    rec = MR._record(p, ROUTE_RECORD, run)
    rec = thaw(getattr(rec, "data", rec))
    assert (rec["task_type"], rec["model"]["model_id"]) == ("ACTION", MR.MODEL["model_id"])
    assert rec["passed_over"] == [f"{W.model_key(gone)}: not in the model inventory"]
    with s.read() as u:
        usage = class_usage(ReadView(u))
    assert usage["ACTION"]["runs"] >= 1 and usage["ACTION"]["succeeded"] == 0 and usage["ACTION"]["cost_per_success_usd"] is None
    assert list(usage["ACTION"]["models"]) == [W.model_key(MR.MODEL)]


class View:
    def __init__(self, **rows):
        self.rows = rows

    def projections(self, kind):
        from types import SimpleNamespace as N
        return [N(entity_id=i, state=s, data=d) for i, s, d in self.rows.get(kind.replace(":", "_"), ())]


def test_usage_per_class_agrees_with_the_ledger_and_counts_a_task_once():
    m = {"provider": "a", "model_id": "b", "model_version": "1"}
    v = View(task=[("t1", "SUCCEEDED", {"kind": "REPAIR", "project_id": "p"}), ("t2", "FAILED_TERMINAL", {"kind": "REPAIR", "project_id": "p"}),
                   ("t3", "SUCCEEDED", {"kind": "DESIGN", "project_id": "q"})],
             execution_run=[("r1", "FAILED", {"task_id": "t1", "model": m}), ("r2", "SUCCEEDED", {"task_id": "t1", "model": m}),
                            ("r3", "FAILED", {"task_id": "t2"}), ("r4", "SUCCEEDED", {"task_id": "t3", "model": m})],
             record_budget_reservation=[("x1", "", {"state": "SETTLED", "run_id": "r1", "actual": {"cost_usd": .1}}),
                                        ("x2", "", {"state": "SETTLED", "run_id": "r2", "actual": {"cost_usd": .2}}),
                                        ("x3", "", {"state": "RESERVED", "run_id": "r2", "amounts": {"cost_usd": 9}}),
                                        ("x4", "", {"state": "UNCERTAIN", "run_id": "r3", "actual": {"cost_usd": .4}}),
                                        ("x5", "", {"state": "RELEASED", "run_id": "r4", "actual": None})])
    u = class_usage(v)
    assert u["ACTION"] == {"state": "EXERCISED", "runs": 3, "tasks": 2, "succeeded": 1, "cost_usd": .7, "models": {"a/b@1": 2}, "cost_per_success_usd": .7}
    assert u["THINKING"]["cost_usd"] == 0 and {c for c, x in class_usage(v, "p").items() if x["state"] == "EXERCISED"} == {"ACTION"}
    assert set(u) == set(W.CLASSES) and u["COMPACTION"]["state"] == u["VISION"]["state"] == "UNEXERCISED"      # said, not left out


@pytest.mark.parametrize("phase, inventory, more, evaluation, why", [
    (6, True, True, False, "phase 7"), (7, False, True, False, "model inventory"), (7, True, False, False, "class report"), (7, True, True, True, "scripted answers")])
def test_a_trial_routes_by_class_only_with_all_it_needs(profiles, tmp_path, phase, inventory, more, evaluation, why):
    from types import SimpleNamespace as N

    from asmh.adapters.api import PiTrial
    t = PiTrial.__new__(PiTrial)                  # only the binding check runs: no runtime is built
    t.evaluation = evaluation
    r = class_report(profiles)
    cp = N(engine=N(enabled_phase=phase), store=None, ai_governance={} if inventory else None, model_unusable=NO_PROBLEM)
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        t.bind(cp, model_gateway_for=lambda r: None, run_identity=None, policy_bundle=lambda r: None,
               routing={"table": table(profiles, r), "data_classes_of": lambda task: [], "scripted": True,
                        **({"class_report": lambda ref: r} if more else {})},
               profiles=profiles, profile_document={}, gateway_allows=lambda dc: True, state_dirs=())


def test_the_plane_s_own_inventory_decides_which_model_may_be_used(tmp_path):
    """FR-MR-05 "inventoried models": absent, not qualified, another version, a provider nobody approved, a higher risk; and it only reads."""
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_ai_governance import OWNER
    from tests.dev.test_ai_governance import PROFILE as GOVERNANCE
    from tests.dev.test_at_model_inventory_composed import AT, MODEL, PROVIDER, _gateway_for
    from tests.dev.k5_fixtures import k5_project
    p = IF.Platform(InMemoryStateStore(), ai_governance=GOVERNANCE)
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=OWNER, idempotency_key="c", data=k5_project(request_accepted=True, on_hold=False))
    m = {"provider": "anthropic", "model_id": MODEL, "model_version": "1"}

    def why():
        return p.cp.model_unusable(m, p.prj)
    assert why() == "no composed model route serves it"
    _gateway_for(p, [], {"version": "1"})
    assert why() == f"not in the AI model inventory ({PROVIDER})"
    inv = p.cp.model_inventory(p.prj)
    with p.cp.store.read() as u:
        risk = u.projections.get("project", p.prj).data["risk_class"]
    inv.inventory(provider=PROVIDER, model_id=MODEL, limitations=["none known"], risk_classes=[risk], owner=OWNER, actor=OWNER)
    assert "supplier" in why().lower()
    inv.suppliers, p.cp.model_inventory = None, lambda project: inv             # from here the supplier is taken as approved
    assert "NOT_QUALIFIED" in why()
    inv.qualify(provider=PROVIDER, model_id=MODEL, model_version="1", evidence=["sha256:" + "1" * 64], actor=OWNER, at=AT)
    with p.cp.store.read() as u:
        before = u.events.last_seq()
    assert why() is None
    m["model_version"] = "2"
    assert "QUALIFIED as version 1" in why()
    m["model_version"] = "1"
    assert "not permitted for risk class CRITICAL" in p.cp.model_unusable(m, new_id("prj"))
    with p.cp.store.read() as u:
        assert u.events.last_seq() == before
