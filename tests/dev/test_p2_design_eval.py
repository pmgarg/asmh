"""S2.4.1, S2.4.2, S2.6.4; AT-FR-AC-01, -03, -05, -09 on the phase 2 design evaluation set, composed plane, scripted designs, no cost.

Every case of evals/design/phase2-dev goes from its accepted request to committed build tasks (design_eval_world.run_case); the
scorer (asmh/arch/design_eval.py) reads the plane's records against the case's reference. The right design of every case scores
full marks; each wrong one fails on the metric it breaks. The same set runs with a real model through design_eval_model.py.

A vacuous design (emptied payloads, a record of one odd field, swapped types, "answered as specified") fails with the reason named; so
does a quality gate that lists too little. The same contract under other names and in another notation passes. A design that contradicts
the case in the case's own words ("never the median", an error for the complete expense) fails, and so does one nobody can decide.

What a pass proves: the plane handles these designs as the acceptance tests ask. It says nothing about how well a model designs.
The people of the scenario are played: owner answers, reviews, the expert's decisions and the protected tests."""
from __future__ import annotations

import copy
import json
import re
import shutil
import time

import pytest

from asmh.arch.design_eval import METRICS, load_set, main, reference_problems, score_case, score_set
from asmh.arch.design_content import field_problems, fits, names_of, role_of, says_nothing, schema_of, serves, states_nothing, type_schema, words_problems
from asmh.arch.design_facts import MAX_TEXT, reading, told
from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.sched.phase2_gates import GateControl
from tests.dev.test_owner_protocol import candidate  # noqa: F401 (autouse)
from tests.dev.design_eval_formulas import RIGHT_FORMULAS, WRONG_FORMULAS
from tests.dev.design_eval_phrases import RIGHT as RIGHT_PHRASES, WRONG as WRONG_PHRASES
from tests.dev.design_eval_scripts import RIGHT, Scripted
from tests.dev.design_eval_world import SET, ModelDesigner, run_case
from tests.dev.test_p2_domain_projects import code_words

CASES = load_set(SET)["cases"]


@pytest.fixture(scope="module")
def seen():
    """The observations of this run, by case: the set's score at the end reads what the tests before it recorded."""
    return {}


def failed(case_id, obs):
    r = score_case(CASES[case_id], obs)
    assert r["passed"] is (not [m for m, v in r["metrics"].items() if not v["passed"]])
    return {m: v["problems"] for m, v in r["metrics"].items() if not v["passed"]}


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_the_right_design_passes(case_id, seen, tmp_path, base_registry):                                   # AT-FR-AC-05, AT-FR-AC-09
    seen[case_id] = run_case(CASES[case_id], Scripted(case_id), tmp_path, base_registry)
    assert failed(case_id, seen[case_id]) == {}, seen[case_id].get("refusals")


def test_the_set_passes_and_every_metric_was_measured(seen, tmp_path, capsys):                 # AT-FR-AC-01, AT-FR-AC-03
    if len(seen) < len(CASES):
        pytest.fail("runs with the whole file: the cases before it make the observations")
    r = score_set(load_set(SET), list(seen.values()))
    assert r["passed"], json.dumps(r, indent=1)
    assert set(r["metrics"]) == set(METRICS) and all(m["of"] and m["passed"] == m["of"] for m in r["metrics"].values())
    # a missing observation, one observed twice, one of another text of the case, and none at all
    for obs in (list(seen.values())[1:], [*seen.values(), next(iter(seen.values()))], [],
                [dict(o, case_digest="sha256:" + "0" * 64) for o in seen.values()]):
        assert not score_set(load_set(SET), obs)["passed"]
    (tmp_path / "o.json").write_text(json.dumps(list(seen.values())))
    assert main(["score", str(SET), str(tmp_path / "o.json")]) == 0 and main(["score", str(SET)]) == 1
    assert '"purpose": "DEVELOPMENT"' in capsys.readouterr().out


def without(iid):
    return lambda d, ifs, s: (d, [i for i in ifs if i["id"] != iid], s)


def no_key(d, ifs, s):
    del ifs[1]["signature"]["event_out"]
    return d, ifs, s


def claim(sid, extraction):
    return lambda d, ifs, s: (d, ifs, {r: [dict(x, extraction=extraction) if x["source_id"] == sid else x for x in v] for r, v in s.items()})


def silent(d, ifs, s):
    return d, ifs, {}


def flat(d, ifs, s):
    """One operation that does everything: no record, no form, no flow."""
    every = sorted({c for i in ifs for c in i["realises"]})
    return "BACKEND_SERVICE", [dict(ifs[0], realises=every)], s


def loose(d, ifs, s):
    for i in ifs:
        i["signature"]["tolerance"] = 0.5
    return d, ifs, s


def each(change):
    """`change(interface)` on every interface of the design."""
    def design(d, ifs, s):
        for i in ifs:
            change(i)
        return d, ifs, s
    return design


def on(iid, change):
    return each(lambda i: change(i) if i["id"] == iid else None)


def payloads(schema):
    """Every payload of every event is `schema`; what else the design says stays."""
    return each(lambda i: i["signature"].update({"event_schemas": {e: copy.deepcopy(schema) for e in i["signature"]["event_schemas"]}}
                                                if "event_schemas" in i["signature"] else {}))


def says(*posts):
    return each(lambda i: i["semantics"].update(postconditions=[p.format(i["id"]) for p in posts]))


def swapped(d, ifs, s):
    """Every string is an integer and every integer a string."""
    other = {'"string"': '"integer"', '"integer"': '"string"'}
    return d, json.loads(re.sub(r'(?<=: )"(string|integer)"', lambda m: other[m.group(0)], json.dumps(ifs))), s


def optional(d, ifs, s):
    return d, json.loads(re.sub(r'"required": \[[^]]*\]', '"required": []', json.dumps(ifs))), s


def renamed(d, ifs, s):
    """The same contract in other words: other field names, attributes as a map of names, the result as the outgoing event's payload."""
    out = json.loads(json.dumps(ifs).replace('"id": {"type"', '"expenseId": {"type"').replace('"amount": {"type"', '"totalAmount": {"type"')
                     .replace('"required": ["amount", "id"]', '"required": ["totalAmount", "expenseId"]')
                     .replace('"required": ["amount"]', '"required": ["totalAmount"]').replace('"required": ["id"]', '"required": ["expenseId"]'))
    for i in out:
        sig = i["signature"]
        if "attributes" in sig:
            sig["attributes"] = {"expense_id": "text", "total": "numeric"}
        if "returns" in sig:
            sig["event_schemas"] = {**sig.get("event_schemas", {}), sig["event_out"]: {"$defs": {"R": sig.pop("returns")}, "$ref": "#/$defs/R"}}
        i["semantics"]["postconditions"] = {"IF-LIST": ["The manager gets all expenses."], "IF-SUBMIT": ["A record is created."],
                                            "IF-RECORD": ["Accepted expenses persist."]}[i["id"]]
    return d, out, s


def test_the_same_contract_in_other_words_passes(tmp_path, base_registry):
    obs = run_case(CASES["web-expenses"], Scripted("web-expenses", renamed), tmp_path, base_registry, attempts=1)
    assert failed("web-expenses", obs) == {}, obs.get("refusals")


def posts(**said):
    """The postconditions of some interfaces (IF_LIST=[...]) replaced."""
    by = {k.replace("_", "-"): v for k, v in said.items()}
    return each(lambda i: i["semantics"].update(postconditions=by.get(i["id"], i["semantics"]["postconditions"])))


def errors(iid, *rows):
    return on(iid, lambda i: i["semantics"].update(errors=[{"code": c, "condition": w} for c, w in rows]))


def replaced(old, new):
    return lambda d, ifs, s: (d, json.loads(json.dumps(ifs).replace(old, new)), s)


def moves(*rows):
    return on("IF-SUBSCRIBER", lambda i: i["signature"].update(transitions=[dict(zip(("from", "on", "to"), r)) for r in rows]))


@pytest.mark.parametrize("case_id,design", [
    ("web-expenses", replaced('"amount"', '"cost"')), ("web-expenses", replaced('"amount"', '"outlay"')),                     # the name is free
    ("web-expenses", replaced('"operation": "GET /expenses"', '"operation": "GET /expenses?page={n}"')),                      # so is paging
    ("web-expenses", replaced("GET /expenses/EXP-2", "GET /expenses/:id")),
    ("numeric-median", each(lambda i: i["signature"].update(units="any"))),
    ("numeric-median", each(lambda i: i["signature"].update(units={"xs": "arbitrary", "result": "same as xs"}))),
    ("telecom-attach", replaced("DETACHED", "NOT_ATTACHED")), ("telecom-attach", replaced("DETACHED", "IDLE"))])
def test_what_the_case_leaves_free_is_free(case_id, design, tmp_path, base_registry):
    obs = run_case(CASES[case_id], Scripted(case_id, design), tmp_path, base_registry, attempts=1)
    assert failed(case_id, obs) == {}, obs.get("refusals")


def test_statements_are_judged_by_what_they_say(seen):
    """Every row of design_eval_phrases on the recorded design of its case: the wrong ones fail on the reference and on nothing else, the
    right ones pass. All misjudged rows are listed at once."""
    if len(seen) < len(CASES):
        pytest.fail("runs with the whole file: the cases before it make the observations")
    bad = []
    for rows, right in ((WRONG_PHRASES, False), (RIGHT_PHRASES, True)):
        for cid, said in rows:
            o = copy.deepcopy(seen[cid])
            for i in o["compilation"]["interfaces"]:
                for key, texts in said.get(i["id"], {}).items():
                    i["semantics"][key] = [{"code": c, "condition": w} for c, w in texts] if key == "errors" else list(texts)
            got = failed(cid, o)
            if set(got) != (set() if right else {"reference"}):
                bad.append((cid, said, got))
    assert not bad, json.dumps(bad, indent=1, ensure_ascii=False)


def backwards(tasks):
    first, a, b = tasks
    return [first, dict(b, depends_on=["first"]), dict(a, depends_on=[b["client_ref"]])]


def incomplete(tasks):
    return tasks[:1]


@pytest.mark.parametrize("case_id,design,plan,metrics,why", [
    ("web-expenses", no_key, None, {"schema_valid"}, "SR-08"),                                     # refused: there is no design
    ("web-expenses", flat, None, {"reference"}, "no interface is the expected record"),
    # vacuous designs: the plane compiles them (SR-08 asks for keys and postconditions, not for their sense), the set refuses them
    ("web-expenses", payloads({}), None, {"interface_rules", "reference"}, "event expense.accepted: its payload schema states nothing"),
    ("web-expenses", payloads({"type": "object"}), None, {"interface_rules", "reference"}, "the payload's fields have no field"),
    ("web-form", payloads({"type": "object", "properties": {"at": {}}}), None, {"interface_rules", "reference"}, "between form and submit"),
    ("web-expenses", on("IF-RECORD", lambda i: i["signature"].update(attributes={"colour": "string"})), None, {"reference"},
     "IF-RECORD is not the expected record: the record's fields have no field"),
    ("web-expenses", swapped, None, {"reference"}, "cannot hold 'EXP-1'"),
    ("web-expenses", optional, None, {"reference"}, "is optional"),
    ("web-expenses", says("{} answered as specified"), None, {"interface_rules", "reference"}, "no postcondition can be checked"),
    ("numeric-median", says("The result is returned correctly.", "ok"), None, {"interface_rules", "reference"}, "no postcondition can be checked"),
    ("derived-export", says("HTTP 5"), None, {"reference"}, "no postcondition says"),
    ("web-expenses", on("IF-SUBMIT", lambda i: i["semantics"].update(errors=[])), None, {"reference"}, "no declared error is"),
    ("numeric-median", on("IF-MEAN", lambda i: i["semantics"].update(errors=[])), None, {"reference"}, "no declared error is"),
    ("web-expenses", on("IF-LIST", lambda i: i["signature"].pop("returns")), None, {"reference"}, "the result's fields have no field"),
    ("pdf-policy", on("IF-APPROVERS", lambda i: i["signature"].pop("parameters")), None, {"reference"}, "the request's fields have no field"),
    ("telecom-attach", each(lambda i: i["signature"].update({"fields": ["imsi"]} if "fields" in i["signature"] else {})), None, {"reference"},
     "'imsi' has no usable type"),
    ("telecom-attach", on("IF-SUBSCRIBER", lambda i: i["signature"]["transitions"][1].update({"on": "RESET"})), None,
     {"task_order", "reference"}, "no run of the machine"),                       # P07 finds it too: nothing served drives that transition
    ("numeric-median", each(lambda i: i["signature"].update(units="metres")), None, {"reference"}, "units 'metres'"),
    # contradictions in the case's own words, in the transitions, the effects, the errors and the units
    ("numeric-median", posts(IF_MEDIAN=["the largest value of xs, never the median"]), None, {"reference"}, "is 10 of [1, 2, 10], not 2"),
    ("telecom-attach", posts(IF_ATTACH=["the server never answers ACCEPT; it closes the connection"]), None, {"reference"}, "says the contrary of 'ACCEPT'"),
    ("web-expenses", errors("IF-SUBMIT", ("400", "the expense has an amount")), None, {"reference"}, "raised on the case's own input"),
    ("web-expenses", errors("IF-SUBMIT", ("422", "the expense has no amount")), None, {"reference"}, "the criterion says 400"),
    ("web-expenses", on("IF-SUBMIT", lambda i: i["semantics"].update(state_effects=["the submitted expense is deleted"])), None, {"reference"}, "against the case"),
    ("web-expenses", on("IF-RECORD", lambda i: i["signature"].update(attributes={"id": "string", "outlay": "integer"})), None, {"reference"},
     "have no field for the amount"),                                              # its own name, but the rest of the design says amount
    ("telecom-attach", moves(("DETACHED", "ATTACH", "ATTACHED"), ("ATTACHED", "DETACH", "DETACHED"), ("ATTACHED", "ATTACH", "DETACHED")), None,
     {"reference"}, "transition ATTACHED on ATTACH leads to DETACHED"),
    ("numeric-median", each(lambda i: i["signature"].update(units={"xs": "m", "result": "square of xs"})), None, {"reference"}, "is not the unit of the input"),
    ("numeric-median", each(lambda i: i["signature"].update(outputs=["whatever"])), None, {"reference"}, "the result's fields"),
    # C10.14 asks for an expected value and for a tolerance: these two the plane refuses itself
    ("numeric-median", each(lambda i: i["signature"].update(tolerance="as good as possible")), None, {"schema_valid"}, "C10.14"),
    ("derived-export", says("  "), None, {"schema_valid"}, "blank postcondition"),
    ("web-expenses", without("IF-RECORD"), None, {"schema_valid"}, "dangling"),  # refused: nothing consumes the event
    ("web-expenses", None, backwards, {"task_order", "quality_targets"}, "depend on"),                                 # caller before callee: refused
    ("web-expenses", None, incomplete, {"task_order"}, "no committed task builds"),
    ("derived-export", without("IF-CSV"), None, {"schema_valid"}, "criteria_without_interface"),     # refused: the derived criterion is forgotten
    ("conflicting-limits", claim("docs/policy.pdf", "above 500 EUR"), None, {"questions"}, "must be asked"),   # picks one side of the conflict
    ("pdf-policy", claim("docs/policy.pdf", "above 5000 EUR needs two approvers"), None, {"reference"}, "read as"),
    ("pdf-policy", silent, None, {"reference"}, "docs/policy.pdf"),
    ("ambiguous-retention", claim("docs/note.csv", "start,counted from its date (issue or payment)"), None, {"questions"}, "must be asked"),
    ("numeric-median", loose, None, {"reference"}, "expected median"),
])
def test_a_wrong_design_or_plan_fails(case_id, design, plan, metrics, why, tmp_path, base_registry):
    # twice: a design without a route to the check is sent back once, and taken when it comes again as it is (CR-0090)
    obs = run_case(CASES[case_id], Scripted(case_id, design, plan), tmp_path, base_registry, attempts=2)
    got = failed(case_id, obs)
    assert set(got) == metrics, got
    assert why in json.dumps(got), got


@pytest.mark.parametrize("lose,why", [("row", "is not listed"), ("record", "recorded no evaluation"), ("value", "result UNVERIFIABLE")])
def test_the_quality_metric_reads_what_the_gate_stored(lose, why, tmp_path, base_registry, monkeypatch):               # AT-FR-AC-03
    """The defect is put into the gate, the design is right: a gate that forgets a target, stores nothing or measures nothing fails."""
    if lose == "row":
        real = GateControl.targets
        monkeypatch.setattr(GateControl, "targets", lambda self, view, pid: real(self, view, pid)[1:])
    elif lose == "record":
        monkeypatch.setattr(GateControl, "_listing", lambda self, *a: "none")
    else:
        monkeypatch.setattr("asmh.verify.gate_checks.tree_counts", lambda files: ({}, {}))
    got = failed("web-expenses", run_case(CASES["web-expenses"], Scripted("web-expenses"), tmp_path, base_registry))
    assert set(got) == {"quality_targets"} and why in json.dumps(got), got


def test_a_model_designer_sees_the_planes_context_and_its_refusals(tmp_path, base_registry):
    """The entry point for a model: any text completion. Here it answers nonsense first, then a design without a signature key, then
    the right one; it is told what the plane refused, and it never sees the case's reference."""
    case, prompts = CASES["derived-export"], []
    right, held = Scripted("derived-export"), {}

    class Model(ModelDesigner):
        def design(self, task):
            held["task"], held["make"] = task, right.design
            return super().design(task)

        def plan(self, task):
            held["task"], held["make"] = task, right.plan
            return super().plan(task)

    def complete(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            return "I cannot answer in JSON {"
        body = held["make"](held["task"])
        if len(prompts) == 2:
            del body["interfaces"][0]["signature"]["event_out"]
        return "Here it is:\n" + json.dumps(body)
    obs = run_case(case, Model(complete), tmp_path, base_registry)
    assert failed("derived-export", obs) == {} and len(prompts) == 4, obs.get("refusals")
    assert "the designer returned no design_compilation.submit" in prompts[1] and "SR-08" in prompts[2]
    assert "Orders as CSV" in prompts[0] and "one CSV line for each order" in prompts[0]
    assert not any('"reference"' in x and "levels" in x and case["digest"] in x for x in prompts)
    none = run_case(case, ModelDesigner(lambda _p: ""), tmp_path / "none", base_registry)
    assert "schema_valid" in failed("derived-export", none)


def test_a_run_with_a_model_needs_a_budget_and_stops_at_it(tmp_path, base_registry, replay_gate_stand_in):
    """The paid entry point with a scripted provider ($0): refused without budget or reservation; a call that no longer fits ends the run,
    what was observed is kept and scored, and the case it broke off is no pass."""
    from tests.dev import design_eval_model as DM
    from tests.dev.paid_gateway import gateway
    from tests.dev.provider_shapes import message_json
    ok = {"ASMH_MODEL_BUDGET_USD": "0.02", "ASMH_LEDGER_RUN": "r", "ASMH_MODEL_LEDGER": str(tmp_path / "none.json")}
    for bad in ({}, *({**ok, "ASMH_MODEL_BUDGET_USD": x} for x in ("", "0", "-1", "nan", "inf", "11", "much")), {**ok, "ASMH_LEDGER_RUN": ""},
                {k: v for k, v in ok.items() if k != "ASMH_MODEL_LEDGER"}):
        with pytest.raises(PolicyDenied, match="nothing was sent"):
            DM.paid_run(bad)

    class Provider:
        paid, sent = False, 0

        def __call__(self, path, headers, body):
            self.sent += 1
            return 200, "application/json", message_json(body, {"input_tokens": 90_000, "output_tokens": 9_000, "cache_creation_input_tokens": 0,
                                                                "cache_read_input_tokens": 0})
    (tmp_path / "key").write_text("not-a-key")
    up = Provider()
    with pytest.raises(PolicyDenied, match="LEDGER"):                                     # the provider itself: no ledger, nothing is sent
        DM.Completion(gateway("r", 0.02, ledger=tmp_path / "none.json", classes=DM.CLASSES, key=tmp_path / "key"))("hello")
    complete = DM.Completion(gateway("r", 0.02, ledger=tmp_path / "none.json", classes=DM.CLASSES, key=tmp_path / "key", transport=up))
    with pytest.raises(RuntimeError, match="budget"):
        DM.evaluate(complete, tmp_path / "out", tmp_path / "w", base_registry, "derived-export,pdf-policy")
    report = json.loads((tmp_path / "out/report.json").read_text())
    assert not report["passed"] and 0 < report["spend"]["charged_usd"] <= 0.02 and up.sent < report["spend"]["calls"]


def test_what_the_observation_says_is_checked(seen):
    """Altered observations of a right run: each statement the acceptance tests name is read, none is taken as given."""
    if "web-expenses" not in seen or "pdf-policy" not in seen:
        pytest.fail("runs with the whole file: the cases before it make the observations")
    def broken(cid, change):
        o = copy.deepcopy(seen[cid])
        change(o)
        return set(failed(cid, o))
    assert broken("web-expenses", lambda o: o["rules"].update(specs={})) == {"adr_checks"}               # the rule has no spec
    assert broken("web-expenses", lambda o: o["rules"].update(adrs=[])) == {"adr_checks"}                # the decision is not in force
    assert broken("web-expenses", lambda o: [a.update(checks=[]) for a in o["rules"]["adrs"]]) == {"adr_checks"}
    layers = {"layers": [{"name": "all", "modules": ["server", "store"]}]}                                # a rule that forbids nothing
    assert broken("web-expenses", lambda o: o["rules"].update(specs={k: layers for k in o["rules"]["specs"]})) == {"adr_checks"}
    def quality(change, digest=True):
        """The gate's record altered, with its digest made to fit or left."""
        def f(o):
            change(o["quality"])
            if digest:
                o["quality"]["digest"] = record_digest({k: v for k, v in o["quality"].items() if k != "digest"})
        return broken("web-expenses", f)
    assert quality(lambda q: None) == set()
    assert broken("web-expenses", lambda o: o.pop("quality")) == {"quality_targets"}                      # absent
    for change in (lambda q: q["targets"].pop(), lambda q: q["targets"].clear(), lambda q: q["targets"][0].update(check={}),
                   lambda q: q["targets"][0].update(measured=None), lambda q: q["targets"].append(dict(q["targets"][0])),
                   lambda q: [r.update(verdict="PASS") for r in q["targets"]], lambda q: q.update(verdict="PASS"), lambda q: q.update(tree="")):
        assert quality(change) == {"quality_targets"}
    assert quality(lambda q: q.update(commit="0" * 40), digest=False) == {"quality_targets"}              # not the record the gate stored
    assert broken("web-expenses", lambda o: [t.update(depends_on=[]) for t in o["tasks"]]) == {"task_order", "reference"}
    assert broken("web-expenses", lambda o: o.update(tasks=[])) == {"task_order"}
    assert broken("web-expenses", lambda o: o["compilation"]["interfaces"][0].update(status="VERIFIED")) >= {"interface_rules"}
    assert broken("web-expenses", lambda o: [x["contract"].update(assertions=[]) for x in o["compilation"]["test_obligations"]]) >= {"obligations"}
    asserts = lambda o: [a for x in o["compilation"]["test_obligations"] for a in x["contract"]["assertions"]]  # noqa: E731
    for nothing in ("", "as specified", None, {}):
        assert broken("web-expenses", lambda o: [a.update(expected=nothing) for a in asserts(o)]) == {"obligations"}
    assert broken("web-expenses", lambda o: [a.update(expected="HTTP 200") for a in asserts(o)]) == {"obligations"}   # not the criterion's value
    assert broken("numeric-median", lambda o: [a.pop("tolerance", 0) for a in asserts(o)]) == {"obligations"}
    assert all(a["tolerance"] == {"abs": 1e-12} for a in asserts(seen["numeric-median"]) if a["operator"] == "WITHIN_TOLERANCE")
    assert "schema_valid" in broken("web-expenses", lambda o: o["compilation"].pop("nodes"))
    assert broken("web-expenses", lambda o: o["criteria"].popitem()) == {"schema_valid"}                  # a criterion left out of the count
    assert broken("pdf-policy", lambda o: o.update(asked=[])) == {"questions"}
    assert broken("pdf-policy", lambda o: o["asked"].append("docs/policy.pdf")) == {"questions"}
    assert broken("pdf-policy", lambda o: o.update(low_confidence=[], asked=[])) == {"questions"}


def test_only_an_unaltered_development_set_is_loaded(tmp_path):
    root = tmp_path / "s"
    shutil.copytree(SET, root)
    man = json.loads((root / "set.json").read_text())

    def write(**kw):
        (root / "set.json").write_text(json.dumps({**man, **kw}))
    for bad in ({"purpose": "SEALED"}, {"purpose": None}, {"cases": {}}, {"cases": dict(list(man["cases"].items())[1:])},
                {"cases": {**man["cases"], "other": "sha256:0"}}):
        write(**bad)
        with pytest.raises(ValidationError):
            load_set(root)
    write()
    assert len(load_set(root)["cases"]) == len(CASES) == len(RIGHT)
    f = root / "pdf-policy/case.json"
    text = f.read_text()
    f.write_text(text.replace("two approvers from", "three approvers from"))
    with pytest.raises(ValidationError, match="not the one version"):
        load_set(root)
    for change in (lambda x: x["assertions"].pop("R1.AC1"), lambda x: x["assertions"].update({"R1.AC1": []}), lambda x: x["interfaces"].pop("steps"),
                   lambda x: [x["interfaces"]["approvers"].pop(k) for k in ("accepts", "answers", "says")], lambda x: x["interfaces"].clear()):
        case = json.loads(text)                                                                            # a reference that asks for names alone
        change(case["reference"])
        f.write_text(json.dumps(case))
        assert main(["digest", str(root)]) == 0
        with pytest.raises(ValidationError, match="reference is incomplete"):
            load_set(root)
    f.write_text(text.replace('"set": "DEVELOPMENT"', '"set": "HELD_OUT"'))                               # altered together with its digest
    assert main(["digest", str(root)]) == 0
    with pytest.raises(ValidationError, match="not marked"):
        load_set(root)
    f.write_text(text)
    (root / "pdf-policy/link").symlink_to(f)
    with pytest.raises(ValidationError, match="no links"):
        load_set(root)


AMOUNT = {"name": "amount", "holds": [80], "refuses": ["x", True, {}, []]}


@pytest.mark.parametrize("stated,why", [
    ({"amount": "integer"}, None), ({"amount": {"type": "number", "unit": "EUR"}}, None), ([{"name": "amount", "type": "decimal(10,2)"}], None),
    ([{"name": "amount", "in": "query", "required": True, "schema": {"type": "integer"}}], None), ("amount", "no field"),
    ({"type": "object", "properties": {"expense": {"$ref": "#/$defs/E"}}, "required": ["expense"], "$defs": {
        "E": {"type": "object", "properties": {"amount": {"type": "integer"}}, "required": ["amount"]}}}, None),
    ({"content": {"application/json": {"schema": {"properties": {"amount": {"type": "integer"}}, "required": ["amount"]}}}}, None),
    ({"201": {"description": "stored", "schema": {"amount": "int"}}, "400": {"schema": {"error": "string"}}}, None),
    ({"type": "string", "amount": "integer"}, None), ({"name": "string", "type": "string", "amount": "integer"}, None),
    ({"amount": "integer?"}, "is optional"), ({"amount": {"type": "integer", "required": False}}, "is optional"),
    ({"properties": {"amount": {"type": "integer"}}}, "is optional"), (["amount"], "no usable type"), ({"amount": "Money2"}, "no usable type"),
    ({"amount": {}}, "no usable type"), ({"amount": "string"}, "cannot hold"), ({"amount": {"type": "integer", "maximum": 5}}, "cannot hold"),
    ({"amount": {"$ref": "https://example.invalid/m"}}, "no usable type"), ({}, "no field"), (None, "no field"), ({"400": {"schema": {"amount": "int"}}}, "no field")])
def test_a_field_is_read_from_every_usual_notation(stated, why):
    got = field_problems("the fields", [schema_of(stated)], AMOUNT)
    assert (not got) if why is None else why in got[0], got


@pytest.mark.parametrize("name,holds", [
    ("vector<double>", [1.5]), ("const std::vector<double>&", [1.5]), ("std::span<const double>", [1.5]), ("list of numbers", [1.5]), ("List[float]", [1.5]),
    ("double[]", [1.5]), ("double*", [1.5]), ("float64[n,n]", [1.5]), ("numpy", None), ("int64", 3), ("varchar(20)", "x"), ("T", None)])
def test_type_names(name, holds):
    s = type_schema(name)
    assert s is None if holds is None else fits(s, holds) and not fits(s, {}), s


def test_a_schema_that_carries_nothing_on_purpose_is_a_statement():
    assert not states_nothing({"type": "object", "additionalProperties": False}) and not states_nothing("string")
    assert all(states_nothing(x) for x in ({}, True, {"type": "object"}, {"type": "object", "properties": {}}, {"a": {}}, ["a"], "Thing", {"type": "Thing"}))
    assert says_nothing("IF-LIST answered as specified", ("IF-LIST",)) and says_nothing(" ") and says_nothing("It works correctly.")
    assert not says_nothing("it returns 2.0") and not says_nothing("HTTP 201")


@pytest.mark.parametrize("text,about,given,want", [
    ("the expense has no amount", "amount", 80, {"ABSENT"}), ("the expense has an amount", "amount", 80, {"PRESENT"}), ("amount is not missing", "amount", 80, {"PRESENT"}),
    ("amount is required", "amount", 80, {"ABSENT"}), ("amount must not be empty", "amount", 80, {"ABSENT"}), ("amount is above 50 EUR", "amount", 80, {"PRESENT"}),
    ("amount is above 100 EUR", "amount", 80, set()), ("the expense has no title", "amount", 80, set()), ("every request", "amount", 80, {"PRESENT"}),
    ("the body does not match the schema", "amount", 80, {"INVALID"}), ("xs.size() == 0", "xs", [1], {"ABSENT"}), ("xs.size() > 0", "xs", [1], {"PRESENT"}),
    ("no order has this id", "order", None, {"ABSENT"}), ("it is unknown: it is not attached", "attached", None, {"ABSENT"}), ("", "amount", 80, set()),
    ("no amount " * MAX_TEXT, "amount", 80, {"PRESENT", "ABSENT", "INVALID"})])
def test_a_condition_is_read_with_its_negations(text, about, given, want):
    assert reading(text, about, "expense|request", given) == want


@pytest.mark.parametrize("text,fact,want", [
    ("the expense is stored", {"means": "stored"}, (True, False)), ("the expense is not stored", {"means": "stored"}, (False, True)),
    ("no expense is lost", {"means": "stored"}, (True, False)), ("it may be stored", {"means": "stored"}, (False, False)),
    ("the expense is stored. It is deleted after an hour.", {"means": "stored"}, (True, True)), ("blue", {"means": "stored"}, (False, False)),
    ("two above 500 EUR, else one", {"rule": [[600, 2], [500, {"not": 2}]]}, (True, False)), ("two for every amount", {"rule": [[600, 2], [500, {"not": 2}]]}, (True, True)),
    ("the sum of xs divided by their count", {"computes": [[[1, 5], 3]]}, (True, False)), ("the sum of xs", {"computes": [[[1, 5], 3]]}, (False, True)),
    ("the frobnicated xs", {"computes": [[[1, 5], 3]]}, (False, False)), ("HTTP 201 or HTTP 500", {"status": 201}, (True, True)),
    ("stored " * MAX_TEXT, {"means": "stored"}, (False, True))])
def test_a_fact_is_shown_contradicted_or_undecided(text, fact, want):
    shown, against = told([text], fact, things=["expense"])
    assert (shown, bool(against)) == want, against


def _numeric(name, text):
    case = CASES["numeric-median"]["reference"]["interfaces"][name]
    return told(text.split("\n"), case["says"][0], case["input"])


@pytest.mark.parametrize("name,text", RIGHT_FORMULAS)
def test_a_right_formula_is_calculated_and_shown(name, text):
    assert _numeric(name, text) == (True, [])


@pytest.mark.parametrize("name,text", WRONG_FORMULAS)
def test_a_wrong_formula_is_never_accepted(name, text):
    shown, against = _numeric(name, text)
    assert not shown or against


def test_a_formula_is_read_and_never_run():
    """A name that is not the input, a call that is no function of a list, a power or a loop that costs: nothing is shown, at once."""
    for text in ("__import__('os').getpid() / len(xs)", "xs.__class__(xs)[0]", "sum(xs) / len(xs) ** 99999999", "[x for x in xs for y in xs][0]", "(lambda: 1)()",
                 "sum(sum(sum(x for x in xs) for x in xs) for x in xs) / 9 ** 9", "sum(" * 60 + "xs" + ")" * 60, "sum(xs" * 200, "eval(xs)", "open(xs)[0]"):
        start = time.monotonic()
        assert _numeric("mean", text)[0] is False and time.monotonic() - start < 2, text


@pytest.mark.parametrize("text,fact,want", [
    ("the list has no stored parcel", {"means": "complete"}, (False, True)), ("one line per stored parcel", {"means": "line_each"}, (True, False)),
    ("the stored parcel is deleted", {"means": "stored"}, (False, True)), ("two for any parcel", {"rule": [[600, 2], [500, {"not": 2}]]}, (True, True)),
    ("two above 500 EUR, one for other parcels", {"rule": [[600, 2], [500, 1]]}, (True, False))])
def test_the_things_of_a_case_come_from_the_case(text, fact, want):
    """No domain is known: any name does the same once the case states it, and nothing does when it does not."""
    for thing in ("parcel", "expense", "order", "waveform"):
        said = text.replace("parcel", thing)
        shown, against = told([said], fact, things=[thing])
        assert (shown, bool(against)) == want, (said, against)
        assert told([said], fact, things=["other"]) == tuple(x if not isinstance(x, list) else [a.replace("parcel", thing) for a in x] for x in told([text], fact)), said


def test_a_field_has_the_roles_of_the_general_words_and_of_the_cases_own():
    words = {"things": ["parcel"], "fields": {"identifier": "awb"}}
    for name in ("parcelno", "parcelId", "parcelNumber", "AWB", "id", "tracking_ref"):
        assert role_of(name, words) == {"identifier"}, name
    for name in ("parcelno", "AWB", "imsi", "subscriber", "expenseno", "orderno", "department", "approvers"):
        assert role_of(name) == set(), name
    assert words_problems(words) == []
    for bad in ([], {"thing": []}, {"things": ["two words"]}, {"things": [""]}, {"fields": {"colour": "x"}}, {"fields": {"identifier": ""}},
                {"fields": {"identifier": "("}}, {"fields": {"identifier": ".*"}}):
        assert words_problems(bad), bad


def test_the_scorer_names_nothing_of_its_cases():
    own = {t for c in CASES.values() for t in re.findall(r"[a-z]{4,}", json.dumps(c["reference"].get("words") or {}).lower())} - {"things", "fields", "identifier", "label"}
    assert {"expense", "imsi", "subscriber", "department"} <= own
    own.add("approver")
    for f in ("design_content", "design_facts", "design_eval"):
        code = " ".join(code_words((SET.parents[2] / f"asmh/arch/{f}.py").read_text())).lower()
        assert not [w for w in own - {"order", "document"} if re.search(rf"(?<![a-z]){w}", code)], f     # "order" and "document" are general words as well: the test above swaps them


def test_an_operation_serves_the_request_of_the_criterion():
    right = ("GET /e/7", "GET /e/{id}", "GET /e/:id", "get /e/<id>/", "GET /e/{id}?page={n}", "GET /e/{id}?full")
    assert all(serves(o, "GET /e/7") for o in right) and serves("GET /a?x={x}", "GET /a?x=5") and serves("GET /a?x=5", "GET /a?x=5")
    for o in ("POST /e/7", "GET /e", "GET /e/8", "GET /e/7/x", "GET /e/{id}?state=open", "GET /e.csv", "", None):
        assert not serves(o, "GET /e/7"), o


def test_the_designs_own_name_for_a_role_is_one_name_used_everywhere():
    def named(*schemas):
        return names_of("amount", [(n, [schema_of(s)], AMOUNT) for n, s in enumerate(schemas)])
    assert named({"outlay": "int", "remark": "string"}, {"outlay": "number"}) == ["outlay"]
    for bad in ([{"outlay": "int"}], [{"outlay": "int"}, {"spent": "int"}], [{"outlay": "int", "spent": "int"}] * 2, [{"outlay": "int"}, {"amount": "int"}],
                [{"year": "int"}] * 2, [{"quantity": "int"}] * 2, [{"outlay": "string"}] * 2, [{"outlay": "int?"}] * 2, [], [{}, {}]):
        assert named(*bad) == [], bad


def test_a_reference_states_facts_the_scorer_can_decide():
    case = CASES["numeric-median"]
    assert reference_problems(case) == []
    for change in (lambda w: w.update(says=["(?i)median"]), lambda w: w.update(says=[{"means": "nice"}]), lambda w: w.update(says=[{"computes": []}]),
                   lambda w: w.update(uncontradicted=[{"any": []}]), lambda w: w.update(says=[{"status": 200, "means": "stored"}]), lambda w: w.pop("input"),
                   lambda w: w.update(units="(?i)metres"), lambda w: w.update(answers=[{"role": "colour", "holds": [1]}]), lambda w: w.update(run=["attach"])):
        bad = copy.deepcopy(case)
        change(bad["reference"]["interfaces"]["mean"])
        assert reference_problems(bad), bad["reference"]["interfaces"]["mean"]


# ------------------------------------------------------------------------------------- what the owner signs before a paid evaluation (V-TB-04)
def _owner_signs(monkeypatch, *keys):
    """The person at the other end: when the run waits, each key in turn answers the packet that is asked. Returns the statements seen."""
    import os

    from asmh.core.api import sign_data_statement
    from asmh.evals.api import DataAdmissionChannel
    from tests.dev.k5_fixtures import typed_phrase
    left, seen = list(keys), []

    def __init__(self, directory, **kw):
        def sleep(_s):
            (packet,) = directory.glob("prj_*/packet.json")
            seen.append(json.loads(packet.read_text()))
            out = packet.with_name("admission.json")
            out.write_text(json.dumps(sign_data_statement(seen[-1], left.pop(0)[1], typed_phrase)))
            os.utime(out, (1, 1))
        init(self, directory, **{**kw, "sleep": sleep})
    init = DataAdmissionChannel.__init__
    monkeypatch.setattr(DataAdmissionChannel, "__init__", __init__)
    return seen


def _paid(scope="reservation:eval-1", signer=None):
    from asmh.core.api import thaw
    from asmh.evals.api import load_protocol
    from asmh.evals.protocol import verify_protocol_review
    from tests.dev.owner_protocol import OwnerProtocol
    from tests.dev.owner_signing import owner_key, owner_register
    from tests.dev.test_owner_protocol import paid, protocol_record
    key = signer or owner_key()
    return OwnerProtocol(thaw(load_protocol()), verify_protocol_review(protocol_record(scope=(scope,), key=key), owner_register(key[0])), "test",
                         paid("reservation:eval-1"))



def test_the_owner_admits_exactly_this_set_before_a_model_sees_it(tmp_path, monkeypatch):
    from tests.dev import design_eval_model as DM
    from tests.dev.owner_signing import owner_key, owner_register
    asked = _owner_signs(monkeypatch, owner_key("synthetic-owner"), owner_key())
    project = DM.owner_admits(_paid(), owner_register(), tmp_path / "state", 60.0)
    assert len(asked) == 2                                                                 # another key's answer admitted nothing
    said = json.dumps(asked[-1])
    assert load_set(SET)["digest"] in said and project in said
    assert "refused" in (tmp_path / "state/data-admission" / project / "refused.txt").read_text()


@pytest.mark.parametrize("scope, signer, holder, why", [
    ("reservation:eval-2", None, {}, "eval-1"), ("reservation:eval-1", "synthetic-dev", {}, "synthetic-dev"),
    ("reservation:eval-1", None, {"status": "REVOKED", "revoked_at": "2026-12-20T00:00:00Z", "revocation_reason": "lost"}, "owner"),
    ("reservation:eval-1", None, {"expires_at": "2026-01-01T00:00:00Z"}, "owner")], ids=["other-run", "other-key", "revoked-owner", "expired-owner"])
def test_a_paid_evaluation_without_the_owners_word_for_it_asks_for_nothing(tmp_path, monkeypatch, scope, signer, holder, why):
    from tests.dev import design_eval_model as DM
    from tests.dev.owner_signing import owner_key, owner_register
    asked, trust = _owner_signs(monkeypatch), owner_register({**owner_key()[0], **holder})
    with pytest.raises(PolicyDenied, match=f"{why}.*nothing was sent"):
        DM.owner_admits(_paid(scope, signer and owner_key(signer)), trust, tmp_path / "state", 0.0)
    assert asked == [] and not (tmp_path / "state/data-admission").exists()


def test_without_the_owners_answer_the_paid_evaluation_ends_before_its_first_call(tmp_path):
    from asmh.core.api import Unavailable
    from tests.dev import design_eval_model as DM
    from tests.dev.owner_signing import owner_register
    with pytest.raises(Unavailable, match="no valid signed data admission"):
        DM.owner_admits(_paid(), owner_register(), tmp_path / "state", 0.0)


def test_every_paid_evaluation_driver_asks_the_owner_before_it_sends():
    import inspect

    from tests.dev import design_eval_model as DM
    from tests.dev import kvm_explorer_model_run as E
    from tests.dev import research_level1_run as L
    text = inspect.getsource(DM.test_the_set_with_the_configured_model)
    order = [text.index(x) for x in ("owner_signed_protocol(PaidRun(K.", "PC.with_deployed_keys(K.require_protected_runner)", "owner_admits(", "evaluate(")]
    assert order == sorted(order)
    assert '{"cases": "+".join(c for c in cases.split(",") if c) or "all"}' in text and "base_registry, cases, before, of)" in text       # V-ZA-04: which cases is signed too
    assert 'settings={"fetch": "live" if LIVE_FETCH else "recorded"}' in inspect.getsource(L)
    for mod in (E, L):
        assert f"owner_signed_run(\"{mod.__name__.rsplit('.')[-1]}\", os.environ[\"ASMH_LEDGER_RUN\"], budget_usd=" in inspect.getsource(mod)


class _Provider:
    """A provider that answers `statuses` one after another, then 200."""
    paid = False

    def __init__(self, *statuses):
        self.statuses, self.sent = list(statuses), 0

    def __call__(self, path, headers, body):
        from tests.dev.provider_shapes import message_json
        self.sent += 1
        if self.statuses:
            return self.statuses.pop(0), "application/json", json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}).encode()
        return 200, "application/json", message_json(body, {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0,
                                                            "cache_read_input_tokens": 0})


def test_a_provider_that_is_busy_for_a_moment_is_asked_again(tmp_path, monkeypatch, replay_gate_stand_in):
    """FR-17-5. BEFORE: one 529 ended the paid evaluation."""
    from tests.dev import design_eval_model as DM
    from tests.dev.paid_gateway import gateway
    (tmp_path / "key").write_text("not-a-key")
    monkeypatch.setattr(DM.Completion, "WAITS_S", (0.0, 0.0, 0.0))

    def ask(up):
        return DM.Completion(gateway("r", 5.0, ledger=tmp_path / "none.json", classes=DM.CLASSES, key=tmp_path / "key", transport=up))("hello")
    up = _Provider(529, 503)
    ask(up)
    assert up.sent == 3
    for lasting, sent in ((_Provider(*[529] * 9), 4), (_Provider(400), 1)):                 # an outage that lasts, and a refusal
        with pytest.raises(RuntimeError, match="the model gateway answered"):
            ask(lasting)
        assert lasting.sent == sent


def test_an_evaluation_that_broke_off_goes_on_with_what_it_paid_for(tmp_path, base_registry, monkeypatch):
    """FR-17-5. BEFORE: the answers of the case under way were kept nowhere, half a surrogate pair in an answer ended the run, and a second run
    paid for every case again."""
    from tests.dev import design_eval_model as DM
    chosen, of, now = ("derived-export", "pdf-policy"), {"set": "s", "model": "m", "commit": "c"}, {}

    class Model(ModelDesigner):
        def design(self, task):
            now["answer"] = lambda: Scripted(now["case"]).design(task)
            return super().design(task)

        def plan(self, task):
            now["answer"] = lambda: Scripted(now["case"]).plan(task)
            return super().plan(task)

    class Complete:
        def __init__(self, stop=99):
            self.n, self.stop = 0, stop

        def __call__(self, _prompt):
            self.n += 1
            if self.n == self.stop:
                raise RuntimeError("the model gateway answered 529")
            body = now["answer"]()
            if self.n == 1:
                body["interfaces"][0]["semantics"]["postconditions"] = ["HTTP 200 \ud83d"]
            return json.dumps(body)

        def spent(self):
            return {"calls": self.n, "charged_usd": 0.0}

    def case(c, *a, **k):
        now["case"] = c["id"]
        return run_case(c, *a, **k)
    monkeypatch.setattr(DM, "run_case", case)
    monkeypatch.setattr(DM, "ModelDesigner", Model)
    first = tmp_path / "state/aaaaaa/design-eval"
    with pytest.raises(RuntimeError, match="529"):
        DM.evaluate(Complete(stop=5), first, tmp_path / "w", base_registry, ",".join(chosen), {}, of)
    assert len((first / "answers.jsonl").read_text().splitlines()) == 4                      # three of the finished case, one of the next
    before = DM.finished_before(tmp_path / "state", of)
    assert list(before) == ["derived-export"] and "canonical JSON" in before["derived-export"]["refusals"][0]
    assert DM.finished_before(tmp_path / "state", {**of, "commit": "d"}) == {}               # another version's cases count for nothing
    again = Complete()
    again.n = 1
    report = DM.evaluate(again, tmp_path / "state/bbbbbb/design-eval", tmp_path / "w2", base_registry, ",".join(chosen), before, of)
    assert report["taken_over"] == ["derived-export"] and sorted(report["observed"]) == sorted(chosen) and again.n == 3
    assert sorted(DM.finished_before(tmp_path / "state", of)) == sorted(chosen)
