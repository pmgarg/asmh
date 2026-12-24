"""S2.4.1, S2.4.2, S2.6.4; AT-FR-AC-01, -03, -05, -09 on the phase 2 design evaluation set, composed plane, scripted designs, no cost.

Every case of evals/design/phase2-dev goes from its accepted request to committed build tasks (design_eval_world.run_case); the
scorer (asmh/arch/design_eval.py) reads the plane's records against the case's reference. The right design of every case scores
full marks; each wrong one fails on the metric it breaks. The same set runs with a real model through design_eval_model.py.

What a pass proves: the plane handles these designs as the acceptance tests ask. It says nothing about how well a model designs.
The people of the scenario are played: owner answers, reviews, the expert's decisions and the protected tests."""
from __future__ import annotations

import copy
import json
import shutil

import pytest

from asmh.arch.design_eval import METRICS, load_set, main, score_case, score_set
from asmh.core.api import ValidationError
from tests.dev.design_eval_scripts import RIGHT, Scripted
from tests.dev.design_eval_world import SET, ModelDesigner, run_case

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


def backwards(tasks):
    first, a, b = tasks
    return [first, dict(b, depends_on=["first"]), dict(a, depends_on=[b["client_ref"]])]


def incomplete(tasks):
    return tasks[:1]


@pytest.mark.parametrize("case_id,design,plan,metrics,why", [
    ("web-expenses", no_key, None, {"schema_valid"}, "SR-08"),                                     # refused: there is no design
    ("web-expenses", flat, None, {"reference"}, "no interface is the expected record"),
    ("web-expenses", without("IF-RECORD"), None, {"schema_valid"}, "dangling"),  # refused: nothing consumes the event
    ("web-expenses", None, backwards, {"task_order"}, "depend on"),                                 # caller before callee: refused
    ("web-expenses", None, incomplete, {"task_order"}, "no committed task builds"),
    ("derived-export", without("IF-CSV"), None, {"schema_valid"}, "criteria_without_interface"),     # refused: the derived criterion is forgotten
    ("conflicting-limits", claim("docs/policy.pdf", "above 500 EUR"), None, {"questions"}, "must be asked"),   # picks one side of the conflict
    ("pdf-policy", claim("docs/policy.pdf", "above 5000 EUR needs two approvers"), None, {"reference"}, "read as"),
    ("pdf-policy", silent, None, {"reference"}, "docs/policy.pdf"),
    ("ambiguous-retention", claim("docs/note.csv", "start,counted from its date (issue or payment)"), None, {"questions"}, "must be asked"),
    ("numeric-median", loose, None, {"reference"}, "expected median"),
])
def test_a_wrong_design_or_plan_fails(case_id, design, plan, metrics, why, tmp_path, base_registry):
    obs = run_case(CASES[case_id], Scripted(case_id, design, plan), tmp_path, base_registry, attempts=1)
    got = failed(case_id, obs)
    assert set(got) == metrics, got
    assert why in json.dumps(got), got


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
    assert broken("web-expenses", lambda o: o["quality"].pop()) == {"quality_targets"}
    assert broken("web-expenses", lambda o: o["quality"][0].update(check={})) == {"quality_targets"}
    assert broken("web-expenses", lambda o: [r.update(verdict="PASS") for r in o["quality"]]) == {"quality_targets"}
    assert broken("web-expenses", lambda o: [t.update(depends_on=[]) for t in o["tasks"]]) == {"task_order", "reference"}
    assert broken("web-expenses", lambda o: o.update(tasks=[])) == {"task_order"}
    assert broken("web-expenses", lambda o: o["compilation"]["interfaces"][0].update(status="VERIFIED")) >= {"interface_rules"}
    assert broken("web-expenses", lambda o: [x["contract"].update(assertions=[]) for x in o["compilation"]["test_obligations"]]) >= {"obligations"}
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
    f.write_text(text.replace('"set": "DEVELOPMENT"', '"set": "HELD_OUT"'))                               # altered together with its digest
    assert main(["digest", str(root)]) == 0
    with pytest.raises(ValidationError, match="not marked"):
        load_set(root)
    f.write_text(text)
    (root / "pdf-policy/link").symlink_to(f)
    with pytest.raises(ValidationError, match="no links"):
        load_set(root)
