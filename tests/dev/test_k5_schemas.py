"""S0.1.2 developer tests: K5 schemas are the baseline verbatim, pass the metaschema, resolve every $ref, accept every
positive example and reject every negative one for the intended reason (NFR-MT-01)."""
import copy
import hashlib
import json
import pathlib

import pytest

from asmh.core.interfaces import ValidationError
from asmh.schemas import k5

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASE = ROOT / "design" / "baseline" / "05-contracts" / "schemas"
PKG = ROOT / "asmh" / "schemas" / "k5"
EX = ROOT / "asmh" / "schemas" / "examples"
MANIFEST = json.loads((EX / "manifest.json").read_text())


def _files(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*.json")}


def test_schemas_are_baseline_verbatim():
    assert _files(PKG) == _files(BASE)
    assert len(_files(PKG)) == 128


def test_all_schemas_load_metaschema_and_refs():
    s = k5()
    assert len(s.keys()) == 128
    assert set(MANIFEST["schemas"]) == set(s.keys())


def _cases(kind):
    for key, e in sorted(MANIFEST["schemas"].items()):
        stem = key[: -len(".schema.json")]
        if kind == "valid":
            for f in e["valid"]:
                yield pytest.param(key, EX / stem / f, id=f"{stem}/{f}")
        elif kind == "invalid":
            for x in e["invalid"]:
                yield pytest.param(key, EX / stem / x["file"], x["keyword"], id=f"{stem}/{x['file']}")
        else:
            for x in e.get("conditional", []):
                yield pytest.param(key, EX / stem / x["file"], x["expect_valid"], x["rule"], id=f"{stem}/{x['file']}")


@pytest.mark.parametrize("key,path", list(_cases("valid")))
def test_positive_example_accepted(key, path):
    inst = json.loads(path.read_text())
    before = copy.deepcopy(inst)
    k5().validate(key, inst)
    assert inst == before, "validation must never modify the instance"


@pytest.mark.parametrize("key,path,keyword", list(_cases("invalid")))
def test_negative_example_rejected_for_intended_reason(key, path, keyword):
    inst = json.loads(path.read_text())
    issues = k5().issues(key, inst)
    assert issues, "negative example accepted"
    if keyword is not None:
        assert keyword in {i.keyword for i in issues}, [i.as_dict() for i in issues]


@pytest.mark.parametrize("key,path,expect,rule", list(_cases("conditional")))
def test_every_conditional_rule_has_attributable_cases(key, path, expect, rule):
    inst = json.loads(path.read_text())
    issues = k5().issues(key, inst)
    if expect:
        assert not issues, [i.as_dict() for i in issues]
    else:
        assert issues
        sp = ("/" + rule + "/then") if rule != "(root)" else "/then"
        # the rejection is attributable to this rule's then-branch (searched through nested contexts by the generator);
        # at minimum one issue must point into the rule's subtree or the rule's branch combinator
        v = k5().validator(key)
        def through(e):
            p = "/" + "/".join(str(x) for x in e.absolute_schema_path)
            return p.startswith(sp) or any(through(c) for c in e.context or [])
        assert any(through(e) for e in v.iter_errors(inst))


def test_every_conditional_rule_covered():
    assert MANIFEST["conditional_rules"]["uncovered"] == []
    covered = {(k, x["rule"]) for k, e in MANIFEST["schemas"].items() for x in e["conditional"] if not x["expect_valid"]}
    positive = {(k, x["rule"]) for k, e in MANIFEST["schemas"].items() for x in e["conditional"] if x["expect_valid"]}
    assert len(covered) == MANIFEST["conditional_rules"]["total"] == len(positive) >= 103


def test_audit_counterexamples_n01_n30_present():
    ids = {x.get("audit_case") for e in MANIFEST["schemas"].values() for x in e["invalid"]}
    assert {f"N{i:02d}" for i in range(1, 31)} <= ids


def test_validate_raises_typed_error_with_problem_details():
    with pytest.raises(ValidationError) as ei:
        k5().validate("entities/task.schema.json", {})
    p = ei.value.problem()
    assert p["status"] == 400 and p["schema"].endswith("entities/task.schema.json") and p["issues"]


def test_unknown_schema_rejected():
    with pytest.raises(ValidationError):
        k5().validate("entities/nope.schema.json", {})


def test_lookup_by_id_and_key_agree():
    s = k5()
    for key in s.keys():
        assert s.key_for(s.schema_id(key)) == key


@pytest.mark.parametrize("value,ok", [("2026-12-08T00:00:00.000Z", True), ("2026-12-08 00:00", False), ("11 Dec 2026", False)])
def test_date_time_format_is_asserted(value, ok):
    s = k5()
    base = json.loads((EX / "entities" / "task" / "valid-min.json").read_text())
    inst = dict(base, created_at=value)
    assert s.is_valid("entities/task.schema.json", inst) is ok
