"""S0.4.1 / FR-CP-13 (mandatory control): SR-00 derived-field authority in production code (asmh.core.authority).

Differential against the reference definition (design/baseline/tools/asmh_ref/semantic.py, executable spec) plus
generated per-field negative and positive cases for every derived field in every K5 schema."""
import copy
import json
import pathlib
import sys

import pytest
import yaml

from asmh.core import authority as A
from asmh.core.interfaces import ValidationError
from asmh.schemas import k5
from tests.dev.kernel_differences import left_out

ROOT = pathlib.Path(__file__).resolve().parents[2]
EX = ROOT / "asmh" / "schemas" / "examples"
MAN = json.loads((EX / "manifest.json").read_text())
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import semantic as REF  # noqa: E402  (read-only executable specification)


def _ref_fields(key):
    s = k5().schema(key)
    res = k5().registry.resolver(base_uri=s["$id"])

    def resolve(ref):
        try:
            return res.lookup(ref).contents
        except Exception:
            return None
    return s, resolve, {tuple(p) for p, _ in REF.walk_derived(s, resolve)}


def test_contract_copies_are_verbatim():
    for f in ("semantic-rules.yaml", "proposal-kinds.yaml"):
        assert (ROOT / "asmh/core/contracts" / f).read_bytes() == (ROOT / "design/baseline/05-contracts" / f).read_bytes()


@pytest.mark.parametrize("key", k5().keys())
def test_production_finds_every_reference_derived_field(key):
    _, _, ref = _ref_fields(key)
    prod = {d.path for d in A.derived_fields(key)}
    assert ref <= prod and left_out("derived_field_in_a_branch", all(p[0] == "body" for p in prod - ref)), prod - ref


def test_production_also_follows_conditional_branches():
    # the proposal envelope carries kind-specific bodies under allOf/if/then; the reference walk does not enter them
    _, _, ref = _ref_fields("events/proposal.schema.json")
    prod = {d.path for d in A.derived_fields("events/proposal.schema.json")}
    assert left_out("derived_field_in_a_branch", ("body", "score", "verdict") in prod - ref)


EXAMPLES = [(k, f) for k, e in sorted(MAN["schemas"].items()) if k != "events/proposal.schema.json"   # envelope: per kind
            for f in e["valid"] + [x["file"] for x in e["invalid"]] + [x["file"] for x in e.get("conditional", [])]]


@pytest.mark.parametrize("key,f", EXAMPLES)
def test_agrees_with_reference_on_every_example(key, f):
    inst = json.loads((EX / key[: -len(".schema.json")] / f).read_text())
    s, resolve, _ = _ref_fields(key)
    assert bool(A.violations(key, inst)) == bool(REF.sr00_authority(inst, s, resolve))


def _place(inst, path, value):
    node = inst
    for i, part in enumerate(path):
        last = i == len(path) - 1
        if part == A.ANY_ITEM:
            if not isinstance(node, list):
                return None
            if not node:
                node.append({} if not last else value)
            if last:
                node[0] = value
                return inst
            if not isinstance(node[0], dict):
                node[0] = {}
            node = node[0]
        elif part == A.ANY_KEY:
            if not isinstance(node, dict):
                return None
            if last:
                node["k"] = value
                return inst
            node = node.setdefault("k", {})
        else:
            if not isinstance(node, dict):
                return None
            if last:
                node[part] = value
                return inst
            nxt = node.get(part)
            if not isinstance(nxt, (dict, list)):
                node[part] = nxt = [] if (i + 1 < len(path) and path[i + 1] == A.ANY_ITEM) else {}
            node = nxt
    return inst


FIELDS = [(k, d) for k in k5().keys() for d in A.derived_fields(k)]


@pytest.mark.parametrize("key,field", FIELDS, ids=[f"{k}:{d.pointer}" for k, d in FIELDS])
def test_setting_derived_field_is_rejected_and_allowed_values_pass(key, field):
    stem = key[: -len(".schema.json")]
    base = json.loads((EX / stem / "valid-min.json").read_text())
    bad = _place(copy.deepcopy(base), field.path, "__AGENT_SET__")
    assert bad is not None, "cannot place value"
    hits = [v for v in A.violations(key, bad) if v.field == field.pointer]
    assert hits and hits[0].rule == field.rule
    with pytest.raises(ValidationError):
        A.require_no_derived(key, bad)
    for ok in field.agent_may_set or ():
        good = _place(copy.deepcopy(base), field.path, ok)
        assert not [v for v in A.violations(key, good) if v.field == field.pointer]


def test_booleans_are_not_numbers():
    assert not A._member(True, (1,)) and not A._member(0, (False,))


def test_every_proposal_kind_has_a_body_schema_and_envelope_checked_per_kind():
    kinds = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text())
    kinds = kinds.get("kinds", kinds)
    names = [k for k in kinds if "." in k]
    assert len(names) == 27
    for k in names:
        k5().key_for(A.body_schema_key(k))
    env = json.loads((EX / "events/proposal/valid-min.json").read_text())
    A.check_proposal(env)
    bad = dict(env, kind="rubric_score.submit", body={"score": {"verdict": "PASS"}})
    with pytest.raises(ValidationError) as ei:
        A.check_proposal(bad)
    assert "SR-00" in ei.value.extensions["errors"][0]
