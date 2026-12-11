"""S0.1.2: generated Pydantic models load every positive K5 example and round-trip it (modulo RFC 3339 spelling of
timestamps). Models are typed views; records are serialised from the validated dict, never from a model (LLD-0.2 needs
millisecond timestamps, which Pydantic does not preserve when they are zero)."""
import datetime as dt
import json
import pathlib

import pytest

from asmh.schemas import k5
from asmh.schemas.models_index import model_for

EX = pathlib.Path(__file__).resolve().parents[2] / "asmh" / "schemas" / "examples"
MAN = json.loads((EX / "manifest.json").read_text())


def _norm(o):
    if isinstance(o, dict):
        return {k: _norm(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_norm(v) for v in o]
    if isinstance(o, str) and len(o) >= 20 and o[4:5] == "-" and o[10:11] == "T":
        try:
            return dt.datetime.fromisoformat(o.replace("Z", "+00:00")).isoformat()
        except ValueError:
            return o
    return o


def test_every_schema_has_a_model():
    for key in k5().keys():
        assert model_for(key) is not None


@pytest.mark.parametrize("key,f", [(k, f) for k, e in sorted(MAN["schemas"].items()) for f in e["valid"]])
def test_model_round_trip(key, f):
    inst = json.loads((EX / key[: -len(".schema.json")] / f).read_text())
    m = model_for(key).model_validate(inst)
    assert _norm(m.model_dump(mode="json", exclude_unset=True, by_alias=True)) == _norm(inst)
