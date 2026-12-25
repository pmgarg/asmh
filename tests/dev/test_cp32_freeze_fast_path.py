"""Checkpoint 32 (NFR-PF-01 on the composed plane): `freeze` decides the exact JSON types by type identity before the
generic Mapping/sequence checks. The result must be the same deep-immutable snapshot for every input the generic path
accepts, and the same refusal for every input it refuses (IR04)."""
from __future__ import annotations

import json
from collections import OrderedDict
from types import MappingProxyType

import pytest

from asmh.core.frozen import FrozenDict, freeze, thaw


class _Str(str):
    pass


class _Int(int):
    pass


def _plain(v):
    if isinstance(v, (dict, OrderedDict, MappingProxyType, FrozenDict)):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


@pytest.mark.parametrize("value", [None, True, False, 0, -7, 1.5, "", "x", _Str("y"), _Int(3)])
def test_a_scalar_is_returned_unchanged(value):
    assert freeze(value) is value


@pytest.mark.parametrize("value", [
    {"a": [1, {"b": (2, None)}], "c": {"d": "e"}},
    OrderedDict(a=[1], b=OrderedDict(c=2)),
    MappingProxyType({"a": [1, 2]}),
    FrozenDict({"a": (1,)}),
    [1, [2, [3, {"x": []}]]],
    (1, (2,), {"y": [None]}),
])
def test_a_container_becomes_a_deep_frozen_copy_detached_from_its_input(value):
    f = freeze(value)
    assert json.dumps(thaw(f), sort_keys=True) == json.dumps(_plain(value), sort_keys=True)
    stack = [f]
    while stack:
        x = stack.pop()
        assert type(x) in (FrozenDict, tuple, str, int, float, bool, type(None)) or isinstance(x, (str, int)), type(x)
        stack.extend(x.values() if isinstance(x, FrozenDict) else x if isinstance(x, tuple) else ())
    with pytest.raises(AttributeError):
        FrozenDict({"a": 1}).x = 1


def test_a_change_to_the_input_after_freezing_does_not_reach_the_snapshot():
    src = json.loads('{"a": [1, {"b": [2]}]}')
    f = freeze(src)
    src["a"][1]["b"].append(3)
    src["z"] = 1
    assert thaw(f) == {"a": [1, {"b": [2]}]}
    assert freeze(f) is f


@pytest.mark.parametrize("bad", [{1, 2}, frozenset({1}), object(), b"bytes", {"a": [{1}]}, [object()]])
def test_a_value_that_is_not_json_is_refused_as_before(bad):
    with pytest.raises(TypeError):
        freeze(bad)


def test_frozen_dicts_of_equal_data_are_equal_and_hash_equal():
    a, b = freeze({"k": [1, {"n": None}]}), freeze(OrderedDict(k=(1, {"n": None})))
    assert a == b and hash(a) == hash(b)
