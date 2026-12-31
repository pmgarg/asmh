"""Deep-immutable snapshots of JSON-like data (IR04). `freeze` copies a JSON value into FrozenDict / tuple form, so
nested lists and dicts cannot be changed afterwards, and later changes to the original input do not reach the
snapshot. `thaw` returns a fresh mutable copy (for digests, schema validation and serialisation)."""
from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Iterator

from asmh.core.interfaces import canonical_json


class FrozenDict(Mapping):
    __slots__ = ("_d", "_h")

    def __init__(self, data: Mapping[str, Any] = ()):
        object.__setattr__(self, "_d", {k: freeze(v) for k, v in (data.items() if type(data) is dict
                                                                  else dict(data).items())})
        object.__setattr__(self, "_h", None)

    def __getitem__(self, k: str) -> Any:
        return self._d[k]

    def __iter__(self) -> Iterator[str]:
        return iter(self._d)

    def __len__(self) -> int:
        return len(self._d)

    def __setattr__(self, *_: Any) -> None:
        raise AttributeError("FrozenDict is immutable")

    def __hash__(self) -> int:
        if self._h is None:
            object.__setattr__(self, "_h", hash(tuple(sorted((k, v) for k, v in self._d.items()))))
        return self._h

    def __repr__(self) -> str:
        return f"FrozenDict({self._d!r})"


_SCALARS = (str, int, float, bool, type(None))


def freeze(value: Any) -> Any:
    # Fast path (checkpoint 32, NFR-PF-01): the exact JSON types json.loads yields are decided by type identity
    # before the generic checks (isinstance against the Mapping ABC is the costly part of a deep freeze on the
    # permission path); same result for every input as the generic checks below.
    t = type(value)
    if t in _SCALARS:
        return value
    if t is dict:
        return FrozenDict(value)
    if t is list or t is tuple:
        return tuple(freeze(v) for v in value)
    if isinstance(value, FrozenDict):
        return value
    if isinstance(value, Mapping):
        return FrozenDict(value)
    if isinstance(value, (list, tuple)):
        return tuple(freeze(v) for v in value)
    if isinstance(value, (set, frozenset)):
        raise TypeError("sets are not JSON values; use a list")
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"cannot freeze {type(value).__name__}")


def thaw(value: Any) -> Any:
    # The same fast path as in `freeze`: the exact types a snapshot is made of first, the costly check against the Mapping ABC only for others.
    t = type(value)
    if t in _SCALARS:
        return value
    if t is FrozenDict:
        return {k: thaw(v) for k, v in value._d.items()}
    if t is tuple:
        return [thaw(v) for v in value]
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [thaw(v) for v in value]
    return value


def same_json(a: Any, b: Any) -> bool:
    """Whether two values are the same JSON (DEC28-07). Python's == takes true for 1 and false for 0, at any depth, so a signed or approved
    value could be exchanged for one of another type. Compared as the digests compare: 1 and 1.0 are one number in JSON (RFC 8785), and a
    list and a tuple one array. What is no JSON equals nothing."""
    a, b = thaw(a), thaw(b)
    try:
        return canonical_json(a) == canonical_json(b)
    except (ValueError, TypeError, RecursionError):
        pass
    try:                                                             # a whole number beyond a double's exact range: compared as written
        return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        return False
