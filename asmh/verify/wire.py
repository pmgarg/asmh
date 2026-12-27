"""The values that cross between the control plane and the verification controller's service (asmh/verify/controller_service.py) as JSON:
the plain types, bytes, tuples, sets, and the records of a verification named here. Nothing else is read or written: a document cannot name a
class, a path or a function, so what the other side sends is only ever data.

`encode`/`decode` are each other's inverse for the values they take; a mapping comes back as a dict."""
from __future__ import annotations

import base64
import json
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import ValidationError
from asmh.verify.protected_store import AccessRecord
from asmh.repo.api import RunOutcome
from asmh.verify.service import CheckResult, FrozenCandidate, RegressionSelection, VerificationPlan, VerificationRun

RECORDS = {c.__name__: c for c in (AccessRecord, CheckResult, FrozenCandidate, RegressionSelection, RunOutcome, VerificationPlan, VerificationRun)}
MARK = "$"
NOWHERE = Path("/nonexistent")            # a frozen candidate's files stay where they are: its path means nothing on the other side


def _out(v: Any) -> Any:
    if v is None or isinstance(v, (str, bool, int, float)):
        return v
    if isinstance(v, (bytes, bytearray)):
        return {MARK: "bytes", "v": base64.b64encode(v).decode()}
    if isinstance(v, list):
        return [_out(x) for x in v]
    if isinstance(v, tuple):
        return {MARK: "tuple", "v": [_out(x) for x in v]}
    if isinstance(v, (set, frozenset)):
        return {MARK: "set", "v": sorted((_out(x) for x in v), key=repr)}
    if is_dataclass(v) and RECORDS.get(type(v).__name__) is type(v):
        return {MARK: "record", "of": type(v).__name__, "v": {f.name: _out(getattr(v, f.name)) for f in fields(v)}}
    if isinstance(v, Path):
        return {MARK: "path"}
    if isinstance(v, Mapping):
        if not all(isinstance(k, str) for k in v):
            raise ValidationError("a mapping that crosses to another service has text keys")
        doc = {k: _out(x) for k, x in v.items()}
        return {MARK: "map", "v": doc} if MARK in doc else doc
    raise ValidationError(f"a {type(v).__name__} does not cross to another service")


def _in(v: Any) -> Any:
    if isinstance(v, list):
        return [_in(x) for x in v]
    if not isinstance(v, dict):
        return v
    kind = v.get(MARK)
    if kind is None:
        return {k: _in(x) for k, x in v.items()}
    x = v.get("v")
    if kind == "bytes":
        return base64.b64decode(x, validate=True)
    if kind == "tuple":
        return tuple(_in(i) for i in x)
    if kind == "set":
        return frozenset(_in(i) for i in x)
    if kind == "path":
        return NOWHERE
    if kind == "map":
        return {k: _in(i) for k, i in x.items()}
    if kind == "record":
        return RECORDS[v["of"]](**{k: _in(i) for k, i in x.items()})
    raise ValueError(kind)


def encode(value: Any) -> bytes:
    return json.dumps(_out(value), sort_keys=True).encode()


def decode(raw: bytes) -> Any:
    try:
        return _in(json.loads(raw))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        raise ValidationError(f"this is no document of a verification service call ({type(e).__name__})") from None


__all__ = ["RECORDS", "decode", "encode"]
