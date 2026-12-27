"""K5 schema registry and validator (S0.1.2; NFR-MT-01; K5: 'the control plane validates every write, proposal,
runtime message, policy message and API request against them and rejects invalid input without repair').

The JSON Schema files under `asmh/schemas/k5/` are verbatim copies of the frozen baseline
(`design/baseline/05-contracts/schemas/`); a developer test fails on any drift. Validation is JSON Schema 2020-12 with
format assertion (`date-time` RFC 3339, `uri` RFC 3986) and never modifies the instance.

P0C-06: `validator_for` is the one way this code base validates against a JSON Schema. Python's own matcher and number types accept
values the contract forbids, so the validator differs from the library's in three points: `$` in a pattern is the end of the
value (ECMA 262), not also the place before a final newline; the same for the two formats; NaN and the infinities are no number.
"""
from __future__ import annotations

import copy
import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Iterable, Iterator, Mapping

import attrs
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as InstanceError
from jsonschema.validators import extend
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable

from asmh.core.interfaces import ValidationError

K5_PACKAGE = "asmh.schemas"
K5_DIR = "k5"


@lru_cache(maxsize=None)
def ecma_pattern(pattern: str) -> re.Pattern[str]:
    """The pattern with each `$` assertion (not an escaped one, nor one in a character class) as the end of the value."""
    # an escaped character, a character class (a `]` in first place is a member of it), or any one character
    parts = re.findall(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|.", pattern, re.S)
    return re.compile("".join(r"\Z" if p == "$" else p for p in parts))


def _pattern(validator: Any, pattern: str, instance: Any, schema: Any) -> Iterator[InstanceError]:
    if validator.is_type(instance, "string") and not ecma_pattern(pattern).search(instance):
        yield InstanceError(f"{instance!r} does not match {pattern!r}")


def _pattern_properties(validator: Any, patterns: Mapping[str, Any], instance: Any, schema: Any) -> Iterator[InstanceError]:
    if validator.is_type(instance, "object"):
        for pattern, sub in patterns.items():
            for k, v in instance.items():
                if ecma_pattern(pattern).search(k):
                    yield from validator.descend(v, sub, path=k, schema_path=pattern)


def _additional_properties(validator: Any, allowed: Any, instance: Any, schema: Mapping[str, Any]) -> Iterator[InstanceError]:
    # the library's rule, told which names patternProperties covers in the same reading of `$` as above
    if schema.get("patternProperties"):
        schema = {**schema, "patternProperties": {ecma_pattern(p).pattern: s for p, s in schema["patternProperties"].items()}}
    yield from Draft202012Validator.VALIDATORS["additionalProperties"](validator, allowed, instance, schema)


def _finite(checker: Any, instance: Any) -> bool:
    return Draft202012Validator.TYPE_CHECKER.is_type(instance, "number") and (isinstance(instance, int) or math.isfinite(instance))


_Validator = extend(Draft202012Validator, {"pattern": _pattern, "patternProperties": _pattern_properties,
                                           "additionalProperties": _additional_properties},
                    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("number", _finite))
_LIBRARY = Draft202012Validator.META_SCHEMA["$id"]


def _evolve(self: Any, **changes: Any) -> Any:
    # the library goes on with ITS validator as soon as a $ref leads to a schema that names its dialect, as every K5 schema does
    schema = changes.setdefault("schema", self.schema)
    if isinstance(schema, dict) and schema.get("$schema", _LIBRARY).rstrip("#") != _LIBRARY:
        raise SchemaError(f"not a JSON Schema 2020-12 schema: {schema['$schema']!r}")
    for f in attrs.fields(_Validator):
        if f.init:
            changes.setdefault(f.alias, getattr(self, f.name))
    return _Validator(**changes)


_Validator.evolve = _evolve


def _formats() -> FormatChecker:
    out = FormatChecker(formats=())
    for name in ("date-time", "uri"):
        check, _ = FormatChecker.checkers[name]
        out.checks(name)(lambda v, check=check: not (isinstance(v, str) and v.endswith("\n")) and check(v))
    return out


_FORMATS = _formats()


def validator_for(schema: Mapping[str, Any], *, registry: Registry | None = None) -> Draft202012Validator:
    """A validator of `schema` (JSON Schema 2020-12, formats asserted) that accepts what the contract does, see above."""
    return _Validator(schema, registry=registry if registry is not None else Registry(), format_checker=_FORMATS)


@dataclass(frozen=True)
class SchemaIssue:
    pointer: str      # JSON pointer into the instance
    keyword: str      # failing JSON Schema keyword
    message: str
    schema_path: str

    def as_dict(self) -> dict[str, str]:
        return {"pointer": self.pointer, "keyword": self.keyword, "message": self.message, "schema_path": self.schema_path}


class SchemaSet:
    """All K5 schemas, keyed by path relative to k5/ (e.g. 'entities/task.schema.json') and by $id."""

    def __init__(self, schemas: dict[str, dict[str, Any]]):
        if not schemas:
            raise ValidationError("no K5 schemas found")
        self._by_key: dict[str, dict[str, Any]] = {}
        self._key_by_id: dict[str, str] = {}
        for key, schema in sorted(schemas.items()):
            sid = schema.get("$id")
            if not isinstance(sid, str):
                raise ValidationError(f"K5 schema {key} has no $id")
            if sid in self._key_by_id:
                raise ValidationError(f"duplicate $id {sid} in {key} and {self._key_by_id[sid]}")
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError as e:
                raise ValidationError(f"K5 schema {key} fails the 2020-12 metaschema: {e.message}") from e
            self._by_key[key] = schema
            self._key_by_id[sid] = key
        self.registry = Registry().with_resources(
            (s["$id"], Resource.from_contents(s)) for s in self._by_key.values())
        self._validators: dict[str, Draft202012Validator] = {}
        self._check_refs()

    def _check_refs(self) -> None:
        for key, schema in self._by_key.items():
            resolver = self.registry.resolver(base_uri=schema["$id"])
            for ref in _refs(schema):
                try:
                    resolver.lookup(ref)
                except Unresolvable as e:
                    raise ValidationError(f"K5 schema {key}: unresolvable $ref {ref}") from e

    # ------------------------------------------------------------------ lookup
    def keys(self) -> list[str]:
        return list(self._by_key)

    def key_for(self, key_or_id: str) -> str:
        if key_or_id in self._by_key:
            return key_or_id
        if key_or_id in self._key_by_id:
            return self._key_by_id[key_or_id]
        raise ValidationError(f"unknown K5 schema {key_or_id!r}")

    def schema(self, key_or_id: str) -> dict[str, Any]:
        return copy.deepcopy(self._by_key[self.key_for(key_or_id)])

    def schema_id(self, key_or_id: str) -> str:
        return self._by_key[self.key_for(key_or_id)]["$id"]

    def validator(self, key_or_id: str) -> Draft202012Validator:
        key = self.key_for(key_or_id)
        v = self._validators.get(key)
        if v is None:
            v = validator_for(self._by_key[key], registry=self.registry)
            self._validators[key] = v
        return v

    # -------------------------------------------------------------- validation
    def issues(self, key_or_id: str, instance: Any) -> list[SchemaIssue]:
        errs = sorted(self.validator(key_or_id).iter_errors(instance), key=lambda e: (list(e.absolute_path), e.validator))
        return [SchemaIssue(_pointer(e.absolute_path), str(e.validator), e.message[:500], _pointer(e.absolute_schema_path))
                for e in errs]

    def validate(self, key_or_id: str, instance: Any) -> None:
        """Raise ValidationError (400) listing every violation; the instance is never repaired or changed."""
        issues = self.issues(key_or_id, instance)
        if issues:
            raise ValidationError(f"instance does not conform to {self.schema_id(key_or_id)} ({len(issues)} issue(s))",
                                  schema=self.schema_id(key_or_id), issues=[i.as_dict() for i in issues])

    def is_valid(self, key_or_id: str, instance: Any) -> bool:
        return not self.issues(key_or_id, instance)


def _pointer(path: Iterable[Any]) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in path)


def _refs(node: Any) -> Iterable[str]:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                yield v
            else:
                yield from _refs(v)
    elif isinstance(node, list):
        for v in node:
            yield from _refs(v)


def load_k5_files() -> dict[str, dict[str, Any]]:
    root = resources.files(K5_PACKAGE).joinpath(K5_DIR)
    out: dict[str, dict[str, Any]] = {}

    def walk(node, prefix: str) -> None:
        for child in sorted(node.iterdir(), key=lambda c: c.name):
            rel = f"{prefix}{child.name}"
            if child.is_dir():
                walk(child, rel + "/")
            elif child.name.endswith(".schema.json"):
                out[rel] = json.loads(child.read_text(encoding="utf-8"))
    walk(root, "")
    return out


@lru_cache(maxsize=1)
def k5() -> SchemaSet:
    """The process-wide K5 schema set (immutable after load)."""
    return SchemaSet(load_k5_files())
