"""SR-00 derived-field authority (FR-CP-13, mandatory control; S0.4.1). Proposal pipeline step 'authority' (C02.9).

Every field annotated `x-asmh-derived: {rule, agent_may_set}` in a K5 schema is computed by the control plane or the
verification controller. An agent proposal that sets such a field is rejected, unless the value is one of the listed
`agent_may_set` values (INV-15: an agent may not establish an authoritative status).

Fail-closed differences from the reference definition (tools/asmh_ref/semantic.sr00_authority), recorded for review:
  * the walk follows every applicator keyword (allOf/anyOf/oneOf, if/then/else, not, items/prefixItems,
    additionalProperties, patternProperties, $ref), so an annotation reachable only through a conditional branch or a
    map is still enforced; the reference follows only properties, items, allOf and $ref;
  * values are compared by JSON equality (lists and objects included), and booleans never equal 1/0;
  * an unresolvable $ref raises instead of being ignored.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterator

from asmh.core.interfaces import ValidationError
from asmh.core.proposal_kinds import added_body_schema
from asmh.schemas import k5

ANY_ITEM = "*"     # every array element
ANY_KEY = "**"     # every member of an object map (additionalProperties / patternProperties)


@dataclass(frozen=True)
class DerivedField:
    path: tuple[str, ...]
    rule: str
    agent_may_set: tuple[Any, ...] | None     # None: an agent may never set it

    @property
    def pointer(self) -> str:
        return "/" + "/".join(self.path)


@dataclass(frozen=True)
class AuthorityViolation:
    pointer: str          # concrete JSON pointer in the instance
    field: str            # derived-field path pattern
    rule: str
    value: Any
    allowed: tuple[Any, ...] | None

    def message(self) -> str:
        if self.allowed is None:
            return f"SR-00: agent set derived field {self.pointer} ({self.rule})"
        return f"SR-00: agent set {self.pointer}={self.value!r}; only {list(self.allowed)} allowed ({self.rule})"


def _walk(schema: Any, resolver, path: tuple[str, ...], seen: frozenset) -> Iterator[DerivedField]:
    if not isinstance(schema, dict):
        return
    if "$ref" in schema:
        try:
            r = resolver.lookup(schema["$ref"])
        except Exception as e:  # referencing raises Unresolvable subclasses
            raise ValidationError(f"SR-00: unresolvable $ref {schema['$ref']}") from e
        key = (id(r.contents), path)
        if key not in seen:
            yield from _walk(r.contents, r.resolver, path, seen | {key})
    der = schema.get("x-asmh-derived")
    if der is not None:
        if not isinstance(der, dict) or not isinstance(der.get("rule"), str):
            raise ValidationError(f"SR-00: malformed x-asmh-derived at /{'/'.join(path)}")
        may = der.get("agent_may_set")
        yield DerivedField(path, der["rule"], None if may is None else tuple(may))
    for name, sub in (schema.get("properties") or {}).items():
        yield from _walk(sub, resolver, path + (name,), seen)
    for kw in ("additionalProperties",):
        if isinstance(schema.get(kw), dict):
            yield from _walk(schema[kw], resolver, path + (ANY_KEY,), seen)
    for sub in (schema.get("patternProperties") or {}).values():
        yield from _walk(sub, resolver, path + (ANY_KEY,), seen)
    if isinstance(schema.get("items"), dict):
        yield from _walk(schema["items"], resolver, path + (ANY_ITEM,), seen)
    for sub in schema.get("prefixItems") or []:
        yield from _walk(sub, resolver, path + (ANY_ITEM,), seen)
    for kw in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(kw) or []:
            yield from _walk(sub, resolver, path, seen)
    for kw in ("if", "then", "else", "not"):
        if isinstance(schema.get(kw), dict):
            yield from _walk(schema[kw], resolver, path, seen)


@lru_cache(maxsize=None)
def derived_fields(schema_key_or_id: str) -> tuple[DerivedField, ...]:
    s = k5()
    key = s.key_for(schema_key_or_id)
    schema = s.schema(key)
    found = {}
    for f in _walk(schema, s.registry.resolver(base_uri=schema["$id"]), (), frozenset()):
        prev = found.get(f.path)
        if prev is not None and prev != f:
            # two annotations on the same path: keep the stricter (intersection of allowed values)
            allowed = None if prev.agent_may_set is None or f.agent_may_set is None else \
                tuple(v for v in prev.agent_may_set if _member(v, f.agent_may_set))
            f = DerivedField(f.path, f"{prev.rule}+{f.rule}", allowed)
        found[f.path] = f
    return tuple(sorted(found.values(), key=lambda d: d.path))


def _member(value: Any, allowed: tuple[Any, ...]) -> bool:
    enc = json.dumps(value, sort_keys=True)
    return any(json.dumps(a, sort_keys=True) == enc for a in allowed)


def _values(o: Any, path: tuple[str, ...], ptr: str) -> Iterator[tuple[str, Any]]:
    if not path:
        yield ptr or "/", o
        return
    head, rest = path[0], path[1:]
    if head == ANY_ITEM:
        if isinstance(o, list):
            for i, x in enumerate(o):
                yield from _values(x, rest, f"{ptr}/{i}")
    elif head == ANY_KEY:
        if isinstance(o, dict):
            for k, x in o.items():
                yield from _values(x, rest, f"{ptr}/{_esc(k)}")
    elif isinstance(o, dict) and head in o:
        yield from _values(o[head], rest, f"{ptr}/{_esc(head)}")


def _esc(k: str) -> str:
    return str(k).replace("~", "~0").replace("/", "~1")


def violations(schema_key_or_id: str, instance: Any) -> list[AuthorityViolation]:
    out = []
    for f in derived_fields(schema_key_or_id):
        for ptr, v in _values(instance, f.path, ""):
            if f.agent_may_set is None or not _member(v, f.agent_may_set):
                out.append(AuthorityViolation(ptr, f.pointer, f.rule, v, f.agent_may_set))
    return out


def require_no_derived(schema_key_or_id: str, instance: Any) -> None:
    """Pipeline step 'authority': raise ValidationError (proposal REJECTED) listing every SR-00 violation."""
    v = violations(schema_key_or_id, instance)
    if v:
        raise ValidationError(f"SR-00: proposal sets {len(v)} derived field(s)", rule="SR-00",
                              errors=[x.message() for x in v])


def body_schema_key(kind: str) -> str:
    """Proposal kind -> its body schema (the generator's naming rule, checked against proposal-kinds by CHK-05)."""
    return "proposals/" + kind.replace(".", "-").replace("_", "-") + ".schema.json"


def check_proposal(proposal: dict) -> None:
    """SR-00 on a proposal envelope: the body is checked against its own kind's body schema, so an annotation that
    belongs to another kind's branch of the envelope never applies to this body."""
    kind = proposal.get("kind") if isinstance(proposal, dict) else None
    if not isinstance(kind, str):
        raise ValidationError("SR-00: proposal has no kind")
    if added_body_schema(kind) is not None:            # CR-0150: a closed body without one derived field; its form is the pipeline's check
        return
    require_no_derived(body_schema_key(kind), proposal.get("body"))
