"""What a design says, for the design evaluation scorer (asmh.arch.design_eval; S2.4.1, S2.4.2, S2.6.4).

A designer may write the same contract in many ways: JSON Schemas, a map of names to type names, the LLD's list of {name, type},
an OpenAPI answer, C++ or Python type names; flat or nested; under any sensible name. `schema_of` brings these to one JSON Schema and
`field_problems` asks it the one question that does not depend on the form: does it HOLD the value the case's criterion states, and
does it REFUSE a value of another kind? An untyped name, `{}` and an unknown type name refuse nothing, so they state nothing.

A case's reference states (each key optional, at least one per interface):

  accepts, answers, holds   fields of the request, of the result, of the stored record or message: {name (regular expression), holds
                            [values, one of which must fit], refuses [values, none of which may fit], list (inside an array), whole (the bare
                            value without a name is fine too)}
  says                      expressions the postconditions must meet
  errors                    expressions, each met by one declared error
  names                     an expression the id, name, location or signature must meet
  units, tolerance          of a numeric routine: an expression for the units, the largest absolute tolerance
  run                       events, in order, that take the state machine from a state through others and back to it

TRUST: only the compiled design is read. Nothing here knows whether the statements are true, only that they are there and can be
checked: a wrong but concrete design is found by the values of the reference and by the protected tests, not by this module."""
from __future__ import annotations

import json
import math
import re
from typing import Any, Iterable, Iterator, Mapping

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from asmh.arch.compiler import tolerance_of

CONTENT_KEYS = ("accepts", "answers", "holds", "says", "errors", "names", "units", "tolerance", "run")
FACETS = {
    "accepts": (("parameters", "request", "request_schema", "request_body", "requestBody", "body", "payload", "payload_schema", "inputs", "input",
                 "arguments", "query", "path_parameters", "fields_in", "fields"), "event_in"),
    "answers": (("returns", "response", "response_schema", "responses", "result", "results", "outputs", "output"), "event_out"),
    "holds": (("attributes", "fields", "columns", "schema"), None)}
_JSON_TYPES = {"string", "integer", "number", "boolean", "object", "array", "null"}
_KEYWORDS = {"properties", "items", "$ref", "anyOf", "oneOf", "allOf", "enum", "const", "additionalProperties", "prefixItems", "pattern"}
_BESIDE = _KEYWORDS | {"type", "title", "description", "format", "required", "default", "example", "examples", "nullable", "optional", "constraints", "$defs",
                       "definitions", "$schema", "$id"}
_NAMES = {**{n: "string" for n in ("string", "str", "text", "varchar", "char", "uuid", "guid", "id", "bytes", "date", "datetime", "timestamp", "time",
                                 "uri", "url", "email")},
          **{n: "integer" for n in ("integer", "int", "bigint", "smallint", "long", "short", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16",
                                    "uint32", "uint64", "size_t", "serial", "unsigned")},
          **{n: "number" for n in ("number", "numbers", "float", "double", "doubles", "floats", "decimal", "numeric", "real", "money", "float32", "float64")},
          **{n: "boolean" for n in ("boolean", "bool")}, "object": "object", "null": "null"}
_CONTAINER = re.compile(r"^(?:vector|span|list|array|sequence|iterable|collection|deque|initializer_list|ndarray|tuple)\s*(?:<|\[|\(|\bof\b)\s*(.*)$", re.I)
_DEPTH = 12


# ------------------------------------------------------------------------------------------------ one form for every notation
def type_schema(text: str) -> dict[str, Any] | None:
    """The JSON Schema of a type name of a programming language, SQL or prose ("vector<double>", "list of numbers"); None: not known."""
    t = re.sub(r"\bstd::|\bconst\b|[&?]", " ", text).strip()
    if m := _CONTAINER.match(t):
        return {"type": "array", "items": type_schema(re.split(r"[,>\])]", m.group(1))[0]) or {}}
    if m := re.match(r"^(.*\w)\s*(?:\[[\w\s,:]*\]|\*)$", t):
        return {"type": "array", "items": type_schema(m.group(1)) or {}}
    if t.lower() in ("array", "list"):
        return {"type": "array"}
    word = re.match(r"[A-Za-z_]\w*", t)
    known = _NAMES.get(word.group(0).lower()) if word else None
    return {"type": known} if known else None


def _optional(v: Any) -> bool:
    if isinstance(v, Mapping):
        return v.get("required") is False or v.get("nullable") is True or v.get("optional") is True or _optional(v.get("constraints"))
    if isinstance(v, (list, tuple)):
        return any(_optional(x) for x in v)
    return isinstance(v, str) and (v.strip().endswith("?") or re.search(r"\b(optional|nullable)\b", v, re.I) is not None)


def _object(fields: Iterable[tuple[str, Any, bool]]) -> dict[str, Any]:
    rows = list(fields)
    return {"type": "object", "properties": {n: s for n, s, _ in rows}, "required": [n for n, _, r in rows if r]}


def _named(items: Iterable[Any], root: Any, depth: int) -> dict[str, Any]:
    out = []
    for x in items:
        if isinstance(x, Mapping):
            kind = {k: v for k, v in x.items() if k not in ("name", "constraints", "in", "required", "optional", "nullable", "number", "repeated")}
            s = schema_of(kind.get("schema", kind), root, depth + 1)
            out.append((str(x["name"]), {"type": "array", "items": s} if x.get("repeated") is True else s, not _optional(x)))
        else:                                                       # "amount" or "amount: integer"
            name, _, kind = str(x).partition(":")
            out.append((name.strip(), type_schema(kind) or {}, not _optional(str(x))))
    return _object(out)


def _is_schema(v: Mapping[str, Any]) -> bool:
    """A JSON Schema, not a map of field names: a field may be called `type` or `items` too, its value is then a type beside others."""
    if isinstance(v.get("properties"), Mapping) or any(isinstance(v.get(k), (list, tuple)) for k in ("anyOf", "oneOf", "allOf", "enum")) or "const" in v:
        return True
    if not (_KEYWORDS & set(v) or isinstance(v.get("type"), (str, list)) and "name" not in v):
        return False
    return not any(isinstance(x, Mapping) or isinstance(x, str) and type_schema(x) for k, x in v.items() if k not in _BESIDE)


def schema_of(v: Any, root: Any = None, depth: int = 0) -> dict[str, Any]:
    """`v` as a JSON Schema without references; {} for what nobody can read."""
    root = v if root is None else root
    if depth > _DEPTH or isinstance(v, bool) or v is None:
        return {}
    if isinstance(v, str):
        return type_schema(v) or {}
    if isinstance(v, (list, tuple)):
        if v and all(isinstance(x, Mapping) and "name" in x or isinstance(x, str) and type_schema(x) is None for x in v):
            return _named(v, root, depth)
        if len(v) == 1:
            return schema_of(v[0], root, depth + 1)
        return _object((str(n), schema_of(x, root, depth + 1), True) for n, x in enumerate(v))
    if not isinstance(v, Mapping) or not v:
        return {}
    if isinstance(ref := v.get("$ref"), str):
        at = root
        for part in ref[2:].split("/") if ref.startswith("#/") else ():
            at = at.get(part) if isinstance(at, Mapping) else None
        return schema_of(at, root, depth + 1) if ref.startswith("#/") else {}
    if _is_schema(v):
        return _schema(v, root, depth)
    if set(v) & {"content", "schema", "body"} and not set(v) - {"content", "schema", "body", "status", "status_code", "code", "description", "headers",
                                                               "media_type", "content_type", "required"}:
        inner = v.get("schema", v.get("body", v.get("content")))
        if "content" in v and inner is v["content"] and isinstance(inner, Mapping) and inner and all("/" in str(k) for k in inner):
            inner = next(iter(inner.values()))
        return schema_of(inner, root, depth + 1)
    if all(re.fullmatch(r"[1-5](\d\d|XX)|default", str(k)) for k in v):               # answers by status: the result is the successful one
        return next((schema_of(x, root, depth + 1) for k, x in sorted(v.items(), key=lambda kv: str(kv[0])) if str(k)[0] == "2"), {})
    if isinstance(v.get("name"), str) and "type" in v and type_schema(v["name"]) is None:
        return _named([v], root, depth)
    return _object((str(k), schema_of(x, root, depth + 1), not _optional(x)) for k, x in v.items())


def _schema(v: Mapping[str, Any], root: Any, depth: int) -> dict[str, Any]:
    out = {k: x for k, x in v.items() if k not in ("title", "description", "examples", "example", "default", "$defs", "definitions", "nullable",
                                                  "constraints", "optional", "required")}
    t = v.get("type")
    if isinstance(t, str) and t not in _JSON_TYPES:
        out.pop("type")
        out = {**(type_schema(t) or {}), **out}
    if isinstance(v.get("required"), (list, tuple)):
        out["required"] = [str(x) for x in v["required"]]
    if isinstance(p := v.get("properties"), Mapping):
        out["properties"] = {str(k): schema_of(x, root, depth + 1) for k, x in p.items()}
    if "items" in v:
        out["items"] = schema_of(v["items"], root, depth + 1)
    for k in ("anyOf", "oneOf", "allOf"):
        if isinstance(v.get(k), (list, tuple)):
            out[k] = [schema_of(x, root, depth + 1) for x in v[k]]
    return out


def fields(schema: Mapping[str, Any], name: str = "", needed: bool = True, in_list: bool = False,
           depth: int = 0) -> Iterator[tuple[str, Mapping[str, Any], bool, bool]]:
    """Every value the schema names: (name, schema, always there, inside an array). An array's items carry the array's name."""
    if depth > _DEPTH:
        return
    yield name, schema, needed, in_list
    req = set(schema.get("required") or ())
    for k, s in (schema.get("properties") or {}).items():
        yield from fields(s, k, needed and k in req, in_list, depth + 1)
    if isinstance(schema.get("items"), Mapping):
        yield from fields(schema["items"], name, needed, True, depth + 1)
    for k in ("allOf", "anyOf", "oneOf"):
        for s in schema.get(k) or ():
            for n, x, r, li in fields(s, name, needed and (k == "allOf" or len(schema[k]) == 1), in_list, depth + 1):
                if n != name or x is not s:                          # the branch itself is no field of its own
                    yield n, x, r, li


def fits(schema: Mapping[str, Any], value: Any) -> bool:
    try:
        Draft202012Validator.check_schema(dict(schema))
        return Draft202012Validator(dict(schema)).is_valid(value)
    except (SchemaError, re.error):
        return False


def states_nothing(schema: Any) -> bool:
    """A declared payload that rules nothing out: `{}`, an unknown type name, an object without a field that says so."""
    s = schema_of(schema)
    if isinstance(schema, Mapping) and schema.get("additionalProperties") is False and s.get("type") == "object":
        return False                                                 # "carries nothing" is a statement
    if s.get("type") == "object" or not s:
        leaves = [x for n, x, _, _ in fields(s) if n]
        return not leaves or all(all(fits(x, v) for v in ("x", 5, None, [], {})) for x in leaves)
    return all(fits(s, v) for v in ("x", 5, None, [], {}))


# ------------------------------------------------------------------------------------------------ checkable text
_FILLER = frozenset("""a an the and or of to for in on at by with as is are was be been it its this that all any each every has have holds hold held
    answer answers answered specified specification expected required requirement requirements criterion criteria correct correctly proper properly
    successful successfully success succeed succeeds works work working worked done ok okay complete completes completed completion finish finished
    operation operations function call called result results output outputs response responses return returns returned respond responds given
    postcondition postconditions condition conditions behaves behaviour behavior desired valid right appropriate appropriately according accordingly
    interface component system service product feature performs performed handles handled processed request requested requests outcome true tbd todo
    accepted satisfied satisfies meets met fulfilled fulfils should shall must will""".split())


def _words(text: Any) -> set[str]:
    parts = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(text))
    return {w[:-1] if len(w) > 3 and w.endswith("s") else w for w in re.findall(r"[a-z]+|\d+", parts.lower())}


_FILLER_STEMS = frozenset(w for f in _FILLER for w in _words(f)) | _FILLER


def says_nothing(text: Any, own: Iterable[Any] = ()) -> bool:
    """Text no test can decide: after the filler ("answered as specified") and the interface's own names no word is left."""
    if not isinstance(text, str):
        return text is None or text == {} or text == []
    return not _words(text) - _FILLER_STEMS - set().union(*(_words(o) for o in own), set())


def _own(i: Mapping[str, Any]) -> tuple[Any, ...]:
    sig = i.get("signature") or {}
    return ("IF", i.get("id"), i.get("name"), sig.get("operation"), sig.get("command"))


def vacuous(comp: Mapping[str, Any]) -> list[str]:
    """What is empty in any design, whatever the case: a payload, result or record that rules nothing out, an interface no postcondition of which can be
    checked, an assertion without an expected value or, for WITHIN_TOLERANCE, without a tolerance."""
    out = [f"event {e['name']}: its payload schema states nothing" for e in comp.get("events") or () if states_nothing(e.get("payload_schema"))]
    for i in comp.get("interfaces") or ():
        sig, posts = i.get("signature") or {}, (i.get("semantics") or {}).get("postconditions") or ()
        out += [f"{i['id']}: its schema of event {e} states nothing" for e, s in (sig.get("event_schemas") or {}).items() if states_nothing(s)]
        out += [f"{i['id']}: its {k} state nothing" for k in ("payload_schema", *FACETS["answers"][0], *FACETS["holds"][0])
                if isinstance(sig.get(k), (Mapping, bool)) and states_nothing(sig[k])]      # an empty request says: no parameters
        if all(says_nothing(p, _own(i)) for p in posts):
            out.append(f"{i['id']}: no postcondition can be checked: {list(posts)[:3]}")
    return out


def assertion_problems(o: Mapping[str, Any]) -> list[str]:
    """C10.14: every assertion of an obligation has an operator, an expected value and, where the operator asks for it, a tolerance."""
    out = []
    rows = (o.get("contract") or {}).get("assertions") or ()
    if not rows:
        out.append(f"{o['id']} has no assertion")
    for a in rows:
        if not a.get("operator") or says_nothing(a.get("expected")):
            out.append(f"{o['id']} has an assertion without an expected value: {a.get('expected')!r}")
        if a.get("operator") == "WITHIN_TOLERANCE" and not (a.get("tolerance") or {}):
            out.append(f"{o['id']} has an assertion within a tolerance it does not state")
    return out


# ------------------------------------------------------------------------------------------------ one interface against the case
def declared(i: Mapping[str, Any], facet: str, comp: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """The schemas of a facet of the interface: its signature's, and the payload of its own incoming or outgoing event. A record answers what
    it holds."""
    sig, (keys, event) = i.get("signature") or {}, FACETS[facet]
    out = [schema_of(sig[k]) for k in keys if sig.get(k)]
    if event and (name := sig.get(event)):
        out += [schema_of(s) for s in ((sig.get("event_schemas") or {}).get(name),
                                       *(e.get("payload_schema") for e in (comp or {}).get("events") or () if e.get("name") == name)) if s]
    if facet == "answers" and i.get("kind") == "DATA_ENTITY":
        out += declared(i, "holds")
    return out


def field_problems(what: str, schemas: Iterable[Mapping[str, Any]], want: Mapping[str, Any]) -> list[str]:
    """[] when one of the schemas has the wanted field: always there, holding the case's value and refusing another kind of value."""
    rx, near = want.get("name", ""), []
    for s in schemas:
        for name, sub, needed, in_list in fields(s):
            if not (re.search(rx, name) if name else want.get("whole")):
                continue
            if want.get("list") and not in_list:
                why = "is not in a list"
            elif not needed:
                why = "is optional"
            elif not any(fits(sub, v) for v in want["holds"]):
                why = f"cannot hold {want['holds'][0]!r}"
            elif (bad := [v for v in want.get("refuses") or () if fits(sub, v)]):
                why = f"has no usable type (it takes {bad[0]!r} as well)"
            else:
                return []
            near.append(f"{what} {name or 'value'!r} {why}")
    return near[:1] or [f"{what} have no field {rx!r}"]


def _leaves(v: Any) -> list[str]:
    if isinstance(v, Mapping):
        return [y for x in v.values() for y in _leaves(x)]
    return [y for x in v for y in _leaves(x)] if isinstance(v, (list, tuple)) else [str(v).strip()]


def _transitions(sig: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    out = []
    for t in sig.get("transitions") or ():
        if isinstance(t, Mapping):
            got = [next((str(t[k]) for k in ks if t.get(k)), "") for ks in (("from", "source", "state"), ("on", "event", "trigger", "message", "input"),
                                                                             ("to", "target", "next"))]
        elif isinstance(t, (list, tuple)) and len(t) == 3:
            got = [str(x) for x in t]
        else:                                                        # "DETACHED -ATTACH-> ATTACHED", "DETACHED --ATTACH--> ATTACHED"
            m = re.match(r"^\s*(\w+)\s*-+\s*\[?(.+?)\]?\s*-+>\s*(\w+)\s*$", str(t))
            got = list(m.groups()) if m else []
        if len(got) == 3 and all(got):
            out.append(tuple(got))
    return out


def _runs(sig: Mapping[str, Any], events: Iterable[str]) -> bool:
    """Whether the events take the machine from one of its states through others back to it, over states it declares."""
    states = {str(s.get("name") if isinstance(s, Mapping) else s) for s in sig.get("states") or ()}
    ts = [t for t in _transitions(sig) if t[0] in states and t[2] in states and t[0] != t[2]]
    paths = [(s, s) for s in states]
    for rx in events:
        paths = [(start, b) for start, at in paths for a, on, b in ts if a == at and re.search(rx, on)]
    return any(a == b for a, b in paths)


def content_problems(i: Mapping[str, Any], want: Mapping[str, Any], comp: Mapping[str, Any] | None = None) -> list[str]:
    """What the interface leaves open of what the case requires of it."""
    sig, sem, out = i.get("signature") or {}, i.get("semantics") or {}, []
    for facet, what in (("accepts", "the request's fields"), ("answers", "the result's fields"), ("holds", "the record's fields")):
        if want.get(facet):
            got = declared(i, facet, comp)
            for w in want[facet]:
                out += field_problems(what, got, w)
    posts = " ; ".join(p for p in sem.get("postconditions") or () if not says_nothing(p, _own(i)))
    out += [f"no postcondition says {rx!r}" for rx in want.get("says") or () if not re.search(rx, posts)]
    errors = [f"{e.get('code')} {e.get('condition')}" for e in sem.get("errors") or ()]
    out += [f"no declared error is {rx!r}" for rx in want.get("errors") or () if not any(re.search(rx, e) for e in errors)]
    if (rx := want.get("names")) and not re.search(rx, " ".join([str(i.get(k)) for k in ("id", "name", "location")] + _leaves(sig))):
        out.append(f"nothing names {rx!r}")
    if (rx := want.get("units")) and not (units := _leaves(sig.get("units"))) or rx and not all(re.search(rx, u) for u in units):
        out.append(f"units {sig.get('units')!r}, expected {rx!r}")
    if (top := want.get("tolerance")) is not None and not ((tolerance_of(sig.get("tolerance")) or {}).get("abs", math.inf) <= top):
        out.append(f"tolerance {sig.get('tolerance')!r}, the case allows an absolute {top!r}")
    if want.get("run") and not _runs(sig, want["run"]):
        out.append(f"no run of the machine takes {want['run']} and ends where it started: {json.dumps(sig.get('transitions'))[:200]}")
    return out


__all__ = ["CONTENT_KEYS", "assertion_problems", "content_problems", "declared", "field_problems", "fields", "fits", "says_nothing", "schema_of",
           "states_nothing", "vacuous"]
