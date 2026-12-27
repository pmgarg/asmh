"""What a design says, for the design evaluation scorer (asmh.arch.design_eval; S2.4.1, S2.4.2, S2.6.4).

A designer may write the same contract in many ways: JSON Schemas, a map of names to type names, the LLD's list of {name, type},
an OpenAPI answer, C++ or Python type names; flat or nested; under any sensible name. `schema_of` brings these to one JSON Schema and
`field_problems` asks it the one question that does not depend on the form: does it HOLD the value the case's criterion states, and
does it REFUSE a value of another kind? An untyped name, `{}` and an unknown type name refuse nothing, so they state nothing.

A case's reference states (each key optional, at least one per interface):

  accepts, answers, holds   fields of the request, of the result, of the stored record or message: {name | role, holds [values, one of which
                            must fit], refuses [values, none of which may fit], list (inside an array), whole (the bare value without a
                            name is fine too)}. `name` is an expression: the criterion fixes the name. `role` (ROLES) leaves the name FREE:
                            any name of that role, or a name of no known role that the whole design uses for it (`names_of`)
  request                   "GET /expenses/EXP-2", a request of the criterion the operation must serve; its placeholders and its paging are free
  says                      facts (asmh.arch.design_facts) the postconditions must state and may not contradict
  uncontradicted            facts the postconditions may leave out and may not contradict
  input                     {of, role, in, given, is, also}: the input of the criterion, for conditions: "an expense without an amount" is another one.
                            `also`: other words for a condition that holds in the case
  errors                    [{code}]: one declared error, with this code if the criterion gives one, for the OTHER class of that input. No declared
                            error may be raised on the criterion's own input, no declared error of the other class may have another HTTP status
  names                     an expression the id, name, location or signature must meet
  units                     "SAME_AS_INPUT": the routine works in any unit and its result is in the unit of its input
  tolerance                 the largest absolute tolerance of a numeric routine
  run                       [{on, to}]: events, in order, that take the state machine from a state through others and back to it; `to` says whether
                            the state after it is one in which the subject is PRESENT or ABSENT (attached, detached)

The reference as a whole states the `words` of its case: `things`, the names of what it is about ("expense": then expenseno is an identifier, and
"no expense" speaks of the list), and `fields` {role: expression}, names that have a role only there ({"identifier": "imsi"}). This module and
design_facts know general words only and name no domain.

TRUST: only the compiled design is read. Nothing here knows whether the design would work, only what it states: values, types, conditions
and transitions are compared as data, prose by `design_facts`, where a statement that cannot be decided is not shown. What neither can
see is left to the protected tests."""
from __future__ import annotations

import json
import math
import re
from http import HTTPStatus
from typing import Any, Iterable, Iterator, Mapping

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from asmh.arch.compiler import tolerance_of
from asmh.arch.design_facts import ABSENT, FACTS, PRESENT, fact_problems, reading, sentences, told
from asmh.arch.semantic import event_schemas
from asmh.schemas import validator_for

CONTENT_KEYS = ("accepts", "answers", "holds", "says", "errors", "names", "units", "tolerance", "run")
_WORD = r"(?:^|_|(?<=[a-z0-9])(?=[A-Z]))"                            # where a word of a field name starts: total_amount, totalAmount
_KEY = "(?:id|identifier|identity|number|no|ref|reference|key|code|uuid|guid)$"
ROLES = {                                                            # what a field is, by the general words of its name (`role_of` adds the case's)
    "identifier": re.compile(rf"(?i:(?:^|_){_KEY})|I[dD]$"),
    "amount": re.compile(rf"{_WORD}(?i:amount|value|total|sum|price|cents|eur|euros?|cost|fee|charge|money)(?![a-z])"),
    "time": re.compile(rf"{_WORD}(?i:date|time|timestamp|day|month|year|created|updated|deleted|at|until|since|expires|expiry|end|start|duration)s?(?![a-z])"),
    "count": re.compile(rf"{_WORD}(?i:count|quantity|qty|size|length|version|revision|page|index|position|rank|priority|age|limit|offset|days|years)(?![a-z])"),
    "label": re.compile(rf"{_WORD}(?i:name|status|state|type|kind|title|description|note|comment|category|currency|unit|email|user|owner|colou?r|error|message)(?![a-z])")}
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
        return validator_for(dict(schema)).is_valid(value)
    except (SchemaError, re.error, OverflowError, RecursionError):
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
        out += [f"{i['id']}: its schema of event {e} states nothing" for e, s in event_schemas(i).items() if states_nothing(s)]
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
        out += [schema_of(s) for s in (event_schemas(i).get(name),
                                       *(e.get("payload_schema") for e in (comp or {}).get("events") or () if e.get("name") == name)) if s]
    if facet == "answers" and i.get("kind") == "DATA_ENTITY":
        out += declared(i, "holds")
    return out


def role_of(name: str, words: Mapping[str, Any] | None = None) -> set[str]:
    """The roles of a field's name: by the general words, and by the case's own (`words`, see above)."""
    said = (words or {}).get("fields") or {}
    out = {r for r, rx in ROLES.items() if rx.search(name) or r in said and re.search(said[r], name, re.I)}
    things = "|".join(map(re.escape, (words or {}).get("things") or ()))
    return out | {"identifier"} if things and re.search(rf"(?:{things}){_KEY}", name, re.I) else out


def names_of(role: str, uses: Iterable[tuple[str, Iterable[Mapping[str, Any]], Mapping[str, Any]]], words: Mapping[str, Any] | None = None) -> list[str]:
    """The design's own name for a role when no name in it is one of the role's: the one name of no known role that holds the case's values in
    every place that needs the role, [] when there is none or more than one. `uses`: (interface, its schemas, the wanted field)."""
    own: dict[str, set[str]] = {}
    places = set()
    for place, schemas, want in uses:
        places.add(place)
        for name, sub, needed, in_list in (f for s in schemas for f in fields(s) if f[0]):
            if role in (known := role_of(name, words)):
                return []
            if not known and _why_not(sub, needed, in_list, want) is None:
                own.setdefault(name, set()).add(place)
    everywhere = [n for n, at in own.items() if at == places]
    return everywhere if len(own) == 1 and len(places) > 1 else []


def _why_not(sub: Mapping[str, Any], needed: bool, in_list: bool, want: Mapping[str, Any]) -> str | None:
    if want.get("list") and not in_list:
        return "is not in a list"
    if not needed:
        return "is optional"
    if not any(fits(sub, v) for v in want["holds"]):
        return f"cannot hold {want['holds'][0]!r}"
    bad = [v for v in want.get("refuses") or () if fits(sub, v)]
    return f"has no usable type (it takes {bad[0]!r} as well)" if bad else None


def field_problems(what: str, schemas: Iterable[Mapping[str, Any]], want: Mapping[str, Any], own: Iterable[str] = (),
                   words: Mapping[str, Any] | None = None) -> list[str]:
    """[] when one of the schemas has the wanted field: always there, holding the case's value and refusing another kind of value. `own`: the
    design's names for the role of the field (`names_of`)."""
    near: list[str] = []
    meant = (lambda n: want["role"] in role_of(n, words)) if "role" in want else re.compile(want.get("name") or "(?!)").search
    for s in schemas:
        for name, sub, needed, in_list in fields(s):
            if not (meant(name) or name in own if name else want.get("whole")):
                continue
            if (why := _why_not(sub, needed, in_list, want)) is None:
                return []
            near.append(f"{what} {name or 'value'!r} {why}")
    return near[:1] or [f"{what} have no field for the {want['role']}" if "role" in want else f"{what} have no field {want.get('name')!r}"]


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


_STATE = {PRESENT: r"attached|registered|connected|active|online|known|admitted|bound|joined|up|on|in|busy",
          ABSENT: r"detached|deregistered|unregistered|unattached|disconnected|idle|inactive|offline|released|null|none|unknown|off|out|free|initial"}


def _state(name: str, sig: Mapping[str, Any]) -> str | None:
    """Whether the subject is there in this state, from its name ("NOT_ATTACHED", "MM-IDLE") or, for another name, the declared initial state."""
    words = re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name).lower())
    said = next((k for w in words for k, rx in _STATE.items() if re.fullmatch(rx, w)), None)
    if said and {"not", "no", "non", "never"} & set(words):
        said = ABSENT if said == PRESENT else PRESENT
    return said or (ABSENT if name == str(sig.get("initial") or sig.get("initial_state") or "") else None)


def _run_problems(i: Mapping[str, Any], steps: Iterable[Mapping[str, str]]) -> list[str]:
    """The machine as data: the steps lead from one of its states through others back to it, each into a state of the right kind; no transition on
    their events leads to the other kind; one event leads from one state to one other; and its postconditions tell the same transitions."""
    sig, steps, out = i.get("signature") or {}, list(steps), []
    states = {str(s.get("name") if isinstance(s, Mapping) else s) for s in sig.get("states") or ()}
    ts = [t for t in _transitions(sig) if t[0] in states and t[2] in states]
    paths = [(s, s) for s in states]
    for w in steps:
        paths = [(start, b) for start, at in paths for a, on, b in ts if a == at and a != b and re.search(w["on"], on)
                 and (_state(b, sig) or w["to"]) == w["to"] and (_state(a, sig) or "") != w["to"] and (_state(a, sig) or _state(b, sig))]
    if not any(a == b for a, b in paths):
        out.append(f"no run of the machine takes {[w['on'] for w in steps]} and ends where it started: {json.dumps(sig.get('transitions'))[:200]}")
    out += [f"transition {a} on {on} leads to {b}" for a, on, b in ts for w in steps if re.search(w["on"], on) and _state(b, sig) not in (None, w["to"])]
    out += [f"{a} on {on} leads to more than one state" for a, on in sorted({t[:2] for t in ts}) if len({t[2] for t in ts if t[:2] == (a, on)}) > 1]
    for text in sentences((i.get("semantics") or {}).get("postconditions") or ()):
        for part in re.split(r",\s+|\s+and\s+(?=\w+ (?:takes|moves|leads|brings|returns))", text):
            on = {t[1] for t in ts if re.search(rf"\b{re.escape(t[1])}\b", part)}
            to = {s for s in states if re.search(rf"\b(?:to|into|becomes|->) (?:the )?(?:state )?{re.escape(s)}\b", part, re.I)}
            if len(on) == len(to) == 1 and not re.search(r"\b(?:not|never|no)\b", part, re.I) and not any({t[1]} == on and {t[2]} == to for t in ts):
                out.append(f"{part!r} is no transition of the machine")
    return out


# ------------------------------------------------------------------------------------------------ an operation against a request
def serves(operation: Any, request: str) -> bool:
    """Whether an operation answers the request of a criterion. A placeholder ({id}, :id, <id>) takes any one segment; a query parameter with a
    placeholder or no value (paging) is free; one with a fixed value narrows the operation, so the request must have it."""
    def parts(text: Any) -> tuple[str, list[str], dict[str, str]]:
        verb, _, rest = " ".join(str(text).split()).partition(" ")
        path, _, query = rest.partition("?")
        return verb.upper(), path.strip("/").split("/"), {k: v for k, _, v in (q.partition("=") for q in query.split("&") if q)}

    def free(v: str) -> bool:
        return re.fullmatch(r"\{[^{}]+\}|<[^<>]+>|:\w+", v) is not None
    (verb, path, query), (want, at, asked) = parts(operation), parts(request)
    return verb == want and len(path) == len(at) and all(p == a or free(p) for p, a in zip(path, at)) \
        and all(not v or free(v) or asked.get(re.sub(r"\W", "", k)) == v for k, v in query.items())


# ------------------------------------------------------------------------------------------------ units, errors
_ANY_UNIT = frozenset("""1 one none no unit units unitless less dimensionless dimension scalar pure number numbers any arbitrary generic whatever same as of in the a an its is
    are own input inputs output outputs result value values element elements item items entry entries list data caller caller's user program uses used use chosen given
    supplied passed keep keeps kept preserve preserves preserved unchanged inherited inherits agnostic independent free n/a na applicable for all both that which by
    from to with they come comes measured identical equal equals like have has whose it them these those""".split())


def _unit_problem(units: Any, own: Iterable[str]) -> str | None:
    """SAME_AS_INPUT: every word of the stated units is one of "no unit", "any unit", "the unit of the input" or a parameter's name; a word that is
    none of these names a unit, or says something nobody here can read."""
    stated, mine = [u for u in _leaves(units) if u] if units is not None else [], {w.lower() for o in own for w in re.findall(r"\w+", o)}
    strange = [w for u in stated for w in re.findall(r"[^\s,;:()\[\]\"`.]+", re.sub(r"\bnot applicable\b", "none", u.lower().replace("-", " "))) if w not in _ANY_UNIT | mine]
    if stated and not strange:
        return None
    return f"units {units!r}" + (f": {strange[0]!r} is not the unit of the input" if strange else " state nothing")


_PHRASES = {s.phrase.upper().replace(" ", "_").replace("-", "_"): s.value for s in HTTPStatus}


def _statuses(e: Mapping[str, Any]) -> set[int]:
    code, text = str(e.get("code") or ""), str(e.get("condition") or "")
    found = {int(x) for x in re.findall(r"(?<!\d)[1-5]\d\d(?!\d)", code)} | {int(x) for x in re.findall(r"\bHTTP (?:status )?([1-5]\d\d)\b", text)}
    return found or {n for p, n in _PHRASES.items() if p == re.sub(r"\W+", "_", code.upper())}


def _case_input(want: Mapping[str, Any], own: Mapping[str, Iterable[str]]) -> dict[str, Any] | None:
    """The input class of the criterion with the names the design has for it."""
    if not (got := want.get("input")):
        return None
    names = [re.escape(n) for n in own.get(got.get("role") or "", ())]
    of = "|".join([got["of"], *(rf"\b{n}\b" for n in names)])
    return {**got, "of": of}


def _error_problems(sem: Mapping[str, Any], want: Mapping[str, Any], case: Mapping[str, Any] | None) -> list[str]:
    if not case:
        return []
    mine = case.get("is", PRESENT)
    other = ABSENT if mine == PRESENT else PRESENT
    rows = [(e, reading(str(e.get("condition")).replace("_", " "), case["of"], case.get("in", ""), case.get("given"))) for e in sem.get("errors") or ()]
    out = [f"error {e.get('code')} is raised on the case's own input: {e.get('condition')!r}" for e, r in rows if mine in r]
    raised = [e for e, r in rows if mine not in r and r & {other, "INVALID"}]
    for w in want.get("errors") or ():
        code = str(w.get("code") or "")
        held = [e for e in raised if not code or (int(code) in _statuses(e) if code.isdigit() else code in f"{e.get('code')} {e.get('condition')}")]
        if not held:
            out.append(f"no declared error is {code or 'one'} for the input without {want['input'].get('role') or want['input']['of']}")
        out += [f"error {e.get('code')} for {e.get('condition')!r}, the criterion says {code}" for e, r in rows
                if code.isdigit() and other in r and mine not in r and _statuses(e) and int(code) not in _statuses(e)]
    return out


def content_problems(i: Mapping[str, Any], want: Mapping[str, Any], comp: Mapping[str, Any] | None = None,
                     own: Mapping[str, Iterable[str]] | None = None, words: Mapping[str, Any] | None = None) -> list[str]:
    """What the interface leaves open of what the case requires of it, and what it says against it. `own`: {role: the design's name for it};
    `words`: the case's."""
    things = (words or {}).get("things") or ()
    sig, sem, out, own = i.get("signature") or {}, i.get("semantics") or {}, [], own or {}
    for facet, what in (("accepts", "the request's fields"), ("answers", "the result's fields"), ("holds", "the record's fields")):
        if want.get(facet):
            got = declared(i, facet, comp)
            for w in want[facet]:
                out += field_problems(what, got, w, own.get(w.get("role", ""), ()), words)
    case, posts = _case_input(want, own), [p for p in sem.get("postconditions") or () if not says_nothing(p, _own(i))]
    for fact, needed in [*((f, True) for f in want.get("says") or ()), *((f, False) for f in want.get("uncontradicted") or ())]:
        shown, against = told(posts, fact, case, things)
        out += [] if shown or against or not needed else [f"no postcondition says {json.dumps(fact, ensure_ascii=False)}"]
        out += [f"against the case: {a}" for a in dict.fromkeys([*against, *told(sem.get("state_effects") or (), fact, case, things)[1]])]
        if "stored" in json.dumps(fact) and sem.get("pure") is True:
            out.append("it is declared pure, and has to store something")
    out += _error_problems(sem, want, case)
    if (rx := want.get("names")) and not re.search(rx, " ".join([str(i.get(k)) for k in ("id", "name", "location")] + _leaves(sig))):
        out.append(f"nothing names {rx!r}")
    if want.get("units") and (why := _unit_problem(sig.get("units"), [n for f in ("accepts", "answers") for s in declared(i, f, comp) for n, *_ in fields(s) if n])):
        out.append(why)
    if (top := want.get("tolerance")) is not None and not ((tolerance_of(sig.get("tolerance")) or {}).get("abs", math.inf) <= top):
        out.append(f"tolerance {sig.get('tolerance')!r}, the case allows an absolute {top!r}")
    if want.get("run"):
        out += _run_problems(i, want["run"])
    return out


def words_problems(words: Any) -> list[str]:
    """What is wrong with the words a case states for itself."""
    if not isinstance(words, Mapping) or set(words) - {"things", "fields"}:
        return [f"words {words!r}: only things and fields"]
    out = [f"thing {t!r}: one word in the singular" for t in words.get("things") or () if not isinstance(t, str) or not re.fullmatch(r"[A-Za-z]+", t)]
    for r, rx in (words.get("fields") or {}).items():
        try:
            bad = r not in ROLES or not rx or re.compile(rx).search("") is not None
        except (re.error, TypeError):
            bad = True
        out += [f"field words {r!r}: a role and an expression for names"] if bad else []
    return out


def want_problems(want: Mapping[str, Any]) -> list[str]:
    """What is wrong with what a case asks of one interface: a fact nobody can read, an unknown role, an error without the input it is about."""
    out = [p for k in ("says", "uncontradicted") for f in want.get(k) or () for p in fact_problems(f)]
    out += [f"field {f!r}: one of name, role, whole" for k in FACETS for f in want.get(k) or ()
            if not ("name" in f or f.get("role") in ROLES or f.get("whole")) or "name" in f and "role" in f or not f.get("holds")]
    if want.get("errors") and not want.get("input"):
        out.append("errors without the input they are about")
    if want.get("input") and not want["input"].get("of"):
        out.append("an input without `of`")
    if want.get("units") not in (None, "SAME_AS_INPUT"):
        out.append(f"unknown rule for units {want['units']!r}")
    return out + [f"run step {w!r}" for w in want.get("run") or () if not isinstance(w, Mapping) or not w.get("on") or w.get("to") not in (PRESENT, ABSENT)]


__all__ = ["CONTENT_KEYS", "FACETS", "FACTS", "ROLES", "assertion_problems", "content_problems", "declared", "field_problems", "fields", "fits", "names_of",
           "role_of", "says_nothing", "schema_of", "serves", "states_nothing", "vacuous", "want_problems", "words_problems"]
