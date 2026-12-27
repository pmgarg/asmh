"""C10 interface semantics: SR-08 signature keys, the total interface-change comparison, reuse decisions (SR-27) and
domain analyzers (LLD C10.4, C10.5, C10.13 to C10.15, C10.17; FR-AC-09, FR-AC-11, FR-AC-12; S2.6.4, S2.7.1, S2.7.8).

Ported from the frozen reference kernel (design/baseline/tools/asmh_ref/semantic.py SIGNATURE_KEYS to domain_verdict,
derive_interface_reuse; kernel.py interface_change and record_compat_analysis); the reference is the executable
specification and tests/dev/test_arch_compiler.py runs both on the same inputs. Digests use the LLD-0.2 canonical record
digest, and analyzer reports are passed in explicitly instead of being kernel attributes. Differences in behaviour:
* `sr08_interface` (deviation DEV-AR-1, CR-0076): an empty list or object says "none" only for the keys of `MAY_BE_NONE` (a command
  without arguments, a function without parameters, a page without events), where the rest of the signature does not say
  otherwise, and the tolerance may be 0. A key that is absent, null or empty anywhere else is missing. The reference refuses
  every empty value.
* `normalise_signature` with a `kind` (deviation DEV-AR-2): the key that names the thing (`SUBJECT_KEY`) is kept, as a name:
  two events with one payload are two events. The reference drops `name` and reads every name as a route.
* `derive_interface_reuse` (addition): of several interfaces with an equal signature the one that also says the same is
  reused, and the evidence names the parts that differ. The caller decides, nothing is merged silently (LLD C10.15).

Every function is deterministic. Nothing here calls a model, and nothing here trusts a verdict submitted by an agent:
compatibility is computed (FR-AC-09 "data-flow compatibility shall be computed, never declared").
"""
from __future__ import annotations

import re
import unicodedata
import urllib.parse as up
from typing import Any, Iterable, Mapping, Sequence

from asmh.arch import compat as _compat
from asmh.core.api import ValidationError, record_digest

# ------------------------------------------------------------------------------------------------ canonical forms


class BoundaryError(ValueError):
    """A value could not be put into canonical form (reference canon.BoundaryError)."""


_CF = re.compile(r"[\u0000-\u001f\u007f]")
CODE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}")


def _clean(s: Any) -> str:
    if not isinstance(s, str):
        raise BoundaryError(f"expected text, got {type(s).__name__}")
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return _CF.sub("", s)


def _decode(v: Any) -> str:
    h = _clean(v)
    for _ in range(5):
        n = _clean(up.unquote(h))
        if n == h:
            return h
        h = n
    raise BoundaryError(f"{v!r}: encoding does not settle")


def canon_route(v: Any) -> str:
    """Interface routes and signature tokens for the DUPLICATE GUARD only (reference canon.route): NFKC, case-folded,
    whitespace collapsed, every path parameter written as {}, trailing slash removed."""
    t = re.sub(r"\s+", " ", _decode(str(v)).strip().casefold())
    t = re.sub(r"\{[^}]*\}", "{}", t)
    t = re.sub(r"<[^>]*>", "{}", t)
    t = re.sub(r":[a-z_][a-z0-9_]*", "{}", t)
    t = re.sub(r"/+", "/", t)
    return t.rstrip("/") if len(t) > 1 else t


def canon_version(v: Any) -> tuple[int, int, int]:
    """Dotted non-negative integers ("1" == "1.0" == "1.0.0"); anything else is refused."""
    if type(v) in (int, float) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str):
        raise BoundaryError(f"version must be text, got {type(v).__name__}")
    s = _clean(v).strip()
    if not re.fullmatch(r"\d+(\.\d+){0,2}", s):
        raise BoundaryError(f"version {v!r} is not dotted integers")
    p = [int(x) for x in s.split(".")]
    return tuple(p + [0] * (3 - len(p)))  # type: ignore[return-value]


def code_id(v: Any, what: str = "id") -> str:
    """Exact ASCII codes for identifiers that link controller records (constraint ids); others are refused."""
    if not isinstance(v, str) or v != v.strip() or not CODE_ID.fullmatch(v):
        raise BoundaryError(f"{what} {v!r} is not an ASCII code (letters, digits, . _ : / -)")
    return v


# ------------------------------------------------------------------------------------------------ SR-08
SIGNATURE_KEYS: dict[str, list[str]] = {
    "UI_VIEW": ["layout_ref", "events_out", "events_in"], "API_OPERATION": ["event_in", "operation", "event_out"],
    "DATA_ENTITY": ["entity", "attributes"], "EVENT_MESSAGE": ["name", "payload_schema"],
    "PROTOCOL_MESSAGE": ["message", "fields", "encoding"], "STATE_MACHINE": ["states", "transitions"],
    "NUMERIC_ROUTINE": ["inputs", "outputs", "units", "tolerance"], "CLI_COMMAND": ["command", "arguments", "exit_codes"],
    "LIBRARY_API": ["symbol", "parameters", "returns"], "HARDWARE_INTERFACE": ["bus", "registers", "timing"],
    "DATA_PIPELINE_STAGE": ["inputs", "outputs", "schedule"], "CONFIG_SCHEMA": ["schema"], "JOB": ["trigger", "operation"]}
# CR-0076: the keys of a kind that may be declared to be none, with an empty list or object. Not here is what the thing cannot be without
# (its name, a machine's states and transitions, an entity's attributes, a routine's results) and a schema: `{}` allows any value.
MAY_BE_NONE: dict[str, frozenset[str]] = {k: frozenset(v) for k, v in {
    "UI_VIEW": ("events_out", "events_in"), "PROTOCOL_MESSAGE": ("fields",), "NUMERIC_ROUTINE": ("inputs", "units"),
    "CLI_COMMAND": ("arguments",), "LIBRARY_API": ("parameters", "returns"), "HARDWARE_INTERFACE": ("registers",),
    "DATA_PIPELINE_STAGE": ("inputs", "outputs")}.items()}
# What shows that it takes something. In a command: <file>, {file}, [file], (file), $FILE and a word all in capitals after the first word ("cp SRC DST").
# In a symbol: the round brackets that hold something, "mean(values)" (Map<String, Int> names types). Any other form is not recognised.
_TAKES = {"arguments": ("command", re.compile(r"<[^<>]+>|\{[^{}]+\}|\[[^\[\]]+\]|\([^()]*[^()\s][^()]*\)|\$\w+|(?<=\s)[A-Z][A-Z0-9_]+(?=\s|$)")),
          "parameters": ("symbol", re.compile(r"\((?!\s*(?:void|cls|&?(?:mut\s+)?self)?\s*\))[^()]*\)"))}
SUBJECT_KEY = {"LIBRARY_API": "symbol", "DATA_ENTITY": "entity", "PROTOCOL_MESSAGE": "message", "EVENT_MESSAGE": "name"}


def _said(v: Any) -> set[str]:
    """Every word of an `outputs` value, whatever its form: ["result: number"], [{"name": "v"}], {"v": "m/s"}."""
    return set(re.findall(r"\w+", str(v)))


def _shown(sig: Mapping[str, Any], key: str) -> str | None:
    """What in the same signature contradicts that `key` is none (CR-0076 clauses 1 and 3)."""
    if key in _TAKES:
        where, takes = _TAKES[key]
        found = takes.search(sig[where]) if isinstance(sig.get(where), str) else None
        return found and f"{where} {sig[where]!r} shows {found.group().strip()!r}"
    if key == "units" and sig.get("inputs"):
        return "units may be empty only where there are no inputs"
    units = sig.get("units")
    if key == "inputs" and isinstance(units, Mapping) and (other := sorted(u for u in map(str, units) if not _said(u) <= _said(sig.get("outputs")))):
        return f"units name {other}, which is no output"
    return None


def _no_bound(v: Any, inside: bool = False) -> bool:
    """Whether a tolerance, or one of the numbers of a list or object of them, bounds nothing: negative, infinite, not a number, nothing, or
    true and false. Words with a number in them ("1e-6 relative") are for the reader; words without one ("none") state no bound."""
    if isinstance(v, (Mapping, list, tuple)):
        return not v or any(_no_bound(x, True) for x in (v.values() if isinstance(v, Mapping) else v))
    if isinstance(v, str):
        try:
            v = float(v)
        except ValueError:
            return inside or not re.search(r"\d", v)
    return isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < float("inf")


def _absent(kind: str, sig: Mapping[str, Any], key: str) -> bool:
    v = sig.get(key)
    if key == "tolerance" and v not in (None, "", [], {}):
        return _no_bound(v)                                     # 0 is a tolerance
    if v:
        return False
    if not isinstance(v, (list, tuple, Mapping)) or key not in MAY_BE_NONE.get(kind, ()):
        return True
    if kind == "DATA_PIPELINE_STAGE":
        return not (sig.get("inputs") or sig.get("outputs"))    # a stage reads or writes something
    return _shown(sig, key) is not None


EVENT_SCHEMAS_FORM = 'is a map from the name of each event to the JSON schema of its payload, such as {"order.paid": {"type": "object", ...}}'


def event_schemas(iface: Mapping[str, Any]) -> dict[str, Any]:
    """The payload schemas the interface states for its events. Anything but a map says nothing here; `sr08_interface` names it."""
    said = (iface.get("signature") or {}).get("event_schemas")
    return dict(said) if isinstance(said, Mapping) else {}


def sr08_interface(iface: Mapping[str, Any], links: Mapping[str, Any] | None = None,
                   evidence: Mapping[str, Any] | None = None, obligations: Iterable[str] | None = None) -> list[str]:
    """SR-08 problems of one interface: signature keys of its kind, postconditions, and (for IMPLEMENTED / VERIFIED)
    a VALIDATED structural implements link and CURRENT PASS evidence for every obligation."""
    E: list[str] = []
    sig = iface.get("signature") or {}
    missing = [k for k in SIGNATURE_KEYS.get(iface["kind"], []) if _absent(iface["kind"], sig, k)]
    if missing:
        none = [k for k in missing if k in MAY_BE_NONE.get(iface["kind"], ()) and sig.get(k) in (None, "")]
        why = [w for k in missing if k in MAY_BE_NONE.get(iface["kind"], ()) and isinstance(sig.get(k), (list, tuple, Mapping)) and (w := _shown(sig, k))]
        why += ["a tolerance is 0 or more and finite: a number, a list or object of numbers, or words that hold one (exact: 0)"] if "tolerance" in missing and sig.get("tolerance") else []
        E.append(f"SR-08: {iface['id']} signature lacks {missing} for kind {iface['kind']}"
                 + (f" (if there are none, say so with an empty list: {none})" if none else "") + (f" ({'; '.join(why)})" if why else ""))
    if "event_schemas" in sig and not (isinstance(said := sig["event_schemas"], Mapping) and all(isinstance(s, Mapping) for s in said.values())):
        E.append(f"SR-08: {iface['id']} signature.event_schemas is not readable: it {EVENT_SCHEMAS_FORM}")
    sem = iface.get("semantics") or {}
    if not sem.get("postconditions"):
        E.append(f"SR-08: {iface['id']} has no postconditions")
    st = iface.get("status")
    ver = iface.get("verification") or {}
    if st in ("IMPLEMENTED", "VERIFIED"):
        if links is None:
            E.append(f"SR-08: {iface['id']} {st} without trace links to check")
        else:
            ok = [x for x in ver.get("implements_links", []) if x in links and links[x]["edge"] == "implements"
                  and links[x]["validation"]["status"] == "VALIDATED"
                  and links[x]["validation"].get("assurance", {}).get("structural") == "PASS"]
            if not ok:
                E.append(f"SR-08: {iface['id']} {st} without a VALIDATED structural implements link")
    if st == "VERIFIED":
        need = set(obligations if obligations is not None else ver.get("obligations", []))
        if not need:
            E.append(f"SR-08: {iface['id']} VERIFIED without test obligations")
        have = ({e["obligation_id"] for e in evidence.values() if e.get("outcome") == "PASS" and e.get("current")}
                if evidence is not None else set())
        if evidence is None or need - have:
            E.append(f"SR-08: {iface['id']} VERIFIED but obligations without CURRENT PASS evidence: "
                     f"{sorted(need - have) if evidence is not None else 'no evidence'}")
    return E


def derive_implementation_state(iface_id: str, version: Any, links: Mapping[str, Any], evidence: Mapping[str, Any],
                                obligations: Iterable[str], in_progress: bool = False, integrated: bool = False) -> str:
    """SR-08 / P15 Alg. 1 (G11, C10.13): implementation_state is DERIVED, never submitted. IMPLEMENTED needs a
    VALIDATED structural implements link to the CURRENT interface version; VERIFIED adds CURRENT signed PASS evidence
    for every obligation; INTEGRATED adds a confirmed merge or deployment."""
    impl = [x for x in links.values() if x["edge"] == "implements" and x["to"]["id"] == iface_id
            and str(x["to"].get("version")) == str(version) and x["validation"]["status"] == "VALIDATED"
            and x["validation"].get("assurance", {}).get("structural") == "PASS"]
    if not impl:
        return "IN_PROGRESS" if in_progress else "NOT_STARTED"
    have = {e["obligation_id"] for e in evidence.values() if e.get("outcome") == "PASS" and e.get("current")
            and e.get("signed")}
    obligations = list(obligations)
    if not obligations or set(obligations) - have:
        return "IMPLEMENTED"
    return "INTEGRATED" if integrated else "VERIFIED"


def schema_compat(old: Any, new: Any, direction: str = "INPUT") -> str:
    return _compat.compare(old, new, direction)[0]


def schema_compat_witness(old: Any, new: Any, direction: str = "INPUT") -> tuple:
    return _compat.compare(old, new, direction)


def derive_flow_compat(comp: Mapping[str, Any], f: Mapping[str, Any]) -> str:
    """C10.5: producer output must be accepted by the consumer. Per-interface event schemas when both declare one; one
    shared payload schema is COMPATIBLE by construction; otherwise UNKNOWN (needs a CONTRACT obligation)."""
    ifs = {i["id"]: i for i in comp.get("interfaces", [])}
    ps, cs = (event_schemas(ifs.get(f[side]) or {}).get(f["event"]) for side in ("producer", "consumer"))
    if isinstance(ps, dict) and isinstance(cs, dict):
        return schema_compat(ps, cs, "INPUT")
    ev = next((e for e in comp.get("events", []) if e.get("name") == f["event"]), {})
    return "COMPATIBLE" if isinstance(ev.get("payload_schema"), dict) and ps is None and cs is None else "UNKNOWN"


# ------------------------------------------------------------------------------------------------ signature change
SCHEMA_PARTS = ("payload_schema", "parameters", "returns", "event_schemas")
SIG_INPUT_KEYS = ("payload_schema", "parameters", "inputs", "arguments", "schema", "fields_in", "request")
SIG_OUTPUT_KEYS = ("returns", "outputs", "response", "result")
DIRECTIONAL_KINDS = ("API_OPERATION", "HTTP_ENDPOINT", "LIBRARY_API", "CLI_COMMAND", "CONFIG_SCHEMA", "NUMERIC_ROUTINE",
                     "DATA_PIPELINE_STAGE", "JOB")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _ident(k: Any, v: Any, depth: int = 0) -> tuple:
    """Comparison form of a NON-schema value: exact (names, case, order, nested strings kept); only a top-level string
    loses surrounding whitespace and the HTTP method of a top-level 'operation' is case-insensitive."""
    if isinstance(v, str):
        if depth:
            return ("s", v)
        t = v.strip()
        if k == "operation" and t.split(" ", 1)[0].upper() in HTTP_METHODS:
            m_, _, rest = t.partition(" ")
            t = m_.upper() + (" " + rest if rest else "")
        return ("s", t)
    if isinstance(v, (list, tuple)):
        return ("l", tuple(_ident(k, x, depth + 1) for x in v))
    if isinstance(v, dict):
        return ("d", tuple(sorted((str(a), _ident(a, b, depth + 1)) for a, b in v.items())))
    if isinstance(v, bool) or v is None:
        return ("b", v)
    if isinstance(v, (int, float)):
        return ("n", repr(v))
    return ("o", repr(v))


def _schemas_equivalent(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    for k in SCHEMA_PARTS:
        x, y = a.get(k), b.get(k)
        if x is None and y is None:
            continue
        if k == "event_schemas":
            if not isinstance(x, dict) or not isinstance(y, dict) or set(x) != set(y):
                return False
            if not all(_compat.compare(x[e], y[e], "INPUT")[0] == "COMPATIBLE"
                       and _compat.compare(x[e], y[e], "OUTPUT")[0] == "COMPATIBLE" for e in x):
                return False
            continue
        if not (isinstance(x, (dict, bool)) and isinstance(y, (dict, bool))):
            return False
        if not (_compat.compare(x, y, "INPUT")[0] == "COMPATIBLE" and _compat.compare(x, y, "OUTPUT")[0] == "COMPATIBLE"):
            return False
    return True


def signature_change_verdicts(osig: Mapping[str, Any] | None, nsig: Mapping[str, Any] | None,
                              kind: str | None = None) -> list[str]:
    """One definition of a signature change over EVERY signature key (RV14-J01): schema-valued keys through the sound
    comparator by direction (directional kinds) or both ways; a key added or removed, or a changed non-schema value,
    is UNKNOWN."""
    osig, nsig = (osig or {}), (nsig or {})
    v: list[str] = []
    directional = kind in DIRECTIONAL_KINDS
    for k in sorted(set(osig) | set(nsig), key=str):
        x, y = osig.get(k), nsig.get(k)
        if k == "event_schemas":
            v.append("COMPATIBLE" if _schemas_equivalent({"event_schemas": x}, {"event_schemas": y}) else "UNKNOWN")
            continue
        if (k in osig) != (k in nsig):
            v.append("UNKNOWN")
            continue
        if isinstance(x, (dict, bool)) and isinstance(y, (dict, bool)):
            if directional and k in SIG_INPUT_KEYS:
                v.append(_compat.compare(x, y, "INPUT")[0])
            elif directional and k in SIG_OUTPUT_KEYS:
                v.append(_compat.compare(x, y, "OUTPUT")[0])
            else:
                a_, b_ = _compat.compare(x, y, "INPUT")[0], _compat.compare(x, y, "OUTPUT")[0]
                v.append("COMPATIBLE" if a_ == b_ == "COMPATIBLE" else "BREAKING" if "BREAKING" in (a_, b_)
                         else "UNKNOWN")
        elif isinstance(x, (dict, bool)) or isinstance(y, (dict, bool)):
            v.append("UNKNOWN")
        elif _ident(k, x) != _ident(k, y):
            v.append("UNKNOWN")
    return v


IFACE_PART_RULES = {
    "id": "SAME", "kind": "KIND", "name": "SAME", "location": "SAME", "signature": "SIGNATURE", "consumes": "SUBSET",
    "produces": "SUPERSET", "realises": "INTERNAL", "requirement_nodes": "INTERNAL", "reuse": "INTERNAL",
    "status": "INTERNAL", "verification": "INTERNAL", "semantics": "PARTS", "binding": "SAME", "origin": "INTERNAL"}
SEMANTICS_PART_RULES = {
    "operation": "SAME", "preconditions": "SUBSET", "postconditions": "SUPERSET", "errors": "ERRORS",
    "state_effects": "SAME", "pure": "SAME", "idempotent": "FLAG_TRUE_ONLY", "version": "VERSIONING",
    "breaking_change_policy": "VERSIONING"}


def _strset(v: Any) -> set[str] | None:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        return None
    return {" ".join(x.split()) for x in v}


def _part_verdict(rule: str, k: str, x: Any, y: Any, present: tuple[bool, bool]) -> str | None:
    if rule in ("INTERNAL", "VERSIONING", "SIGNATURE", "KIND", "PARTS"):
        return None
    if present[0] != present[1]:
        return "UNKNOWN"
    if _ident(k, x) == _ident(k, y):
        return "COMPATIBLE"
    if rule in ("SUBSET", "SUPERSET"):
        a, b = _strset(x), _strset(y)
        if a is None or b is None:
            return "UNKNOWN"
        if rule == "SUBSET":
            return "COMPATIBLE" if b <= a else "BREAKING"
        return "COMPATIBLE" if b >= a else "BREAKING"
    if rule == "ERRORS":
        if not (isinstance(x, list) and isinstance(y, list) and all(isinstance(e, dict) for e in x + y)):
            return "UNKNOWN"
        oc, nc = {str(e.get("code")).strip() for e in x}, {str(e.get("code")).strip() for e in y}
        return "BREAKING" if nc - oc else "UNKNOWN"
    if rule == "FLAG_TRUE_ONLY":
        if x is True and y is False:
            return "BREAKING"
        if x is False and y is True:
            return "COMPATIBLE"
        return "UNKNOWN"
    return "UNKNOWN"


def interface_part_verdicts(old: Mapping[str, Any] | None, new: Mapping[str, Any] | None) -> list[tuple[str, str]]:
    """Verdicts for every NON-signature part (round 21, total comparison); an unlisted key is SAME."""
    old, new = old or {}, new or {}
    out: list[tuple[str, str]] = []
    for k in sorted(set(old) | set(new), key=str):
        rule = IFACE_PART_RULES.get(k, "SAME")
        if rule == "PARTS":
            os_, ns_ = old.get(k), new.get(k)
            if not isinstance(os_, dict) or not isinstance(ns_, dict):
                if _ident(k, os_) != _ident(k, ns_):
                    out.append((k, "UNKNOWN"))
                continue
            for sk in sorted(set(os_) | set(ns_), key=str):
                v = _part_verdict(SEMANTICS_PART_RULES.get(sk, "SAME"), sk, os_.get(sk), ns_.get(sk),
                                  (sk in os_, sk in ns_))
                if v and v != "COMPATIBLE" or (v == "COMPATIBLE" and _ident(sk, os_.get(sk)) != _ident(sk, ns_.get(sk))):
                    out.append((f"semantics.{sk}", v))
            continue
        v = _part_verdict(rule, k, old.get(k), new.get(k), (k in old, k in new))
        if v and v != "COMPATIBLE" or (v == "COMPATIBLE" and _ident(k, old.get(k)) != _ident(k, new.get(k))):
            out.append((k, v))
    return out


def _sig_equivalent(osig: Mapping[str, Any] | None, nsig: Mapping[str, Any] | None) -> bool:
    osig, nsig = osig or {}, nsig or {}
    if set(osig) != set(nsig):
        return False
    for k in osig:
        x, y = osig[k], nsig[k]
        if k == "event_schemas":
            if not _schemas_equivalent({k: x}, {k: y}):
                return False
        elif isinstance(x, (dict, bool)) and isinstance(y, (dict, bool)):
            if not (_compat.compare(x, y, "INPUT")[0] == "COMPATIBLE" and _compat.compare(x, y, "OUTPUT")[0] == "COMPATIBLE"):
                return False
        elif _ident(k, x) != _ident(k, y):
            return False
    return True


_SCOPED = re.compile(r"[A-Za-z_]\w*(?:\s*::\s*~?[A-Za-z_]\w*)+")     # a C++ or Rust scoped name (S2.7.4)


def subject_name(v: Any) -> str:
    """The name of a symbol, entity, message or event for comparison: a name, never a route (in `order:shipped` nothing is a
    parameter). Case is folded, but not in a C++ or Rust scoped name."""
    t = " ".join(_clean(str(v)).split())
    return "".join(t.split()) if _SCOPED.fullmatch(t) else t.casefold()


def normalise_signature(sig: Any, kind: str | None = None) -> Any:
    """The lossy form used ONLY by the duplicate guard: names dropped, values case-folded and sorted, routes
    generalised. With the interface's `kind` the key that names the thing is kept. Never used for change or reuse decisions."""
    def n(v: Any) -> Any:
        if isinstance(v, dict):
            return tuple(sorted((k, n(x)) for k, x in v.items() if k not in ("description", "title", "name")))
        if isinstance(v, list):
            return tuple(sorted(map(str, (n(x) for x in v))))
        if isinstance(v, str) and _SCOPED.fullmatch(v.strip()):
            return "".join(v.split())               # numlib::mean is a symbol, not a route with the parameter ":mean"
        return canon_route(v)
    key = SUBJECT_KEY.get(str(kind))
    if key is None or not isinstance(sig, Mapping) or not isinstance(sig.get(key), str):
        return n(sig)
    return (key, subject_name(sig[key])), n({k: v for k, v in sig.items() if k != key})


def differing_parts(a: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any]:
    """What `b` says otherwise than `a` about itself although their signatures may be equal: {part: b's value} of the name, the
    operation and the postconditions (as a set). Spacing makes no difference."""
    def text(v: Any) -> Any:
        return " ".join(v.split()) if isinstance(v, str) else v
    x, y = a.get("semantics") or {}, b.get("semantics") or {}
    out = {k: v for k, u, v in (("name", a.get("name"), b.get("name")), ("operation", x.get("operation"), y.get("operation")))
           if text(u) != text(v)}
    if {text(p) for p in x.get("postconditions") or ()} != {text(p) for p in y.get("postconditions") or ()}:
        out["postconditions"] = list(y.get("postconditions") or ())
    return out


def derive_interface_reuse(new: Mapping[str, Any], catalogue: Iterable[Mapping[str, Any]]) -> tuple[str, str | None, dict]:
    """C10.15 / SR-27 discover -> reuse -> adapt -> create. REUSE: same kind, same normalised signature and every
    value equivalent, the one without `differing_parts` first (`differs` in the evidence: what the new one says otherwise);
    ADAPT: same kind and operation (command, event_in) with every signature key COMPATIBLE;
    ADAPT_NEEDS_REVIEW otherwise; CREATE when nothing comparable exists."""
    catalogue = list(catalogue)
    sig = normalise_signature(new.get("signature", {}))
    equal: list[tuple[str, dict]] = []

    def name(i: Mapping[str, Any]) -> Any:
        s = i.get("signature") or {}
        return s.get("operation") or s.get("command") or s.get("event_in")
    for old in catalogue:
        if old.get("kind") == new.get("kind") and normalise_signature(old.get("signature", {})) == sig \
                and _schemas_equivalent(old.get("signature", {}), new.get("signature", {})) \
                and _sig_equivalent(old.get("signature"), new.get("signature")):
            equal.append((old["id"], differing_parts(old, new)))
    if equal:
        match, differs = next((x for x in equal if not x[1]), equal[0])
        return "REUSE", match, {"normalised_signature": repr(sig), **({"differs": differs} if differs else {})}
    for old in catalogue:
        if old.get("kind") == new.get("kind") and name(old) and canon_route(name(old)) == canon_route(name(new) or ""):
            v = signature_change_verdicts(old.get("signature"), new.get("signature"),
                                          new.get("kind") if new.get("kind") == old.get("kind") else None) or ["COMPATIBLE"]
            return ("ADAPT" if all(x == "COMPATIBLE" for x in v) else "ADAPT_NEEDS_REVIEW"), old["id"], {"compatibility": v}
    return "CREATE", None, {}


# ------------------------------------------------------------------------------------------------ domain analyzers (K06)
ANALYZER_TOOLS: dict[str, tuple[str, ...]] = {
    "ABI_API": ("libabigail-abidiff", "abi-compliance-checker", "japicmp", "cargo-semver-checks", "apidiff-go",
                "dotnet-apicompat"),
    "SOURCE_API": ("griffe-check", "api-extractor"),
    "WIRE_FORMAT": ("buf-breaking", "avro-compat", "thrift-compat"),
    "SCHEMA_MIGRATION": ("migration-diff", "atlas-schema-diff"),
    "NUMERIC_CONTRACT": ("numeric-contract-diff",),
    "REGISTER_MAP": ("register-map-diff",),
    "STATE_MACHINE_REFINEMENT": ("state-machine-refinement",),
    "CLI_SURFACE": ("cli-surface-diff",),
}
TOOL_SCOPE: dict[str, set[str] | None] = {
    "libabigail-abidiff": {"C", "CPP"}, "abi-compliance-checker": {"C", "CPP"}, "japicmp": {"JAVA"},
    "cargo-semver-checks": {"RUST"}, "apidiff-go": {"GO"}, "dotnet-apicompat": {"CSHARP"}, "griffe-check": {"PYTHON"},
    "api-extractor": {"TYPESCRIPT"}, "buf-breaking": {"PROTOBUF"}, "avro-compat": {"AVRO"}, "thrift-compat": {"THRIFT"},
    "migration-diff": {"SQL"}, "atlas-schema-diff": {"SQL"}, "numeric-contract-diff": None, "register-map-diff": None,
    "state-machine-refinement": None, "cli-surface-diff": None}
COMPILED = ("C", "CPP", "RUST", "GO", "JAVA", "CSHARP")
WIRE = ("PROTOBUF", "AVRO", "THRIFT")
JSON_SCHEMA_KINDS = ("API_OPERATION", "UI_VIEW", "DATA_ENTITY", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "CONFIG_SCHEMA",
                     "DATA_PIPELINE_STAGE", "JOB")


def analyzer_required(kind: str | None, binding: Any) -> str | None:
    """'BUILTIN' only for a JSON-Schema kind encoded as JSON; a class where a registered domain analyzer decides;
    None where no sound analyzer exists (the verdict is UNKNOWN). Nothing defaults to the built-in comparator."""
    b = binding if isinstance(binding, dict) else {}
    lang, enc = b.get("language"), b.get("encoding")
    if kind == "NUMERIC_ROUTINE":
        return "NUMERIC_CONTRACT"
    if kind == "HARDWARE_INTERFACE":
        return "REGISTER_MAP"
    if kind == "STATE_MACHINE":
        return "STATE_MACHINE_REFINEMENT"
    if kind == "CLI_COMMAND":
        return "CLI_SURFACE"
    if not b or lang is None or enc is None:
        return None
    if kind == "LIBRARY_API":
        if lang in COMPILED:
            return "ABI_API"
        if lang in ("PYTHON", "TYPESCRIPT"):
            return "SOURCE_API"
        return None
    if kind in JSON_SCHEMA_KINDS:
        if enc == "JSON":
            return "BUILTIN"
        if enc in WIRE:
            return "WIRE_FORMAT"
        if enc == "SQL" and kind == "DATA_ENTITY":
            return "SCHEMA_MIGRATION"
    return None


def tool_covers(tool: str, binding: Any) -> bool:
    sc = TOOL_SCOPE.get(tool, set())
    if sc is None:
        return True
    b = binding if isinstance(binding, dict) else {}
    return bool(sc & {b.get("language"), b.get("encoding")})


def contract_digest(iface: Mapping[str, Any] | None) -> str:
    """Digest of the consumer-visible contract (everything except controller-internal parts)."""
    return record_digest({k: v for k, v in (iface or {}).items() if IFACE_PART_RULES.get(k) != "INTERNAL"})


AnalysisKey = tuple[str, str, str]


def compat_analysis(interface_id: str, old_digest: str, new_digest: str, analyzer_class: str, tool: str,
                    tool_version: str, verdict: str, report_ref: str, at: str) -> tuple[AnalysisKey, dict[str, Any]]:
    """C10.17 record_compat_analysis: a registered analyzer's verdict bound to both contract digests. The controller
    runs the tool in its sandbox (C13 tool run); unregistered tools or classes and unreadable verdicts are refused."""
    if analyzer_class not in ANALYZER_TOOLS or tool not in ANALYZER_TOOLS[analyzer_class]:
        raise ValidationError(f"K06: {tool} is not a registered {analyzer_class} analyzer")
    if verdict not in ("COMPATIBLE", "BREAKING", "UNKNOWN"):
        raise ValidationError("K06: analyzer verdict must be COMPATIBLE, BREAKING or UNKNOWN")
    return (interface_id, old_digest, new_digest), {"analyzer_class": analyzer_class, "tool": tool,
                                                    "tool_version": tool_version, "verdict": verdict,
                                                    "report_ref": report_ref, "at": at}


def domain_verdict(old: Mapping[str, Any], new: Mapping[str, Any],
                   analyses: Mapping[AnalysisKey, Sequence[Mapping[str, Any]]] | None) -> tuple[list[str], str | None]:
    """([], None) when the built-in comparator is the sound analyzer; else the verdict of the recorded analyses on
    these exact contract digests: UNKNOWN without a sound analyzer or a covering report; BREAKING beats UNKNOWN beats
    COMPATIBLE (reports accumulate)."""
    if old.get("kind") != new.get("kind"):
        return [], None
    cls = analyzer_required(new.get("kind"), new.get("binding"))
    if cls == "BUILTIN" and analyzer_required(old.get("kind"), old.get("binding")) == "BUILTIN":
        return [], None
    if cls is None or cls == "BUILTIN":
        return ["UNKNOWN"], (f"K06: no sound compatibility analyzer for {new.get('kind')} with binding "
                             f"{new.get('binding')!r}; an architect decides")
    key = (new.get("id"), contract_digest(old), contract_digest(new))
    reps = list((analyses or {}).get(key) or [])
    ok = [a for a in reps if a.get("analyzer_class") == cls and a.get("tool") in ANALYZER_TOOLS[cls]
          and tool_covers(a.get("tool"), new.get("binding"))]
    if not ok:
        return ["UNKNOWN"], (f"K06: no {cls} analysis for {new.get('id')} by a tool covering binding "
                             f"{new.get('binding')!r} on these contract digests")
    vs = {a.get("verdict") for a in ok}
    if not vs <= {"COMPATIBLE", "BREAKING", "UNKNOWN"}:
        return ["UNKNOWN"], "K06: analysis verdict unreadable"
    if "BREAKING" in vs:
        return ["BREAKING"], None
    if "UNKNOWN" in vs:
        return ["UNKNOWN"], None
    return ["COMPATIBLE"], None


def interface_change(old: Mapping[str, Any], new: Mapping[str, Any],
                     analyses: Mapping[AnalysisKey, Sequence[Mapping[str, Any]]] | None = None
                     ) -> tuple[list[str], str | None]:
    """One definition of an interface change (reference kernel.interface_change): signature verdicts, a kind change,
    every other part, the domain analyzer, then the breaking-change policy and the version rule (a BREAKING change
    needs a strictly higher version and is refused under FORBIDDEN). Returns (verdicts, error or None)."""
    v = signature_change_verdicts(old.get("signature"), new.get("signature"),
                                  new.get("kind") if new.get("kind") == old.get("kind") else None)
    if old.get("kind") != new.get("kind"):
        v.append("UNKNOWN")
    v += [pv for _, pv in interface_part_verdicts(old, new)]
    v += domain_verdict(old, new, analyses)[0]
    pol = (new.get("semantics") or {}).get("breaking_change_policy", "NEW_VERSION")
    try:
        ov = canon_version((old.get("semantics") or {}).get("version", "1.0"))
        nv = canon_version((new.get("semantics") or {}).get("version", "1.0"))
    except BoundaryError as e:
        return v, f"SR-08: {new.get('id')}: {e}"
    if "BREAKING" in v and pol == "FORBIDDEN":
        return v, f"SR-08: breaking change to {new['id']} under policy FORBIDDEN"
    if "BREAKING" in v and not nv > ov:
        return v, f"SR-08: breaking change to {new['id']} without a new (higher) interface version"
    return v, None


def compat_evidence(old: Mapping[str, Any], new: Mapping[str, Any], verdicts: Sequence[str]) -> dict[str, Any]:
    """J01 commit evidence: both exact signature digests, the verdicts, and a witness for each directional schema."""
    os_, ns_ = old.get("signature") or {}, new.get("signature") or {}
    wit = {}
    for k, d in (("payload_schema", "INPUT"), ("parameters", "INPUT"), ("returns", "OUTPUT")):
        if isinstance(os_.get(k), (dict, bool)) and isinstance(ns_.get(k), (dict, bool)):
            wit[k] = schema_compat_witness(os_.get(k), ns_.get(k), d)[1]
    return {"old_digest": record_digest(os_), "new_digest": record_digest(ns_), "verdicts": list(verdicts),
            "witnesses": wit}


__all__ = ["ANALYZER_TOOLS", "BoundaryError", "DIRECTIONAL_KINDS", "IFACE_PART_RULES", "MAY_BE_NONE", "SEMANTICS_PART_RULES",
           "SIGNATURE_KEYS", "SUBJECT_KEY", "analyzer_required", "canon_route", "canon_version", "code_id", "compat_analysis",
           "compat_evidence", "contract_digest", "derive_flow_compat", "derive_implementation_state",
           "derive_interface_reuse", "differing_parts", "domain_verdict", "interface_change", "interface_part_verdicts",
           "normalise_signature", "schema_compat", "schema_compat_witness", "signature_change_verdicts",
           "sr08_interface", "subject_name", "tool_covers"]
