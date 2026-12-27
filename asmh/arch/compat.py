"""Sound schema compatibility (draft.5, final audit J01; LLD C10.5, C10.17; FR-AC-12): the C10 home of the comparator.

Ported from design/baseline/tools/asmh_ref/compat.py (first ported in phase 1 as asmh/sched/schema_compat.py, which
now re-exports this one). The design compiler owns C10.17, so the single copy lives here; tests/dev/test_arch_compiler.py
and tests/dev/test_design_stage.py check it differentially against the reference.

Contract. For a schema an interface ACCEPTS (INPUT) a change is compatible only if every instance the OLD schema accepts is still
accepted by the NEW one (old is contained in new). For a schema an interface RETURNS (OUTPUT) a change is compatible only if every
instance the NEW schema allows was allowed by the OLD one (new is contained in old).

Result:
  COMPATIBLE  containment was PROVEN by the rules below for the supported fragment (never by finite testing);
  BREAKING    a WITNESS was found: a concrete instance accepted by the contained side and rejected by the containing side, checked with a
              real JSON Schema 2020-12 validator (jsonschema). The witness is returned;
  UNKNOWN     neither: the schemas leave the supported fragment, or the proof failed and no witness was found. UNKNOWN never passes on its
              own: SR-08 holds the change for an architect's REVIEW approval.

Supported fragment (JSON Schema 2020-12 vocabulary, no $ref resolution): boolean schemas; type (including integer within number);
enum and const; minimum, maximum, exclusiveMinimum, exclusiveMaximum, multipleOf; minLength, maxLength, pattern and format (equality
only); minItems, maxItems, uniqueItems, items (single schema); properties, required, additionalProperties (boolean or schema),
minProperties, maxProperties; annotations (title, description, default, examples, deprecated, readOnly, writeOnly, $comment).
Any other keyword makes the pair UNKNOWN unless the two schemas are identical.

Bounded (P2C-02; a deviation from the reference, which has the same code without a bound). The comparison runs inside the plane's own store
transaction on schemas an agent wrote, so it always ends: patterns are matched by :func:`_matches`, whose work grows with the pattern times the
text and never by backtracking; no candidate is larger than MAX_CANDIDATE; and one comparison has WORK units for everything it builds, matches and
validates. What does not fit, and a schema that cannot be read within the memory or the recursion limit, is UNKNOWN: no size or pattern is ever
COMPATIBLE for want of a look. A reference to another document is not fetched, so it stays undecided.
"""
from __future__ import annotations

import json
import math
import re
from contextvars import ContextVar
from functools import lru_cache
from itertools import chain, islice

from jsonschema import Draft202012Validator, ValidationError
from jsonschema._utils import equal
from jsonschema.validators import extend
from jsonschema_specifications import REGISTRY

ANNOTATIONS = {"title", "description", "default", "examples", "deprecated", "readOnly", "writeOnly", "$comment"}
FRAGMENT = {"type", "enum", "const", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength",
            "pattern", "format", "minItems", "maxItems", "uniqueItems", "items", "properties", "required", "additionalProperties",
            "minProperties", "maxProperties"} | ANNOTATIONS
ALL_TYPES = {"null", "boolean", "integer", "number", "string", "array", "object"}


def _strip(s):
    return {k: v for k, v in s.items() if k not in ANNOTATIONS} if isinstance(s, dict) else s


def in_fragment(s):
    if isinstance(s, bool): return True
    if not isinstance(s, dict): return False
    if set(s) - FRAGMENT: return False
    if "items" in s and not in_fragment(s["items"]): return False
    if "additionalProperties" in s and not in_fragment(s["additionalProperties"]): return False
    if not isinstance(s.get("properties", {}), dict) or not all(in_fragment(v) for v in s.get("properties", {}).values()): return False
    t = s.get("type")
    # review round 12 (RV12-J01-b/c): a list is unhashable, so test the list form first; type lists are supported
    if t is not None and not ((isinstance(t, str) and t in ALL_TYPES) or (isinstance(t, list) and t and all(isinstance(x, str) and x in ALL_TYPES for x in t))): return False
    return True


# ------------------------------------------------------------------------------------------------ regex dialect (review round 18)
# JSON Schema 2020-12 prescribes ECMA-262 regular expressions; the checker's validator uses Python's re. The two agree on the fragment
# below, and only on ASCII printable subjects without line terminators (Python's \d, \w, \s, $, . and case rules differ from ECMA-262
# on Unicode and newlines). Anything outside it is never used as proof (RV18-J01-a..e, RV18-J07-a): the pair is UNKNOWN.
_QUANT = re.compile(r"\{[0-9]+(,[0-9]*)?\}")
_PUNCT = set(".^$|?*+()[]{}\\/-")


def safe_pattern(p):
    r"""True when p is in the ASCII regex fragment on which ECMA-262 and Python agree: literals, escaped punctuation, . ^ $ | ? * + (lazy too),
    groups ( ) and (?: ), bracket classes of literals and ranges, and {n}, {n,}, {n,m}. No class escapes (\d \w \s \b \p ...), no
    back-references, look-around, named groups, flags or non-ASCII characters."""
    if not isinstance(p, str) or any(not (32 <= ord(ch) < 127) for ch in p): return False
    # review round 20 (RV20-J01-a): a quantifier must follow an atom (a literal, '.', an escape, a class or a closing group); one lazy '?'
    # may follow a quantifier; a quantifier after a quantifier (possessive 'a*+', 'a++', 'a{2}+' in Python 3.11+, an ECMA-262 syntax
    # error) and a quantifier with nothing to repeat are outside the fragment. '\\-' is allowed only inside a class (u-mode ECMA rejects it outside)
    i, n, depth, prev = 0, len(p), 0, None          # prev: None (start, '(' or '|'), 'atom', 'quant', 'lazy', 'anchor'
    while i < n:
        ch = p[i]
        if ch == "\\":
            if i + 1 >= n or p[i + 1] not in _PUNCT or p[i + 1] == "-": return False
            i += 2; prev = "atom"; continue
        if ch == "(":
            if p.startswith("(?", i):
                if not p.startswith("(?:", i): return False
                i += 3
            else: i += 1
            depth += 1; prev = None; continue
        if ch == ")":
            depth -= 1
            if depth < 0: return False
            i += 1; prev = "atom"; continue
        if ch == "|": i += 1; prev = None; continue
        if ch in "^$": i += 1; prev = "anchor"; continue
        if ch in "*+?":
            if ch == "?" and prev == "quant": i += 1; prev = "lazy"; continue
            if prev != "atom": return False
            i += 1; prev = "quant"; continue
        if ch == "[":
            j = i + 1
            if j < n and p[j] == "^": j += 1
            if j >= n or p[j] in "]": return False          # '[]' and '[^]' differ between the dialects
            while j < n and p[j] != "]":
                if p[j] == "\\":
                    if j + 1 >= n or p[j + 1] not in _PUNCT: return False
                    j += 2; continue
                if p[j] == "[": return False
                j += 1
            if j >= n: return False
            i = j + 1; prev = "atom"; continue
        if ch == "{":
            m = _QUANT.match(p, i)
            if not m or prev != "atom": return False
            i = m.end(); prev = "quant"; continue
        if ch in "]}": return False
        i += 1; prev = "atom"
    return depth == 0


# ------------------------------------------------------------------------------------------------ bounds (P2C-02)
MAX_CANDIDATE = 100_000     # characters of the JSON text of one candidate instance
WORK = 5_000_000            # units of one comparison (a character built, a position matched, a value validated): a few seconds at most
_LEFT: ContextVar = ContextVar("work left of this comparison", default=None)


class TooCostly(Exception):
    """The comparison used up its work: undecided."""


def _spend(n):
    left = _LEFT.get()
    if left is not None:
        left[0] -= n
        if left[0] < 0: raise TooCostly("the comparison is larger than its bound")


@lru_cache(maxsize=256)
def _parsed(p):
    """The tree of a pattern of the safe fragment: ("set", negated, ranges) | ("rep", least, most, node) | ("alt", [[node, ...], ...]) | ("^",) | ("$",)."""
    if not safe_pattern(p): raise ValueError("a pattern outside the safe fragment is not matched")
    i = 0

    def char():
        nonlocal i
        i += 2 if p[i] == "\\" else 1
        return p[i - 1]

    def alternatives():
        nonlocal i
        alts = [[]]
        while i < len(p) and p[i] != ")":
            ch, seq = p[i], alts[-1]
            if ch == "|": i += 1; alts.append([])
            elif ch in "^$": i += 1; seq.append((ch,))
            elif ch == "(":
                i += 3 if p.startswith("(?:", i) else 1
                seq.append(alternatives()); i += 1
            elif ch in "*+?{":
                if ch == "{":
                    m = _QUANT.match(p, i)
                    lo, comma, hi = m.group()[1:-1].partition(",")
                    lo, hi, i = int(lo), int(hi) if hi else math.inf if comma else int(lo), m.end()
                else: lo, hi, i = int(ch == "+"), 1 if ch == "?" else math.inf, i + 1
                if i < len(p) and p[i] == "?": i += 1             # lazy: another order, the same language
                seq.append(("rep", lo, hi, seq.pop()))
            elif ch == ".": i += 1; seq.append(("set", True, [(x, x) for x in "\n\r\u2028\u2029"]))
            elif ch == "[":
                i += 1
                neg, ranges = p[i] == "^", []
                i += neg
                while p[i] != "]":
                    lo = hi = char()
                    if p[i] == "-" and p[i + 1] != "]": i += 1; hi = char()
                    ranges.append((lo, hi))
                i += 1; seq.append(("set", neg, ranges))
            else: c = char(); seq.append(("set", False, [(c, c)]))
        return ("alt", alts)
    return alternatives()


def _ends(node, text, at):
    """Every position a match of node can end at that starts at one of ``at``: all ways at once, so no way is tried twice."""
    _spend(len(at) + 1)
    if not at: return at
    if node[0] == "set":
        _, neg, ranges = node
        return {i + 1 for i in at if i < len(text) and any(lo <= text[i] <= hi for lo, hi in ranges) != neg}
    if node[0] == "^": return at & {0}
    if node[0] == "$": return at & {len(text)}
    if node[0] == "alt":
        out = set()
        for seq in node[1]:
            here = at
            for x in seq: here = _ends(x, text, here)
            out |= here
        return out
    _, least, most, x = node
    for _ in range(least):
        nxt = _ends(x, text, at)
        if nxt == at: break                                       # every further round is this one again
        at = nxt
        if not at: return at
    out, new, n = set(at), at, least
    while new and n < most:
        new = _ends(x, text, new) - out
        out |= new; n += 1
    return out


def _matches(p, text):
    """re.search(p, text) is not None for a pattern of the safe fragment, without backtracking."""
    return bool(_ends(_parsed(p), text, set(range(len(text) + 1))))


def _pattern(_validator, p, inst, _schema):
    if isinstance(inst, str) and not _matches(p, inst): yield ValidationError(f"{inst[:80]!r} does not match {p!r}")


def _same(x):
    """The value with every number written one way: two values are equal in JSON Schema exactly when the JSON texts of this are."""
    if isinstance(x, float) and x.is_integer(): return int(x)
    if isinstance(x, dict): return {k: _same(v) for k, v in x.items()}
    return [_same(v) for v in x] if isinstance(x, list) else x


def _enum(_validator, values, inst, _schema):
    """FR-14-4: the library compares the instance with every value: that many units, each as long as an instance made of parts."""
    _spend(len(values) * (1 + len(_canon(inst)) if isinstance(inst, (dict, list)) else 1))
    if all(not equal(v, inst) for v in values): yield ValidationError(f"not one of {len(values)} values")


def _unique(_validator, wanted, inst, _schema):
    """The library compares every pair of an array it cannot sort."""
    if wanted and isinstance(inst, list) and len({_canon(_same(v)) for v in inst}) < len(inst): yield ValidationError("an element stands twice")


_Validator = extend(Draft202012Validator, {"pattern": _pattern, "enum": _enum, "uniqueItems": _unique})


def _names_bounded(s):
    """The library matches the names of patternProperties itself, by backtracking: at most one quantifier each, which is quadratic at worst."""
    return all(len(re.findall(r"[*+?{]", re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|\(\?", "", str(k)))) <= 1
               for d in _walk(s) if isinstance(d.get("patternProperties"), dict) for k in d["patternProperties"])


def _walk(x):
    if isinstance(x, dict):
        yield x
        for v in x.values(): yield from _walk(v)
    elif isinstance(x, list):
        for v in x: yield from _walk(v)


def _strings(x):
    if isinstance(x, str): yield x
    elif isinstance(x, dict):
        for v in x.values(): yield from _strings(v)
    elif isinstance(x, list):
        for v in x: yield from _strings(v)


def _ascii_subject(v): return all(all(32 <= ord(ch) < 127 for ch in t) for t in _strings(v))


SAFE_INT = 2 ** 53 - 1      # review round 19 (RV19-J01-a): beyond this, double-based (ECMA-262) validators and exact Python arithmetic disagree


def _exact_numbers(x):
    """Every number in the schema (bounds, multipleOf, enum and const values) is one a double represents exactly and the same way."""
    if isinstance(x, bool) or x is None or isinstance(x, str): return True
    if isinstance(x, int): return abs(x) <= SAFE_INT
    if isinstance(x, float): return math.isfinite(x) and abs(x) <= SAFE_INT
    if isinstance(x, dict): return all(_exact_numbers(v) for v in x.values())
    if isinstance(x, list): return all(_exact_numbers(v) for v in x)
    return True


def well_formed(s):
    """The schema is a valid 2020-12 schema (multipleOf 0, a non-string pattern ... are not), every pattern is in the safe fragment and
    every number is within the range where the declared (double) and the checker's (exact) arithmetic agree (review round 19)."""
    if isinstance(s, bool): return True
    if not _exact_numbers(s): return False
    # lists of names: one with anything else in it is no schema, and the library would compare every pair of it first
    if any(isinstance(d.get(k), list) and not all(isinstance(x, str) for x in d[k]) for d in _walk(s) for k in ("required", "type")): return False
    try: Draft202012Validator.check_schema(s)
    except Exception: return False
    return all(safe_pattern(d["pattern"]) for d in _walk(s) if isinstance(d.get("pattern"), str))


def _has(s, kw): return any(kw in d for d in _walk(s))


def _types(s):
    t = s.get("type")
    return set(ALL_TYPES) if t is None else ({t} if isinstance(t, str) else set(t))


def _valid(schema, inst):
    """Whether inst is valid; None: undecided (a schema the validator cannot use, a reference to another document, or no work left)."""
    try:
        _spend(len(_canon(inst)))
        return _Validator(schema, registry=REGISTRY).is_valid(inst)
    except Exception: return None


def _num(x):
    """A finite number usable as a bound. Integers beyond float range are not decided (review round 12, RV12-J01-e: UNKNOWN, not a crash)."""
    if isinstance(x, bool) or not isinstance(x, (int, float)): return False
    try: return math.isfinite(x)
    except OverflowError: return False


def _lower_ok(A, B):
    """Every number allowed by B's lower bounds satisfies A's lower bounds."""
    if "minimum" in A:
        a = A["minimum"]
        if not ((_num(B.get("minimum")) and B["minimum"] >= a) or (_num(B.get("exclusiveMinimum")) and B["exclusiveMinimum"] >= a)): return False
    if "exclusiveMinimum" in A:
        a = A["exclusiveMinimum"]
        if not ((_num(B.get("minimum")) and B["minimum"] > a) or (_num(B.get("exclusiveMinimum")) and B["exclusiveMinimum"] >= a)): return False
    return True


def _upper_ok(A, B):
    if "maximum" in A:
        a = A["maximum"]
        if not ((_num(B.get("maximum")) and B["maximum"] <= a) or (_num(B.get("exclusiveMaximum")) and B["exclusiveMaximum"] <= a)): return False
    if "exclusiveMaximum" in A:
        a = A["exclusiveMaximum"]
        if not ((_num(B.get("maximum")) and B["maximum"] < a) or (_num(B.get("exclusiveMaximum")) and B["exclusiveMaximum"] <= a)): return False
    return True


def _len_ok(A, B, lo, hi):
    if lo in A and not (isinstance(B.get(lo), int) and B[lo] >= A[lo]): return False
    if hi in A and not (isinstance(B.get(hi), int) and B[hi] <= A[hi]): return False
    return True


def _canon(x): return json.dumps(x, sort_keys=True, separators=(",", ":"))
def _int(x): return isinstance(x, int) and not isinstance(x, bool)


def _has_ref_kw(x):
    if isinstance(x, dict): return any((isinstance(k, str) and k.startswith("$") and k not in ("$comment", "$schema")) or _has_ref_kw(v) for k, v in x.items())
    if isinstance(x, list): return any(_has_ref_kw(v) for v in x)
    return False


def contains(A, B, depth=0):
    """True only when every instance valid under B is provably valid under A. False means 'not proven' (not 'disproven')."""
    if depth > 20: return False
    if A is True or A == {} or B is False: return True
    if A is False: return False
    if B is True: B = {}
    A0, B0 = A, B
    A, B = _strip(A), _strip(B)
    # identical schemas (a $ref target could differ, so never by identity). Review round 11 (RV11-J01-a..i): compared as canonical JSON,
    # never with Python ==, which treats 0 == False and 1 == True although JSON Schema distinguishes them.
    # Review round 16 (RV16-J01-a/b): compared BEFORE annotations are stripped (a $dynamicRef can point into 'default'), and only when no
    # reference or anchor keyword ($ref, $dynamicRef, $recursiveRef, $anchor, $dynamicAnchor, $id, $defs ...) appears anywhere
    if _canon(A0) == _canon(B0) and not _has_ref_kw(A0): return True
    if not (in_fragment(A) and in_fragment(B)): return False
    # finite B (enum or const): exact, value by value, with the real validator
    if "enum" in B or "const" in B:
        vals = [B["const"]] if "const" in B else list(B["enum"])
        # review round 18 (RV18-J01-a..e, RV18-J07-a): fail closed. A validator error is never 'not an instance' (it used to drop the value
        # and all([]) was True); a pattern is decided only for ASCII subjects (dialect agreement); a format in A is asserted by some
        # validators and not by this one, so it is never proven
        if _has(A, "format"): return False
        if (_has(A, "pattern") or _has(B, "pattern")) and not all(_ascii_subject(v) for v in vals): return False
        kept = []
        for v in vals:
            r = _valid(B, v)
            if r is None: return False
            if r: kept.append(v)
        return all(_valid(A, v) is True for v in kept)
    if "enum" in A or "const" in A: return False                    # infinite B inside a finite A: not provable here
    TA, TB = _types(A), _types(B)
    for t in TB:
        if t in TA or (t == "integer" and "number" in TA): continue
        return False
    num = TB & {"integer", "number"}
    if num:
        if not (_lower_ok(A, B) and _upper_ok(A, B)): return False
        if "multipleOf" in A:
            mb = B.get("multipleOf")
            # review round 11 (RV11-J01-c/d): only exact integer divisibility is decided. Validators test non-integer multipleOf in
            # floating point (0.3 is not a multiple of 0.1 there), so a decimal ratio is never taken as proof.
            ma = A["multipleOf"]
            if not (_int(mb) and _int(ma) and ma > 0 and mb % ma == 0): return False
        if TB & {"number"} and "integer" in TA and "number" not in TA: return False
    if "string" in TB:
        if not _len_ok(A, B, "minLength", "maxLength"): return False
        for k in ("pattern", "format"):
            if k in A and B.get(k) != A[k]: return False
    if "array" in TB:
        if not _len_ok(A, B, "minItems", "maxItems"): return False
        if A.get("uniqueItems") and not B.get("uniqueItems"): return False
        if "items" in A and not contains(A["items"], B.get("items", {}), depth + 1): return False
    if "object" in TB:
        if not set(A.get("required", [])) <= set(B.get("required", [])): return False
        if not _len_ok(A, B, "minProperties", "maxProperties"): return False
        pa, pb = A.get("properties", {}), B.get("properties", {})
        adda, addb = A.get("additionalProperties", {}), B.get("additionalProperties", {})
        for k in set(pa) | set(pb):
            bk = pb.get(k, addb)            # what B allows for key k (False: k never present under B)
            ak = pa.get(k, adda)            # what A requires of key k
            if not contains(ak, bk, depth + 1): return False
        if not contains(adda, addb, depth + 1): return False      # every other key
    return True


# ------------------------------------------------------------------------------------------------ witnesses
SAMPLES = [None, True, False, 0, 1, -1, 2, 0.5, -0.5, 1e9, -1e9, "", "a", "x" * 300, [], [1], ["a"], [None], [1, 1], {}, {"k": 1}]


def _candidates(S, depth=0):
    """A finite set of instances, many of them valid under S, that exercise S's boundaries (used only to look for a witness). A size
    beyond MAX_CANDIDATE is not built (maxLength 2147483647 is ordinary), so there is no witness of it: UNKNOWN. One at a time: an early
    witness costs only what comes before it."""
    yield from SAMPLES
    if not isinstance(S, dict) or depth > 3: return
    for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        v = S.get(k)
        if _num(v): yield from (v, v + 1, v - 1, v + 0.5, v - 0.5, int(v))
    for k in ("minLength", "maxLength"):
        if _int(S.get(k)) and S[k] < MAX_CANDIDATE:
            _spend(3 * max(0, S[k]))
            yield from ("a" * S[k], "a" * max(0, S[k] - 1), "a" * (S[k] + 1))
    yield from [*S.get("enum", []), *([S["const"]] if "const" in S else [])]
    if "items" in S or "minItems" in S or "maxItems" in S:
        for v in islice(_candidates(S.get("items", {}), depth + 1), 40):
            n = max(1, S.get("minItems", 1) if isinstance(S.get("minItems"), int) else 1)
            if n * (size := len(_canon(v)) + 1) > MAX_CANDIDATE: continue
            _spend(n * size)
            yield [v] * n
    props = S.get("properties", {}) if isinstance(S.get("properties"), dict) else {}
    base = {}
    for k in S.get("required", []):
        base[k] = next((v for v in _candidates(props.get(k, {}), depth + 1) if _valid(props.get(k, {}), v)), None)
    if (whole := len(_canon(base))) > MAX_CANDIDATE: return
    yield dict(base)
    keys = list(props) + ["zz_extra"]
    for k in keys:
        for v in islice(_candidates(props.get(k, {}), depth + 1), 60):
            if whole + len(_canon(v)) > MAX_CANDIDATE: continue
            _spend(len(base) + 1)
            yield dict(base, **{k: v})


def witness(A, B, extra=()):
    """An instance valid under B and invalid under A (so B is NOT contained in A), or None. Checked with the real validator."""
    seen = set()
    for inst in chain(_candidates(B), _candidates(A), extra):
        key = json.dumps(inst, sort_keys=True, default=str)
        if key in seen: continue
        seen.add(key)
        if _valid(B, inst) is True and _valid(A, inst) is False: return inst
    return None


def compare(old, new, direction="INPUT"):
    """(verdict, witness). INPUT: old must be contained in new. OUTPUT: new must be contained in old."""
    if direction not in ("INPUT", "OUTPUT"): return "UNKNOWN", None
    outer, inner = (new, old) if direction == "INPUT" else (old, new)
    if not isinstance(outer, (dict, bool)) or not isinstance(inner, (dict, bool)): return "UNKNOWN", None
    token = _LEFT.set([WORK])
    try:
        # review round 18: a schema that is not a valid 2020-12 schema, or uses a pattern outside the dialect-safe fragment, is never decided
        # (no proof and no witness from a validator that may disagree with the declared ECMA-262 dialect)
        if not (well_formed(outer) and well_formed(inner)): return "UNKNOWN", None
        if contains(outer, inner): return "COMPATIBLE", None
        w = witness(outer, inner) if _names_bounded(outer) and _names_bounded(inner) else None
    except (TypeError, ValueError, OverflowError, RecursionError, MemoryError, re.error, TooCostly):
        return "UNKNOWN", None          # input the checker cannot decide is never COMPATIBLE (fail closed, J07 type 7)
    finally:
        _LEFT.reset(token)
    return ("BREAKING", w) if w is not None else ("UNKNOWN", None)
