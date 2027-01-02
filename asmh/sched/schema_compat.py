"""Sound schema compatibility (draft.5, final-audit J01), the C10.5 / SR-08 comparator.

Ported from the frozen reference kernel (design/baseline/tools/asmh_ref/compat.py); tests/dev/test_design_stage.py checks it
differentially against the reference. One deviation (internal review P2C-02): the witness search is bounded. The reference builds
strings and arrays of any declared length and matches any pattern on them, so an ordinary e-mail pattern or `maxLength` 2147483647
hangs it or exhausts the memory. Here a candidate larger than MAX_CANDIDATE is not built and a pattern whose worst-case matching
exceeds MATCH_BUDGET is not run, and one comparison ends after WORK steps: the pair is then UNKNOWN unless it is decided without it (never COMPATIBLE for that reason). Used by asmh.sched.design_stage for data-flow compatibility (SR-01).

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
"""
from __future__ import annotations

import json
import math
import re
from contextvars import ContextVar
from functools import lru_cache

from jsonschema import Draft202012Validator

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
    try: Draft202012Validator.check_schema(s)
    except Exception: return False
    return all(safe_pattern(d["pattern"]) for d in _walk(s) if isinstance(d.get("pattern"), str))


def _has(s, kw): return any(kw in d for d in _walk(s))


def _types(s):
    t = s.get("type")
    return set(ALL_TYPES) if t is None else ({t} if isinstance(t, str) else set(t))


MAX_CANDIDATE = 65536           # characters and members of one candidate
MAX_ITEMS = 1024                # items of one candidate array
MATCH_BUDGET = 200_000          # backtracking paths of the patterns of one validation, worst case
WORK = 5_000_000                # values that one comparison may meet, of schemas and of candidates: a few seconds (FR-14-4)
_LEFT: ContextVar = ContextVar("work left of this comparison", default=None)


class TooCostly(ValueError):
    """The comparison used up its work: UNKNOWN."""


def _spend(n):
    left = _LEFT.get()
    if left is not None:
        left[0] -= n
        if left[0] < 0: raise TooCostly("the comparison is larger than its bound")


def _count(x):
    """How many values there are in x: an `enum` of n values costs a validator n steps for each instance."""
    if isinstance(x, dict): return 1 + sum(map(_count, x.values()))
    if isinstance(x, list): return 1 + sum(map(_count, x))
    return 1 + (len(x) // 100 if isinstance(x, str) else 0)


def _ways(tree, length):
    """An upper bound (MATCH_BUDGET + 1 at most) on the ways a parsed pattern can match within `length` characters: what a
    backtracking matcher may try. A repeated group that itself matches in several ways grows exponentially."""
    total = 1
    for op, arg in tree:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL", "ANY", "IN", "AT"): ways = 1
        elif name == "SUBPATTERN": ways = _ways(arg[-1], length)
        elif name == "BRANCH": ways = sum(_ways(t, length) for t in arg[1])
        elif name in ("MAX_REPEAT", "MIN_REPEAT"):
            lo, hi, body = arg
            lo = int(lo); hi = min(int(hi), max(lo, length + 1))        # the first `lo` rounds may each match nothing
            one = _ways(body, length)
            if one == 1: ways = hi - lo + 1
            else:
                ways, power = 0, 1
                for k in range(hi + 1):
                    if k >= lo: ways += power
                    if ways > MATCH_BUDGET or power > MATCH_BUDGET: ways = MATCH_BUDGET + 1; break
                    power *= one
        else: return MATCH_BUDGET + 1
        total *= ways
        if total > MATCH_BUDGET: return MATCH_BUDGET + 1
    return total


@lru_cache(maxsize=4096)
def _match_cost(pattern, length):
    try: tree = re._parser.parse(pattern)
    except Exception: return MATCH_BUDGET + 1
    anchored = len(tree) > 0 and str(tree[0][0]) == "AT" and str(tree[0][1]) == "AT_BEGINNING"
    return _ways(tree, length) * (1 if anchored else length + 1)          # an unanchored search starts at every position


def _affordable(schema, inst):
    """Matching the schema's patterns on the instance's strings and keys stays within MATCH_BUDGET (each on each: an upper bound)."""
    pats = set()
    for d in _walk(schema):
        if isinstance(d.get("pattern"), str): pats.add(d["pattern"])
        if isinstance(d.get("patternProperties"), dict): pats |= {k for k in d["patternProperties"] if isinstance(k, str)}
    if not pats: return True
    texts = [*_strings(inst), *(k for d in _walk(inst) for k in d)]
    longest = max(map(len, texts), default=0)
    return sum(_match_cost(p, longest) for p in pats) * len(texts) <= MATCH_BUDGET


def _size(x):
    if isinstance(x, str): return len(x) + 1
    if isinstance(x, dict): return 1 + sum(len(k) + _size(v) for k, v in x.items())
    if isinstance(x, list): return 1 + sum(map(_size, x))
    return 1


def _valid(schema, inst):
    _spend(100 + _count(schema) + _count(inst))                     # 100: what starting the validator costs
    if not _affordable(schema, inst): return None                   # not decided (P2C-02), as a validator error
    try: return Draft202012Validator(schema).is_valid(inst)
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
    """A finite set of instances, many of them valid under S, that exercise S's boundaries (used only to look for a witness)."""
    out = list(SAMPLES)
    if not isinstance(S, dict) or depth > 3: return out
    for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        v = S.get(k)
        if _num(v): out += [v, v + 1, v - 1, v + 0.5, v - 0.5, int(v)]
    for k in ("minLength", "maxLength"):
        if isinstance(S.get(k), int): out += ["a" * n for n in (S[k], max(0, S[k] - 1), S[k] + 1) if n <= MAX_CANDIDATE]
    out += list(S.get("enum", [])) + ([S["const"]] if "const" in S else [])
    if "items" in S or "minItems" in S or "maxItems" in S:
        for v in _candidates(S.get("items", {}), depth + 1)[:40]:
            n = max(1, S.get("minItems", 1) if isinstance(S.get("minItems"), int) else 1)
            if n <= MAX_ITEMS and n * _size(v) <= MAX_CANDIDATE: out.append([v] * n)
    props = S.get("properties", {}) if isinstance(S.get("properties"), dict) else {}
    base = {}
    for k in S.get("required", []):
        cs = [v for v in _candidates(props.get(k, {}), depth + 1) if _valid(props.get(k, {}), v)]
        base[k] = cs[0] if cs else None
    whole = _size(base)
    if whole > MAX_CANDIDATE: return out
    out.append(dict(base))
    keys = list(props) + ["zz_extra"]
    for k in keys:
        for v in _candidates(props.get(k, {}), depth + 1)[:60]:
            _spend(1 + len(base))
            if whole + _size(v) <= MAX_CANDIDATE: out.append(dict(base, **{k: v}))
    return out


def witness(A, B, extra=()):
    """An instance valid under B and invalid under A (so B is NOT contained in A), or None. Checked with the real validator."""
    seen = set()
    for inst in list(_candidates(B)) + list(_candidates(A)) + list(extra):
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
    # review round 18: a schema that is not a valid 2020-12 schema, or uses a pattern outside the dialect-safe fragment, is never decided
    # (no proof and no witness from a validator that may disagree with the declared ECMA-262 dialect)
    token = _LEFT.set([WORK])
    try:
        _spend(50 * (_count(outer) + _count(inner)))                # well_formed reads each part of both a few dozen times
        if not (well_formed(outer) and well_formed(inner)): return "UNKNOWN", None
        if contains(outer, inner): return "COMPATIBLE", None
        w = witness(outer, inner)
    except (TypeError, ValueError, OverflowError, RecursionError, MemoryError):
        return "UNKNOWN", None          # input the checker cannot decide is never COMPATIBLE (fail closed, J07 type 7)
    finally:
        _LEFT.reset(token)
    return ("BREAKING", w) if w is not None else ("UNKNOWN", None)
