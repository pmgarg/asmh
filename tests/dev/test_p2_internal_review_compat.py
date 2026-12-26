"""Internal review of phase 2, area P2C (compatibility): P2C-02 the schema comparison ends on every schema."""
from __future__ import annotations

import random
import re
import time

import pytest

from asmh.arch import compat as C
from asmh.sched.schema_compat import compare as sched_compare

EMAILS = [r"^[a-z0-9]+([.-]?[a-z0-9]+)*@[a-z0-9]+([.-]?[a-z0-9]+)*$", r"^([a-zA-Z0-9_.-]+)+@example[.]com$", "((a+)+)+$", "a*a*a*a*a*a*b",
          "(a?){1000000000}b"]


def obj(required=(), **props):
    return {"type": "object", "properties": props, **({"required": list(required)} if required else {})}


def text(**k):
    return {"type": "string", **k}


# ------------------------------------------------------------------------------------------------ P2C-02
@pytest.mark.parametrize("field", [*(text(pattern=p) for p in EMAILS), text(maxLength=2147483647), text(minLength=2147483647),
                                   {"type": "array", "minItems": 10 ** 10}, {"type": "array", "items": text(maxLength=2147483647), "minItems": 5000}])
def test_an_ordinary_or_huge_schema_is_compared_within_its_bound(field):
    """An e-mail pattern ran without end and maxLength 2147483647 was a MemoryError, both inside the plane's store transaction."""
    t = time.monotonic()
    assert C.compare(obj(f=field), obj(f=field), "INPUT") == ("COMPATIBLE", None)                   # equal patterns are still a proof
    assert C.compare(obj(f=field), obj(f=field, more=text()), "OUTPUT")[0] == "COMPATIBLE"
    assert C.compare(obj(f=field), obj(["more"], f=field, more=text()), "INPUT")[0] == "BREAKING"     # and a real break is still found
    assert sched_compare(field, {**field, "enum": [1]}, "INPUT")[0] != "COMPATIBLE"                 # phase 1's path is this comparison
    assert time.monotonic() - t < 20


@pytest.mark.parametrize("old,new", [
    (text(maxLength=2147483647), text(maxLength=2147483646)),                                      # the witness is too large to build
    ({"type": "array", "minItems": 1000, "items": {"type": "array", "minItems": 1000, "items": {"type": "array", "minItems": 1000}}},
     {"type": "array", "minItems": 1001}),
    ({"patternProperties": {"^(a+)+$": text()}}, {"patternProperties": {"^(a+)+$": {"type": "integer"}}}),      # matched by the library
    (obj(**{f"p{i}": text(pattern="^[a-z]+$") for i in range(1000)}), obj(**{f"p{i}": text(pattern="^[a-z]+$") for i in range(1000)}, z=text(maxLength=3)))])
def test_what_is_beyond_the_bound_is_unknown_never_compatible(old, new):
    t = time.monotonic()
    assert C.compare(old, new, "INPUT") == ("UNKNOWN", None)
    assert time.monotonic() - t < 20


def test_a_schema_nested_past_the_limits_or_out_of_memory_is_unknown(monkeypatch):
    deep = text()
    for _ in range(3000):
        deep = {"type": "array", "items": deep}
    assert C.compare(deep, {**deep, "maxItems": 1}) == ("UNKNOWN", None)
    for e in (MemoryError(), re.error("x"), RecursionError()):
        def raising(*_a, e=e):
            raise e
        with monkeypatch.context() as m:
            m.setattr(C, "witness", raising)
            assert C.compare(text(maxLength=5), text(maxLength=2)) == ("UNKNOWN", None)


def test_a_reference_to_another_document_is_not_fetched(monkeypatch):
    import urllib.request
    asked = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: asked.append(a) or (_ for _ in ()).throw(OSError("no network")))
    assert C.compare({"$ref": "http://192.0.2.1/a.json"}, {"$ref": "http://192.0.2.1/b.json", "maxLength": 1})[0] == "UNKNOWN"
    assert asked == []


def test_a_large_but_buildable_bound_keeps_its_witness():
    v, w = C.compare(text(maxLength=50_000, pattern="^([a-z]+)*$"), text(maxLength=20_000, pattern="^([a-z]+)*$"))
    assert v == "BREAKING" and 20_000 < len(w) <= 50_000


def test_the_matcher_agrees_with_re_on_the_safe_fragment():
    rng = random.Random(20261226)

    def rx(d=0):
        k = rng.randrange(8 if d < 3 else 3)
        if k < 3:
            return rng.choice(["a", "b", "c", "^", "$", ".", "\\.", "[ab]", "[^a]", "[a-c]", "[a\\-c]", "[-a]", "[c-]", "[^\\]a]", "()"])
        if k < 5:
            return rx(d + 1) + rx(d + 1)
        if k == 5:
            return f"({rx(d + 1)}|{rx(d + 1)})"
        return f"(?:{rx(d + 1)})" + rng.choice(["*", "+", "?", "{2}", "{1,}", "{0,2}", "*?", "{1,2}?"])
    seen = {True: 0, False: 0}
    for _ in range(4000):
        p = rx()
        assert C.safe_pattern(p), p
        for _ in range(4):
            t = "".join(rng.choice("abc.-]") for _ in range(rng.randrange(7)))
            want = re.search(p, t) is not None
            seen[want] += 1
            assert C._matches(p, t) == want, (p, t)
    assert min(seen.values()) > 1000
    with pytest.raises(ValueError):
        C._matches("(a)\\1", "aa")
