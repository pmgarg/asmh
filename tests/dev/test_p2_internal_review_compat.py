"""Internal review of phase 2, area P2C (compatibility): P2C-02 the schema comparison ends on every schema, P2C-01 and P2C-08 the ABI verdicts."""
from __future__ import annotations

import random
import re
import time

import pytest

from asmh.arch import compat as C
from asmh.sched.schema_compat import compare as sched_compare
from asmh.verify import abi_analyzer as A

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


# ------------------------------------------------------------------------------------------------ P2C-01, P2C-08
ADDED = "Functions changes summary: 0 Removed, 0 Changed, 1 Added function\nVariables changes summary: 0 Removed, 0 Changed, 0 Added variable\n"


def test_additions_are_compatible_only_with_type_information_on_both_sides():
    assert A.classify_abidiff(A.ABIDIFF_CHANGE, ADDED, True) == ("COMPATIBLE", "additions only")
    assert A.classify_abidiff(A.ABIDIFF_CHANGE, ADDED, False) == ("UNKNOWN", A.NO_TYPES) == A.classify_abidiff(0, "", False)
    assert A.classify_abidiff(A.ABIDIFF_CHANGE | A.ABIDIFF_INCOMPATIBLE, "", False)[0] == "BREAKING"          # a symbol is gone


@pytest.mark.parametrize("code", [124, 125, 126, 127, 134, 137, 139, -9, 1, 2, 3])
def test_a_timeout_or_crash_of_the_tool_is_unknown_whatever_bits_its_status_has(code):
    for debug in (True, False):
        assert A.classify_abidiff(code, "timed out", debug)[0] == "UNKNOWN"
    assert "time limit" in A.classify_abidiff(124, "", True)[1]


FUNC = "<elf-symbol name='{}' type='func-type' binding='{}-binding' visibility='default-visibility'{} is-defined='yes'/>\n"


def test_functions_of_objects_without_type_information_are_named():
    typed = FUNC.format("f", "global", "") + "elf-symbol-id='f'\n" + FUNC.format("c1@@V1", "global", " alias='c2'") + "elf-symbol-id='c2@@V1'\n"
    assert A.untyped_functions(typed + FUNC.format("inline", "weak", "") + FUNC.format("_ZThn16_N1D1gEv", "global", "")) == []
    assert A.untyped_functions(typed + FUNC.format("bare", "global", "")) == ["bare"]


class FakeAnalyzer:
    tool_version, image, image_id = "abidiff: 2.4.0", "i", "sha256:0"

    def __init__(self, code=0, report="", bare=(), inventory=None):
        self.code, self.report, self.bare, self.listed = code, report, list(bare), inventory

    def inventory(self, _old, _new):
        if isinstance(self.listed, Exception):
            raise self.listed
        lib = [{"path": "/x/lib/l.so.1", "soname": "l.so.1", "debug_info": True}]
        return self.listed or {"old": lib, "new": lib}

    def abidiff(self, *_a):
        return self.code, self.report

    def untyped(self, _prefix, _lib, side):
        return self.bare if side == "new" else []


def judged(tmp_path, analyzer):
    pkg = A.InstalledPackage("c", "a", tmp_path, {}, source_api={"status": "PASS"})
    r = A.compare(pkg, pkg, interface_id="I", old_digest="a", new_digest="b", at="2026-12-26T00:00:00Z", analyzer=analyzer)
    return r["verdict"], " ".join(r["report"]["reasons"])


def test_the_comparison_is_unknown_when_a_tool_fails_or_a_part_has_no_types(tmp_path):
    assert judged(tmp_path, FakeAnalyzer())[0] == "COMPATIBLE" == judged(tmp_path, FakeAnalyzer(A.ABIDIFF_CHANGE, ADDED))[0]
    v, why = judged(tmp_path, FakeAnalyzer(A.ABIDIFF_CHANGE, ADDED, bare=["_Z5totalv"]))
    assert v == "UNKNOWN" and "_Z5totalv" in why
    assert judged(tmp_path, FakeAnalyzer(A.TIMED_OUT, "timed out"))[0] == "UNKNOWN"
    v, why = judged(tmp_path, FakeAnalyzer(inventory=A.ToolFailed("could not be listed")))               # never "library removed"
    assert v == "UNKNOWN" and "could not be listed" in why and "removed" not in why
    assert judged(tmp_path, FakeAnalyzer(A.ABIDIFF_CHANGE | A.ABIDIFF_INCOMPATIBLE, bare=["f"]))[0] == "BREAKING"


def test_a_listing_that_ends_early_is_a_failed_tool(monkeypatch, tmp_path):
    import subprocess
    an = object.__new__(A.AbiAnalyzer)
    for code, out in ((A.TIMED_OUT, b""), (137, b"old\t/old/lib/l.so\tl.so.1\t1\n")):
        monkeypatch.setattr(an, "_run", lambda *a, c=code, o=out, **k: subprocess.CompletedProcess([], c, o, b""), raising=False)
        with pytest.raises(A.ToolFailed):
            an.inventory(tmp_path, tmp_path)
    monkeypatch.setattr(an, "_run", lambda *a, **k: subprocess.CompletedProcess([], 0, b"FAILED\n", b""), raising=False)
    with pytest.raises(A.ToolFailed):
        an.untyped(tmp_path, "/old/lib/l.so", "old")


# ------------------------------------------------------------------------------------------------ final review: FR-14-4
@pytest.mark.parametrize("many", [
    lambda n: {"enum": list(range(n))}, lambda n: {"enum": [f"v{i}" for i in range(n)]}, lambda n: {"enum": [[i, {"a": i}] for i in range(n)]}])
def test_a_long_enum_in_another_order_is_compared_within_its_bound(many):
    """24,000 values took 274 seconds inside the plane's store transaction."""
    def turned(s):
        return {"enum": s["enum"][::-1]}
    assert C.compare(many(100), turned(many(100)), "INPUT") == ("COMPATIBLE", None)
    assert C.compare({"enum": many(100)["enum"]}, {"enum": turned(many(100))["enum"][1:]}, "INPUT")[0] == "BREAKING"
    t = time.monotonic()
    assert C.compare(many(24_000), turned(many(24_000)), "INPUT")[0] in ("UNKNOWN", "COMPATIBLE")
    assert time.monotonic() - t < 20


def test_a_long_list_of_other_values_is_compared_within_its_bound():
    """The other keywords whose library check looks at every pair."""
    t = time.monotonic()
    value = [{"a": i} for i in range(20_000)]
    assert C.compare({"const": value}, {"type": "array", "uniqueItems": True}, "INPUT")[0] in ("UNKNOWN", "COMPATIBLE")
    assert C.compare({"const": [1, True, 1.0]}, {"type": "array", "uniqueItems": True}, "INPUT")[0] != "COMPATIBLE"
    assert C.compare({"type": "object", "required": [*map(str, range(20_000)), 1]}, {"type": "object"}, "INPUT")[0] != "COMPATIBLE"
    assert time.monotonic() - t < 20
