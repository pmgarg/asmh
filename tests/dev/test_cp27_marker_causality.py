"""Checkpoint 26 re-review CP26-06: an executed marker is not semantic proof.

Before (19f0ee5, unchanged tools/requirement_map.py): the reviewer's synthetic test
    cp = ControlPlane(); x = 1
    assert x == x  # AT-..: POSITIVE positive-case
    assert x == x  # AT-..: NEGATIVE negative-case
returned both marks, no problem and effective level COMPOSED: a tautology next to an unrelated root call was an
identified positive and negative case (and, once its line ran in CI, the checklist counted it).

Now (static, tools/requirement_map.assertions_of, used by the map check and the checklist) a marked assertion
identifies nothing when it cannot depend on production behaviour:
  * a constant or tautological condition: a constant truth value (`assert True`-like, `not 0`, `x or True`), an
    expression that names nothing (literal-only operands), or a comparison of an expression with itself;
  * an `assert` none of whose names carries data flow (within the test) from a value a call into asmh/ produced or
    received, and that calls nothing in asmh/ itself; a `with pytest.raises` whose body calls nothing in asmh/.
This NARROWS the class (a non-tautological assertion on a production value can still be insufficient for the
requirement); semantic sufficiency stays with the independent reviewer, and the map check and the verdict request say
so (EVIDENCE_LIMITS).

Trust anchor: the static checker (tools/requirement_map.py) and the bytes of the test file at check time, both
builder-writable in the repository (protection: governance patch cp27, not effective until owner-applied). Probes:
ABSENT test file, EMPTY test file, OLDER COPY (rolled back to a tautology), ALTERED TOGETHER WITH ITS METADATA (the
marker and the map entry moved to a non-causal assertion), ALTERNATE PATH/ROOT (a look-alike package / a test-local
class named like the production root).
"""
from __future__ import annotations

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_map as M  # noqa: E402
import requirement_verdict as V  # noqa: E402

ROOTS = ["asmh.sched.composition:ControlPlane"]
# Synthetic AT id spelled apart so the real map never sees these tests as references.
ZA = "AT-FR-" + "ZZ-92"
F = "tests/dev/test_synthetic.py"


def _repo(files: dict[str, str]):
    td = TemporaryDirectory()
    r = Path(td.name)
    for rel, body in files.items():
        p = r / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body.replace("{A}", ZA))
    return td, r


def _entry(n: str, pos: str = "positive-case", neg: str = "negative-case") -> dict:
    return {"id": ZA, "nodes": [{"id": n, "level": "COMPOSED"}],
            "positive": [dict(node=n, scenario=pos, case=None)], "negative": [dict(node=n, scenario=neg, case=None)]}


def _check(body: str, fn: str, extra: dict[str, str] | None = None):
    td, r = _repo({F: body, **(extra or {})})
    with td:
        funcs = M.test_functions(r)
        n = f"{F}::{fn}"
        marks, probs = M.assertions_of(n, funcs, r)
        errs = M.evidence_errors(_entry(n), funcs, r)
        lvl = M.effective_level(n, "COMPOSED", funcs, r, ROOTS, False)
        return marks, probs, errs, lvl


HEAD = "import pytest\nfrom asmh.sched.composition import ControlPlane\nfrom asmh.core.api import PolicyDenied\n\n\n"


# ------------------------------------------------------------------------------------------------ the reviewer's probe
def test_reviewer_probe_tautology_next_to_an_unrelated_root_call_identifies_nothing():
    """The reviewer's synthetic file: before -> both marks, no problem (TAUTOLOGY line of appendix A)."""
    body = HEAD + ("def test_probe():\n"
                   "    cp = ControlPlane()\n"
                   "    x = 1\n"
                   "    assert x == x  # {A}: POSITIVE positive-case\n"
                   "    assert x == x  # {A}: NEGATIVE negative-case\n")
    marks, probs, errs, lvl = _check(body, "test_probe")
    assert marks == {}, marks                                                    # before: both marks
    assert sum("cannot depend on production behaviour" in p and "itself" in p for p in probs) == 2, probs
    assert any("positive case" in e and "no assertion marked" in e for e in errs), errs
    assert any("negative case" in e and "no assertion marked" in e for e in errs), errs
    # the root call itself still composes: the level claim is a separate question from assertion causality
    assert lvl == ("COMPOSED", None), lvl


@pytest.mark.parametrize("cond, why", [
    ("x == x", "itself"), ("cp is cp", "itself"), ("cp.state() == cp.state()", "itself"),
    ("x <= x", "itself"), ("1 == 1", "names nothing"), ("'a' in 'abc'", "names nothing"),
    ("(1, 2)", "names nothing"), ("not 0", "constant"), ("cp.ok or True", "constant"),
    ("cp.ok or x == x", "itself"), ("len([]) == 0", "no data flow"),
])
def test_tautological_or_constant_assertions_are_refused(cond, why):
    body = HEAD + ("def test_t():\n"
                   "    cp = ControlPlane()\n"
                   "    x = cp.run()\n"
                   f"    assert {cond}  # {{A}}: POSITIVE positive-case\n"
                   "    assert x.ok  # {A}: NEGATIVE negative-case\n")
    marks, probs, errs, _ = _check(body, "test_t")
    assert (ZA, "POSITIVE", "positive-case") not in marks, (cond, marks)
    assert any("cannot depend on production behaviour" in p and why in p for p in probs), (cond, probs)
    assert (ZA, "NEGATIVE", "negative-case") in marks, marks      # the causal one still counts


@pytest.mark.parametrize("pre, cond", [
    ("x = 1", "x == 1"),                                       # a local literal beside the root call
    ("x = {'k': 1}", "x['k'] > 0"),
    ("x = 1\n    y = x", "x == y"),                            # tautology through an alias
    ("x = PolicyDenied", "x is not None"),                     # a production NAME is not a produced value
    ("x = [1]\n    cp.run()", "len(x) == 1"),                  # production called, but not on x
])
def test_assertion_without_data_flow_from_a_production_call_is_refused(pre, cond):
    body = HEAD + ("def test_d():\n"
                   "    cp = ControlPlane()\n"
                   f"    {pre}\n"
                   f"    assert {cond}  # {{A}}: POSITIVE positive-case\n"
                   "    assert cp.ok  # {A}: NEGATIVE negative-case\n")
    marks, probs, _, _ = _check(body, "test_d")
    assert (ZA, "POSITIVE", "positive-case") not in marks, (pre, cond, marks)
    assert any("no data flow" in p for p in probs), (pre, cond, probs)
    assert (ZA, "NEGATIVE", "negative-case") in marks, marks


def test_raises_around_no_production_call_is_refused():
    body = HEAD + ("def test_r():\n"
                   "    cp = ControlPlane()\n"
                   "    with pytest.raises(PolicyDenied):  # {A}: NEGATIVE negative-case\n"
                   "        raise PolicyDenied('x')\n"
                   "    with pytest.raises(ValueError):  # {A}: POSITIVE positive-case\n"
                   "        int('x')\n")
    marks, probs, _, _ = _check(body, "test_r")
    assert marks == {}, marks
    assert sum("pytest.raises body calls nothing in asmh/" in p for p in probs) == 2, probs


# ------------------------------------------------------------------------------------------------ accepted forms
def test_causal_assertions_on_production_values_still_count():
    helper = ("from asmh.sched.composition import ControlPlane\n\n\n"
              "def make_plane(root):\n    return ControlPlane(root)\n")
    conftest = ("import pytest\nfrom asmh.sched.composition import ControlPlane\n\n\n"
                "@pytest.fixture\ndef plane(tmp_path):\n    return ControlPlane(tmp_path)\n")
    body = HEAD + ("from tests.dev.cp27_helper import make_plane\n\n\n"
                   "def test_ok(plane, tmp_path):\n"
                   "    r = plane.submit('p')\n"
                   "    assert r.version == 2  # {A}: POSITIVE direct\n"
                   "    assert ControlPlane(tmp_path).status() == 'OK'  # {A}: POSITIVE inline-call\n"
                   "    with pytest.raises(PolicyDenied) as ei:  # {A}: NEGATIVE raises-around-call\n"
                   "        plane.write_direct()\n"
                   "    assert ei.value.code == 'DENY'  # {A}: NEGATIVE exc-info\n"
                   "    out = []\n"
                   "    out.append(plane.next())\n"
                   "    assert out == ['a']  # {A}: POSITIVE appended\n"
                   "    other = make_plane(tmp_path)\n"
                   "    other.run(tmp_path)\n"
                   "    assert (tmp_path / 'x').exists()  # {A}: POSITIVE side-effect-on-argument\n"
                   "    for e in other.events():\n"
                   "        assert e.kind  # {A}: POSITIVE loop-var\n"
                   "    def run():\n"
                   "        return plane.go()\n"
                   "    assert run() is None  # {A}: POSITIVE nested-def\n"
                   "    with pytest.raises(PolicyDenied):  # {A}: NEGATIVE nested-def-raises\n"
                   "        run()\n"
                   "    try:\n"
                   "        plane.fail()\n"
                   "    except PolicyDenied as ex:\n"
                   "        caught = ex\n"
                   "    assert caught.code == 'X'  # {A}: NEGATIVE caught\n"
                   "    assert (v := plane.v()) == 3  # {A}: POSITIVE walrus\n")
    marks, probs, _, _ = _check(body, "test_ok", {"tests/dev/cp27_helper.py": helper, "tests/dev/conftest.py": conftest})
    assert probs == [], probs
    assert {k[2] for k in marks} == {"direct", "inline-call", "raises-around-call", "exc-info", "appended",
                                     "side-effect-on-argument", "loop-var", "nested-def", "nested-def-raises",
                                     "caught", "walrus"}, marks


# ------------------------------------------------------------------------------------------------ trust-anchor probes
def test_probe_absent_and_empty_test_file_identify_nothing():
    td, r = _repo({})
    with td:
        funcs = M.test_functions(r)
        marks, probs = M.assertions_of(f"{F}::test_probe", funcs, r)
        assert marks == {} and probs and "not a test function" in probs[0], probs        # ABSENT
    td, r = _repo({F: ""})
    with td:
        funcs = M.test_functions(r)
        marks, probs = M.assertions_of(f"{F}::test_probe", funcs, r)
        assert marks == {} and probs and "not a test function" in probs[0], probs        # EMPTY


def test_probe_older_copy_rolled_back_to_a_tautology_is_refused_on_current_bytes():
    good = HEAD + "def test_v():\n    cp = ControlPlane()\n    assert cp.ok  # {A}: POSITIVE positive-case\n"
    old = HEAD + "def test_v():\n    cp = ControlPlane()\n    assert cp == cp  # {A}: POSITIVE positive-case\n"
    td, r = _repo({F: good})
    with td:
        funcs = M.test_functions(r)
        n = f"{F}::test_v"
        assert (ZA, "POSITIVE", "positive-case") in M.assertions_of(n, funcs, r)[0]
        p = r / F
        p.write_text(old.replace("{A}", ZA) + "\n")          # a different size: the parse cache keys on it
        marks, probs = M.assertions_of(n, M.test_functions(r), r)
        assert marks == {} and any("itself" in x for x in probs), probs


def test_probe_altered_together_with_its_metadata_is_still_refused():
    """Marker and map entry both moved to a non-causal assertion (a scenario name and verdict text that claim proof
    do not change what the assertion depends on)."""
    body = HEAD + ("def test_m():\n"
                   "    cp = ControlPlane()\n"
                   "    r = cp.run()\n"
                   "    expected = 'COMMITTED'\n"
                   "    assert expected == 'COMMITTED'  # {A}: POSITIVE proposal-committed-by-control-plane\n"
                   "    assert r.ok  # {A}: NEGATIVE negative-case\n")
    marks, probs, errs, _ = _check(body, "test_m")
    assert (ZA, "POSITIVE", "proposal-committed-by-control-plane") not in marks
    assert any("names nothing" in p or "no data flow" in p for p in probs), probs


@pytest.mark.parametrize("imp", ["from asmhx.sched.composition import ControlPlane",
                                 "from tests.dev.asmh.sched.composition import ControlPlane",
                                 "class ControlPlane:\n    def run(self):\n        return 1"])
def test_probe_alternate_root_look_alike_is_not_production(imp):
    body = ("import pytest\n" + imp + "\n\n\n"
            "def test_alt():\n"
            "    r = ControlPlane().run()\n"
            "    assert r == 1  # {A}: POSITIVE positive-case\n")
    marks, probs, _, _ = _check(body, "test_alt", {"tests/dev/asmh/sched/composition.py":
                                                  "class ControlPlane:\n    def run(self):\n        return 1\n"})
    assert marks == {}, (imp, marks)
    assert any("no data flow" in p for p in probs), (imp, probs)


# ------------------------------------------------------------------------------------------------ honest output
def test_map_check_and_verdict_request_state_the_limit():
    assert "narrows" in M.EVIDENCE_LIMITS and "independent reviewer" in M.EVIDENCE_LIMITS
    assert "control flow" in M.EVIDENCE_LIMITS
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        M.main(["check"])
    import json
    assert json.loads(buf.getvalue())["evidence_limits"] == M.EVIDENCE_LIMITS
    req = V.request(ROOT, "FR-ZZ-92", {"id": ZA, "nodes": []}, {"requirement": "clause"},
                    {"method": "Test", "pass_condition": "pc"}, ROOTS, {}, "0" * 40)
    assert req["evidence_limits"] == M.EVIDENCE_LIMITS
    # the static checker and the evidence ingestion that decide which markers count are bound with the recorder
    assert {"tools/requirement_map.py", "tools/requirement_execution.py"} <= set(req["evidence_recorder"])


# ------------------------------------------------------------------------------------------------ laundering probes
@pytest.mark.parametrize("launder", ["print(cp, x)", "str(cp.run(), x)", "json.dumps([cp, x])", "x2 = x"])
def test_a_builtin_or_library_call_holding_a_production_value_does_not_taint_its_other_arguments(launder):
    body = HEAD + ("import json\n\n\n"
                   "def test_l():\n"
                   "    cp = ControlPlane()\n"
                   "    x = 1\n"
                   f"    {launder}\n"
                   "    assert x == 1  # {A}: POSITIVE positive-case\n")
    marks, probs, _, _ = _check(body, "test_l")
    assert marks == {}, (launder, marks)
    assert any("no data flow" in p for p in probs), (launder, probs)


def test_a_test_helper_handed_a_production_value_counts_but_its_unrelated_locals_do_not():
    body = HEAD + ("def _wire(plane, sink):\n"
                   "    return plane.attach(sink)\n\n\n"
                   "def test_h(tmp_path):\n"
                   "    cp = ControlPlane(tmp_path)\n"
                   "    sink = []\n"
                   "    other = []\n"
                   "    _wire(cp, sink)\n"
                   "    cp.run()\n"
                   "    assert sink == ['ran']  # {A}: POSITIVE positive-case\n"
                   "    assert other == []  # {A}: NEGATIVE negative-case\n")
    marks, probs, _, _ = _check(body, "test_h")
    assert (ZA, "POSITIVE", "positive-case") in marks, probs
    assert (ZA, "NEGATIVE", "negative-case") not in marks and any("no data flow" in p for p in probs), probs


@pytest.mark.parametrize("argv, counts", [
    ('[sys.executable, str(ROOT / "tools/run_contract_validator.py"), "--checks", "CHK-12"]', True),
    ('[sys.executable, "-I", str(SCRIPT), "main", "HEAD"]', True),
    ('["echo", "tools/run_contract_validator.py"]', False),                 # names the path, does not run it
    ('[sys.executable, "tools/run_tests.py"]', False),                       # not a verification subject
    ('[sys.executable, "-c", "print(0)"]', False),
])
def test_only_a_run_of_a_named_verification_subject_is_a_production_equivalent_source(argv, counts):
    body = ("import subprocess\nimport sys\nfrom pathlib import Path\n\n"
            "ROOT = Path(__file__).resolve().parents[2]\n"
            "SCRIPT = ROOT / 'tools' / 'check_protected_paths.py'\n\n\n"
            "def test_s():\n"
            f"    r = subprocess.run({argv}, capture_output=True)\n"
            "    assert r.returncode == 0  # {A}: POSITIVE positive-case\n")
    marks, probs, _, _ = _check(body, "test_s")
    assert ((ZA, "POSITIVE", "positive-case") in marks) is counts, (argv, marks, probs)
