"""Protected tests of a library, run through the controller's test host (S2.7.4; FR-EV-17, FR-VR-05, FR-VR-36; SR-15).

From phase 2 a tier 1 or 2 obligation on a C or C++ ``LIBRARY_API`` interface is verified by the route TEST_HOST_CHECK
(:mod:`asmh.verify.capabilities`). Its protected test is a K5 ``BLACK_BOX`` test whose body is DATA, never code (body language
:data:`LANGUAGE`): the library's public API as the test author read it in the approved design, and checks, each a list of calls
and one oracle over what the controller's generated host observed::

    {"format": "asmh-testhost-checks/1",
     "library": {"headers": [..], "link": [..], "std": "c++17",
                 "functions": [{"name": "mean", "symbol": "numlib::mean", "params": ["vector<double>"]}]},
     "checks": [{"id": "empty", "actions": [{"op": "call", "fn": "mean", "args": [[]]}],
                 "oracle": {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"}}]}

Who can write what: the body is written by a TEST_AUTHORING job that saw no candidate, is stored by digest in the protected
store and reviewed like every other protected test. The candidate only supplies the installed library; it cannot supply the
declared API, the host, the calls or the expected values. Every string that reaches the generated host passes
:func:`asmh.verify.testhost_runtime.library_problems`.

A command-line product (owner decision 3 of 2026-12-24) has ``command`` in place of ``library``, and every action runs it::

    {"format": .., "command": {"name": "nummedian"},
     "checks": [{"id": "refuses-a-word", "actions": [{"op": "cli", "args": [], "stdin": "1 x"}],
                 "oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}}]}

The controller runs the installed ``bin/<name>`` (or ``<name>``) of the install prefix, never a tool of its own image. A check of
``stdout`` or ``json`` also needs the exit status its ``exit_code`` states (0 when it states none).

An object of a class is made from declared data in the same process as the call, and the call may be a member function of it or of
what another member function returned (``library.objects``, :mod:`asmh.verify.testhost_runtime`). An object that cannot be made
because the library throws is a FAIL, whatever the oracle expects: the call under test never ran.

Fail closed: a body with a problem, a call the host did not run, and an oracle that cannot decide are UNVERIFIABLE; a crash, a
timeout, a process that ended itself, and an exception where a result was expected are FAIL, whatever the oracle says (so an
expected ``null`` never passes on a call that returned nothing because it died). Resource limits and TEMPORAL oracles are refused:
the test host's timing is not calibrated (CR-0022). A PERFORMANCE oracle over one call is refused too, unless a signed calibration of
exactly this call is in force for this machine and image (:mod:`asmh.verify.performance_calibration`); the bound is the calibration's,
never the test's.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable, Mapping

from asmh.verify import oracles as O

LANGUAGE = "asmh-testhost-checks+json"
FORMAT = "asmh-testhost-checks/1"
ORACLES = ("EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "DIFFERENTIAL")
PERFORMANCE = {"type": "PERFORMANCE", "field": "latency_ms"}
FIELDS = ("result", "exception")
CLI_FIELDS = ("stdout", "stderr", "exit_code", "json")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_CLI_KEYS = {"op", "args", "stdin", "timeout_ms"}
MAX_CHECKS, MAX_CALLS, MAX_BODY = 64, 256, 512 * 1024
_CHECK_KEYS = {"id", "actions", "oracle"}
_CALL_KEYS = {"op", "fn", "args", "objects", "timeout_ms"}

EXAMPLE = {"format": FORMAT,
           "library": {"headers": ["lib/lib.hpp"], "link": ["lib"], "std": "c++17",
                       "functions": [{"name": "scale", "symbol": "lib::scale", "params": ["double", "double"]}]},
           "checks": [{"id": "scales", "actions": [{"op": "call", "fn": "scale", "args": [2.0, 3.0]}],
                       "oracle": {"type": "NUMERICAL", "field": "result", "reference": 6.0, "abs_tol": 1e-12}},
                      {"id": "refuses-negative", "actions": [{"op": "call", "fn": "scale", "args": [2.0, -1.0]}],
                       "oracle": {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"}}]}
MEMBER_EXAMPLE = {"format": FORMAT,
                  "library": {"headers": ["lib/doc.hpp"], "link": ["lib"], "std": "c++17", "objects": [
                      {"name": "parser", "type": "lib::Parser", "params": []},
                      {"name": "text", "type": "lib::Text", "params": ["string"]},
                      {"name": "doc", "on": "parser", "member": "parse", "params": ["object:text"]}],
                      "functions": [{"name": "size", "on": "doc", "member": "size", "params": []},
                                    {"name": "error", "on": "doc", "member": "error", "params": [],
                                     "enumerators": ["lib::OK", "lib::BAD_TEXT"]}]},
                  "checks": [{"id": "size", "actions": [{"op": "call", "fn": "size", "args": [], "objects": {"text": ["[1,2]"]}}],
                              "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": 2}},
                             {"id": "refuses", "actions": [{"op": "call", "fn": "error", "args": [], "objects": {"text": ["[1,"]}}],
                              "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": "BAD_TEXT"}}]}

CLI_EXAMPLE = {"format": FORMAT, "command": {"name": "total"},
               "checks": [{"id": "adds", "actions": [{"op": "cli", "args": ["--plain"], "stdin": "2 3"}],
                           "oracle": {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "5\n"}},
                          {"id": "refuses-a-word", "actions": [{"op": "cli", "args": [], "stdin": "2 x"}],
                           "oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}}]}


def is_testhost(record: Mapping) -> bool:
    return (record.get("body") or {}).get("language") == LANGUAGE


def _pairs(items):
    d = dict(items)
    if len(d) != len(items):
        raise ValueError("duplicate key")
    return d


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _not_calibrated(library: Mapping, action: Mapping) -> str:
    return "no calibration is in force here"


def parse(body: bytes, uncalibrated: Callable[[Mapping, Mapping], str | None] = _not_calibrated) -> tuple[dict | None, list[str]]:
    """(the test's spec, []) or (None, problems): one strict reader for submission, analysis and every run. ``uncalibrated(library,
    call)``: why a PERFORMANCE oracle over the call cannot be judged here (None: a current calibration covers it)."""
    from asmh.verify.testhost_runtime import call_problems, library_problems
    if len(body) > MAX_BODY:
        return None, [f"the test body is larger than {MAX_BODY} bytes"]
    try:
        spec = json.loads(body.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_no_constant)
    except (ValueError, RecursionError) as e:
        return None, [f"the test body is not one JSON object ({type(e).__name__}: {str(e)[:120]})"]
    if not isinstance(spec, dict) or set(spec) not in ({"format", "library", "checks"}, {"format", "command", "checks"}) \
            or spec.get("format") != FORMAT:
        return None, [f"the test body must have exactly the keys format ({FORMAT!r}), library (or command) and checks"]
    cli = "command" in spec
    man = {"interfaces": {"library": spec.get("library")}}
    if cli:
        c = spec["command"]
        probs = [] if isinstance(c, dict) and set(c) == {"name"} and isinstance(c["name"], str) and _NAME.match(c["name"]) else [
            "command must be an object with exactly the key name, the plain file name of the installed command"]
    else:
        probs = library_problems(man, members=True) if isinstance(spec["library"], dict) else ["library must be an object"]
    checks = spec["checks"]
    if not isinstance(checks, list) or not 0 < len(checks) <= MAX_CHECKS:
        return None, probs + [f"checks must be a list of 1 to {MAX_CHECKS} checks"]
    if probs:
        return None, probs
    ids, calls = [], 0
    for c in checks:
        if not isinstance(c, dict) or set(c) - ({"exit_code"} if cli else set()) != _CHECK_KEYS or not isinstance(c.get("id"), str) or not c["id"]:
            probs.append(f"a check has exactly the keys {sorted(_CHECK_KEYS)} (resource limits are not calibrated, CR-0022)")
            continue
        ids.append(c["id"])
        where, o, acts = f"check {c['id']}", c["oracle"], c["actions"]
        if not isinstance(acts, list) or not acts:
            probs.append(f"{where}: no call")
            continue
        calls += len(acts)
        for a in acts:
            if cli:
                probs += [f"{where}: {x}" for x in _cli_problems(a)]
                continue
            if not isinstance(a, dict) or a.get("op") != "call" or set(a) - _CALL_KEYS:
                probs.append(f"{where}: an action is a call with the keys {sorted(_CALL_KEYS)}")
                continue
            t = a.get("timeout_ms", 1000)
            if type(t) is not int or not 0 < t <= 60_000:
                probs.append(f"{where}: timeout_ms must be an integer from 1 to 60000")
            why = call_problems(man, a)[2]
            if why:
                probs.append(f"{where}: {why}")
        if o == PERFORMANCE and not cli:
            why = "it judges exactly one call" if len(acts) != 1 else None if probs else uncalibrated(spec["library"], acts[0])
            if why:
                probs.append(f"{where}: the PERFORMANCE oracle is refused (CR-0022): {why}")
            continue
        fields = CLI_FIELDS if cli else FIELDS
        if not isinstance(o, dict) or o.get("type") not in ORACLES or o.get("field") not in fields:
            probs.append(f"{where}: the oracle type is one of {list(ORACLES)} over the field {' or '.join(fields)}")
            continue
        if "exit_code" in c and (o["field"] not in ("stdout", "json") or type(c["exit_code"]) is not int or not 0 <= c["exit_code"] < 126):
            probs.append(f"{where}: exit_code is the status (0 to 125) a check of stdout or json expects beside its output")
        # the oracle must be able to decide: evaluated on placeholder observations it may answer FAIL, never "malformed"
        probs += [f"{where}: {p}" for p in _oracle_problems(o, len(acts))]
    if len(set(ids)) != len(ids):
        probs.append("check ids must be distinct")
    if calls > MAX_CALLS:
        probs.append(f"{calls} calls, at most {MAX_CALLS}")
    return (None, probs) if probs else (spec, [])


def _cli_problems(a: Any) -> list[str]:
    if not isinstance(a, dict) or a.get("op") != "cli" or set(a) - _CLI_KEYS:
        return [f"an action runs the command, with the keys {sorted(_CLI_KEYS)}"]
    out, args, t = [], a.get("args", []), a.get("timeout_ms", 1000)
    if not isinstance(args, list) or len(args) > 64 or not all(isinstance(x, str) and "\0" not in x for x in args):
        out.append("args must be a list of at most 64 strings")
    if not isinstance(a.get("stdin", ""), str):
        out.append("stdin must be a string")
    if type(t) is not int or not 0 < t <= 60_000:
        out.append("timeout_ms must be an integer from 1 to 60000")
    return out


def _oracle_problems(o: Mapping, n: int) -> list[str]:
    t, out = o["type"], []
    known = {"EXPECTED_OUTPUT": {"expected", "observe", "normalise"}, "NUMERICAL": {"reference", "abs_tol", "rel_tol", "observe"},
             "PROPERTY": {"property", "observations"}, "DIFFERENTIAL": {"recording", "normalise"}}[t]
    if extra := set(o) - known - {"type", "field"}:
        out.append(f"unknown oracle keys {sorted(extra)}")
    # every call must be judged: an oracle over the last observation only would leave the other calls unchecked
    if t in ("EXPECTED_OUTPUT", "NUMERICAL") and (n != 1 or o.get("observe", -1) not in (-1, 0)):
        out.append(f"a {t} oracle judges exactly one call; use one check per call, or DIFFERENTIAL")
    if t == "PROPERTY" and sorted(o.get("observations") or []) != list(range(n)):
        out.append("a PROPERTY oracle names every call of its check once")
    if t == "DIFFERENTIAL" and (not isinstance(o.get("recording"), list) or len(o["recording"]) != n):
        out.append("a DIFFERENTIAL oracle records one value per call")
    if out:
        return out
    probe = [{"observation": {"result": 1.0, "exception": None}} for _ in range(n)]
    v, why = O.evaluate(dict(o, field="result"), probe)
    return [f"the oracle cannot decide: {why}"] if v == "UNVERIFIABLE" else []


def manifest_of(spec: Mapping, native: Mapping) -> dict:
    """The host manifest of one library test: the test's own API declaration, with only the trusted product configuration's build and
    install steps (never a value the candidate wrote)."""
    return {"build": {"command": list(native["build_command"]), "artifact": native["artifact"]},
            "install": {"script": native["install_script"]}, "interfaces": {"library": spec["library"]}}


def command_manifest(name: str, path: str, native: Mapping) -> dict:
    """The manifest of one command test: the installed file ``path`` (below the prefix) under the declared name, and the trusted
    product configuration's build and install steps."""
    return {"build": {"command": list(native["build_command"]), "artifact": native["artifact"]},
            "install": {"script": native["install_script"]}, "interfaces": {"cli": [{"name": name, "argv": ["{target}/" + path]}]}}


def judge(spec: Mapping, act: Callable[[dict], Mapping],
          performance: Callable[[Mapping], tuple[str, str | None, str]] | None = None) -> tuple[str, str | None, str]:
    """(outcome, failure class, detail) of every check of ``spec`` with ``act`` performing its calls. All calls are made; the
    worst check decides (FAIL over UNVERIFIABLE over PASS). ``performance(call)`` measures and judges a PERFORMANCE check; without
    it such a check is UNVERIFIABLE."""
    bad: list[tuple[str, str, str]] = []
    for c in spec["checks"]:
        if c["oracle"] == PERFORMANCE:
            v, cls, why = performance(c["actions"][0]) if performance is not None else (
                "UNVERIFIABLE", "NOT_RUN", "performance is not calibrated here (CR-0022)")
        else:
            v, cls, why = _judge_check(c, [{"observation": dict(act(dict(a)))} for a in c["actions"]])
        if v != "PASS":
            bad.append((v, cls, f"check {c['id']}: {why}"))
    if not bad:
        return "PASS", None, f"{len(spec['checks'])} checks passed"
    v = "FAIL" if any(b[0] == "FAIL" for b in bad) else "UNVERIFIABLE"
    return v, next(b[1] for b in bad if b[0] == v), "; ".join(b[2] for b in bad)[:500]


def _judge_check(c: Mapping, obs: list[dict]) -> tuple[str, str | None, str]:
    if any(a["op"] == "cli" for a in c["actions"]):
        return _judge_command(c, obs)
    for i, x in enumerate(obs):
        out = x["observation"].get("outcome")
        if out in ("CRASH", "TIMEOUT", "EXITED"):
            return "FAIL", "TIMEOUT" if out == "TIMEOUT" else "CRASH", f"call {i} ended {out}"
        if out == "SETUP_EXCEPTION":
            return "FAIL", "TEST_FAILED", f"call {i} was not reached: {x['observation'].get('error')}"
        if out not in ("RETURNED", "EXCEPTION"):
            return "UNVERIFIABLE", "NOT_RUN", f"call {i} was not observed ({out}: {x['observation'].get('error')})"
        if out == "EXCEPTION" and c["oracle"]["field"] == "result":
            return "FAIL", "TEST_FAILED", f"call {i} threw {x['observation'].get('exception')} instead of returning"
    v, why = O.evaluate(dict(c["oracle"]), obs)
    return v, {"PASS": None, "FAIL": "TEST_FAILED"}.get(v, "UNPARSEABLE_OUTPUT"), why


def _judge_command(c: Mapping, obs: list[dict]) -> tuple[str, str | None, str]:
    field = c["oracle"]["field"]
    for i, x in enumerate(obs):
        o = x["observation"]
        if o.get("timed_out") or o.get("crash"):
            return "FAIL", "TIMEOUT" if o.get("timed_out") else "CRASH", f"run {i} ended by {'its time limit' if o.get('timed_out') else 'a signal'}"
        if type(o.get("exit_code")) is not int:
            return "UNVERIFIABLE", "NOT_RUN", f"run {i} was not observed ({o.get('error')})"
        if field in ("stdout", "json"):
            if o["exit_code"] != c.get("exit_code", 0):
                return "FAIL", "TEST_FAILED", f"run {i} exited with {o['exit_code']}, not {c.get('exit_code', 0)}"
            if "stdout" not in o:
                return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", f"run {i} printed more than the controller keeps"
            if field == "json" and "json" not in o:
                return "FAIL", "TEST_FAILED", f"run {i} did not print one JSON value"
    v, why = O.evaluate(dict(c["oracle"]), obs)
    return v, {"PASS": None, "FAIL": "TEST_FAILED"}.get(v, "UNPARSEABLE_OUTPUT"), why


# ------------------------------------------------------------------ CR-0024: null candidates and deterministic analysis
def _returns(value: Any) -> Callable[[dict], dict]:
    return lambda a: {"status": "PASS", "outcome": "RETURNED", "result": value, "exception": None}


def _throws(a: Mapping, name: str = "std::exception") -> dict:
    return {"status": "PASS", "outcome": "EXCEPTION", "result": None, "exception": name}


def _echoes(a: Mapping) -> dict:
    data = [*(a.get("args") or ()), *(x for given in (a.get("objects") or {}).values() for x in given)]
    return _returns(data[0] if data else None)(a)


# what a library that does nothing reports for every call: a constant of each type the host can return, the first argument, a throw
NULL_LIBRARIES: dict[str, Callable[[dict], dict]] = {
    "returns_null": _returns(None), "returns_false": _returns(False), "returns_true": _returns(True), "returns_0": _returns(0),
    "returns_1": _returns(1), "returns_0.0": _returns(0.0), "returns_empty_string": _returns(""), "returns_empty_list": _returns([]),
    "returns_first_argument": _echoes, "always_throws": _throws}


def _answers(spec: Mapping, field: str) -> list[Any]:
    """Every distinct answer the test names for a field: what a candidate that knows one answer and nothing else would give."""
    named: list[Any] = []
    for c in spec["checks"]:
        o = c["oracle"]
        if o["field"] == field:
            named += [o["expected"]] if "expected" in o else [o["reference"]] if "reference" in o else list(o.get("recording") or [])
    numbers = [x for x in named if type(x) in (int, float)]
    if len(numbers) == len(named) > 1:               # one constant within the tolerance of all of them
        named.append((min(numbers) + max(numbers)) / 2)
    return list({json.dumps(x, sort_keys=True): x for x in named}.values())


def _always_one_answer(spec: Mapping) -> Iterable[Callable[[dict], dict]]:
    """The candidates that give one answer of the test whatever they are asked (review 4, CV3)."""
    if "command" not in spec:
        yield from (_returns(v) for v in _answers(spec, "result"))
        yield from (lambda a, n=n: _throws(a, n) for n in _answers(spec, "exception") if isinstance(n, str))
        return
    printed = [v if isinstance(v, str) else json.dumps(v) for v in _answers(spec, "stdout")] + [json.dumps(v) for v in _answers(spec, "json")]
    errors = [v if isinstance(v, str) else json.dumps(v) for v in _answers(spec, "stderr")]
    for n in sorted(_statuses(spec)):
        for out, err in [*((o, e) for o in printed for e in ("", *errors[:1])), *(("", e) for e in errors)]:
            yield _prints(lambda a, out=out: out, n, err)


def _prints(text: Callable[[dict], str], code: int = 0, err: str | None = None) -> Callable[[dict], dict]:
    def act(a: dict) -> dict:
        out = text(a)
        o = {"status": "PASS" if code == 0 else "FAIL", "exit_code": code, "stdout": out,
             "stderr": err if err is not None else out if code else "", "crash": False, "timed_out": False}
        try:
            o["json"] = json.loads(out)
        except ValueError:
            pass
        return o
    return act


def _statuses(spec: Mapping) -> set[int]:
    """0, 1 and every exit status the test itself expects."""
    return {0, 1} | {x for c in spec["checks"] for x in [c.get("exit_code"), *_leaves(
        [c["oracle"].get("expected"), c["oracle"].get("recording"), c["oracle"].get("reference")] if c["oracle"]["field"] == "exit_code" else [])]
        if type(x) is int}


def null_commands(spec: Mapping) -> dict[str, Callable[[dict], dict]]:
    """What a command that does nothing useful reports for every run: silence, a constant, its input or its arguments, and always one
    exit status of :func:`_statuses` (so a test of a refusal must also see an accepted input)."""
    codes = _statuses(spec)
    out = {f"silent_exit_{n}": _prints(lambda a: "", n) for n in sorted(codes)}
    out.update({f"echoes_input_exit_{n}": _prints(lambda a: a.get("stdin") or "", n) for n in sorted(codes)})
    out.update({"echoes_arguments": _prints(lambda a: " ".join(a.get("args") or []) + "\n"), "prints_0": _prints(lambda a: "0\n"),
                "prints_1": _prints(lambda a: "1\n"), "prints_true": _prints(lambda a: "true\n"), "prints_newline": _prints(lambda a: "\n")})
    return out


def _fast_enough(_call: Mapping) -> tuple[str, str | None, str]:
    """What a performance check says of a library that does nothing: nothing against it. So a test needs other checks too."""
    return "PASS", None, ""


def null_library_runs(body: bytes) -> dict:
    """The CR-0024 vacuity result of a test host test: its checks judged against every null library or command, and against one that
    always gives the same answer of the test's own (so a test needs two inputs with different answers). Needs no sandbox: the body is
    data and the host's report of a constant library is the constant. A test that passes against one is VACUOUS."""
    from asmh.verify.test_analysis import ANALYSIS_VERSION
    spec, probs = parse(body, uncalibrated=lambda _library, _call: None)          # not an admission: the calibration is not its subject
    if spec is None:
        return {"version": ANALYSIS_VERSION, "status": "UNAVAILABLE", "passed_on": [], "runs": {}, "detail": "; ".join(probs)[:500]}
    what = "commands" if "command" in spec else "libraries"
    runs = {n: judge(spec, act, _fast_enough)[0] for n, act in (null_commands(spec) if "command" in spec else NULL_LIBRARIES).items()}
    one = [judge(spec, act, _fast_enough)[0] for act in _always_one_answer(spec)]
    runs["always_one_answer"] = next((v for v in ("PASS", "FAIL") if v in one), "UNVERIFIABLE")
    passed = [n for n, v in runs.items() if v == "PASS"]
    # an answer that an oracle cannot read (no number where one is compared) shows no failure; a test that fails nowhere has shown none
    status = "VACUOUS" if passed else "OK" if "FAIL" in runs.values() else "UNAVAILABLE"
    return {"version": ANALYSIS_VERSION, "status": status, "passed_on": passed, "runs": runs,
            "detail": f"the test PASSES against null {what} {passed}: it passes regardless of the candidate's behaviour" if passed else
            f"the test fails against none of the null {what}: its checks cannot read their answers" if status == "UNAVAILABLE" else ""}


def _leaves(v: Any) -> Iterable[Any]:
    if isinstance(v, Mapping):
        for x in v.values():
            yield from _leaves(x)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _leaves(x)
    else:
        yield v


def called_functions(spec: Mapping) -> list[Mapping]:
    used = {a["fn"] for c in spec["checks"] for a in c["actions"]}
    return [f for f in spec["library"]["functions"] if f["name"] in used]


def names_operation(fn: Mapping, ops: Iterable[str]) -> bool:
    """Whether the called symbol is one the design's interface names: the symbol itself, its last part, or a namespace or class
    the interface is named for."""
    parts = fn["symbol"].split("::")
    return any(op == fn["symbol"] or op == parts[-1] or op in parts[:-1] or fn["symbol"].startswith(op + "::") for op in ops)


def command_operations(obligation: Mapping, compilation: Mapping | None) -> list[str]:
    """The command names the design gives the obligation's CLI_COMMAND interfaces: the first word of signature command, operation or
    name, of the semantics operation, and of the interface name."""
    want, out = set(obligation.get("interfaces") or ()), []
    for i in (compilation or {}).get("interfaces") or ():
        if not isinstance(i, Mapping) or i.get("kind") != "CLI_COMMAND" or not (i.get("id") in want or i.get("name") in want):
            continue
        sig = i.get("signature") if isinstance(i.get("signature"), Mapping) else {}
        sem = i.get("semantics") if isinstance(i.get("semantics"), Mapping) else {}
        out += [sig.get(k) for k in ("command", "operation", "name")] + [sem.get("operation"), i.get("name")]
    return list(dict.fromkeys(s.split()[0] for s in out if isinstance(s, str) and s.split()))


def symbols_of(lib: Mapping, fn: Mapping) -> list[str]:
    """Every library symbol a call of ``fn`` runs: its own and those that make its objects. The class of an object that a member
    function returned is not declared, so its members are known by their name alone."""
    from asmh.verify.testhost_runtime import object_chain
    types = {o["name"]: o["type"] for o in lib.get("objects") or () if "type" in o}

    def symbol(d: Mapping) -> str:
        if "on" not in d:
            return d.get("symbol") or d["type"]
        return f"{types[d['on']]}::{d['member']}" if d["on"] in types else d["member"]
    return [symbol(d) for d in [*object_chain(lib, fn), fn]]


def library_operations(obligation: Mapping, compilation: Mapping | None) -> list[str]:
    """The names the design gives the obligation's LIBRARY_API and NUMERIC_ROUTINE interfaces (signature operation/function/name/symbol(s), the
    semantics operation, the interface name's last word)."""
    want, out = set(obligation.get("interfaces") or ()), []
    for i in (compilation or {}).get("interfaces") or ():
        if not isinstance(i, Mapping) or i.get("kind") not in ("LIBRARY_API", "NUMERIC_ROUTINE") or not (i.get("id") in want or i.get("name") in want):
            continue
        sig = i.get("signature") if isinstance(i.get("signature"), Mapping) else {}
        sem = i.get("semantics") if isinstance(i.get("semantics"), Mapping) else {}
        out += [sig.get(k) for k in ("operation", "function", "name", "symbol")] + [sem.get("operation")]
        out += [s for k in ("symbols", "functions") for s in (sig.get(k) if isinstance(sig.get(k), (list, tuple)) else ())]
        out += str(i.get("name") or "").split()[-1:]
    return [n for n in dict.fromkeys(s.split("(")[0].strip() for s in out if isinstance(s, str)) if n]


_GROUPED = re.compile(r"(?<![\w.,])\d{1,3}(?:,\d{3})+(?![\w,])")
_CALL = re.compile(r"(?<=\w)\([^()]*\)")


def analyse_checks(body: bytes, obligation: Mapping, compilation: Mapping | None, *, values: Iterable[str] | None,
                   negative: bool | None, then: str = "") -> dict[str, dict]:
    """The CR-0024 checks of a test host test, but the route check (:func:`asmh.verify.test_analysis.analyse` adds it).
    ``values``: those of its Then, which the oracle of a check has to state: one that the test only sends is checked by nobody.
    ``then``: its text. What it writes only as the argument of a call ("mean([1, 2, 3]) returns 2") is an input, which the test sends.
    ``negative``: the criterion needs an error or refusal case (None: not applicable)."""
    from asmh.verify.test_values import QUESTION, carried, numbers, numbers_in
    values = None if values is None else list(values)
    spec, probs = parse(body, uncalibrated=lambda _library, _call: None)          # as null_library_runs
    if spec is None:
        return {"parse": {"ok": False, "detail": "; ".join(probs)[:500]}}
    out: dict[str, dict] = {"assertion": {"ok": True, "detail": ""}}        # parse: every call of every check is judged
    if "command" in spec:
        ops = command_operations(obligation, compilation)
        ok = spec["command"]["name"] in ops
        out["operation"] = {"ok": ok, "detail": "" if ok else f"command {spec['command']['name']!r} is not one of the obligation's {ops}"}
    else:
        ops = library_operations(obligation, compilation)
        ran = [symbols_of(spec["library"], f) for f in called_functions(spec)]
        off = [syms[-1] for syms in ran if not any(names_operation({"symbol": x}, ops) for x in syms)]
        out["operation"] = {"ok": bool(ops) and not off, "detail": "" if ops and not off else
                            f"called functions {off} are not of the obligation's library operations {ops}"}
    if values is None:
        out["values"] = {"ok": None, "detail": "no criterion values supplied"}
    else:
        asked = [x for c in spec["checks"] for o in [c["oracle"]] for x in (
            *(v for k, v in o.items() if k not in ("type", "field", "observe", "observations", "normalise")),
            c.get("exit_code", 0 if o["field"] in ("stdout", "json") else None)) if x is not None]
        want = [y for x in asked for y in (*_leaves(x), json.dumps(x, ensure_ascii=False))]
        want += [int(m[1]) for c in spec["checks"] for k in ("abs_tol", "rel_tol")        # "within 1e-9" is read as the value 9
                 if (m := re.search(r"e-0*(\d+)\Z", repr(float(c["oracle"].get(k) or 0))))]
        sent = [y for c in spec["checks"] for a in c["actions"] for y in _leaves([a.get("args"), a.get("stdin"), a.get("objects")])]

        def among(v: str, texts: list) -> bool:
            t = v.strip().strip("'\"")
            nums = numbers_in(t)
            return not t or carried(t, texts) or bool(nums) and set(nums) <= numbers(texts)
        given, rest = " ".join(_CALL.findall(then)), _CALL.sub(" ", then)
        pieces = {x for n in _GROUPED.findall(rest) if among(n, want) for x in n.split(",")}               # "1,000 rows" is read as 1 and 000 rows
        stated = [v for v in map(str, values) if not (among(v, sent) and among(v, [given]) and not among(v, [rest])) and v.split(" ")[0] not in pieces]
        lack = [v for v in stated if not among(v, want)]
        only_sent = [v for v in lack if among(v, sent)]
        # the Then may name an input beside the answer in other words ("the sum of 2 and 3 is 5"): which is which, no rule here says for certain
        ask = bool(lack) and only_sent == lack and len(lack) < len(stated)
        out["values"] = {"ok": not lack or ask, "detail": "" if not lack else
                         f"{QUESTION}: the test only sends {lack} and expects other values of the criterion: are they inputs there? "
                         "A check whose expected value states them leaves no question" if ask else
                         f"criterion values not in the test: {lack}: the expected value (or exit status) of a check has to state each of them"
                         + (f"; {only_sent} stand in what the test sends, which checks nothing" if only_sent else "")}
    if negative:
        neg = any(_is_negative(c["oracle"]) or bool(c.get("exit_code")) for c in spec["checks"])
        out["negative_case"] = {"ok": neg, "detail": "" if neg else "no check of an error or refusal (an expected exception, a "
                                                                    "non-zero exit status, or false)"}
    else:
        out["negative_case"] = {"ok": None, "detail": "not applicable"}
    return out


def _most(values: Iterable[Any]) -> str:
    """The most that ``values`` hold of each thing that a bound can be on, as said to a person: counted, never judged."""
    lines = items = chars = 0
    numbers: list[float] = []
    todo = list(values)
    while todo:
        v = todo.pop()
        if isinstance(v, Mapping):
            todo += v.values()
        elif isinstance(v, (list, tuple)):
            items = max(items, len(v))
            todo += v
        elif isinstance(v, str):
            lines, chars = max(lines, len(v.splitlines())), max(chars, *map(len, v.splitlines() or [""]))
            numbers += [float(x) for x in re.findall(r"(?<![\w.])\d{1,15}(?:\.\d{1,9})?(?![\w.])", v)]
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            numbers.append(v)
    said = [f"{n} {word}" for n, word in ((items, "items in one list"), (lines, "lines in one text"), (chars, "characters in one line")) if n]
    return ", ".join(said + ([f"the number {max(numbers):g}"] if numbers else [])) or "nothing"


def bounds_asked(body: bytes, capacities: Iterable[Mapping]) -> list[dict[str, str]]:
    """CR-0024 amendment 1, clause 2, for a test that is data: one entry for each bound that its criterion puts on an output, as
    asmh.verify.reference_run gives them, and always the question for the person who reviews the test. No server of ours speaks a library
    or a command, so no run shows whether the test sees the bound, and what it sends does not say it: 25 lines of which 5 are double
    give 20 without any bound, and five letters give 120 orders (V-RBB-04, V-RBB-05: the counts of both sides accepted 10 of 12 weak
    tests and sent 8 of 16 honest ones back). The question carries what the checks send and expect at most."""
    from asmh.verify.reference_run import OPEN
    spec, _probs = parse(body, uncalibrated=lambda _library, _call: None)
    checks = (spec or {}).get("checks") or ()
    sent = _most([a[k] for c in checks for a in c["actions"] for k in ("args", "stdin", "objects") if a.get(k)])
    want = _most([c["oracle"].get("expected") for c in checks if c["oracle"].get("expected") is not None])
    return [{"text": text, "status": OPEN, "detail":
             f"no run of ours shows whether the test fails on a product without the bound \"{text}\". At most it sends {sent}, and it expects {want}. "
             "It sees the bound when that product would answer more to one of its calls than the exact answer it expects"}
            for text in (str(c.get("text") or c["limit"]) for c in capacities)]


def _is_negative(o: Mapping) -> bool:
    want = o.get("recording") if o["type"] == "DIFFERENTIAL" else [o.get("expected")]
    if o["field"] == "exit_code":
        return any(type(x) is int and x != 0 for x in want or ())
    return any(isinstance(x, str) and x for x in want) if o["field"] == "exception" else any(x is False for x in want or ())


__all__ = ["CLI_EXAMPLE", "EXAMPLE", "FORMAT", "LANGUAGE", "MEMBER_EXAMPLE", "NULL_LIBRARIES", "ORACLES", "analyse_checks", "bounds_asked",
           "command_manifest", "null_commands", "is_testhost", "judge", "library_operations", "manifest_of", "null_library_runs",
           "parse", "symbols_of"]
