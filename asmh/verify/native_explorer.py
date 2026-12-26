"""Exploration of command-line and library products (S2.8.1 for non-web profiles; FR-VR-34, FR-VR-35; LLD C13.23 generic
exploration oracles, C13.24 item 3; vertical slice 2 is a C++ library with a CLI).

The web ``product_explorer`` job (:mod:`asmh.verify.explorer_job`) needs pages and API operations; a CLI_TOOL or LIBRARY product
has neither. :class:`NativeExploration` explores the DECLARED native surfaces through the same controller :class:`Recorder` and the
same rules: inputs are the declared surfaces only (CLI command names, library functions with their parameter types); journeys,
checks, expected values and test or defect material are refused by name (:func:`native_input_problems`).

* Inputs are generated deterministically (owner principle 1: deterministic code before a model): for a CLI command, unusual
  arguments (none, help, version, unknown flag, empty, very long) with empty stdin, and unusual stdin (empty, blank, zero, huge
  and tiny numbers, NaN and infinities, a 400-digit number, text, control bytes, full-width digits, 100 000 numbers, many blank
  lines) with no arguments; for a library function, boundary values of each parameter type (:data:`BOUNDARY`) one parameter at
  a time with the others at a nominal value. Every action runs twice.
* Generic oracles (no expected values): CRASH (the process died on a signal), HANG (the time limit killed it), EXITED (a library
  call ended its host process without a result). An exception thrown by a library, or a non-zero exit code of a CLI, is NOT a finding: rejecting a
  boundary input is the expected way to handle it; whether it is the RIGHT rejection is for QA-attested checks.
* NONDETERMINISTIC (the same action twice gave different output, exit code, result or exception) is no generic oracle of FR-VR-34: a
  token, a clock or a sample is meant to change. It is a finding only for a command or function that the approved design (pure,
  without state effects: :func:`with_design`) or the manifest (``deterministic``) says always answers the same; for any other it is
  recorded as information among the unconfirmed. An output that a QA-attested check fixes is judged by that check.
* Recording: the trajectory stores non-finite floats and integers beyond 2**53 - 1 as tagged values (:func:`encode`), so every entry has a digest; the
  adapter still receives the real values.
* Confirmation: each hypothesis is re-derived on the recorded, hash-chained trajectory; a finding names its evidence entries and
  the reproduction action. The plan is every generated action; one above the action budget makes the exploration INCOMPLETE
  (UNVERIFIABLE, never PASS), and ``incomplete`` is then the reason with the planned and spent actions, else empty.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Callable, Mapping

from asmh.core.api import ValidationError, thaw
from asmh.verify.explorer_job import FORBIDDEN_KEYS, Recorder, _digest
from asmh.verify.jcs_values import decode, encode
from asmh.verify.journeys import route_defect
from asmh.verify.manifest import interface_state

PROFILE = "product_explorer_native"
NATIVE_KEYS = frozenset({"cli", "library", "channels"})
CLASSES = ("CRASH", "HANG", "EXITED", "NONDETERMINISTIC")
DEFAULT_BUDGET = 3000               # a bound for safety (about 70 commands), not the size of the plan
REPEATS = 2
UNSTATED = "information, no defect: neither the approved design nor the manifest says that it always answers the same"

CLI_ARGS = ([], ["--help"], ["--version"], ["--no-such-option"], [""], ["-"], ["x" * 4096])
CLI_STDIN = ("", " \n\t\n", "0", "-0", "1e308 1e308", "5e-324", "nan", "inf -inf", "1" * 400, "abc", "1\x00 2\x01",
             "１２３", " ".join(["7"] * 100_000), "\n" * 1000)
NOMINAL = {"double": 1.0, "int64": 1, "bool": False, "string": "a", "vector<double>": [1.0, 2.0], "vector<int64>": [1, 2],
           "vector<string>": ["a"]}
BOUNDARY = {
    "double": [0.0, -0.0, 1e308, -1e308, 5e-324, float("nan"), float("inf"), float("-inf")],
    "int64": [0, -1, 2 ** 63 - 1, -(2 ** 63)],
    "bool": [True, False],
    "string": ["", " ", "x" * 65536, "ü€\U0001F600", "a\x00b"],
    "vector<double>": [[], [0.0], [float("nan")], [float("inf"), float("-inf")], [1e308, 1e308], [float(i % 97) for i in range(10000)]],
    "vector<int64>": [[], [0], [2 ** 63 - 1, 1], [-(2 ** 63)]],
    "vector<string>": [[], [""], ["x" * 4096]],
}


def _words(i: Mapping) -> set[str]:
    """The names an approved interface gives its command or functions: whole, their first and last word, and without a namespace."""
    sig, sem = (i.get(k) if isinstance(i.get(k), Mapping) else {} for k in ("signature", "semantics"))
    said = [sig.get(k) for k in ("command", "operation", "function", "name", "symbol")] + [sem.get("operation"), i.get("name")]
    said += [s for k in ("symbols", "functions") for s in (sig.get(k) if isinstance(sig.get(k), (list, tuple)) else ())]
    said = [s.split("(")[0].strip() for s in said if isinstance(s, str)]
    return {w for s in said if s for w in (s, s.split()[0], s.split()[-1], s.split("::")[-1])}


def _typed(words) -> list[str]:
    """The fixed words a user types to reach a command: the program without its folder, interpreter or suffix, then every word up to
    the first option or placeholder."""
    out: list[str] = []
    for w in words:
        w = str(w)
        if not out:
            w = w.rsplit("/", 1)[-1]
            if re.fullmatch(r"(?:python|node|ruby|perl|bash|sh)[0-9.]*", w):
                continue
            w = re.sub(r"\.(?:py|sh|js|rb|pl)$", "", w)
        if not re.match(r"[A-Za-z0-9]", w) or out and re.fullmatch(r"[A-Z][A-Z0-9_]*(?:\.\.\.)?", w):
            break
        out.append(w)
    return out


def _runs(i: Mapping, argv) -> bool:
    """The interface's usage line (``numstat stats FILE``) starts with the words the manifest's command is run with."""
    sig = i.get("signature") if isinstance(i.get("signature"), Mapping) else {}
    mine = _typed(argv if isinstance(argv, (list, tuple)) else ())
    return bool(mine) and any(isinstance(u, str) and _typed(u.split())[:len(mine)] == mine for u in (sig.get("command"), sig.get("operation"), i.get("name")))


def with_design(manifest: Mapping, interfaces) -> dict:
    """The manifest with ``deterministic`` on every command and library function that the approved design declares pure: at least one
    interface names it, and every interface that does is pure and without state effects."""
    out, interfaces = copy.deepcopy(thaw(manifest)), [thaw(i) for i in interfaces or ()]
    itf = out.get("interfaces") if isinstance(out.get("interfaces"), Mapping) else {}
    lib = itf.get("library") if isinstance(itf.get("library"), Mapping) else {}
    for kinds, rows in ((("CLI_COMMAND",), itf.get("cli")), (("LIBRARY_API", "NUMERIC_ROUTINE"), lib.get("functions"))):
        named = [(i, _words(i), interface_state(i)) for i in interfaces if isinstance(i, Mapping) and i.get("kind") in kinds]
        for x in rows or []:
            if isinstance(x, dict):
                mine = {x.get("name"), x.get("symbol"), str(x.get("symbol")).split("::")[-1]}
                states = {state for i, words, state in named if mine & words or _runs(i, x.get("argv"))}
                x["deterministic"] = states == {"PURE"} or x.get("deterministic") is True
    return out


def native_inputs(manifest: Mapping) -> dict:
    """The job input: declared CLI command names and library functions (name, parameter types), each with whether it is said to be
    deterministic, and nothing else."""
    itf = manifest.get("interfaces") if isinstance(manifest.get("interfaces"), Mapping) else {}
    cli = [{"name": c["name"], "deterministic": c.get("deterministic") is True}
           for c in itf.get("cli") or [] if isinstance(c, Mapping) and isinstance(c.get("name"), str)]
    lib = itf.get("library") if isinstance(itf.get("library"), Mapping) else {}
    fns = [{"name": f["name"], "params": list(f.get("params") or []), "deterministic": f.get("deterministic") is True}
           for f in lib.get("functions") or [] if isinstance(f, Mapping) and isinstance(f.get("name"), str)]
    chans = [c for c in ((manifest.get("profile") or {}).get("adapters") or []) if c in ("CLI", "TEST_HOST")]
    return {"cli": cli, "library": fns, "channels": chans}


def deterministic(inputs: Mapping) -> set[str]:
    """The places (``cli:<command>``, ``call:<function>``) whose answers must not change. An input that does not say it of a surface
    is held to it (fail closed); the controller's own :func:`native_inputs` always says it."""
    return {f"{op}:{x.get('name')}" for op, k in (("cli", "cli"), ("call", "library")) for x in inputs.get(k) or []
            if isinstance(x, Mapping) and x.get("deterministic", True) is True}


def native_input_problems(inputs) -> list[str]:
    if not isinstance(inputs, Mapping):
        return ["job input must be an object"]
    out = [f"input key {k!r} is not a declared native surface" for k in inputs if k not in NATIVE_KEYS]

    def walk(v, path):
        if isinstance(v, Mapping):
            for k, x in v.items():
                if str(k).lower() in FORBIDDEN_KEYS:
                    out.append(f"{path}.{k}: {k!r} may not reach an exploration job")
                walk(x, f"{path}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{path}[{i}]")
    walk(inputs, "input")
    for f in inputs.get("library") or []:
        if not isinstance(f, Mapping) or any(t not in BOUNDARY for t in f.get("params") or []):
            out.append(f"library function {f!r}: parameter types must come from {sorted(BOUNDARY)}")
    return out


def generate(inputs: Mapping) -> list[dict]:
    """The deterministic action list (see the module docstring)."""
    acts: list[dict] = []
    if "CLI" in (inputs.get("channels") or []):
        for c in inputs.get("cli") or []:
            acts += [{"op": "cli", "command": c["name"], "args": list(a), "stdin": ""} for a in CLI_ARGS]
            acts += [{"op": "cli", "command": c["name"], "args": [], "stdin": s} for s in CLI_STDIN]
    if "TEST_HOST" in (inputs.get("channels") or []):
        for f in inputs.get("library") or []:
            ps = list(f.get("params") or [])
            if not ps:
                acts.append({"op": "call", "fn": f["name"], "args": []})
            for k, t in enumerate(ps):
                for v in BOUNDARY[t]:
                    args = [copy.deepcopy(NOMINAL[p]) for p in ps]
                    args[k] = copy.deepcopy(v)
                    acts.append({"op": "call", "fn": f["name"], "args": args})
    return acts


def _signature(o: Mapping):
    """What must be identical when the same action is repeated (timings and memory excluded)."""
    if "outcome" in o:                                                   # library call
        return (o.get("outcome"), _digest(o.get("result")) if o.get("outcome") == "RETURNED" else None, o.get("exception"),
                o.get("what"))
    return (o.get("exit_code"), o.get("signal"), o.get("stdout_digest"), o.get("timed_out"))


def _class_of(o: Mapping) -> str | None:
    if o.get("timed_out") or o.get("outcome") == "TIMEOUT":
        return "HANG"
    if o.get("crash") or o.get("outcome") == "CRASH":
        return "CRASH"
    if o.get("outcome") == "EXITED":
        return "EXITED"
    return None


def _where(a: Mapping) -> str:
    return f"{a.get('op')}:{a.get('command') or a.get('fn')}"


def confirm_native(hypotheses, recorder: Recorder) -> tuple[list[dict], list[dict]]:
    """Re-derive each hypothesis {class, at: [entry indices]} on the recorded trajectory."""
    if recorder.chain_problems():
        return [], [dict(h, reason="trajectory chain broken") for h in hypotheses]
    log = recorder.entries
    found, unconfirmed, seen = [], [], set()
    for h in hypotheses:
        idx = [i for i in h.get("at") or [] if isinstance(i, int) and 0 <= i < len(log)]
        cls = h.get("class")
        ok = False
        if idx and cls in ("CRASH", "HANG", "EXITED"):
            ok = all(_class_of(log[i]["observation"]) == cls for i in idx)
        elif len(idx) >= 2 and cls == "NONDETERMINISTIC":
            same_action = all(log[i]["action"] == log[idx[0]]["action"] for i in idx)
            ok = same_action and len({repr(_signature(log[i]["observation"])) for i in idx}) > 1
        if not ok:
            unconfirmed.append({"class": cls, "at": idx, "reason": "no oracle confirms it on the recorded observations"})
            continue
        a = log[idx[0]]["action"]
        key = (cls, _digest(a))
        if key in seen:
            continue
        seen.add(key)
        found.append({"class": cls, "where": _where(a), "mandatory": True, "route": route_defect(cls), "source": "native",
                      "evidence": [{"i": i, "digest": log[i]["digest"]} for i in idx],
                      "reproduction": [{"i": idx[0], "action": copy.deepcopy(a),
                                        "observation": copy.deepcopy(log[idx[0]]["observation"])}]})
    return found, unconfirmed


@dataclass
class NativeExploration:
    """One exploration of a CLI or library product over a controller recorder; ``run()`` returns the exploration record."""
    act: Callable[[dict], dict]
    inputs: Mapping
    budget: int = DEFAULT_BUDGET
    recorder: Recorder = field(init=False)

    def __post_init__(self):
        probs = native_input_problems(self.inputs)
        if probs:
            raise ValidationError(f"{PROFILE} job input refused: {probs[:5]}")
        self.inputs = copy.deepcopy(dict(self.inputs))
        self.recorder = Recorder(lambda a: encode(self.act(decode(a))))

    def run(self) -> dict:
        rec, hyps, changed, used, exhausted = self.recorder, [], [], 0, False
        fixed = deterministic(self.inputs)
        actions = generate(self.inputs)
        for a in actions:
            if used + REPEATS > self.budget:
                exhausted = True
                break
            at = []
            for _ in range(REPEATS):
                rec.act(encode(a), "native")
                at.append(len(rec.entries) - 1)
                used += 1
            obs = [rec.entries[i]["observation"] for i in at]
            classes = {_class_of(o) for o in obs} - {None}
            for c in classes:
                hyps.append({"class": c, "at": [i for i in at if _class_of(rec.entries[i]["observation"]) == c]})
            if not classes and len({repr(_signature(o)) for o in obs}) > 1:
                if _where(a) in fixed:
                    hyps.append({"class": "NONDETERMINISTIC", "at": at})
                else:
                    changed.append({"class": "NONDETERMINISTIC", "where": _where(a), "at": at, "reason": UNSTATED})
        findings, unconfirmed = confirm_native(hyps, rec)
        planned = len(actions) * REPEATS
        return {"profile": PROFILE, "inputs_digest": _digest(self.inputs), "complete": not exhausted or bool(findings),
                "incomplete": f"the native exploration spent its budget: {used} of {planned} planned actions done, {self.budget} allowed"
                if exhausted else "", "actions": len(rec.entries), "planned_actions": planned,
                "budget": self.budget, "trajectory_digest": rec.head, "findings": findings, "unconfirmed": unconfirmed + changed}
