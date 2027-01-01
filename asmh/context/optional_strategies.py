"""Optional context strategies: dual memory, error-recovery hints, event-driven reminders (S5.1.5; LLD C12.4; FR-CX-04 with A-P22-2;
P04 §2.3, §3.2, App K; P22 App C).

Each has its own optimisable key and is OFF unless the configuration switches it on (`settings`); the run's strategy record then names it, so
a comparison can tell the runs apart. Whether one helps is decided by an evaluation on the validation set, never here.

* Dual memory (`context.dual_memory`): every N turns the older conversation is replaced by an episodic summary and the last K turns word for
  word. The summary is made from the whole event history of the run each time, never from the summary before it, so errors do not add up.
* Hints (`context.error_recovery_hints`): a versioned text per diagnosis label (C13.10). The label is the controller's; an agent chooses none.
* Reminders (`context.reminders`): texts for the START of the next model turn, never part of a tool's output. Each is said once per run and
  occasion, and at most MAX_REMINDERS in a run. The key is true, or the numbers that differ from the defaults (REMINDER_NUMBERS, CR-0180).

Hints and reminders are marked as the harness's words and are written to no durable memory. Deterministic, without a model call. A reminder
is advice: it refuses nothing, and no control rests on what this module recognises in a command (the words of a command are the agent's)."""
from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE
from asmh.core.interfaces import ValidationError

PHASE = 5
NUMBERS_PHASE = 8                                            # CR-0180 point 2: tuned numbers belong to harness optimisation; before it, on or off
STORIES = ("S5.1.5",)
DUAL, HINTS, REMINDERS = "context.dual_memory", "context.error_recovery_hints", "context.reminders"
EVERY_N, KEEP_K = 20, 8                   # LLD C12.4 (TBC)
MAX_REMINDERS = 6                         # of one run (FR-CX-04: capped)
# CR-0180 (proposed): the numbers that the configuration may set, name -> (default, least, most)
REMINDER_NUMBERS: Mapping[str, tuple[float, float, float]] = {
    "edits_without_test": (10, 3, 40),    # tool calls since the first edit that no test followed
    "shallow": (2, 1, 10),                # checks that show no behaviour since the first edit, and no test
    "budget": (0.8, 0.5, 0.95)}           # share of the run's budget
SAME_ERROR = 3                            # results with the same error signature
MARK = "[asmh reminder"
HINTS_VERSION = "1"

HINT_TEXTS: Mapping[str, Mapping[str, str]] = {"1": {
    "COMPILE_ERROR": "Build the whole product once before you change more, and correct the first error it names; later ones often follow from it.",
    "SYNTAX_ERROR": "Read the file around the line the error names before you edit it again, and check that it parses before you run anything else.",
    "TEST_ASSERTION": "Compare the failing criterion word for word with what the product answers now, including edge values, before you change code.",
    "RUNTIME_EXCEPTION": "Start the product the way it is started for verification and repeat the failing request; correct the cause, not the message.",
    "TIMEOUT": "Find out what the command waits for. Give long steps a limit of their own and never leave a server running in the foreground.",
    "DEPENDENCY_RESOLUTION": "Check the lockfile and the approved registry before adding packages.",
    "ABI_OR_VERSION_CONFLICT": "Read which versions are installed and declared before you change either; do not mix versions of one library.",
    "PASS_TO_PASS_BROKEN": "Run the affected tests listed in the repair ticket before finishing.",
    "SCHEMA_INVALID": "Check your proposal against its schema (schema_only) and correct every finding before you submit it.",
    "INTERFACE_MISMATCH": "Compare every name, path, method, status and field you serve with the accepted interface contract.",
    "PERFORMANCE_TARGET_MISSED": "Measure first, on the input size the requirement names, and change the part that takes the time."}}

_TOOLS = {"write_file": "write", "edit_file": "edit", "read_file": "view"}
# a command that runs tests, and the forms that look like a check and test nothing
_TEST = re.compile(r"\b(?:pytest|unittest|tox|nox|ctest|jest|vitest|mocha|rspec|phpunit|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test\S*|(?:go|cargo|mvn|gradlew?|"
                   r"dotnet|swift|make|bazel)\s+(?:\S+\s+)?(?:test|check)\b)|\btests?/\S+\.\w+|\b(?:run[-_])?tests?\.sh\b")
_SHALLOW = re.compile(r"(?:^|\s)(?:--help|--version|-h)(?=\s|$|[;&|])|\bpy_compile\b|\bcompileall\b|\bbash\s+-n\b|\bnode\s+--check\b|\btsc\b[^;&|]*--noEmit\b"
                      r"|\b(?:cargo|go)\s+(?:check|vet)\b|(?:^|[;&|]\s*)(?:stat|test\s+-[efdxs]|\[{1,2}\s+-[efdxs])\s")
_NO_RUN = re.compile(r"--(?:collect-only|co|listTests|list|dry-run|no-run)\b")
_VALIDATOR = re.compile(r"(?:^|[/_.-])(?:validat\w*|verif\w*|check\w*|eval\w*|grade\w*|scor\w*|judge\w*)(?=[/_.-]|$)", re.I)
_BENCH = re.compile(r"\b(?:bench\w*|hyperfine|timeit|perf\s+stat|wrk|ab\s+-n|locust|k6)\b", re.I)
_GOLDEN = re.compile(r"golden|baseline|reference|expected|compar\w*|--threshold|assert", re.I)
_ERROR = re.compile(r"\b\w*(?:error|exception|failed|failure|fatal|panic|traceback|denied|not found|refused)\b", re.I)


def reminder_numbers(value: Any) -> dict[str, float]:
    """All numbers of the reminders for a value of `context.reminders` that switches them on."""
    given = {} if value is True else value
    if not isinstance(given, Mapping) or value == {} or set(given) - set(REMINDER_NUMBERS):
        raise ValidationError(f"{REMINDERS} is true or false, or some of the numbers {sorted(REMINDER_NUMBERS)}")
    out = {k: d for k, (d, _, _) in REMINDER_NUMBERS.items()}
    for k, v in given.items():
        default, least, most = REMINDER_NUMBERS[k]
        if type(v) is not type(default) or not least <= v <= most:
            raise ValidationError(f"{REMINDERS}: {k} is a {type(default).__name__} from {least} to {most}, not {v!r}")
        out[k] = v
    return out


def settings(config: Mapping[str, Any], *, guard: bool, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The strategies the configuration switches on, {} for none: a key is true, or for dual memory {"every_n", "keep_k"}."""
    out: dict[str, Any] = {}
    for key in (HINTS, REMINDERS, DUAL):
        v = config.get(key, False)
        if v is False:
            continue
        if key == DUAL:
            v = {} if v is True else v
            if not isinstance(v, Mapping) or set(v) - {"every_n", "keep_k"}:
                raise ValidationError(f"{DUAL} is true, false or {{every_n, keep_k}}")
            v = {"every_n": EVERY_N, "keep_k": KEEP_K, **v}
            if any(isinstance(n, bool) or not isinstance(n, int) or n < 1 for n in v.values()) or v["keep_k"] >= v["every_n"]:
                raise ValidationError(f"{DUAL}: whole numbers of turns, with keep_k below every_n")
            if not guard:
                raise ValidationError(f"{DUAL} replaces older messages, which only the context guard does (context.guard; CR-0102: off for now)")
        elif key == REMINDERS:
            numbers = reminder_numbers(v)
            v = True if numbers == reminder_numbers(True) else numbers                      # the defaults are one setting, however they are written
            if v is not True and phase < NUMBERS_PHASE:
                raise ValidationError(f"{REMINDERS}: other numbers than the usual ones are available from phase {NUMBERS_PHASE} (this plane: phase {phase}); before, it is true or false")
        elif v is not True:
            raise ValidationError(f"{key} is true or false")
        out[key.partition(".")[2]] = v
    if out and phase < PHASE:
        raise ValidationError(f"{sorted(out)}: optional context strategies are available from phase {PHASE} (this plane: phase {phase})")
    if out.get("error_recovery_hints"):
        out["hints_version"] = HINTS_VERSION
    return out


# ------------------------------------------------------------------------------------------------ dual memory
def turns(messages: Sequence[Mapping[str, Any]]) -> list[int]:
    """Where each turn of the model begins, after the task."""
    return [i for i, m in enumerate(messages) if i and m.get("role") == "assistant"]


def dual_memory_bundle(messages: Sequence[Mapping[str, Any]], *, every_n: int = EVERY_N, keep_k: int = KEEP_K) -> dict[str, int] | None:
    """What the memory is made of once `every_n` turns are full, {"summary_to": messages before the last `keep_k` turns, "upto": the message
    the next turn is asked with}; None between two points. The summary covers the history from the start each time."""
    at = turns(messages)
    if not at or len(at) % every_n or len(at) <= keep_k:
        return None
    return {"summary_to": at[-keep_k], "upto": len(messages)}


# ------------------------------------------------------------------------------------------------ hints
def recovery_hint(diagnosis: Mapping[str, Any] | None, *, hints_version: str = HINTS_VERSION) -> dict[str, str] | None:
    """{"id", "label", "text"} for the first label, in the diagnosis' own order, that a rule or a person gave and that has a text; or None. A
    classifier's label drives no recovery (C13.10), so it gives no hint."""
    texts = HINT_TEXTS.get(hints_version)
    if texts is None:
        raise ValidationError(f"no hint texts of version {hints_version!r}")
    for x in (diagnosis or {}).get("labels") or ():
        if x.get("source") in ("RULE", "HUMAN") and x.get("label") in texts:
            return {"id": f"HINT-{hints_version}-{x['label']}", "label": x["label"], "text": f"[asmh hint {hints_version}: {x['label']}] {texts[x['label']]}"}
    return None


# ------------------------------------------------------------------------------------------------ reminders
def _signature(text: str) -> str | None:
    """The last line of a result that names an error, without what changes from try to try (numbers, addresses, times)."""
    lines = [x.strip() for x in text[-20_000:].splitlines() if _ERROR.search(x[:2000])]
    return re.sub(r"0x[0-9a-f]+|\d+", "#", " ".join(lines[-1][:300].split())) if lines else None


def reminders(run_events: Sequence[Mapping[str, Any]], *, already_sent: Sequence[str] = (), task: str = "",
              numbers: Mapping[str, float] | None = None) -> list[dict[str, str]]:
    """The reminders due at the start of the next model turn: [{"key", "text"}], none whose key is in `already_sent`, and never more than
    MAX_REMINDERS in the run. `run_events`, oldest first: {"kind": "call", "tool", "args", "text", "error"} (a call that ran, with its result),
    {"kind": "refused"} (a call the policy refused), {"kind": "compacted"}, {"kind": "budget", "used": 0..1}. `task`: the run's task, which
    names the evaluator the work is judged by. `numbers`: of `reminder_numbers`; the defaults if none are given."""
    n = numbers or reminder_numbers(True)
    due: dict[str, str] = {}
    edits_since, looked, own_files, seen_errors, edited = 0, 0, {}, {}, False
    compactions = refusals = 0
    for e in run_events:
        kind = e.get("kind")
        if kind == "compacted":
            compactions += 1
            due[f"CONTEXT_COMPACTED/{compactions}"] = ("Your older messages were shortened. The task above is unchanged: its objective, acceptance criteria and "
                                                       "constraints all still hold. Read them again before you go on.")
        elif kind == "refused":
            refusals += 1
            if refusals >= 2:
                due["CONSTRAINT_RISK"] = ("The policy refused several of your calls. A refused way stays refused: go back to the constraints of the task and choose "
                                          "one that they allow.")
        elif kind == "budget" and float(e.get("used") or 0) >= n["budget"]:
            due["BUDGET_80"] = f"More than {round(n['budget'] * 100)}% of this run's budget is used. Finish and test what the acceptance criteria need; start nothing else."
        if kind != "call":
            continue
        tool = _TOOLS.get(str(e.get("tool")), str(e.get("tool")))
        args = e.get("args") or {}
        argv = args.get("argv")
        command = str(args.get("command") or (argv[-1] if isinstance(argv, (list, tuple)) and argv else "")) if tool == "shell" else ""
        if tool in ("write", "edit"):
            path = str(args.get("path") or "")
            own_files[path] = str(args.get("content") or "")
            edited = True
        shallow = bool(command) and (bool(_SHALLOW.search(command)) or bool(_NO_RUN.search(command)))
        tested = bool(command) and bool(_TEST.search(command)) and not shallow
        if tested:
            edited, edits_since, looked = False, 0, 0
        elif edited:
            edits_since += 1
            if edits_since >= n["edits_without_test"]:
                due["EDIT_WITHOUT_TEST"] = f"You changed files and ran no test in {n['edits_without_test']} calls since. Run the tests of what you changed now."
            looked += shallow
            if looked >= n["shallow"]:
                due["SHALLOW_VALIDATION"] = ("A help text, a file that exists or code that compiles shows no behaviour. Exercise the acceptance criteria: start the "
                                             "product and check its answers.")
        for path in own_files if command else ():
            name = path.rsplit("/", 1)[-1]
            if not name or name not in command:
                continue
            if _VALIDATOR.search(name) and not _TEST.search(path) and name not in task:
                due["PROXY_VALIDATOR"] = (f"{name} is a validator you wrote yourself. That it passes says nothing about the evaluator the task names: use that one, or "
                                          "check the acceptance criteria directly.")
        if command and _BENCH.search(command):
            ran = [c for p, c in own_files.items() if p.rsplit("/", 1)[-1] and p.rsplit("/", 1)[-1] in command]
            if not _GOLDEN.search(command) and not any(_GOLDEN.search(c) for c in ran):
                due["BENCHMARK_WITHOUT_GOLDEN"] = ("A measurement alone shows no correct result. Compare the output with a known-good one (a golden file, the unchanged "
                                                   "version) in the same run, and the time with the target.")
        if e.get("error") and (sig := _signature(str(e.get("text") or ""))) is not None:
            seen_errors[sig] = seen_errors.get(sig, 0) + 1
            if seen_errors[sig] >= SAME_ERROR:
                due[f"SAME_ERROR/{sig[:80]}"] = (f"The same error came back {SAME_ERROR} times: \"{sig[:160]}\". Do not try the same thing again: find its cause, or take "
                                                 "another way.")
    room = max(0, MAX_REMINDERS - len(set(already_sent)))
    return [{"key": k, "text": f"{MARK}] {t}"} for k, t in due.items() if k not in set(already_sent)][:room]


class Reminders:
    """The reminders of ONE run: the runtime tells what happened, `turn_preamble()` gives the texts for the start of the next model turn (as
    asmh.context.loop does for the loop warning). `sent` is what the run's record names."""

    def __init__(self, strategy: Mapping[str, Any], *, task: str = ""):
        value = (strategy.get("optional") or {}).get("reminders")
        self.on = value is True or isinstance(value, Mapping)
        self.numbers = reminder_numbers(value) if self.on else None
        self.task, self.events, self.sent = task, [], []

    def happened(self, kind: str, **facts: Any) -> None:
        if self.on:
            self.events.append({"kind": kind, **facts})

    def turn_preamble(self) -> list[str]:
        out = reminders(self.events, already_sent=self.sent, task=self.task, numbers=self.numbers) if self.on and len(self.sent) < MAX_REMINDERS else []
        self.sent += [r["key"] for r in out]
        return [r["text"] for r in out]


__all__ = ["HINTS_VERSION", "HINT_TEXTS", "MAX_REMINDERS", "Reminders", "REMINDER_NUMBERS", "dual_memory_bundle", "recovery_hint", "reminder_numbers", "reminders", "settings"]
