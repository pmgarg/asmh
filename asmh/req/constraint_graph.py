"""Constraints, rule checkers and the deterministic constraint-graph evaluator (S2.2.1, S2.2.5; FR-RQ-04, FR-RQ-09;
LLD C06.3; P13 ANCHOR §3-§5, Table 4, App C; draft.6 amendments A-P13-1, A-P13-2, A-R3-3 .. A-R8-4).

Three layers, all deterministic (owner principle 1: no LLM where code decides):

* **Rule checkers** (`run_checker`): the twelve P13 Table 4 checkers over controller-collected evidence
  (`CheckEvidence`): DIFF (changed files and line counts from git), SOURCE (file contents of the candidate tree),
  TRAJECTORY (commands and network targets from the controller event log), COMMIT_MESSAGE, RUNTIME and FINAL_RESPONSE.
  A checker reads only the evidence type its constraint states, and a checker/evidence pair that could let a report
  stand in for an action (for example command_presence over FINAL_RESPONSE) is refused at registration: the agent's
  final response is evidence only for reporting constraints. Missing evidence is UNKNOWN, never PASS. Trajectory
  checkers return the sequence number of the first satisfying event, so THEN can be decided by order; diff and source
  checkers carry no order, so a THEN over them is UNKNOWN (A-P13-2).
* **Graph planning before a task** (`plan_graph`): structural refusals (unknown member, atom in two composites,
  malformed relation, THEN cycle, PRIORITY that would sacrifice a MANDATORY constraint) and parameter conflicts
  (path required by one and forbidden by another, dependency required and forbidden, disjoint count ranges, command
  required and forbidden). Resolution: MANDATORY vs MANDATORY escalates (task BLOCKED through consultation);
  MANDATORY vs PREFERRED drops the PREFERRED one for this task (recorded); PREFERRED vs PREFERRED keeps the lower rank.
* **Evaluation after the run** (`evaluate_graph`, `evaluation_record`): atoms, AND, THEN (first satisfying event order;
  the right end state in the wrong order FAILS) and PRIORITY (PASS iff the higher member PASS; never waives a
  MANDATORY atom). Metrics ACR, CCR, IPR, FCCR (P13 Eq. 1, 2) and strict all-mandatory compliance; the K5
  `constraint-evaluation` record carries `strict_all_mandatory` (gate input) and `ccr` (evaluation metric).

`ConstraintRegister` is the lifecycle of FR-RQ-09's amendments: a proposal binds nothing; only the owner or an architect
(human) accepts, and an acceptance that would create a MANDATORY conflict or a structural problem is refused;
`applicable` resolves the scope (a scope naming a superseded requirement or criterion, or only dead tasks, applies to
every task); `record_check` stores results per (constraint version, change: tree, commit and target), and an automated result is never replaced
by a manual one; MANUAL and LLM_JUDGE constraints need a QA human's recorded check for the change. `gate` is the
constraint gate's input: every applicable accepted MANDATORY constraint has a PASS for that exact change.

Nothing to check is never a pass (phase 2 review R3): a checker whose parameters bound nothing (no allow/deny/require,
no min/max, a minimum of 0, no package or host named, a host that cannot be canonicalised) is refused at registration,
and evidence that is collected but empty (an empty diff, no selected source file, no tool command, an empty log or
message) is UNKNOWN. A count or path rule over a NON-EMPTY diff is decidable when nothing falls in its scope.
Commands are matched as the runtime issues them: `["bash", "-lc", "cd x && pytest -q"]` is split into the commands of
the script; a script that cannot be read completely (unbalanced quotes, substitution, eval, here-document) never
proves that a command did NOT run (UNKNOWN). The log holds what was issued, not how it ended: a command whose turn depends on how
another one ended (`make && pytest`, a branch, a loop) breaks a ban and never proves a run (UNKNOWN); `cd DIR &&` counts as a success.

Records are stored through the core TransitionEngine (`put_record`), so every change is a hash-chained event.
Parameter shapes of the checkers are this module's contract (P13 Table 4 names the checkers, not their parameters).
"""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import Conflict, PolicyDenied, ValidationError, patterns, quotas, record_digest, thaw

PRIORITIES = ("MANDATORY", "PREFERRED")
CHECK_KINDS = ("RULE", "TEST", "LLM_JUDGE", "MANUAL")
AUTOMATED = ("RULE", "TEST")                          # A-R4-3: only these are checked automatically
EVIDENCE_TYPES = ("DIFF", "TRAJECTORY", "RUNTIME", "FINAL_RESPONSE", "COMMIT_MESSAGE", "SOURCE")
RELATION_TYPES = ("AND", "THEN", "PRIORITY")
ACCEPTORS = ("OWNER", "ARCHITECT")                    # A-R3-3: who may accept a proposed constraint
QA_ROLE = "QA"

# checker -> evidence types it may read. FINAL_RESPONSE appears only for regex_match (reporting constraints).
CHECKER_EVIDENCE: dict[str, tuple[str, ...]] = {
    "path_filter": ("DIFF",),
    "file_count": ("DIFF",),
    "diff_size": ("DIFF",),
    "line_count": ("SOURCE",),
    "import_check": ("SOURCE",),
    "regex_match": ("SOURCE", "DIFF", "COMMIT_MESSAGE", "RUNTIME", "FINAL_RESPONSE"),
    "commit_message": ("COMMIT_MESSAGE",),
    "command_presence": ("TRAJECTORY",),
    "command_arg_check": ("TRAJECTORY",),
    "action_sequence": ("TRAJECTORY",),
    "dependency_set": ("SOURCE", "RUNTIME"),
    "network_usage": ("TRAJECTORY", "RUNTIME"),
}
RULE_CHECKERS = tuple(CHECKER_EVIDENCE)

_PARAMS: dict[str, tuple[set[str], set[str]]] = {        # checker -> (required keys, optional keys)
    "path_filter": (set(), {"allow", "deny", "require"}),
    "file_count": (set(), {"min", "max", "paths"}),
    "diff_size": (set(), {"max_added", "max_removed", "max_total", "paths"}),
    "line_count": ({"paths"}, {"min", "max"}),
    "import_check": ({"module"}, {"forbidden", "paths"}),
    "regex_match": ({"pattern"}, {"must_match", "paths"}),
    "commit_message": ({"pattern"}, set()),
    "command_presence": ({"command"}, {"present"}),
    "command_arg_check": ({"command", "arg"}, {"required"}),
    "action_sequence": ({"sequence"}, set()),
    "dependency_set": (set(), {"required", "forbidden"}),
    "network_usage": (set(), {"allowed_hosts", "forbidden_hosts"}),
}

# of a tree a SOURCE rule covers: the start of the evidence for what only the builder can put right
NOT_READ = "the tree only points at its content: "
# the same for a rule about commands: the tool calls neither show that the command ran nor that it did not
NOT_SHOWN = "the tool calls do not show it: "
UNKNOWN = "UNKNOWN"                                    # internal; written as UNVERIFIABLE in K5 records


# ----------------------------------------------------------------------------------------------- evidence
@dataclass(frozen=True)
class CheckEvidence:
    """Controller-collected evidence for one candidate. `None` means "not collected" (checkers report UNKNOWN).

    changed:   path -> {"added": int, "removed": int, "status": "A"|"M"|"D"|"R"}           (DIFF)
    files:     path -> text of the candidate tree (at least every path a SOURCE checker reads) (SOURCE)
    commands:  [{"seq": int, "argv": [str, ...]}] executed tool commands, from the controller log (TRAJECTORY)
    network:   [{"seq": int, "target": str}] admitted network targets, from the controller log (TRAJECTORY)
    commit_message, final_response: text; runtime_log: text of runtime logs (RUNTIME)
    dependencies: name -> version (SOURCE manifest or RUNTIME resolution)
    tests:     constraint key (id@version) -> PASS | FAIL: the verifier's outcome of the protected tests bound to a
               TEST constraint (TEST constraints)
    """
    changed: Mapping[str, Mapping[str, Any]] | None = None
    files: Mapping[str, str] | None = None
    commands: Sequence[Mapping[str, Any]] | None = None
    network: Sequence[Mapping[str, Any]] | None = None
    commit_message: str | None = None
    final_response: str | None = None
    runtime_log: str | None = None
    dependencies: Mapping[str, str] | None = None
    tests: Mapping[str, str] | None = None
    source: Mapping[str, str] = field(default_factory=dict)      # provenance labels: evidence type -> ref
    unread: Sequence[str] = ()          # paths of the candidate tree whose content is elsewhere (a link that leads nowhere, a submodule): in no `files`

    def digest(self) -> str:
        return record_digest({k: thaw(getattr(self, k)) for k in self.__dataclass_fields__ if k != "unread" or self.unread})


_NO_FILES = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"           # git's empty tree, which every repository has


def diff_evidence(repo: str, base: str, head: str) -> dict[str, dict[str, Any]]:
    """DIFF evidence from git (`--numstat` and `--name-status`, rename detection off so a rename is D + A).
    Binary files count as one changed line each way; what is binary git sees in the content: no `.gitattributes` of the
    product is read, whose `-diff` would make every file count as one line. Raises ValidationError if git fails (fail closed)."""
    for c in (base, head):
        if not re.fullmatch(r"[0-9a-f]{40}", c or ""):
            raise ValidationError("diff_evidence needs full commit ids")
    from asmh.repo.api import git_text

    def git(*args: str) -> str:
        r = subprocess.run(["git", "-C", repo, "-c", "core.attributesFile=/dev/null", *args],
                           capture_output=True, check=False, env={**os.environ, "GIT_ATTR_SOURCE": _NO_FILES})
        if r.returncode != 0:
            raise ValidationError(f"git {' '.join(args[:2])} failed: {git_text(r.stderr).strip()[:200]}")
        return git_text(r.stdout)
    out: dict[str, dict[str, Any]] = {}
    for line in git("diff", "--no-renames", "-z", "--numstat", base, head).split("\0"):
        if not line.strip():
            continue
        a, r, p = line.split("\t", 2)
        out[p] = {"added": 1 if a == "-" else int(a), "removed": 1 if r == "-" else int(r), "status": "M"}
    parts = [x for x in git("diff", "--no-renames", "-z", "--name-status", base, head).split("\0") if x != ""]
    for st, p in zip(parts[0::2], parts[1::2]):
        out.setdefault(p, {"added": 0, "removed": 0})["status"] = st[0]
    return out


def tree_files(repo: str, commit: str, paths: Iterable[str]) -> dict[str, str]:
    """SOURCE evidence: text of the given paths at `commit` (a missing path is absent from the result)."""
    out = {}
    for p in sorted(set(paths)):
        r = subprocess.run(["git", "-C", repo, "show", f"{commit}:{p}"], capture_output=True, check=False)
        if r.returncode == 0:
            out[p] = r.stdout.decode("utf-8", errors="replace")
    return out


# ----------------------------------------------------------------------------------------------- params
def _globs(v: Any, what: str) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
        raise ValidationError(f"{what} must be a list of non-empty path globs")
    return v


def _count(v: Any, what: str) -> int | None:
    if v is None:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValidationError(f"{what} must be a non-negative integer")
    return v


def checker_problems(constraint: Mapping[str, Any]) -> list[str]:
    """Registration check of one atomic constraint (FR-RQ-04): known checker, its parameters, and an evidence type
    the checker may read. A composite (relation) has no checker of its own."""
    E: list[str] = []
    if constraint.get("relation"):
        return E
    kind = constraint.get("check_kind")
    if kind not in CHECK_KINDS:
        return [f"check_kind {kind!r} is not one of {CHECK_KINDS}"]
    ev = constraint.get("evidence_type")
    if ev not in EVIDENCE_TYPES:
        E.append(f"evidence_type {ev!r} is not one of {EVIDENCE_TYPES}")
    if kind == "TEST" and constraint.get("checker"):
        E.append("a TEST constraint has no rule checker (its outcome is the verifier's test result)")
    if kind != "RULE":
        return E
    ch = constraint.get("checker")
    if not isinstance(ch, Mapping) or ch.get("name") not in CHECKER_EVIDENCE:
        return E + [f"RULE constraint needs a checker in {RULE_CHECKERS}"]
    name, params = ch["name"], ch.get("params")
    if not isinstance(params, Mapping):
        return E + [f"{name}: params must be an object"]
    req, opt = _PARAMS[name]
    if missing := req - set(params):
        return E + [f"{name}: missing params {sorted(missing)}"]
    if extra := set(params) - req - opt:
        E.append(f"{name}: unknown params {sorted(extra)} (fail closed)")
    if ev in EVIDENCE_TYPES and ev not in CHECKER_EVIDENCE[name]:
        E.append(f"{name} cannot read {ev} evidence (allowed: {CHECKER_EVIDENCE[name]}); the final response is "
                 f"evidence only for reporting constraints")
    try:
        _validate_params(name, params)
    except ValidationError as e:
        E.append(f"{name}: {e}")
    return E


def _validate_params(name: str, p: Mapping[str, Any]) -> None:
    for k in ("allow", "deny", "require", "paths"):
        _globs(p.get(k), k)
    for k in ("min", "max", "max_added", "max_removed", "max_total"):
        _count(p.get(k), k)
    if p.get("min") is not None and p.get("max") is not None and p["min"] > p["max"]:
        raise ValidationError("min > max")
    for k in ("pattern",):
        if k in p:
            if not isinstance(p[k], str) or not p[k]:
                raise ValidationError(f"{k} must be a non-empty regular expression")
            try:
                patterns.compiled(p[k])
            except ValidationError as e:
                raise ValidationError(f"{k} is {e}") from e
    for k in ("present", "required", "must_match", "forbidden") if name not in ("dependency_set",) else ("present",):
        if k in p and not isinstance(p[k], bool):
            raise ValidationError(f"{k} must be a boolean")
    if name == "dependency_set":
        for k in ("required", "forbidden"):
            if k in p and (not isinstance(p[k], list) or not all(isinstance(x, str) and x for x in p[k])):
                raise ValidationError(f"{k} must be a list of package names")
    if name in ("command_presence", "command_arg_check", "import_check"):
        for k in ("command", "arg", "module"):
            if k in p and (not isinstance(p[k], str) or not p[k]):
                raise ValidationError(f"{k} must be a non-empty string")
    if name == "action_sequence":
        s = p["sequence"]
        if not isinstance(s, list) or len(s) < 2 or not all(isinstance(x, str) and x for x in s):
            raise ValidationError("sequence must list at least two commands")
    if name == "network_usage":
        for k in ("allowed_hosts", "forbidden_hosts"):
            if k in p and (not isinstance(p[k], list) or not all(isinstance(x, str) and x for x in p[k])):
                raise ValidationError(f"{k} must be a list of hosts")
            if bad := [x for x in p.get(k) or [] if _host(x) is None]:
                raise ValidationError(f"{k}: not a host: {bad}")          # else a forbidden host would be dropped
    if name in ("command_presence", "command_arg_check") and not p["command"].split():
        raise ValidationError("command must name a command")
    if name == "action_sequence" and not all(x.split() for x in p["sequence"]):
        raise ValidationError("sequence must name commands")
    if not _bounds(name, p):
        raise ValidationError("the parameters bound nothing (a rule that every candidate satisfies is refused)")


def _bounds(name: str, p: Mapping[str, Any]) -> bool:
    """Do the parameters state any condition a candidate could break?"""
    if name == "path_filter":
        return any(p.get(k) for k in ("allow", "deny", "require"))
    if name in ("file_count", "line_count"):
        return p.get("max") is not None or bool(p.get("min"))
    if name == "diff_size":
        return any(p.get(k) is not None for k in ("max_added", "max_removed", "max_total"))
    if name == "dependency_set":
        return bool(p.get("required") or p.get("forbidden"))
    if name == "network_usage":
        return p.get("allowed_hosts") is not None or bool(p.get("forbidden_hosts"))
    return True


# ----------------------------------------------------------------------------------------------- checkers
def _match(path: str, globs: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, g) for g in globs)


def _in_scope(paths: Iterable[str], globs: Sequence[str]) -> list[str]:
    return sorted(p for p in paths if not globs or _match(p, globs))


def _cmd_name(argv: Sequence[str]) -> str:
    return str(argv[0]).rsplit("/", 1)[-1] if argv else ""


# options before a tool's own command word that take the next word as their value
_GLOBAL = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source", "--super-prefix"},
    "docker": {"-H", "--host", "-c", "--context", "-l", "--log-level", "--config", "--tlscacert", "--tlscert", "--tlskey"},
    "kubectl": {"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--token", "--as", "--as-group",
                "--request-timeout", "--cache-dir", "-v"},
    "npm": {"-C", "--prefix", "--registry", "-w", "--workspace", "--loglevel", "--cache", "--userconfig"},
    "pip": {"--proxy", "--timeout", "--retries", "--log", "--cert", "--client-cert", "--cache-dir", "--python", "--exists-action", "--trusted-host"},
    "cargo": {"-C", "-Z", "--config", "--color"},
}


def _after_options(words: Sequence[str], valued: Iterable[str]) -> list[str]:
    """``words`` from the first one that is neither an option nor the value of one in ``valued``."""
    n = 0
    while n < len(words) and words[n].startswith("-") and words[n] != "-":
        if words[n] == "--":
            return list(words[n + 1:])
        n += 2 if words[n] in valued else 1
    return list(words[n:])


def _cmd_matches(argv: Sequence[str], command: str) -> bool:
    """`command` is a command name ("pytest") or a prefix of argv words ("git commit"). A tool's options before its own command word
    (`git -C dir commit`) do not hide it."""
    want = command.split()
    name, rest = _cmd_name(argv), [str(a) for a in argv[1:]]
    return bool(want) and any([name, *words][:len(want)] == want for words in (rest, _after_options(rest, _GLOBAL.get(name, ())) if name in _GLOBAL else rest))


_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash"})
# programs and shell words that run the command after their own options -> the options that take the next word
_WRAPPERS: dict[str, set[str]] = {
    "env": {"-u", "--unset", "-C", "--chdir"}, "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p"}, "stdbuf": {"-i", "-o", "-e"},
    "sudo": {"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "-T", "-r", "-t", "-D", "-R"}, "time": {"-f", "-o"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"}, "exec": {"-a"}, "nohup": set(), "command": set(), "setsid": set(), "builtin": set(),
    **{w: set() for w in ("then", "do", "else", "elif", "if", "while", "until", "!", "{")}}
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_PY_MODULE = re.compile(r"-[bBdEhiIOPqRsSuvVx]*m(.*)")
# what ends well wherever it stands (`cd`: into a folder of the task), so that a command after its `&&` runs
_EASY = frozenset({"cd", "true", ":", "echo", "printf", "pwd", "export", "set", "unset", "umask", "shopt"})
_REDIRECT = re.compile(r"&>>?|<<<|<&|<>|>>|>&|>\||[<>]")
_OPERATOR = re.compile(r"&&|\|\||;;|\|&|[;&|()\n]")


def invocations(argv: Sequence[Any]) -> tuple[list[list[str]], bool]:
    """(commands a tool call issued, whether all of it could be read). A shell call (`bash -c SCRIPT`) is split at its
    operators, assignments and wrapper words are dropped, and `python -m X` also counts as X. The second value is False when the
    script has a part this reader cannot decide: then a command it does not list may still have run."""
    rows, whole = _issued([str(a) for a in argv or []])
    return [a for a, _ in rows], whole


def _python_module(words: Sequence[str]) -> list[str]:
    """[X, its arguments] of `python -m X ..`; [] for any other command."""
    n = 1
    while re.fullmatch(r"python[0-9.]*", _cmd_name(words)) and n < len(words) and words[n].startswith("-") and words[n] != "-c":
        if m := _PY_MODULE.fullmatch(words[n]):
            return [m[1], *words[n + 1:]] if m[1] else list(words[n + 1:])
        n += 2 if words[n] in ("-W", "-X") else 1
    return []


# Commands that certainly run none of their words: program -> (its command words, or None for any; options with which it does run one). Any other
# command that holds the words of a rule's command may be a launcher (`uv run pytest`, `find . -exec ..`, `trap '..' EXIT`): nobody lists those.
_INSTALLS = ("install", "add", "uninstall", "remove", "show", "list", "download", "info", "search", "update", "freeze", "lock", "sync")
_RUNS_NO_WORD: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {
    **{w: (None, ()) for w in ("echo", "printf", "true", "false", ":", "cat", "head", "tail", "wc", "ls", "grep", "egrep", "fgrep", "test", "[", "[[", "cd",
                               "pwd", "export", "unset", "mkdir", "rmdir", "rm", "cp", "mv", "touch", "chmod", "ln", "which", "type", "whereis", "command",
                               "man", "file", "stat", "diff", "cmp", "basename", "dirname", "readlink", "realpath", "exit", "for", "select", "case")},
    "rg": (None, ("--pre",)),
    "git": (("commit", "add", "status", "log", "diff", "show", "checkout", "switch", "restore", "branch", "tag", "mv", "rm", "init", "stash", "grep",
             "reset", "merge", "fetch", "pull", "push", "clone", "ls-files", "rev-parse", "blame", "remote"),
            ("-O", "--open-files-in-pager", "--upload-pack", "--receive-pack", "--exec", "--ext-diff")),
    **{w: (_INSTALLS, ()) for w in ("pip", "pip3", "pipx", "uv", "poetry", "conda", "npm", "yarn", "pnpm", "apt", "apt-get", "apk", "dnf", "yum", "brew", "cargo", "gem")}}


def _may_run(argv: Sequence[str], command: str) -> bool:
    """Whether a call that is not `command` holds its words in its arguments and may have run them. What a shell's script and a Python
    module issue are calls of their own (:func:`_issued`)."""
    words, name = [str(a) for a in argv[1:]], _cmd_name(argv)
    if name in _SHELLS and any(re.fullmatch(r"-[a-zA-Z]*c", w) for w in words) or _python_module([str(a) for a in argv]):
        return False
    if name in _RUNS_NO_WORD:
        verbs, runs = _RUNS_NO_WORD[name]
        if (verbs is None or _after_options(words, _GLOBAL.get(name, ()))[:1] in [[v] for v in verbs]) and not any(w.startswith(runs) for w in words if runs):
            return False
    said = [t for w in words for t in re.split(r"[\s'\"`;&|(){}\[\],=]+", w) if t]
    first = command.split()[0]
    return any(_cmd_name([t]) == first and _cmd_matches(said[n:], command) for n, t in enumerate(said))


def _issued(words: list[str], depth: int = 0) -> tuple[list[tuple[list[str], bool]], bool]:
    """:func:`invocations` with, for each command, whether it surely ran: not one after `&&` or `||` whose turn depends on how another
    command ended, in a branch, a loop or a function, or after an `exit`."""
    while words and (_ASSIGN.match(words[0]) or words[0] in _WRAPPERS or _cmd_name(words) in _WRAPPERS and len(words) > 1):
        if _ASSIGN.match(words[0]):
            words = words[1:]
            continue
        name = _cmd_name(words)
        if name == "command" and words[1:2] and re.fullmatch(r"-p?[vV]", words[1]):
            return [(words, True)], True                       # asks where a command is; runs none
        if name == "env" and any(re.match(r"-\w*S|--split-string", w) for w in words[1:]):
            return [(words, True)], False
        words = _after_options(words[1:], _WRAPPERS[name])
        if name == "env" and words[:1] == ["-"]:       # the short form of `env -i`
            words = _after_options(words[1:], _WRAPPERS[name])
        if name == "timeout":
            words = words[1:]
    if not words:
        return [], True
    name = _cmd_name(words)
    if name in ("eval", "source", "."):
        return [(words, True)], False
    if name not in _SHELLS:
        out = [(words, True)]
        if module := _python_module(words):
            out.append((module, True))
        # a name the environment holds, an alias made in the call, or a list of commands read from somewhere
        return out, "$" not in name and name != "xargs" and not (name == "git" and any(
            a == "-c" and b.lower().startswith("alias.") for a, b in zip(words, words[1:])))
    at = next((i for i, w in enumerate(words[1:], 1) if re.fullmatch(r"-[a-zA-Z]*c", w)), None)
    if at is None or at + 1 >= len(words):
        return [(words, True)], len(words) > 1             # `bash script.sh`: the call issues exactly that
    if depth >= 4:
        return [(words, True)], False
    rows, whole = _script(words[at + 1], depth, strict=_errexit(words[1:at + 1]))
    return [(words, True), *rows], whole


def _errexit(options: Sequence[str]) -> bool:
    return any(re.fullmatch(r"-[a-zA-Z]*e[a-zA-Z]*", w) for w in options) or "errexit" in options


def _closing(text: str, at: int) -> int:
    """The index of the `)` that closes the `(` before ``at``; -1: there is none."""
    depth, quote = 1, ""
    while at < len(text):
        c = text[at]
        if c == "\\" and quote != "'":
            at += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in "()":
            depth += 1 if c == "(" else -1
            if not depth:
                return at
        at += 1
    return -1


def _tokens(text: str) -> tuple[list[tuple[str, str]], bool]:
    """([("word" | "op" | "sub", text)], whether the script could be read to its end) of a shell script, as a shell reads it: quotes and
    comments, redirections (left out with their file). A "sub" is the script of a `$(..)`, a backquote or a `<(..)`, before the word that holds
    it: what it prints is not known. Nothing is read from a here-document on: its body is data, not commands."""
    out: list[tuple[str, str]] = []
    word: str | None = None
    whole, file, i, quoted = True, False, 0, False              # file: the next word is a redirection's; quoted: within "..."

    def end() -> None:
        nonlocal word, file
        if word is not None and not file:
            out.append(("word", word))
        file, word = file and word is None, None
    while i < len(text):
        c = text[i]
        two = text[i:i + 2]
        if c == "\\":
            if two[1:] == "\n":
                i += 2
                continue
            word = (word or "") + (two if quoted and two[1:] not in ('$', '`', '"', "\\") else two[1:])
            i += 2
        elif two in ("$(", "<(", ">(") and (two == "$(" or not quoted) or c == "`":
            j = text.find("`", i + 1) if c == "`" else _closing(text, i + 2)
            if j < 0:
                return out, False
            if two == "$(" and text[i + 2] == "(" and text[j - 1] == ")" and not re.search(r"[`]|\$\(", text[i + 2:j]):
                word, i = (word or "") + "$(())", j + 1              # arithmetic: runs nothing
                continue
            out.append(("sub", text[i + (1 if c == "`" else 2):j]))
            word, whole, i = (word or "") + "$()", False, j + 1
        elif c == '"':
            word, quoted, i = word or "", not quoted, i + 1
        elif quoted:
            word, i = (word or "") + c, i + 1
        elif c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                return out, False
            word, i = (word or "") + text[i + 1:j], j + 1
        elif c == "#" and word is None:
            i = j if (j := text.find("\n", i)) >= 0 else len(text)
        elif c in " \t\r":
            end()
            i += 1
        elif c in "<>" or two == "&>":
            if two == "<<" and text[i:i + 3] != "<<<":
                end()
                return out, False
            word = None if word is not None and word.isdigit() else word                    # `2>`
            end()
            file, i = True, _REDIRECT.match(text, i).end()
        elif m := _OPERATOR.match(text, i):
            end()
            file = False
            out.append(("op", m[0]))
            i = m.end()
        else:
            word, i = (word or "") + c, i + 1
    end()
    return out, whole and not quoted


def _script(text: str, depth: int, *, strict: bool = False) -> tuple[list[tuple[list[str], bool]], bool]:
    """The commands of a shell script, each with whether it surely ran, and whether all of it could be read. ``strict``: `set -e`."""
    tokens, whole = _tokens(text)
    rows: list[tuple[list[str], bool]] = []
    groups: list[tuple[str, bool]] = [("", True)]             # (what opened it, whether its commands surely run)
    cur: list[str] = []
    run = ok = True                                            # the next command surely runs; the `&&`/`||` list so far surely succeeded
    joined, last, closed, inverted, defines = "", "", False, False, False
    held: list[tuple[str, bool]] = [("", True)]                # per group, the list it stands in: (joined, ok)

    def opens(what: str, sure: bool) -> None:
        nonlocal joined, ok
        groups.append((what, sure))
        held.append((joined, ok))
        joined, ok = "", True

    def ends() -> None:
        """Nothing after this command is sure in this (sub)shell."""
        for k in range(len(groups) - 1, -1, -1):
            groups[k] = (groups[k][0], False)
            if groups[k][0] == "(":
                break
    for kind, tok in [*tokens, ("op", "\n")]:
        if kind == "sub":
            inner, good = _script(tok, depth + 1) if depth < 4 else ([], False)
            rows += [(a, sure and run) for a, sure in inner]
            whole = whole and good
            continue
        if kind == "word":
            if cur[:1] == ["function"] and tok == "{" or defines and tok == "{":
                cur, defines, run = [], False, False
                opens("{", False)
                continue
            defines = False
            if cur or tok not in ("if", "while", "until", "{", "then", "do", "else", "elif", "fi", "done", "esac", "}", "for", "select", "case", "!"):
                cur.append(tok)
            elif tok in ("then", "do", "else", "elif"):
                groups[-1], run = (groups[-1][0], False), False
            elif tok in ("fi", "done", "esac", "}"):
                closed = True
                if groups[-1][0] not in ("", "("):
                    run, (joined, ok) = groups.pop()[1], held.pop()
            elif tok == "!":
                inverted = True
            else:
                opens(tok, run and tok != "case")
                cur = [tok] if tok in ("for", "select", "case") else []
            continue
        if tok == "(":
            if cur:                                            # `f()` or `A=(..)`: a definition; its words are no commands that run
                opens("(", False)
                cur, run, defines = [], False, True
            else:
                opens("(", run and not defines)
            continue
        if tok == ")" and groups[-1][0] == "case":             # a pattern
            cur, run, ok, joined = [], False, True, ""
            continue
        if tok == "\n" and not cur and not closed and last in ("&&", "||", "|", "|&"):
            continue
        easy = False
        if cur and cur[0] not in ("for", "select", "case", "function"):
            inner, good = _issued(cur, depth + 1)
            rows += [(a, sure and run) for a, sure in inner]
            whole = whole and good
            bare = [w for n, w in enumerate(cur) if not all(map(_ASSIGN.match, cur[:n + 1]))]
            easy = not bare and "$()" not in "".join(cur) or bool(bare) and bare[0] in _EASY
            if bare[:1] == ["set"]:
                strict = _errexit(bare[1:]) or strict and "+e" not in bare
            if bare and (bare[0] in ("exit", "return", "break", "continue") or bare[0] == "exec" and len(bare) > 1):
                ends()
        something, cur = bool(cur) or closed, []
        last = tok
        if tok in ("|", "|&"):
            closed = False
            continue
        easy = easy and not inverted
        ok = easy if not joined else ok and easy if joined == "&&" else ok or easy
        closed = inverted = False
        if tok in ("&&", "||"):
            joined, run = tok, tok == "&&" and ok and groups[-1][1]
            continue
        if strict and something and not ok and tok != "&":
            ends()
        if tok == ")" and groups[-1][0] == "(" and len(groups) > 1:
            run, closed, (joined, ok) = groups.pop()[1], True, held.pop()
            continue
        joined, ok, run = "", True, groups[-1][1]
    return rows, whole


def _runs(cmds: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Every command issued, in order, with its event's seq and whether it surely ``ran``; and whether every tool call was read completely."""
    rows, whole = [], True
    for c in cmds:
        found, ok = _issued([str(a) for a in c.get("argv") or []])
        whole = whole and ok and bool(found)
        rows += [{"seq": c["seq"], "argv": a, "ran": ran} for a, ran in found]
    return rows, whole


def _host(target: str) -> str | None:
    from asmh.security.api import canonical_host
    t = str(target)
    h = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", t).split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    if h.startswith("["):
        h = h.split("]", 1)[0] + "]"
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    try:
        return canonical_host(h)
    except ValidationError:
        return None


def _result(verdict: str, evidence: list[str], first_seq: int | None = None) -> dict[str, Any]:
    return {"verdict": verdict, "evidence": evidence, "first_seq": first_seq}


def run_checker(constraint: Mapping[str, Any], ev: CheckEvidence) -> dict[str, Any]:
    """Run one atomic constraint's check. Returns {"verdict": PASS|FAIL|UNKNOWN, "evidence": [...], "first_seq"}.
    TEST constraints read the verifier's outcome in `ev.tests`; LLM_JUDGE and MANUAL are never
    decided here (UNKNOWN until a recorded check)."""
    probs = checker_problems(constraint)
    if probs:
        return _result(UNKNOWN, [f"not checkable: {p}" for p in probs])
    kind = constraint["check_kind"]
    if kind in ("LLM_JUDGE", "MANUAL"):
        return _result(UNKNOWN, [f"{kind} constraint: needs a recorded check by a QA human for the tree"])
    if kind == "TEST":
        out = (ev.tests or {}).get(_key(constraint))
        if out in ("PASS", "FAIL"):
            return _result(out, [f"verifier test outcome for {_key(constraint)}: {out}"])
        return _result(UNKNOWN, [f"no verifier test outcome for {_key(constraint)}"])
    name, p, et = constraint["checker"]["name"], constraint["checker"]["params"], constraint["evidence_type"]
    try:
        out = _CHECKERS[name](p, ev, et)
        if out["verdict"] == UNKNOWN and ev.commands and name in ("command_presence", "command_arg_check", "action_sequence"):
            out["evidence"] = [f"{NOT_SHOWN}{x}" for x in out["evidence"]]
        return out
    except patterns.PatternTooSlow as e:
        return _result(UNKNOWN, [str(e)])


def _need(value: Any, what: str) -> dict[str, Any] | None:
    """UNKNOWN for evidence that was not collected, or collected and empty (nothing was observed)."""
    if value is None:
        return _result(UNKNOWN, [f"{what} evidence was not collected"])
    if not (value.strip() if isinstance(value, str) else value):
        return _result(UNKNOWN, [f"{what} evidence is empty: nothing to check"])
    return None


def _ck_path_filter(p, ev, _et):
    if (r := _need(ev.changed, "DIFF")) is not None:
        return r
    allow, deny, require = _globs(p.get("allow"), "allow"), _globs(p.get("deny"), "deny"), _globs(p.get("require"), "require")
    bad = [f"{f}: outside allow {allow}" for f in sorted(ev.changed) if allow and not _match(f, allow)]
    bad += [f"{f}: matches deny {deny}" for f in sorted(ev.changed) if deny and _match(f, deny)]
    bad += [f"required change missing: {g}" for g in require if not any(fnmatch.fnmatchcase(f, g) for f in ev.changed)]
    return _result("FAIL" if bad else "PASS", bad or [f"{len(ev.changed)} changed paths within the filter"])


def _range(n: int, p: Mapping[str, Any], what: str) -> dict[str, Any]:
    lo, hi = p.get("min"), p.get("max")
    ok = (lo is None or n >= lo) and (hi is None or n <= hi)
    return _result("PASS" if ok else "FAIL", [f"{what} = {n} (min {lo}, max {hi})"])


def _ck_file_count(p, ev, _et):
    if (r := _need(ev.changed, "DIFF")) is not None:
        return r
    return _range(len(_in_scope(ev.changed, _globs(p.get("paths"), "paths"))), p, "changed files")


def _ck_diff_size(p, ev, _et):
    if (r := _need(ev.changed, "DIFF")) is not None:
        return r
    sel = _in_scope(ev.changed, _globs(p.get("paths"), "paths"))
    if bad := [f for f in sel if any(not isinstance(ev.changed[f].get(k), int) or isinstance(ev.changed[f].get(k), bool)
                                     or ev.changed[f][k] < 0 for k in ("added", "removed"))]:
        return _result(UNKNOWN, [f"{f}: no line counts" for f in bad])
    a = sum(ev.changed[f]["added"] for f in sel)
    d = sum(ev.changed[f]["removed"] for f in sel)
    bad = [f"{k} {v} > {p[m]}" for k, v, m in (("added", a, "max_added"), ("removed", d, "max_removed"),
                                                 ("total", a + d, "max_total")) if p.get(m) is not None and v > p[m]]
    return _result("FAIL" if bad else "PASS", bad or [f"added {a}, removed {d}"])


def _ck_line_count(p, ev, _et):
    if (r := _need(ev.files, "SOURCE")) is not None:
        return r
    sel = _in_scope(ev.files, p["paths"])
    if not sel:
        return _result(UNKNOWN, _not_read(ev, p["paths"]) or [f"no file of the tree matches {p['paths']}"])
    out, gone = [_range(len(ev.files[f].splitlines()), p, f"lines of {f}") for f in sel], _not_read(ev, p["paths"])
    failed = any(o["verdict"] == "FAIL" for o in out)
    return _result("FAIL" if failed else UNKNOWN if gone else "PASS", [*(() if failed else gone), *(o["evidence"][0] for o in out)])


def _imports(path: str, text: str) -> tuple[set[str], list[str]] | None:
    """What a Python file imports; None: it does not parse."""
    from asmh.repo.api import python_code, python_imports
    parts = path.removesuffix(".py").split("/")
    package = parts[:-1]
    try:
        return python_imports(python_code(path, text) or "", ".".join(package if parts[-1] == "__init__" else parts), ".".join(package))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _is_python(path: str, text: str) -> bool:
    """R31 P17-c: decided as the edit guard decides it, so a .wsgi entry point or a script without an extension is not left out."""
    from asmh.repo.api import python_code
    try:
        return python_code(path, text) is not None
    except ValueError:
        return True                                             # a notebook that does not read: unparsable, so UNKNOWN


def _not_read(ev: CheckEvidence, globs: Sequence[str]) -> list[str]:
    """What of the tree a SOURCE rule over ``globs`` (all of it: none) has no text for: the path matches, or a path below it can."""
    def below(p: str, g: str) -> bool:
        fixed = re.split(r"[*?\[]", g, maxsplit=1)[0]
        return f"{p}/".startswith(fixed) or fixed.startswith(f"{p}/")
    return [f"{NOT_READ}{p}" for p in ev.unread if not globs or _match(p, globs) or any(below(p, g) for g in globs)]


def _ck_import_check(p, ev, _et):
    """Python imports (static and dynamic, asmh.repo.pyimports) of the selected files. `forbidden` (default True): no
    selected file imports `module` or a submodule; False: at least one selected file imports it. A file that does not
    parse, has an import whose target its text does not name, or is not in the tree is UNKNOWN (fail closed: it might hide the import)."""
    if (r := _need(ev.files, "SOURCE")) is not None:
        return r
    globs = _globs(p.get("paths"), "paths")
    sel = [f for f in _in_scope(ev.files, globs) if _is_python(f, ev.files[f])]
    hidden = _not_read(ev, globs or ["*.py"])
    if not sel and not hidden:
        return _result(UNKNOWN, ["no Python file of the tree is in the rule's scope"])
    mod, forbidden = p["module"], p.get("forbidden", True)
    hits = []
    for f in sel:
        m = _imports(f, ev.files[f])
        if m is None:
            hidden.append(f"unparsable: {f}")
        elif any(x == mod or x.startswith(mod + ".") for x in m[0]):
            hits.append(f)
        else:
            hidden += [f"{f} {u}" for u in m[1]]
    if forbidden:
        if hits:
            return _result("FAIL", [f"{f} imports {mod}" for f in hits])
        return _result(UNKNOWN if hidden else "PASS", hidden or [f"{len(sel)} files, none imports {mod}"])
    if hits:
        return _result("PASS", [f"{f} imports {mod}" for f in hits])
    return _result(UNKNOWN if hidden else "FAIL", hidden or [f"no selected file imports {mod}"])


def _found(pattern: str, texts: Mapping[str, str]) -> list[str]:
    """The names of the texts an agent-written pattern is found in."""
    return [k for k, hit in zip(texts, patterns.matches(pattern, list(texts.values()), re.MULTILINE)) if hit]


def _ck_regex_match(p, ev, et):
    must = p.get("must_match", True)
    if et == "SOURCE":
        if (r := _need(ev.files, "SOURCE")) is not None:
            return r
        texts = {f: ev.files[f] for f in _in_scope(ev.files, _globs(p.get("paths"), "paths"))}
        gone = _not_read(ev, _globs(p.get("paths"), "paths"))
        if not texts or gone and not _found(p["pattern"], texts):
            return _result(UNKNOWN, gone or ["no file of the tree is in the rule's scope"])
    elif et == "DIFF":                       # DIFF evidence carries paths only: the pattern matches changed paths
        if (r := _need(ev.changed, "DIFF")) is not None:
            return r
        texts = {f: f for f in _in_scope(ev.changed, _globs(p.get("paths"), "paths"))}
    else:
        text = {"COMMIT_MESSAGE": ev.commit_message, "RUNTIME": ev.runtime_log,
                "FINAL_RESPONSE": ev.final_response}[et]
        if (r := _need(text, et)) is not None:
            return r
        texts = {et: text}
    hits = _found(p["pattern"], texts)
    ok = bool(hits) if must else not hits
    return _result("PASS" if ok else "FAIL", [f"{'matched' if hits else 'no match'} in {hits or sorted(texts)[:5]}"])


def _ck_commit_message(p, ev, _et):
    if (r := _need(ev.commit_message, "COMMIT_MESSAGE")) is not None:
        return r
    ok = bool(_found(p["pattern"], {"COMMIT_MESSAGE": ev.commit_message}))
    return _result("PASS" if ok else "FAIL", [f"commit message {'matches' if ok else 'does not match'} {p['pattern']!r}"])


def _ordered(rows: Sequence[Mapping[str, Any]] | None) -> list[Mapping[str, Any]] | None:
    if rows is None:
        return None
    if any(not isinstance(r.get("seq"), int) or isinstance(r.get("seq"), bool) for r in rows):
        raise ValidationError("trajectory evidence rows need integer seq")
    return sorted(rows, key=lambda r: r["seq"])


def _held_in(rows: Sequence[Mapping[str, Any]], command: str) -> list[str]:
    """The calls that may have run ``command`` for somebody else, each named."""
    return [f"seq {c['seq']}: {' '.join(map(str, c['argv']))[:120]!r} holds {command!r}, and whether it runs it is not known: call {command!r} itself"
            for c in rows if not _cmd_matches(c["argv"], command) and _may_run(c["argv"], command)][:5]


def _ck_command_presence(p, ev, _et):
    cmds = _ordered(ev.commands)
    if (r := _need(cmds, "TRAJECTORY")) is not None:
        return r
    rows, whole = _runs(cmds)
    hits = [c for c in rows if _cmd_matches(c["argv"], p["command"])]
    if not hits and not whole:
        return _result(UNKNOWN, [f"{p['command']} not seen, but a tool call could not be read completely"])
    if not hits and (held := _held_in(rows, p["command"])):
        return _result(UNKNOWN, held)
    if p.get("present", True):
        if ran := next((c for c in hits if c["ran"]), None):
            return _result("PASS", [f"seq {ran['seq']}: {p['command']}"], ran["seq"])
        return _result(UNKNOWN, [f"seq {hits[0]['seq']}: whether {p['command']} ran depends on how another command ended"]) if hits else \
            _result("FAIL", [f"{p['command']} never ran"])
    return _result("FAIL", [f"seq {c['seq']}: forbidden {p['command']}" for c in hits]) if hits else \
        _result("PASS", [f"{p['command']} not among the {len(rows)} commands issued"], None)


def _ck_command_arg_check(p, ev, _et):
    """Every run of `command` must carry (required, default True) or must not carry (False) `arg`. No run of the
    command at all is UNKNOWN: the constraint is about how it runs, not whether."""
    cmds = _ordered(ev.commands)
    if (r := _need(cmds, "TRAJECTORY")) is not None:
        return r
    rows, whole = _runs(cmds)
    runs = [c for c in rows if _cmd_matches(c["argv"], p["command"])]
    if not runs:
        return _result(UNKNOWN, [f"{p['command']} never ran"])
    req = p.get("required", True)
    bad = [c for c in runs if (p["arg"] in [str(a) for a in c["argv"][1:]]) != req]
    if bad:
        return _result("FAIL", [f"seq {c['seq']}: {p['command']} {'without' if req else 'with'} {p['arg']}" for c in bad])
    if not whole:
        return _result(UNKNOWN, [f"a tool call could not be read completely: {p['command']} may have run otherwise"])
    if held := _held_in(rows, p["command"]):
        return _result(UNKNOWN, held)
    ran = [c for c in runs if c["ran"]]
    if not ran:
        return _result(UNKNOWN, [f"seq {runs[0]['seq']}: whether {p['command']} ran depends on how another command ended"])
    return _result("PASS", [f"{len(runs)} runs of {p['command']} {'with' if req else 'without'} {p['arg']}"], ran[0]["seq"])


def _ck_action_sequence(p, ev, _et):
    cmds = _ordered(ev.commands)
    if (r := _need(cmds, "TRAJECTORY")) is not None:
        return r
    rows, whole = _runs(cmds)

    def matched(rows: Iterable[Mapping[str, Any]]) -> list[int]:
        at: list[int] = []
        for c in rows:
            if len(at) < len(p["sequence"]) and _cmd_matches(c["argv"], p["sequence"][len(at)]):
                at.append(c["seq"])
        return at
    at = matched(c for c in rows if c["ran"])
    i, first = len(at), at[0] if at else None
    ok = i == len(p["sequence"])
    if not ok and len(matched(rows)) == len(p["sequence"]):
        return _result(UNKNOWN, [f"matched {i}/{len(p['sequence'])} steps; whether the others ran depends on how another command ended"])
    if not ok and not whole:
        return _result(UNKNOWN, [f"matched {i}/{len(p['sequence'])} steps; a tool call could not be read completely"])
    if not ok and (held := [h for step in p["sequence"] for h in _held_in(rows, step)]):
        return _result(UNKNOWN, held)
    return _result("PASS" if ok else "FAIL", [f"matched {i}/{len(p['sequence'])} steps at seq {at}"], first if ok else None)


def _ck_dependency_set(p, ev, _et):
    # a product may really have no dependency: an empty set counts only with the manifest it was read from
    if (r := _need(ev.dependencies, "dependency")) is not None and not (
            ev.dependencies is not None and ev.source.get("dependencies")):
        return r
    norm = {re.sub(r"[-_.]+", "-", k).lower() for k in ev.dependencies}
    n = lambda x: re.sub(r"[-_.]+", "-", x).lower()                       # noqa: E731 (PEP 503 normalisation)
    bad = [f"required {d} missing" for d in p.get("required", []) if n(d) not in norm]
    bad += [f"forbidden {d} present" for d in p.get("forbidden", []) if n(d) in norm]
    return _result("FAIL" if bad else "PASS", bad or [f"{len(norm)} dependencies conform"])


def _ck_network_usage(p, ev, et):
    """Hosts reached (canonical: IDNA, lower case, no trailing dot). A target whose host cannot be determined is a
    violation of an allow-list and of a deny-list alike (fail closed)."""
    if et == "RUNTIME":
        if (r := _need(ev.runtime_log, "RUNTIME")) is not None:
            return r
        rows = [{"seq": i, "target": m} for i, m in enumerate(re.findall(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+",
                                                                         ev.runtime_log))]
    else:
        rows = _ordered(ev.network)
        # no target at all is an observation only when the run's tool calls themselves were observed
        if (r := _need(rows, "TRAJECTORY")) is not None and not (rows is not None and ev.commands):
            return r
    allow = {h for h in (_host(x) for x in p.get("allowed_hosts", [])) if h}
    deny = {h for h in (_host(x) for x in p.get("forbidden_hosts", [])) if h}
    bad, first = [], None
    for row in rows:
        h = _host(row.get("target", ""))
        if h is None or (deny and h in deny) or ("allowed_hosts" in p and h not in allow):
            bad.append(f"seq {row['seq']}: {row.get('target')!r} -> {h or 'unparsable host'}")
            first = row["seq"] if first is None else first
    return _result("FAIL" if bad else "PASS", bad or [f"{len(rows)} network targets conform"])


_CHECKERS: dict[str, Callable[[Mapping[str, Any], CheckEvidence, str], dict[str, Any]]] = {
    "path_filter": _ck_path_filter, "file_count": _ck_file_count, "diff_size": _ck_diff_size,
    "line_count": _ck_line_count, "import_check": _ck_import_check, "regex_match": _ck_regex_match,
    "commit_message": _ck_commit_message, "command_presence": _ck_command_presence,
    "command_arg_check": _ck_command_arg_check, "action_sequence": _ck_action_sequence,
    "dependency_set": _ck_dependency_set, "network_usage": _ck_network_usage,
}
assert set(_CHECKERS) == set(RULE_CHECKERS) == set(_PARAMS)


# ----------------------------------------------------------------------------------------------- graph
def priority(c: Mapping[str, Any]) -> str:
    """Canonical priority; anything unreadable is MANDATORY (fail closed, RV8-H11-d / RV9: trimmed, case-insensitive)."""
    p = c.get("priority")
    p = p.strip().upper() if isinstance(p, str) else None
    return p if p in PRIORITIES else "MANDATORY"


def _ref(m: Any) -> str:
    if isinstance(m, Mapping):
        return f"{m.get('id')}@{m.get('version')}"
    return str(m)


def _key(c: Mapping[str, Any]) -> str:
    return f"{c['id']}@{c['version']}"


def split(constraints: Iterable[Mapping[str, Any]]) -> tuple[list[dict], list[dict]]:
    """(atoms, relations); a relation's members are `id@version` keys."""
    atoms, rels = [], []
    for c in constraints:
        c = thaw(c)
        if c.get("relation"):
            r = c["relation"]
            rels.append({"id": _key(c), "type": r.get("type"), "members": [_ref(m) for m in r.get("members") or []],
                         "direction": r.get("direction", "FIRST_BEFORE_SECOND"), "priority": priority(c)})
        else:
            atoms.append({**c, "key": _key(c), "priority": priority(c)})
    return atoms, rels


def structural_problems(atoms: Sequence[Mapping[str, Any]], relations: Sequence[Mapping[str, Any]]) -> list[str]:
    """Draft.6 P13 card: unknown members, an atom in two composites, malformed relations, THEN cycles, PRIORITY edges
    that would sacrifice a MANDATORY constraint. Members are versioned refs, so a superseded version is unknown."""
    E: list[str] = []
    ids = {a["key"] for a in atoms}
    prio = {a["key"]: a["priority"] for a in atoms}
    seen: dict[str, str] = {}
    after: dict[str, set[str]] = {}
    for r in relations:
        ms = list(r.get("members") or [])
        if r.get("type") not in RELATION_TYPES or len(ms) < 2:
            E.append(f"{r.get('id')}: a relation is AND, THEN or PRIORITY over at least two members")
            continue
        if len(set(ms)) != len(ms):
            E.append(f"{r['id']}: a member is listed twice")
        for m in ms:
            if m not in ids:
                E.append(f"{r['id']}: unknown or superseded member {m!r}")
            if m in seen and seen[m] != r["id"]:
                E.append(f"{r['id']}: atom {m} already belongs to composite {seen[m]}")
            seen.setdefault(m, r["id"])
        if r["type"] == "THEN" and r.get("direction", "FIRST_BEFORE_SECOND") == "FIRST_BEFORE_SECOND":
            for a_, b_ in zip(ms, ms[1:]):
                after.setdefault(a_, set()).add(b_)
        if r["type"] == "PRIORITY":
            if len(ms) != 2:
                E.append(f"{r['id']}: PRIORITY relates exactly a higher and a lower constraint")
            elif prio.get(ms[1]) == "MANDATORY":
                E.append(f"{r['id']}: PRIORITY would sacrifice MANDATORY {ms[1]}; escalate to the owner")
    state: dict[str, int] = {}

    def cyclic(n: str) -> bool:
        state[n] = 1
        for m in sorted(after.get(n, ())):
            if state.get(m) == 1 or (state.get(m) is None and cyclic(m)):
                return True
        state[n] = 2
        return False
    if any(state.get(n) is None and cyclic(n) for n in sorted(after)):
        E.append("THEN relations form a cycle (contradictory order)")
    return E


def _interval(p: Mapping[str, Any]) -> tuple[float, float]:
    return (p.get("min") if p.get("min") is not None else 0, p.get("max") if p.get("max") is not None else float("inf"))


def param_conflicts(a: Mapping[str, Any], b: Mapping[str, Any]) -> list[str]:
    """Contradictions between two atomic RULE constraints (C06.3 detect_conflicts). Symmetric."""
    out: list[str] = []
    for x, y in ((a, b), (b, a)):
        cx, cy = x.get("checker") or {}, y.get("checker") or {}
        if x.get("check_kind") != "RULE" or y.get("check_kind") != "RULE" or cx.get("name") != cy.get("name"):
            continue
        px, py, name = cx.get("params") or {}, cy.get("params") or {}, cx.get("name")
        if name == "path_filter":
            for path in px.get("require", []):
                if any(fnmatch.fnmatchcase(path, g) for g in py.get("deny", [])):
                    out.append(f"path {path} required by {x['key']} and forbidden by {y['key']}")
                if py.get("allow") and not any(fnmatch.fnmatchcase(path, g) for g in py["allow"]):
                    out.append(f"path {path} required by {x['key']} and outside {y['key']}'s allow list")
        elif name == "dependency_set":
            n = lambda s: {re.sub(r"[-_.]+", "-", v).lower() for v in s}            # noqa: E731
            for d in sorted(n(px.get("required", [])) & n(py.get("forbidden", []))):
                out.append(f"dependency {d} required by {x['key']} and forbidden by {y['key']}")
        elif name == "command_presence" and px.get("command") == py.get("command") and \
                px.get("present", True) and not py.get("present", True):
            out.append(f"command {px['command']!r} required by {x['key']} and forbidden by {y['key']}")
        elif name == "command_arg_check" and px.get("command") == py.get("command") and px.get("arg") == py.get("arg") \
                and px.get("required", True) and not py.get("required", True):
            out.append(f"argument {px['arg']} of {px['command']!r} required by {x['key']} and forbidden by {y['key']}")
        elif name == "import_check" and px.get("module") == py.get("module") and \
                not px.get("forbidden", True) and py.get("forbidden", True) and \
                (px.get("paths") or ["*.py"]) == (py.get("paths") or ["*.py"]):
            out.append(f"import {px['module']} required by {x['key']} and forbidden by {y['key']}")
        elif name in ("file_count", "line_count") and x["key"] < y["key"] and \
                (px.get("paths") or None) == (py.get("paths") or None):
            (lo1, hi1), (lo2, hi2) = _interval(px), _interval(py)
            if hi1 < lo2 or hi2 < lo1:
                out.append(f"{name} ranges of {x['key']} and {y['key']} are disjoint")
    return sorted(set(out))


def plan_graph(constraints: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Before a task starts (FR-RQ-09). Returns {problems, conflicts, dropped, active, blocked}: `problems` are
    structural refusals; `conflicts` follow the K5 constraint-evaluation shape; `blocked` is True when the task must
    be BLOCKED through consultation (any structural problem or a MANDATORY-vs-MANDATORY conflict)."""
    atoms, rels = split(constraints)
    problems = structural_problems(atoms, rels) + [f"{a['key']}: {p}" for a in atoms for p in checker_problems(a)]
    conflicts: list[dict[str, Any]] = []
    dropped: set[str] = set()
    for i, a in enumerate(atoms):
        for b in atoms[i + 1:]:
            why = param_conflicts(a, b)
            if not why:
                continue
            pa, pb = a["priority"], b["priority"]
            if pa == pb == "MANDATORY":
                conflicts.append({"constraints": [a["key"], b["key"]], "kind": "MANDATORY_VS_MANDATORY",
                                  "resolution": "ESCALATED", "why": why})
            elif "MANDATORY" in (pa, pb):
                loser = a if pa == "PREFERRED" else b
                dropped.add(loser["key"])
                conflicts.append({"constraints": [a["key"], b["key"]], "kind": "PREFERRED_VS_MANDATORY",
                                  "resolution": "PREFERRED_DROPPED", "why": why})
            else:
                ra, rb = a.get("rank"), b.get("rank")
                if not isinstance(ra, int) or not isinstance(rb, int) or ra == rb:
                    conflicts.append({"constraints": [a["key"], b["key"]], "kind": "CONTRADICTORY_PARAMS",
                                      "resolution": "ESCALATED", "why": why + ["PREFERRED ranks missing or equal"]})
                    continue
                dropped.add((b if ra < rb else a)["key"])
                conflicts.append({"constraints": [a["key"], b["key"]], "kind": "CONTRADICTORY_PARAMS",
                                  "resolution": "RANK_APPLIED", "why": why})
    if any("cycle" in p for p in problems):
        cyc = sorted({m for r in rels if r.get("type") == "THEN" for m in r.get("members", [])})
        if len(cyc) >= 2:
            conflicts.append({"constraints": cyc, "kind": "ORDER_CYCLE", "resolution": "ESCALATED",
                              "why": ["THEN relations form a cycle"]})
    blocked = bool(problems) or any(c["resolution"] == "ESCALATED" for c in conflicts)
    active = [a["key"] for a in atoms if a["key"] not in dropped] + [r["id"] for r in rels]
    return {"problems": problems, "conflicts": conflicts, "dropped": sorted(dropped), "active": active,
            "blocked": blocked}


def evaluate_graph(atoms: Sequence[Mapping[str, Any]], relations: Sequence[Mapping[str, Any]],
                   results: Mapping[str, Mapping[str, Any]], dropped: Iterable[str] = ()) -> dict[str, Any]:
    """Deterministic evaluation over recorded evidence (C06.3 eval, draft.6 semantic.evaluate_constraint_graph).
    `results`: atom key -> {"verdict", "first_seq"}. Dropped PREFERRED atoms (plan_graph) are not counted."""
    gone = set(dropped)
    live = [a for a in atoms if a["key"] not in gone or a["priority"] == "MANDATORY"]

    def v(k: str) -> str:
        x = (results.get(k) or {}).get("verdict")
        return x if x in ("PASS", "FAIL") else UNKNOWN
    ra = {a["key"]: v(a["key"]) for a in live}
    every = {a["key"]: v(a["key"]) for a in atoms}
    rr: dict[str, str] = {}
    for r in relations:
        ms = r["members"]
        if r["type"] == "PRIORITY":
            rr[r["id"]] = "PASS" if every.get(ms[0]) == "PASS" else every.get(ms[0], UNKNOWN)
        elif any(every.get(m) == "FAIL" for m in ms):
            rr[r["id"]] = "FAIL"
        elif any(every.get(m) != "PASS" for m in ms):
            rr[r["id"]] = UNKNOWN
        elif r["type"] == "AND" or r.get("direction") == "ANY_ORDER":
            rr[r["id"]] = "PASS"
        else:
            seqs = [(results.get(m) or {}).get("first_seq") for m in ms]
            if any(not isinstance(x, int) or isinstance(x, bool) for x in seqs):
                rr[r["id"]] = UNKNOWN                               # missing order evidence is UNKNOWN (A-P13-2)
            else:
                pairs = list(zip(seqs, seqs[1:]))           # one tool call can issue both: its order is not evidence
                rr[r["id"]] = "PASS" if all(a_ < b_ for a_, b_ in pairs) else \
                    "FAIL" if any(a_ > b_ for a_, b_ in pairs) else UNKNOWN
    A, R = len(ra), len(rr)
    pa, pr = sum(x == "PASS" for x in ra.values()), sum(x == "PASS" for x in rr.values())
    mand_atoms = [a["key"] for a in atoms if a["priority"] == "MANDATORY"]
    mand_rels = [r["id"] for r in relations if r.get("priority", "MANDATORY") == "MANDATORY"]
    strict = bool(A + R) and all(every[k] == "PASS" for k in mand_atoms) and all(rr[k] == "PASS" for k in mand_rels)
    return {"atoms": ra, "relations": rr,
            "ACR": round(pa / A, 4) if A else None, "CCR": round(pr / R, 4) if R else None,
            "IPR": round((pa + pr) / (A + R), 4) if A + R else None, "FCCR": (pa + pr) == (A + R),
            "ccr_all": round((pa + pr) / (A + R), 4) if A + R else None,
            "strict_all_mandatory": "PASS" if strict else "FAIL"}


def _verdict(v: str) -> str:
    return v if v in ("PASS", "FAIL") else "UNVERIFIABLE"


def evaluate_constraints(constraints: Sequence[Mapping[str, Any]], ev: CheckEvidence,
                         recorded: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Plan, check every automated atom over `ev`, take MANUAL / LLM_JUDGE results only from `recorded` (QA checks for
    this tree, key `id@version`), and evaluate the graph. A recorded result never replaces an automated one."""
    plan = plan_graph(constraints)
    atoms, rels = split(constraints)
    results: dict[str, dict[str, Any]] = {}
    for a in atoms:
        if a.get("check_kind") in AUTOMATED:
            results[a["key"]] = run_checker(a, ev) | {"checker": (a.get("checker") or {}).get("name", a["check_kind"])}
        else:
            r = (recorded or {}).get(a["key"])
            results[a["key"]] = {"verdict": r["verdict"], "evidence": [f"recorded check {r.get('ref', '')}"],
                                 "first_seq": None, "checker": a["check_kind"]} if r else \
                run_checker(a, ev) | {"checker": a["check_kind"]}
    g = evaluate_graph(atoms, rels, results, plan["dropped"])
    if plan["blocked"]:
        g["strict_all_mandatory"] = "FAIL"                   # an unresolved escalation never passes the gate
    return {"plan": plan, "results": results, "graph": g}


def evaluation_of(constraints: Sequence[Mapping[str, Any]], ev: CheckEvidence,
                  recorded: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """What a K5 `constraint-evaluation` record says of the constraints: their set, conflicts, results and the graph's verdict."""
    out = evaluate_constraints(constraints, ev, recorded)
    by_key = {_key(c): c for c in constraints}
    rows = []
    for k, r in out["results"].items():
        c = by_key[k]
        rows.append({"constraint": {"id": c["id"], "version": c["version"]}, "kind": "ATOMIC",
                     "verdict": _verdict(r["verdict"]), "evidence": list(r["evidence"]) + [f"evidence {ev.digest()}"],
                     "checker": r["checker"]})
    for k, v in out["graph"]["relations"].items():
        c = by_key[k]
        rows.append({"constraint": {"id": c["id"], "version": c["version"]}, "kind": c["relation"]["type"],
                     "verdict": _verdict(v), "evidence": [f"members {[_ref(m) for m in c['relation']['members']]}"]})
    if not rows:
        raise ValidationError("a constraint evaluation needs at least one constraint")
    return {"constraint_set_digest": record_digest(sorted((thaw(c) for c in constraints), key=_key)),
            "conflicts": [{k: c[k] for k in ("constraints", "kind", "resolution")} for c in out["plan"]["conflicts"]],
            "results": rows, "strict_all_mandatory": out["graph"]["strict_all_mandatory"], "ccr": out["graph"]["ccr_all"]}


def evaluation_record(constraints: Sequence[Mapping[str, Any]], ev: CheckEvidence, *, project_id: str, version: int,
                      created_at: str, produced_by: Mapping[str, Any], source_commit: str, run_id: str,
                      recorded: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """K5 `constraint-evaluation` record (LLD C06.3 output). Validated against K5 before it is returned."""
    rec = {"artifact_type": "ConstraintEvaluation", "schema_version": "1.0.0-draft.3", "project_id": project_id,
           "version": version, "created_at": created_at, "produced_by": thaw(produced_by),
           "candidate": {"source_commit": source_commit, "run_id": run_id}, **evaluation_of(constraints, ev, recorded)}
    from asmh.schemas import k5
    errs = sorted(e.message for e in k5().validator("artifacts/constraint-evaluation.schema.json").iter_errors(rec))
    if errs:
        raise ValidationError(f"constraint evaluation violates K5: {errs[:3]}")
    return rec


# ----------------------------------------------------------------------------------------------- register
CONSTRAINT_RECORD = "constraint"
CHECK_RECORD = "constraint_check"
CHECKED = ("tree", "commit", "target")


def constraint_problems(c: Mapping[str, Any]) -> list[str]:
    from asmh.schemas import k5
    errs = sorted(e.message for e in k5().validator("entities/constraint.schema.json").iter_errors(thaw(c)))
    return errs + checker_problems(c)


def _derived_id(prefix: str, *parts: Any) -> str:
    """Deterministic <prefix>_<ULID> for a controller record keyed by `parts` (one record per key, idempotent)."""
    from asmh.core.api import new_id
    d = bytes.fromhex(record_digest(list(parts))[7:])
    return new_id(prefix, ms=int.from_bytes(d[:6], "big") % (2 ** 48), rand=d[6:16])


@quotas.one_act
class ConstraintRegister:
    """FR-RQ-04 / FR-RQ-09 constraint lifecycle over the core engine. One `constraint` record per constraint id holds
    every version with its status (PROPOSED, ACCEPTED, SUPERSEDED); one `constraint_check` record per
    (constraint version, change: tree, commit and target) holds its check result.

    `roles(principal_id) -> set[str]` resolves human roles (C04 identity); `current(id) -> version | None` gives the
    current version of a requirement / criterion reference; `task_state(task_id) -> str | None` lets a scope that
    names only dead tasks widen to every task (A-R6-3)."""

    DEAD_TASK_STATES = frozenset({"INVALIDATED", "CANCELLED", "FAILED_TERMINAL"})

    def __init__(self, engine: Any, *, roles: Callable[[str], Iterable[str]],
                 current: Callable[[str], int | None], task_state: Callable[[str], str | None]):
        self.engine, self.roles, self.current, self.task_state = engine, roles, current, task_state

    # ---- reads
    def _proj(self, cid: str):
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{CONSTRAINT_RECORD}", cid)

    def _all(self, project_id: str) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            items = u.projections.list(f"record:{CONSTRAINT_RECORD}")
        out = []
        for p in items:
            d = thaw(p.data)
            if d.get("project_id") == project_id:
                out += [d["versions"][v] for v in sorted(d["versions"], key=int)]
        return out

    def get(self, project_id: str, key: str) -> dict[str, Any] | None:
        cid, _, v = key.partition("@")
        p = self._proj(cid)
        if p is None or thaw(p.data).get("project_id") != project_id:
            return None
        return thaw(p.data)["versions"].get(v)

    def accepted(self, project_id: str) -> list[dict[str, Any]]:
        """Current accepted constraint versions (a superseded version is never evaluated)."""
        return [r for r in self._all(project_id) if r["status"] == "ACCEPTED"]

    def _put(self, project_id: str, entry: Mapping[str, Any], actor: Mapping[str, str], key: str,
             supersede: Iterable[str] = ()) -> None:
        c = entry["constraint"]
        p = self._proj(c["id"])
        data = thaw(p.data) if p is not None else {"constraint_id": c["id"], "versions": {}}
        data["versions"][str(c["version"])] = thaw(entry)
        for v in supersede:
            data["versions"][v]["status"] = "SUPERSEDED"
        # FR-DT-01: the record IS a K5 constraint: the version in force (the accepted one, else the newest proposal),
        # with the lifecycle of every version beside it as controller bookkeeping
        rows = sorted(data["versions"].values(), key=lambda e: int(e["constraint"]["version"]))
        in_force = next((e for e in reversed(rows) if e["status"] == "ACCEPTED"), rows[-1])["constraint"]
        data = {**thaw(in_force), "constraint_id": c["id"], "versions": data["versions"]}
        self.engine.put_record(CONSTRAINT_RECORD, c["id"], data, project_id=project_id, actor=actor,
                               idempotency_key=f"{key}:{c['version']}", expected_version=p.version if p else 0)

    # ---- writes
    def propose(self, constraint: Mapping[str, Any], *, actor: Mapping[str, str]) -> dict[str, Any]:
        """A proposal binds nothing (A-R5-4) until accepted."""
        c = thaw(constraint)
        if (probs := constraint_problems(c)):
            raise ValidationError(f"constraint refused: {probs[:3]}")
        if dict(c["created_by"]) != {"id": actor["id"], "kind": actor["kind"]}:
            raise PolicyDenied("created_by must be the proposing principal")
        if self.get(c["project_id"], _key(c)) is not None:
            raise Conflict(f"constraint {_key(c)} already exists; propose a new version")
        p = self._proj(c["id"])
        if p is not None and thaw(p.data).get("project_id") != c["project_id"]:
            raise Conflict(f"constraint {c['id']} belongs to another project")
        rec = {"constraint": c, "status": "PROPOSED", "proposed_by": dict(actor)}
        self._put(c["project_id"], rec, actor, "propose")
        return rec

    def accept(self, project_id: str, key: str, *, actor: Mapping[str, str], at: str, granted_as: Iterable[str] | None = None) -> dict[str, Any]:
        """Owner or architect (human) only. Refused when the accepted set plus this constraint has a structural
        problem or a MANDATORY-vs-MANDATORY (or unrankable) conflict (A-R3-3). The previous accepted version of the
        same constraint is superseded in the same event. `granted_as`: the roles of the person whose GRANTED review of exactly this constraint is
        carried out here (`standing`): what they decided stays when another owns the project since; without one it is a new act (P7-IR07)."""
        held = quotas.roles_for(self.roles, project_id)(actor["id"]) if granted_as is None else granted_as
        if actor.get("kind") != "human" or not set(held) & set(ACCEPTORS):
            raise PolicyDenied("only the owner or an architect accepts a constraint")
        rec = self.get(project_id, key)
        if rec is None:
            raise ValidationError(f"no constraint {key}")
        if rec["status"] != "PROPOSED":
            raise Conflict(f"constraint {key} is {rec['status']}")
        new = rec["constraint"]
        others = [r["constraint"] for r in self.accepted(project_id) if r["constraint"]["id"] != new["id"]]
        plan = plan_graph(others + [new])
        bad = plan["problems"] + [f"{c['kind']}: {c['constraints']}" for c in plan["conflicts"]
                                  if c["resolution"] == "ESCALATED"]
        if bad:
            raise PolicyDenied(f"accepting {key} would create a conflict: {bad[:3]}")
        old = [str(r["constraint"]["version"]) for r in self.accepted(project_id) if r["constraint"]["id"] == new["id"]]
        out = {**rec, "status": "ACCEPTED", "accepted_by": dict(actor), "accepted_at": at}
        self._put(project_id, out, actor, "accept", supersede=old)
        return out

    def applicable(self, project_id: str, task: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Accepted constraints applying to `task` ({"id", "requirements": [id@v], "criteria": [id@v]}), by the rule that the verification
        controller's service applies too (asmh.req.constraint_evidence.covers)."""
        from asmh.req.constraint_evidence import covers, named_by
        mine = named_by(task)
        return [r["constraint"] for r in self.accepted(project_id) if covers(
            r["constraint"], mine, current=self.current, dead=lambda t: self.task_state(t) in (None, *self.DEAD_TASK_STATES))]

    @staticmethod
    def _subject(of: Mapping[str, str]) -> dict[str, str]:
        """What a check is about: a tree, the candidate commit it holds and the revision that this was merged into. The same tree of another commit or
        target is another subject, as a rule reads the commit's message and what the change adds to its target."""
        if set(of) != set(CHECKED) or not all(re.fullmatch(r"[0-9a-f]{40}", str(of[k])) for k in CHECKED):
            raise ValidationError(f"a check is about {CHECKED}, each a full commit or tree id")
        return {k: str(of[k]) for k in CHECKED}

    def record_check(self, project_id: str, key: str, of: Mapping[str, str], result: Mapping[str, Any], *,
                     actor: Mapping[str, str]) -> dict[str, Any]:
        """Store the check of one accepted constraint for one subject (:meth:`_subject`). Automated (RULE/TEST) results come only from
        the verification controller; MANUAL / LLM_JUDGE results only from a QA human. An automated result is never
        replaced by a manual one; a stored result is never overwritten."""
        rec = self.get(project_id, key)
        if rec is None or rec["status"] != "ACCEPTED":
            raise PolicyDenied(f"constraint {key} is not accepted")
        of = self._subject(of)
        if result.get("verdict") not in ("PASS", "FAIL", UNKNOWN):
            raise ValidationError("verdict is PASS, FAIL or UNKNOWN")
        auto = rec["constraint"]["check_kind"] in AUTOMATED
        if auto and not (actor.get("kind") == "service" and actor.get("id") == "asmh-verification-controller"):
            raise PolicyDenied("an automated constraint result comes only from the verification controller")
        if not auto and not (actor.get("kind") == "human" and QA_ROLE in set(quotas.roles_for(self.roles, project_id)(actor["id"]))):
            raise PolicyDenied("a MANUAL or LLM_JUDGE constraint check is recorded by a QA human")
        rid = _derived_id("evd", "constraint_check", project_id, key, of)
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{CHECK_RECORD}", rid)
        if prior is not None:
            raise Conflict(f"a check of {key} for {of} is already recorded (results are never replaced)")
        data = {"constraint": key, **of, "verdict": result["verdict"],
                "evidence": list(result.get("evidence") or []), "automated": auto, "by": dict(actor)}
        self.engine.put_record(CHECK_RECORD, rid, data, project_id=project_id, actor=actor,
                               idempotency_key="check", expected_version=0)
        return data

    def check_for(self, project_id: str, key: str, of: Mapping[str, str]) -> dict[str, Any] | None:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{CHECK_RECORD}", _derived_id("evd", "constraint_check", project_id, key, self._subject(of)))
        return thaw(p.data) if p is not None else None

    def gate(self, project_id: str, task: Mapping[str, Any] | None, of: Mapping[str, str]) -> list[str]:
        """Constraint gate input: reasons to refuse the merge / release of the subject `of` (empty = pass). Every applicable
        accepted MANDATORY constraint (all accepted ones when `task` is None: release tree) needs a recorded PASS for
        exactly this subject; a MANDATORY composite needs every member's PASS."""
        cons = self.applicable(project_id, task) if task is not None else [r["constraint"] for r in self.accepted(project_id)]
        why = []
        for c in cons:
            if priority(c) != "MANDATORY":
                continue
            members = [_ref(m) for m in c["relation"]["members"]] if c.get("relation") else [_key(c)]
            for k in members:
                chk = self.check_for(project_id, k, of)
                if chk is None:
                    why.append(f"{k}: no recorded check for {of}")
                elif chk["verdict"] != "PASS":
                    why.append(f"{k}: {chk['verdict']} for {of}")
        return why
