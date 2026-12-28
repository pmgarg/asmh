"""Non-overridable deny floor and task-kind authorization rules (FR-POL-09, A-P26-4; K6 sections 2 and 4; LLD C04.1).

Evaluated in the enforcement point BEFORE the policy decision point, so no bundle, profile or autonomy setting can
open anything listed here. Each rule returns a reason; any reason is a DENY. The floor is deliberately conservative:
an argument it cannot parse is a denial, never a pass.

Floor classes (FR-POL-09): destructive filesystem commands, privilege escalation, piping remote content to a shell,
writes outside the workspace, access to the signer or the event log, cloud instance-metadata endpoints (host
canonicalised first, every IPv4 embedding in IPv6 decoded). Task-kind rules (K2 AUTH-1..AUTH-4 as K6 section 2 applies
them): pre-specification task kinds and verification jobs never merge, deploy, add dependencies or write the product
workspace; agent identities never grant approvals or waivers and never change policy (FR-POL-06).

One exception (owner decision 10 of 2026-12-24, AUTH-1, C09.14 G03): `dep.add` of a RESEARCH run, only with
``params.scope`` SCRATCH and the run's committed profile research_experiment. Both parameters are written by the dependency
controller, and the parameters alone open nothing: the floor compares them with `Confinement.run_profile`, which the controller
reads from the run's sandbox record. No request of an agent carries a run profile.

Tool-call parameter shape the shim permission hook supplies (C11): ``{"argv": [..]}`` or ``{"command": ".."}`` for
command tools, ``{"path": ..}`` / ``{"paths": [..]}`` for file tools. Write roots are NOT parameters: they come from the
run's trusted `Confinement` (a ``workspace_root`` in the params is refused). No-effect task kinds may only
``write_file`` a relative ``outputs/<name>`` under the run's outputs root (CR-0014 run outputs).
Command lines are READ (asmh/policy/shell_text.py), not searched for words: what decides is the program a line runs,
so a pipe or a program name inside a quoted message, a here-document, a comment or a Markdown table is text. A string
in any other field is read as a command line too, so a command hidden there is still found; the content of a file that
is written is data, except in a shell script, a Makefile, a Dockerfile and the other files whose lines are commands
(`_RECIPES`), and in a file the same command line writes and then runs. Limits: a script or a download saved by one
call and run by the next is not seen here (the egress control and the sandbox hold), nor is a command assembled at run
time from variables, sent to a program this module does not know, or given to `env -S` as a pipe (env runs no pipe).
"""
from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import urlsplit

from asmh.policy.shell_text import CLOSERS as _CLOSERS, KEYWORDS, Command, Word, parse
from asmh.security.api import canonical_host, is_metadata_host

PRE_SPEC_KINDS = frozenset({"DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"})
NO_EFFECT_KINDS = PRE_SPEC_KINDS | {"VERIFICATION_JOB"}
EFFECT_ACTIONS = frozenset({"git.merge", "deploy", "dep.add"})
SCRATCH, EXPERIMENT_PROFILE = "SCRATCH", "research_experiment"
HUMAN_AUTHORITY_ACTIONS = frozenset({"approval.grant", "waiver.grant", "policy.change"})
WRITE_TOOLS = frozenset({"write_file", "edit_file", "delete_file", "move_file", "apply_patch"})
COMMAND_TOOLS = frozenset({"shell", "run_tests", "exec"})

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox", "python", "python3", "perl", "ruby",
                    "node", "php", "pwsh", "powershell"})
FETCHERS = frozenset({"curl", "wget", "fetch", "aria2c", "http", "nc", "ncat", "socat"})
PRIV = frozenset({"sudo", "su", "doas", "pkexec", "nsenter", "unshare", "chroot", "setcap", "capsh", "mount", "umount",
                  "insmod", "modprobe", "runuser", "setpriv", "chown"})
DESTRUCTIVE = frozenset({"mkfs", "shred", "wipefs", "fdisk", "sfdisk", "parted", "blkdiscard", "dd", "truncate"})
# Protected control-plane locations (signer, event log, state store, keys). A path under any of these is refused.
PROTECTED_PATHS = ("/var/lib/asmh", "/etc/asmh", "/run/asmh", "/srv/asmh/state", "/srv/asmh/signer")
PROTECTED_NAMES = re.compile(r"(?:^|/)(?:events?\.(?:db|sqlite3?)|eventlog[^/]*|asmh-state[^/]*|cosign\.key|"
                             r"signer[^/]*\.(?:sock|key)|checkpoint-key[^/]*)$", re.I)
# AT-FR-CP-01 (checkpoint 24): a command (including `sh -c` / `-c` code) that names a protected control-plane location
# is refused like a path parameter naming one (a direct write to the state store, the event log, the signer or the
# evidence store under them). Matched on the text, as CREDENTIAL_PATHS; obfuscated spellings are left to the sandbox,
# which never mounts these locations.
PROTECTED_IN_COMMAND = re.compile(r"(?:^|[\s'\"=:;|&(<>])(?:" + "|".join(re.escape(x) for x in PROTECTED_PATHS) +
                                  r")(?=$|[/\s'\";|&)<>])")
# Known credential locations (runner model keys, SSH/cloud/registry/package credentials, secret mounts, process
# environments). Defence in depth next to confinement: a path parameter or a command (including `sh -c` / `-c` code)
# naming one is refused, whatever the run's workspace is. Matched on the text, so `~`, `$HOME` and absolute forms all
# hit; obfuscated spellings are left to the sandbox, which never mounts these locations.
CREDENTIAL_PATHS = re.compile(
    r"(?:^|[\s/'\"=:~}])(?:\.ssh|\.aws|\.gnupg|\.azure|\.config/asmh|\.config/gcloud|(?:var/)?run/secrets|"
    r"\.docker/config\.json|\.kube/config|\.netrc|\.git-credentials|\.pypirc|etc/(?:g?shadow|sudoers)|"
    r"proc/(?:self|thread-self|\d+)/environ)(?![\w.-])"
    r"|(?:anthropic|openrouter)-api-key\b"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?\b(?!\.(?:pub|md|rst|html?|py|js|ts|go|rs)\b)", re.I)
SIGNER_HOSTS = ("asmh-signer", "signer.asmh.local", "asmh-signing-service")
WRAPPERS = frozenset({"env", "nohup", "time", "exec", "command", "xargs", "timeout", "nice", "stdbuf", "ionice",
                      "builtin", "setsid", "busybox", "coproc", "strace", "ltrace", "flock", "watch", "script"})


class FloorReason(str):
    """A reason code; `matched` says which part of the call it is about, for the agent and the log."""
    matched: str

    def __new__(cls, code: str, matched: str = ""):
        r = super().__new__(cls, code)
        r.matched = matched
        return r


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _base(word: str) -> str:
    return posixpath.basename(word.strip("\"'")).lower()


MAX_DEPTH = 8
MAX_SCRIPTS = 100                                            # runs of written scripts read in one command line
# options that take the next word as their value, for the programs whose real command or subcommand stands behind them
_WRAPPER_VALUES = {"env": {"-u", "--unset", "-C", "--chdir"}, "nice": {"-n", "--adjustment"},
                   "timeout": {"-k", "--kill-after", "-s", "--signal"}, "exec": {"-a"},
                   "xargs": {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
                             "--arg-file", "--max-lines", "--max-chars"},
                   "stdbuf": {"-i", "-o", "-e"}, "ionice": {"-c", "-n", "-p"}, "time": {"-f", "-o"},
                   "strace": {"-e", "-o", "-p", "-s", "-u", "-E", "-P", "-a", "-I"}, "ltrace": {"-e", "-o", "-p", "-s", "-u", "-n"},
                   "flock": {"-w", "--timeout", "--wait", "-E", "--conflict-exit-code"}, "watch": {"-n", "--interval"}}
_GLOBAL_VALUES = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path"},
    "pip": {"--python", "--log", "--proxy", "--timeout", "--retries", "--cache-dir", "--cert", "--client-cert",
            "--trusted-host", "--exists-action", "--keyring-provider", "--use-feature", "--use-deprecated"},
    "uv": {"--directory", "--project", "--cache-dir", "--config-file", "--color", "--allow-insecure-host"},
    "npm": {"--prefix", "-C", "--dir", "--cwd", "-w", "--workspace", "--registry", "--userconfig", "--cache",
            "--loglevel", "--filter", "-F"},
    "poetry": {"-C", "--directory", "-P", "--project"}, "go": {"-C"},
    "cargo": {"--color", "--config", "-Z", "-C", "--manifest-path"}}
_RUN_ARGUMENTS = frozenset({"eval", "find", "ssh", "docker", "podman", "git", "parallel", "tmux", "screen"})
_SSH_VALUES = frozenset({"-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-E", "-m", "-S", "-W"})
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
# interpreter options whose next word is a value, and those that carry the program text
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"})
_CODE_LETTERS = {"python": "c", "perl": "eE", "ruby": "e", "node": "ep", "php": "r", "pwsh": "", "powershell": ""}
_CODE_WORDS = {"node": ("--eval", "--print"), "pwsh": ("-Command", "-c", "-command"),
               "powershell": ("-Command", "-c", "-command"), "php": ("--run",), "fish": ("--command",)}
_INTERPRETER_VALUES = {"python": {"-X", "-W"}, "bash": {"--rcfile", "--init-file"}, "node": {"-r", "--require",
                       "--import", "--loader"}, "perl": {"-I"}, "ruby": {"-I", "-r"}, "php": {"-d", "-c"}}
_STDIN_FILES = frozenset({"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
# code that runs text it was given (a downloaded program read from its input, or a command line)
_RUNS_TEXT = re.compile(r"\b(?:exec(?:Sync|File|FileSync)?|child_process|eval|system|popen|subprocess|spawn\w*|compile|__import__|Function)\b|`")


def _lang(name: str) -> str | None:
    """The interpreter a program name stands for (`python3.12` -> python), or None."""
    base = "python" if re.fullmatch(r"python[0-9.]*", name) else name
    return base if base in SHELLS else None


def _after_options(args: list[str], values: frozenset[str] | set[str]) -> list[str]:
    """`args` from the first word that is no option (nor the value of one): the subcommand and what follows it."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        i += 2 if args[i] in values else 1
    return args[i:]


def _unwrap(words: list[Word]) -> list[Word]:
    """The program that really runs: past keywords, assignments and wrappers (env, nohup, timeout 5, xargs -0, ...)."""
    while words:
        name = _base(words[0])
        if words[0] == "function":                               # `function f { ..`
            words = words[2:]
        elif words[0] != "time" and words[0] in KEYWORDS or _ASSIGN.match(words[0]):
            words = words[next((k for k, w in enumerate(words) if w in ("time", "function") or w not in KEYWORDS and not _ASSIGN.match(w)),
                               len(words)):]
        elif name in WRAPPERS and (name != "busybox" or len(words) > 1):
            args = words[1:]
            if name == "command" and args and args[0] in ("-v", "-V"):
                return []                                        # looks a program up, runs nothing
            if name == "env" and args and (args[0] in ("-S", "--split-string") or args[0].startswith("-S")):
                text = args[1] if args[0] in ("-S", "--split-string") and len(args) > 1 else args[0][2:]
                rest = args[2:] if args[0] in ("-S", "--split-string") else args[1:]
                try:
                    split = shlex.split(text)
                except ValueError:
                    split = text.split()
                words = [Word(x) for x in split] + rest
                continue
            if name == "script":                                 # `script -qc 'COMMAND' log`: without -c, a terminal
                k = next((k for k, a in enumerate(args) if re.match(r"^-[a-zA-Z]*c$|^--command$", a)), None)
                return [Word("sh"), Word("-c"), args[k + 1]] if k is not None and k + 1 < len(args) else words
            words = _after_options(args, _WRAPPER_VALUES.get(name, frozenset()))
            if name == "watch" and words:                        # runs its words, joined, in a shell
                return [Word("sh"), Word("-c"), Word(" ".join(words), tuple(b for w in words for b in w.subs))]
            if name == "flock":                                  # `flock LOCK command ..`, `flock LOCK -c 'text'`
                words = words[1:]
                if words and words[0] in ("-c", "--command"):
                    return [Word("sh"), Word("-c"), *words[1:2]]
            while words and re.match(r"^\d+(\.\d+)?[smhd]?$", words[0]):
                words = words[1:]
        else:
            break
    return words


def _invocation(name: str, args: list[Word]) -> tuple[str, Word | None]:
    """How an interpreter gets its program: ("code", text), ("file", script), ("module", name) or ("stdin", None)."""
    lang = _lang(name) or name
    posix, values = lang in _POSIX_SHELLS, _INTERPRETER_VALUES.get(lang, frozenset())
    letters = "c" if posix else _CODE_LETTERS.get(lang, "")
    i, code, forced = 0, False, False
    while i < len(args):
        a = args[i]
        if a in _STDIN_FILES or not a.startswith(("-", "+")):
            break
        if a == "--":
            i += 1
            break
        if a in _CODE_WORDS.get(lang, ()):
            return "code", args[i + 1] if i + 1 < len(args) else Word("")
        if any(a.startswith(w + "=") for w in _CODE_WORDS.get(lang, ())):
            return "code", Word(a.split("=", 1)[1], a.subs)
        if posix and re.fullmatch(r"[-+][A-Za-z]+", a):
            code, forced = code or ("c" in a and a[0] == "-"), forced or ("s" in a and a[0] == "-")
            i += 2 if a[-1] in "oO" else 1
            continue
        if a in values:
            i += 2
            continue
        if not a.startswith("--"):
            if lang == "python" and (m := re.match(r"^-[A-Za-ln-z]*m(.*)$", a)) and "c" not in a[:a.index("m")]:
                return "module", Word(m[1]) if m[1] else args[i + 1] if i + 1 < len(args) else Word("")
            k = next((k for k, ch in enumerate(a[1:], 1) if ch in letters), 0)
            if k:
                return ("code", Word(a[k + 1:], a.subs)) if lang == "python" and a[k + 1:] else \
                    ("code", args[i + 1] if i + 1 < len(args) else Word(""))
        i += 1
    if code:
        return "code", args[i] if i < len(args) else Word("")
    if forced or i >= len(args) or args[i] in _STDIN_FILES:
        return "stdin", None
    return "file", args[i]


def _parse(text: str) -> list[Command] | None:
    try:
        return parse(text)
    except ValueError:
        return None


def _fetches(text: str, depth: int = 0) -> bool:
    """Does this command text (a substitution, a `-c` program) download something? Unreadable text counts by name."""
    cmds = _parse(text)
    if cmds is None or depth > MAX_DEPTH:
        return bool(_FETCH_WORD.search(text))
    for c in cmds:
        words = _unwrap(c.words)
        if words and _base(words[0]) in FETCHERS or any(_fetches(b, depth + 1) for b in c.subs):
            return True
    return False


_VARIABLE = re.compile(r"^\$\{?\w+\}?$")
_FETCH_WORD = re.compile(r"(?<![\w.-])(?:" + "|".join(sorted(FETCHERS)) + r")(?![\w-])", re.I)
_PIPED_TEXT = re.compile(r"(?<![\w.-])(?:" + "|".join(sorted(FETCHERS)) + r")(?![\w-])[^|\n]*\|\s*(?:sudo\s+)?(?:[\w./-]*/)?"
                         r"(?:sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby|node)(?:\s+-s?)?\s*(?=$|[;&|)\"'`\n])", re.I)
_REMOTE_IEX = re.compile(r"\b(iex|invoke-expression)\b[^\n]*\b(iwr|invoke-webrequest|downloadstring)\b", re.I)


def _saved_as(name: str, args: list[str]) -> list[str]:
    """Files a curl / wget call writes its download to."""
    out, urls = [], [a for a in args if not a.startswith("-")]
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        for long in ("--output", "--output-document"):
            if a == long:
                out.append(nxt)
            elif a.startswith(long + "="):
                out.append(a.split("=", 1)[1])
        letter = {"curl": "o", "wget": "O"}.get(name)
        if letter and (m := re.match(rf"^-[A-Za-z]*?{letter}(.*)$", a)):
            out.append(m[1] or nxt)
    if name == "wget" and not out or name == "curl" and any(re.match(r"^-[A-Za-z]*O", a) or a == "--remote-name"
                                                             for a in args):
        out += [posixpath.basename(urlsplit(u).path if "://" in u else u) for u in urls]
    return [posixpath.normpath(x) for x in out if x and x != "-"]


def _runs_input(words: list[Word], depth: int = 0) -> bool:
    """Would this command execute text it reads from its standard input?"""
    if not words or depth > MAX_DEPTH:
        return False
    name = _base(words[0])
    if name in ("source", ".") and len(words) > 1 and words[1] in _STDIN_FILES:
        return True
    if _VARIABLE.match(words[0]):                            # `| $SHELL`: whatever the variable names reads the download
        return len(words) == 1 or words[1] in ("-", "-s", *_STDIN_FILES)
    if not _lang(name):
        return False
    how, prog = _invocation(name, words[1:])
    if how == "code" and prog.strip() == "{}":               # `| xargs -I{} sh -c '{}'`
        return True
    if how == "stdin":
        return True
    if how == "module":
        return prog in ("code", "pdb", "idlelib")
    if how != "code":
        return False
    if _lang(name) not in _POSIX_SHELLS:
        return bool(_RUNS_TEXT.search(prog))
    cmds = _parse(prog)
    if cmds is None:
        return True
    return any(_runs_input(w, depth + 1) or bool(w) and (_base(w[0]) in ("eval", "read") or _base(w[0]) in _POSIX_SHELLS)
               for c in cmds if not c.piped for w in [_unwrap(c.words)]) or \
        any(re.match(r"\s*(?:cat|tee)\b", b) for c in cmds for b in c.subs)


def _feeds_download(c: Command, words: list[Word]) -> bool:
    """Does this stage of a pipe print a download: a fetcher itself, or a program that runs one (`sh -c`, eval, find -exec)?"""
    name, args = _base(words[0]) if words else "", words[1:]
    if name in FETCHERS or any(_fetches(b) for b in c.subs):
        return True
    if _lang(name) in _POSIX_SHELLS:
        how, prog = _invocation(name, args)
        return how == "code" and _fetches(prog)
    return name in _RUN_ARGUMENTS and any(_base(a) in FETCHERS or " " in a and _fetches(a) for a in args)


def _pipe_to_shell(command: str, depth: int = 0) -> str | None:
    """The part of a command line that executes downloaded content, or None: a download piped into an interpreter that
    runs its input, substituted into a program text or a sourced file, or saved to a file the same line then runs. A
    download that is only read (`curl .. | python3 -m json.tool`, `diff <(curl ..) x`) is data."""
    m = _REMOTE_IEX.search(command)
    if m:
        return m.group(0)
    cmds = _parse(command)
    if cmds is None:
        m = _PIPED_TEXT.search(command)
        return m.group(0) if m else None
    chain: list[tuple[Command, list[Word]]] = []             # the stages that feed the current command
    seen: list[tuple[Command, list[Word]]] = []
    saved: dict[str, str] = {}
    held: dict[str, str] = {}                                # variables that hold a download
    looped = next((" ".join(c.words) + " < " + w for c in cmds if c.words and c.words[0] in _CLOSERS
                   for w in (*c.reads, *c.stdin) if any(_fetches(b) for b in w.subs)), None)
    for c in cmds:
        words = _unwrap(c.words)
        chain = seen[:] if c.after_group else chain if c.piped else []
        name = _base(words[0]) if words else ""
        args = words[1:]
        feeding = next((w for f, w in chain if _feeds_download(f, w)), None)
        shown = " ".join(words)
        if feeding is not None and _runs_input(words):
            return " ".join(feeding) + " | " + shown
        for w in c.words:
            if not (m := _ASSIGN.match(w)):
                break
            if any(_fetches(b) for b in w.subs):
                held[m[0].rstrip("+=")] = w
        if name in ("read", "mapfile", "readarray") and (feeding is not None or looped):     # `| while read l; do eval ..`
            for v in [a for a in args if re.fullmatch(r"\w+", a)] or ["REPLY", "MAPFILE"]:
                held[v] = " ".join(feeding) if feeding is not None else looped
        if name == "for" and args and any(_fetches(b) for w in args[1:] for b in w.subs):
            held[args[0]] = shown
        runs: list[Word] = []                                # words whose text or file this command executes
        if _lang(name):
            how, prog = _invocation(name, args)
            if prog is not None:
                runs.append(prog)
            if how == "code" and _lang(name) in _POSIX_SHELLS and depth < MAX_DEPTH and (inner := _pipe_to_shell(prog, depth + 1)):
                return inner
            if how == "stdin":
                runs += [*c.stdin, *c.reads]
        elif name in ("eval", "source", "."):
            runs += args
        elif words:
            runs.append(words[0])
        for w in runs:
            if any(_fetches(b) for b in w.subs) or posixpath.normpath(w) in saved:
                return (saved.get(posixpath.normpath(w), "") + " ; " + shown).strip(" ;")
            if v := next((x for x in re.findall(r"\$\{?(\w+)", w) if x in held), None):
                return held[v] + " ; " + shown
        if name in FETCHERS:
            for f in (*_saved_as(name, args), *(posixpath.normpath(x) for x in c.writes)):
                saved[f] = shown
        elif feeding is not None:
            for f in (*c.writes, *([a for a in args if not a.startswith("-")] if name == "tee" else ())):
                saved[posixpath.normpath(f)] = " ".join(feeding)
        chain = chain + [(c, words)]
        seen.append((c, words))
    return None


_PIP_VALUE_OPTS = frozenset({"-r", "--requirement", "-c", "--constraint", "-t", "--target", "-i", "--index-url",
                             "--extra-index-url", "-f", "--find-links", "--prefix", "--root", "-e", "--editable",
                             "--python", "-p", "--src", "--upgrade-strategy", "--platform", "--python-version"})


def _local_spec(a: str) -> bool:
    if "://" in a or a.startswith(("git+", "hg+", "svn+", "bzr+")) or "@" in a:
        return False                                             # URLs and direct references fetch remotely
    return a.startswith((".", "/", "~")) or "/" in a or a.endswith((".whl", ".tar.gz", ".zip"))


def _install_reason(name: str, args: list[str]) -> str | None:
    """Review 13 P07 / review 14 M07: dependencies are installed only by the controller, from a committed admission
    (asmh/security/dep_install.py). An agent may install its own workspace code without dependencies
    (`pip install --no-deps .`), and nothing else: no index or registry install, no requirements or lock file (agent
    hashes and agent lockfiles are not admissions), no `uv add/sync`, npm/pnpm/yarn, poetry, pipenv or conda."""
    if _lang(name) == "python" and (how := _invocation(name, args)) and how[0] == "module" and \
            how[1] in ("pip", "pip3", "uv", "pipx", "poetry", "pipenv", "conda"):
        name, args = str(how[1]), args[next(i for i, a in enumerate(args) if a is how[1] or a.endswith("m" + how[1])) + 1:]
    kind = "pip" if re.fullmatch(r"pip[0-9.]*", name) else "npm" if name in ("npm", "pnpm", "yarn", "bun") else name
    asked = args
    args = _after_options(args, _GLOBAL_VALUES.get(kind, frozenset()))
    if name == "cargo" and args[:1] and args[0].startswith("+"):
        args = args[1:]
    if name == "uv" and args[:1] == ["pip"]:
        name, args = "pip", _after_options(args[1:], _GLOBAL_VALUES["pip"])
    if name == "uv" and (args[:1] in (["add"], ["sync"], ["lock"], ["tool"]) or args[:1] == ["run"]
                         and "--no-sync" not in args) or name == "uvx":
        return f"unadmitted_package_install:uv_{args[0] if args else 'x'}"
    if re.fullmatch(r"pip[0-9.]*", name) and args[:1] in (["install"], ["sync"], ["download"]):
        if args[0] != "install":
            return f"unadmitted_package_install:pip_{args[0]}"
        rest = args[1:]
        specs, i = [], 0
        while i < len(rest):
            a = rest[i]
            opt = a.split("=", 1)[0]
            if opt in ("-r", "--requirement", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-c",
                       "--constraint", "--require-hashes") or a.startswith(("-r", "-i", "-f", "-c")) and len(a) > 2 \
                    and a[1] != "-":
                return "unadmitted_package_install:pip"
            if opt in ("-e", "--editable"):
                val = a.split("=", 1)[1] if "=" in a else (rest[i + 1] if i + 1 < len(rest) else "")
                specs.append(val)
                i += 1 if "=" in a else 2
                continue
            if opt in _PIP_VALUE_OPTS and "=" not in a:
                i += 2
                continue
            if not a.startswith("-"):
                specs.append(a)
            i += 1
        if not specs or any(not _local_spec(x) for x in specs) or "--no-deps" not in rest:
            return "unadmitted_package_install:pip"
        return None
    if name in ("npm", "pnpm", "yarn", "bun"):
        # `yarn` and `bun` alone install; a version or help question does not
        sub = args[0] if args else "install" if name in ("yarn", "bun") and not asked else ""
        if sub in ("install", "i", "in", "ins", "inst", "insta", "instal", "isntall", "add", "ci", "clean-install",
                   "install-clean", "update", "up", "upgrade", "x", "exec", "dlx"):
            return f"unadmitted_package_install:{name}"
    if name == "npx" or name in ("poetry", "pipenv", "pipx") and args[:1] in (["install"], ["add"], ["sync"],
                                                                             ["run"]) \
            or name in ("conda", "mamba", "micromamba") and args[:1] in (["install"], ["create"], ["update"]) \
            or name in ("gem", "cargo", "go") and args[:1] in (["install"], ["get"]):
        return f"unadmitted_package_install:{name}"
    return None


_FIND_TESTS = re.compile(r"^-(?:i?name|i?path|i?wholename|i?regex|type|empty|size|[acm]time|[acm]min|newer\w*|user|group|"
                         r"perm)$")


@dataclass
class _Place:
    """Where a command line stands: the run's trusted workspace and the directory its `cd`s lead to (None: unknown)."""
    root: str | None
    cwd: str | None
    read: list[None] = field(default_factory=list)           # one entry per written script read, shared by the whole line
    known: set[Any] = field(default_factory=set)             # scripts read here with the same files and variables
    written: "_Written | None" = None                        # the files this line has written so far

    def inside(self) -> "_Place":
        """The same place for a command of its own, whose `cd` does not count outside."""
        return _Place(self.root, self.cwd, self.read, self.known, self.written)

    def at(self, path: str) -> str | None:
        """Absolute form of a path as the command would use it, None when it depends on something unknown."""
        if path.startswith("/"):
            return posixpath.normpath(path)
        if self.cwd is None or path.startswith("~") or "$" in path or "`" in path:
            return None
        return posixpath.normpath(posixpath.join(self.cwd, path))

    def own(self, path: str) -> bool:
        """Strictly below the workspace or the temporary directories."""
        p = self.at(path)
        return p is not None and "$" not in p and "`" not in p and any(
            r and p.startswith(r + "/") and p != r for r in (self.root, "/tmp", "/var/tmp"))

    def cd(self, args: list[str]) -> None:
        to = _after_options(args, frozenset())
        self.cwd = self.at(to[0]) if to else None


def _rm_target(t: str, recursive: bool, place: _Place) -> bool:
    """Is removing this path destructive beyond the run's own files?"""
    n = posixpath.normpath(t) if t else t
    if n in ("/", "/*", ".", "..", "~", "*", "$HOME", "${HOME}"):
        return True
    if place.root and place.at(t) == place.root + "/*":
        return True                                          # everything in the workspace, as `*` there
    if not recursive or place.own(t):
        return False
    full = place.at(t)
    return n.startswith(("~", "..", "$HOME/", "${HOME}/")) or full is not None and full.count("/") <= 2


# file names that ARE a credential, wherever they lie (a product may well have a folder or a page named after one)
_CREDENTIAL_FILES = re.compile(
    r"(?:^|/)(?:\.ssh/(?:id_\w+|authorized_keys|config)|\.aws/(?:credentials|config)|\.netrc|\.git-credentials|\.pypirc|"
    r"\.docker/config\.json|\.kube/config|\.gnupg/.+|\.config/(?:asmh|gcloud)/.+|(?:anthropic|openrouter)-api-key|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?:\.(?:pem|key|bak|old))?)$", re.I)
_GREPS = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag"})


def _makefile_lines(text: str) -> str:
    """The recipe lines of a makefile as shell text (`@`, `-`, `+` taken off, `$$` for `$`)."""
    lines = re.sub(r"\\\n", " ", text).split("\n")
    return "\n".join(re.sub(r"^\s+[@+-]*\s*", "", x).replace("$$", "$") for x in lines if x[:1] in "\t ")


_DOCUMENTS = re.compile(r"\.(?:md|rst|txt|html?|css|csv|tsv|json|ya?ml|toml|xml|svg|ini|cfg)$", re.I)


_NO_SCRIPTS = re.compile(r"(?:licen[cs]e|copying|notice|authors|contributors|readme|changelog|changes|todo|dockerfile|containerfile|(?:gnu)?makefile|"
                         r"procfile|gemfile|rakefile|vagrantfile|jenkinsfile|codeowners)", re.I)


class _Guess(str):
    """The text of a file that the line may run: what it holds counts, that it does not parse does not."""


class _Written:
    """The texts a command line writes to files (V-RC-03), by file name: read as commands where the same line runs them, also through
    a command of its own (`$(sh a.sh)`, `bash -c ./a.sh`) or another written script.
    LIMIT (the sandbox and the egress control hold there): a file written by a group or a subshell as a whole (`{ echo ..; } > a.sh`),
    by a filter (`sed .. > a.sh`), by `dd of=` or by a program is not known here."""

    def __init__(self, outer: "_Written | None" = None, without: str | None = None) -> None:
        self.texts: dict[str, str] = outer.texts if outer else {}           # files stay when a subshell ends, its variables do not
        self.hidden: frozenset[str] = (outer.hidden if outer else frozenset()) | ({without} if without else frozenset())      # being read
        self.loops: dict[str, list[str]] = dict(outer.loops) if outer else {}      # for f in *.sh
        self.bare: set[str] = set(outer.bare) if outer else set()                  # words that may give a variable its value: read f
        self.named: set[str] = outer.named if outer else set()                     # texts whose paths were already collected
        self.vars: dict[str, str] = dict(outer.vars) if outer else {}              # F=a.sh
        self.piped: list[str] = []                           # the written texts that earlier stages of the pipe print

    def assigned(self, c: Command) -> None:
        """The variables that command `c` sets, for what it runs and what follows."""
        for w in c.words[1 if c.words and c.words[0] in ("export", "local", "declare", "readonly", "typeset") else 0:]:
            if not (m := re.fullmatch(r"(\w+)=(.*)", w, re.S)):
                break
            self.vars[m[1]] = m[2]
            self.loops.pop(m[1], None)
        if len(c.words) > 3 and c.words[0] == "for" and c.words[2] == "in":
            self.vars.pop(c.words[1], None)
            self.loops[c.words[1]] = list(c.words[3:])
        self.bare |= {n for w in c.words for n in re.findall(r"(?<![\w$])(?<!\$\{)([A-Za-z_]\w*)|\$\{(\w+):?=", w) for n in n if n}

    def note(self, c: Command, name: str, args: list[Word], fed: list[Word]) -> None:
        """What command `c` writes: a here-document or the text the pipe feeds it, or an echo's words. And what it hands on: a
        written file it prints into the pipe."""
        self.piped = [*(self.piped if c.piped else ()), *(self._texts([*args, *c.reads]) if c.pipes_on else ())]
        files = [*c.writes, *([a for a in args if not a.startswith("-")] if name == "tee" else ())]
        text = " ".join(a for a in args if not re.fullmatch(r"-[neE]+", a)).replace("\\n", "\n") if name in ("echo", "printf") else \
            "\n".join([*c.stdin, *(fed if c.piped else ())]) if name in ("cat", "tee") else ""
        for f in files if text else ():
            self.texts[_base(f)] = (self.texts.get(_base(f), "") + "\n" + text).strip("\n")
        if name in ("cp", "mv", "ln", "install"):
            given = [a for a in args if not a.startswith("-")]
            if len(given) > 1 and (t := self.texts.get(_base(given[-2]))):
                self.texts[_base(given[-1])] = t

    def _texts(self, files: Iterable[str], lang: str | None = "sh") -> list[str]:
        """The written texts of these files. A name that only the run knows (`$f`, `{}`, `*.sh`) can be any written file that it
        matches and that a shell can run (V-VD-02), or for another interpreter any but a document; such a text is a _Guess. A
        variable that nothing in the line sets names none of its files. LIMIT: a script under the name of a document or of another
        language that is run so is not seen."""
        out = []
        for f in files:
            f = re.sub(r"\$\{?(\w+)\}?", lambda m: self.vars.get(m[1], m[0]), f)
            f = re.sub(r"\$\{\w+:?[=-]([^}]*)\}", r"\1", f)       # ${F:=a.sh}
            loop = re.fullmatch(r"(.*)\$\{?(\w+)\}?([^/]*)", f, re.S)
            for g in [loop[1] + v + loop[3] for v in self.loops[loop[2]]] if loop and loop[2] in self.loops else [f]:
                name = _base(g)
                if (t := self.texts.get(name)) is not None:
                    out.append(t)
                elif re.search(r"[$`{*?]", name) and not any(n not in self.bare for n in re.findall(r"\$\{?([A-Za-z_]\w*)", name)):
                    any_name = bool(re.search(r"[$`{]", name))
                    out += [_Guess(t) for k, t in self.texts.items() if (any_name or fnmatch.fnmatchcase(k, name)) and (
                        lang not in _POSIX_SHELLS and not _DOCUMENTS.search(k) or re.search(r"\.(?:sh|bash|zsh|ksh|dash|command)$", k, re.I)
                        or "." not in k and not _NO_SCRIPTS.fullmatch(k) or re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", t))]
        return [t for t in out if t not in self.hidden]

    def _handed(self, c: Command, name: str, args: list[Word]) -> list[str]:
        """The written texts an interpreter (or `eval`) gets by another way than its file argument: `sh < a.sh`, `cat a.sh | sh`,
        `ls *.sh | xargs sh`, `sh -c "$(cat a.sh)"`."""
        out = self._texts(w for b in c.subs for w in re.findall(r"[^\s;|&<>()'\"]+", b))
        if _lang(name) and _invocation(name, args)[0] == "stdin":
            out += self._texts(["$"]) if any(_base(w) == "xargs" for w in c.words) else [*self._texts(c.reads), *(self.piped if c.piped else ())]
        return out

    def run_by(self, c: Command, name: str, words: list[Word]) -> Iterator[tuple[str, str]]:
        """(language, text) of the written files this command runs. A makefile's recipes count as shell text."""
        args = words[1:]
        if name == "find":
            for i, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir") and (run := _unwrap(list(args[i + 1:]))):
                    run = run[:next((k for k, x in enumerate(run) if x in (";", "+")), len(run))]
                    names = [b for k, b in enumerate(args[1:]) if args[k] == "-name"] if not {"!", "-not"} & set(args) else []
                    for given in ([Word(w.replace("{}", n) if "{}" in w else w, w.subs) for w in run] for n in [f"./{x}" for x in names] or ["{}"]) if run else ():
                        yield from self.run_by(Command(words=given), _base(given[0]), given)
            return
        if name == "parallel" and args:
            yield from (("sh", t) for t in self._texts(args) if _lang(_base(args[0])))
            return
        if _lang(name) or name in ("eval", "source", "."):
            yield from ((_lang(name) or "sh", t) for t in self._handed(c, name, args))
        if name in ("make", "gmake"):
            given = [args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-f", "--file", "--makefile")] + \
                    [a.split("=", 1)[1] if "=" in a else a[2:] for a in args if re.match(r"^-f.|^--(?:make)?file=", a)]
            for f in given or ("makefile", "gnumakefile"):
                text = "\n".join(c.stdin) if f in _STDIN_FILES else self.texts.get(_base(f), "")
                if text:
                    yield "sh", _makefile_lines(text)
            return
        lang, file = _lang(name), None
        if lang is None and words and re.fullmatch(r"\$\{?(\w+)\}?", words[0]):         # PY=python3; $PY app.py
            for v in [self.vars[m]] if (m := words[0].strip("${}")) in self.vars else self.loops.get(m, ()):
                if v and "$" not in v:
                    yield from self.run_by(Command(words=[Word(v), *args]), _base(v), [Word(v), *args])
        if lang in _POSIX_SHELLS and _only_checks(args):
            return                                           # bash -n a.sh
        if lang:
            how, prog = _invocation(name, args)
            file = prog if how == "file" else None
        elif name in ("source", ".") and args:
            lang, file = "sh", args[0]
        elif words and ("/" in words[0] or "$" in words[0] or words[0] == "{}"):
            file = words[0]
        for text in self._texts([file], lang or "sh") if file else ():
            m = None if lang else re.match(r"#!\s*\S*?([\w.]+)(?:\s+([\w.]+))?\s*\n", text)
            yield lang or _lang(m[2] if m and m[1] == "env" and m[2] else m[1] if m else "sh") or "python", text


def _only_checks(args: list[Word]) -> bool:
    """`bash -n a.sh` reads the file and runs nothing."""
    first = next((k for k, a in enumerate(args) if not a.startswith("-")), len(args))
    return any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args[:first])


def _named_paths(command: str, depth: int = 0, outer: _Written | None = None) -> str:
    """The command text in which a protected location counts as USED: without what is only searched for or printed (a
    grep pattern, a commit message, an `echo` that feeds nothing, a here-document written to a file that this line does not
    run, a comment)."""
    cmds = _parse(command)
    if cmds is None or depth > MAX_DEPTH:
        return command
    out: list[str] = []
    written, fed = _Written(outer), []
    for c in cmds:
        run = _unwrap(c.words)
        name, args = _base(run[0]) if run else "", list(run[1:])
        written.assigned(c)
        out += [_named_paths(t, depth + 1, _Written(written, t)) if lang in _POSIX_SHELLS else t for lang, t in written.run_by(c, name, run)
                if t not in written.named and not written.named.add(t)]
        fed = fed if c.piped else []
        written.note(c, name, args, fed)
        fed = fed + [*([Word(" ".join(args))] if name in ("echo", "printf") else ()), *c.stdin]
        used = {id(x) for x in run}
        before = [w for w in c.words if id(w) not in used]        # assignments, wrappers and their options
        posix = _lang(name) in _POSIX_SHELLS
        if name in _GREPS:
            args = _grep_operands(args)
        elif name in ("echo", "printf") and not c.pipes_on:
            args = []
        elif name == "git" and _after_options(args, _GLOBAL_VALUES["git"])[:1] == ["commit"]:
            args = [a for k, a in enumerate(args) if not (k and re.fullmatch(r"-[a-z]*m|--message", args[k - 1])
                                                          or a.startswith("--message="))]
        elif posix:
            how, prog = _invocation(name, args)
            if how == "code" and prog:
                args = [a for a in args if a is not prog] + [_named_paths(prog, depth + 1, written)]
        text = [_named_paths(t, depth + 1, written) if posix else t for t in c.stdin] if _lang(name) or name in ("at", "batch") or c.pipes_on else []
        out += [*before, *run[:1], *args, *c.reads, *c.writes, *text, *(_named_paths(b, depth + 1, written) for b in c.subs)]
    return " ".join(out)


def _grep_operands(args: list[Word]) -> list[Word]:
    """The files a grep reads: its operands without the pattern (`-e X`, or the first operand)."""
    keep, given, i = [], any(a in ("-e", "--regexp", "-f", "--file") or a.startswith(("--regexp=", "--file="))
                             for a in args), 0
    while i < len(args):
        if args[i] in ("-e", "--regexp"):
            i += 2
            continue
        if args[i].startswith(("-", "--regexp=")) and args[i] != "-":
            if not args[i].startswith("--regexp="):
                keep.append(args[i])
        elif given:
            keep.append(args[i])
        else:
            given = True
        i += 1
    return keep


def _code_reason(code: str, depth: int, place: _Place) -> str | None:
    """Program text of another language (`python3 -c`, a here-document): the command lines it hands to a shell."""
    if not _RUNS_TEXT.search(code):
        return None
    for m in re.finditer(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'|`([^`]*)`", code):
        r = _command_reason(next(x for x in m.groups() if x is not None), depth + 1, place)
        if r and r != "unparseable_command":
            return r
    return None


def _command_reason(command: str, depth: int = 0, place: _Place | None = None) -> str | None:
    """Reason to deny a shell command: a compound command is allowed only if every simple command in it is, every
    command / process substitution body is checked as a command, and `sh -c PAYLOAD` checks PAYLOAD."""
    if depth > MAX_DEPTH:
        return FloorReason("unparseable_command", "nested too deeply")
    place = place or _Place(None, None)
    remote = _pipe_to_shell(command)
    if remote:
        return FloorReason("pipe_remote_to_shell", remote)
    if re.search(r":\s*\(\s*\)\s*\{", command):
        return "destructive_command:fork_bomb"
    try:
        cmds = parse(command)
    except ValueError as e:
        return FloorReason("unparseable_command", str(e))
    fed: list[Word] = []                                     # literal text the earlier stages of a pipe print
    written = _Written(place.written)
    place.written = written
    for c in cmds:
        written.assigned(c)
        for body in c.subs:
            r = _command_reason(body, depth + 1, place.inside())
            if r:
                return r
        words = _unwrap(c.words)
        if not c.piped:
            fed = []
        if not words:
            written.note(c, "", [], [])                      # F=a.sh
        else:
            r = _simple_reason(c, words, fed, depth, place)
            for lang, t in () if r else written.run_by(c, _base(words[0]), words):
                same = (lang, t, place.cwd, tuple(written.vars.items()), tuple(written.texts.items()))
                if same in place.known:
                    continue
                place.known.add(same)
                place.read.append(None)
                if len(place.read) > MAX_SCRIPTS:
                    return FloorReason("unparseable_command", "runs too many written scripts")
                inner = place.inside()
                inner.written = _Written(written, t)
                r = r or (_command_reason(t, depth + 1, inner) if lang in _POSIX_SHELLS else _code_reason(t, depth, inner))
                if r == "unparseable_command" and isinstance(t, _Guess):       # line by line, what can be read
                    r = next((x for y in t.split("\n") if (x := _command_reason(y, depth + 1, inner.inside())) and x != "unparseable_command"), None)
            written.note(c, _base(words[0]), words[1:], fed)
            if r:
                return FloorReason(r, getattr(r, "matched", "") or " ".join(words))
            if _base(words[0]) in ("echo", "printf"):
                fed.append(Word(" ".join(words[2:] if _base(words[0]) == "printf" and "%" in "".join(words[1:2]) else words[1:])))
        fed += c.stdin
    return None


def _simple_reason(c: Command, words: list[Word], fed: list[Word], depth: int, place: _Place) -> str | None:
    name, args = _base(words[0]), words[1:]
    inner = place.inside()
    if name in ("cd", "pushd"):
        place.cd(args)
    lang = _lang(name)
    if lang:
        how, prog = _invocation(name, args)
        texts = [prog] if how == "code" and prog else [*c.stdin, *(fed if c.piped else ())] if how == "stdin" else []
        for t in texts:
            r = _command_reason(t, depth + 1, inner) if lang in _POSIX_SHELLS else _code_reason(t, depth, inner)
            if r:
                return r
    for a in args if name in ("git", "tmux", "screen") else ():
        shell = a.split("=!", 1)[1] if name == "git" and re.match(r"alias\.[\w-]+=!", a) else a if name != "git" and " " in a else ""
        r = _command_reason(shell, depth + 1, inner) if shell else None
        if r and r != "unparseable_command":
            return r
    if name in ("eval", "trap", "ssh", "parallel", "at", "batch"):
        text = " ".join(args if name == "eval" else args[:1] if name == "trap" else c.stdin if name in ("at", "batch") else
                        _after_options(args, _SSH_VALUES)[1:] if name == "ssh" else
                        [x if x != ":::" else ";" for x in _after_options(args, {"-j", "--jobs", "-a", "-I"})])
        r = _command_reason(text, depth + 1, inner) if text else None
        if r:
            return r
    if name == "mount" and not {"-a", "--all"} & set(args) and not _after_options([a for a in args if a != "-l"], {"-t", "--types"}):
        return None                                          # lists what is mounted
    if name == "chown":
        targets = [a for a in args if not a.startswith("-")][1:]
        if targets and all(place.own(t) for t in targets):
            return None                                      # the run's own files
    if name in PRIV:
        return f"privilege_escalation:{name}"
    if name == "chmod" and any(re.match(r"^[ugoa]*[+=][rwxXt]*s|^0?[2467][0-7]{3}$", a) for a in args):
        return "privilege_escalation:setuid"
    if name in DESTRUCTIVE or any(name.startswith(d + ".") for d in ("mkfs",)):
        if name != "truncate" or any(a.startswith("/dev/") for a in args):
            sinks = [a[3:] for a in args if a.startswith("of=")]
            if name != "dd" or any(x not in ("/dev/null", "/dev/stdout") and not place.own(x) for x in sinks):
                return f"destructive_command:{name}"
    if name == "rm":
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--")) + \
                " ".join(a for a in args if a.startswith("--"))
        targets = [a for a in args if not a.startswith("-")]
        recursive = "r" in flags.lower() or "recursive" in flags
        if "--no-preserve-root" in args:
            return "destructive_command:rm_no_preserve_root"
        if any(_rm_target(t, recursive, place) for t in targets):
            return "destructive_command:rm"
    if name == "find":
        r = _find_reason(args, depth, place)
        if r:
            return r
    if name == "git":
        sub = _after_options(args, _GLOBAL_VALUES["git"])
        if sub[:1] == ["push"] and any(a.split("=", 1)[0] in ("--force", "--force-with-lease", "--mirror")
                                       or re.match(r"^-[A-Za-z]*f", a) or a.startswith("+") for a in sub[1:]):
            return "destructive_command:git_force_push"
    r = _install_reason(name, args)
    if r:
        return r
    if name in FETCHERS or lang or name in ("ssh", "scp", "telnet"):
        for a in args:
            h = _host_in(a)
            if h and (is_metadata_host(h) or h in SIGNER_HOSTS):
                return "metadata_or_signer_endpoint"
    return None


def _find_reason(args: list[Word], depth: int, place: _Place) -> str | None:
    """`find ROOT -delete` removes like `rm -r ROOT`; `-exec` runs a command on what it finds."""
    first = next((i for i, a in enumerate(args) if a.startswith(("-", "(", "!")) and a not in ("-H", "-L", "-P")),
                 len(args))
    roots = [a for a in args[:first] if not a.startswith("-")] or [Word(".")]
    tested = any(_FIND_TESTS.match(a) for a in args)

    def removes_too_much() -> bool:
        return any(_rm_target(t, True, place) and not (tested and posixpath.normpath(t) == ".") for t in roots)
    if "-delete" in args and removes_too_much():
        return "destructive_command:find_delete"
    for i, a in enumerate(args):
        if a in ("-exec", "-execdir", "-ok", "-okdir"):
            stop = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+")), len(args))
            run = _unwrap(list(args[i + 1:stop]))
            if run and _base(run[0]) == "rm" and any("{}" in w for w in run):
                if removes_too_much():
                    return "destructive_command:rm"
                continue
            r = _simple_reason(Command(words=run), run, [], depth + 1, place) if run else None
            if r:
                return r
    return None


def _canon(h: str) -> str | None:
    try:
        return canonical_host(h)
    except Exception:  # noqa: BLE001 - not a host
        return None


def _host_in(word: str) -> str | None:
    """Host named by a command word: a bare host or IP (IPv6 with or without brackets), a URL, or user@host:path."""
    w = word.strip("\"'")
    if not w or w.startswith("-"):
        return None
    h = _canon(w)
    if h is not None:
        return h
    if "://" in w:
        try:
            u = urlsplit(w)
            return _canon(u.hostname) if u.hostname else None
        except ValueError:
            return None
    m = re.match(r"^(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/?#\s]+)(?::[0-9]*)?(?:[/:].*)?$", w)
    return _canon(m.group(1)) if m else None


def _strict_host(value: str) -> str | None:
    """Host of an egress or model destination field: the whole value must be a host, IP or URL, else None."""
    h = _canon(value)
    if h is not None:
        return h
    try:
        u = urlsplit(value)
    except ValueError:
        return None
    return _canon(u.hostname) if u.scheme and u.hostname else None


@dataclass(frozen=True)
class Confinement:
    """Trusted write roots of one run, from control-plane data (the run's sandbox plan), never from tool params.

    `workspace_root`: the run's working directory as the runtime sees it; writes must stay under it.
    `outputs_root`: where the run's declared outputs are written (CR-0014: a test author returns its test as a run
    output by digest); the only place a no-effect task kind may write, as `outputs/<name>`.
    Both absolute and normalised; anything else is refused when the floor uses them.
    `run_profile`: the trust-zone profile of the run's ACTIVE sandbox. Only the dependency controller gives it
    (`from_mapping`, the path of a run's own requests, never reads one)."""
    workspace_root: str | None = None
    outputs_root: str | None = None
    run_profile: str | None = None

    @staticmethod
    def from_mapping(m: Mapping[str, Any] | None) -> "Confinement":
        m = m or {}
        return Confinement(m.get("workspace_root"), m.get("outputs_root"))


def _root(r: Any) -> str | None:
    """A usable trusted root: absolute, normalised, not `/` itself; else None (writes are then refused)."""
    if not isinstance(r, str) or not r.startswith("/") or "\x00" in r:
        return None
    r = r.rstrip("/")
    return r if r and posixpath.normpath(r) == r else None


def _output_reason(path: str, outputs_root: str | None) -> str | None:
    """A no-effect kind's write: relative `outputs/<name>` only, resolved under the trusted outputs root."""
    root = _root(outputs_root)
    if root is None:
        return "no_trusted_outputs_root"
    if not path or path.startswith("/") or "\x00" in path or "\\" in path:
        return "write_outside_outputs"
    parts = path.split("/")
    if parts[0] != "outputs" or len(parts) < 2 or any(x in ("", ".", "..") for x in parts[1:]):
        return "write_outside_outputs"
    full = posixpath.normpath(posixpath.join(root, *parts[1:]))
    return None if full.startswith(root + "/") else "write_outside_outputs"


def _outside(path: str, root: str) -> bool:
    if not root or not root.startswith("/"):
        return True                                          # no workspace root declared: any write is outside
    p = path if path.startswith("/") else posixpath.join(root, path)
    p, r = posixpath.normpath(p), posixpath.normpath(root)
    return not (p == r or p.startswith(r.rstrip("/") + "/"))


def _protected(path: str, root: str | None = None) -> bool:
    """A control-plane file: anything under the plane's own locations and, outside the run's workspace, any file named
    like one of its stores or keys. Inside the workspace `events.db` or `signer.key` is the product's own file."""
    n = posixpath.normpath(posixpath.join(root, path) if root else path)
    if any(n == p or n.startswith(p + "/") for p in PROTECTED_PATHS):
        return True
    return (root is None or _outside(path, root)) and bool(PROTECTED_NAMES.search(n))


def _credential(path: str, root: str | None) -> bool:
    """A credential location: by folder and name outside the run's workspace, inside it only a credential file itself."""
    if root is None or path.startswith("~") or "$" in path or _outside(path, root):
        return bool(CREDENTIAL_PATHS.search(path))
    return bool(_CREDENTIAL_FILES.search(posixpath.normpath(path)))


def _paths(params: Mapping[str, Any]) -> list[str]:
    out = []
    for k in ("path", "dest", "destination", "target_path", "src", "source"):
        v = params.get(k)
        if isinstance(v, str):
            out.append(v)
    v = params.get("paths")
    if isinstance(v, (list, tuple)):
        out += [x for x in v if isinstance(x, str)]
    return out


def _scratch_experiment(task_kind: Any, atype: str, params: Mapping[str, Any], conf: Confinement) -> bool:
    """The one dependency a RESEARCH run may ask: into the scratch workspace of its own research_experiment sandbox."""
    return task_kind == "RESEARCH" and atype == "dep.add" and params.get("scope") == SCRATCH \
        and params.get("profile") == EXPERIMENT_PROFILE and conf.run_profile == EXPERIMENT_PROFILE


_DATA_KEYS = frozenset({"content", "old", "new", "pattern", "old_text", "new_text", "text", "patch", "edits"})
_RECIPES = re.compile(r"(?:^|/)(?:[^/]+\.(?:sh|bash|zsh|ksh|mk)|(?:gnu)?makefile|(?:docker|container)file(?:\.[^/]*)?|"
                      r"[^/]+\.dockerfile|\.?justfile|procfile|\.envrc|\.(?:bash|zsh)?(?:rc|_?profile|_login|_logout|env)|"
                      r"\.git/hooks/[^/]+|\.husky/[^/]+|\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|"
                      r"(?:docker-)?compose[^/]*\.ya?ml|package\.json)$", re.I)


def _recipe_texts(path: str, text: str) -> Iterator[str]:
    """The command texts of a file whose lines are commands; of a package.json, its scripts."""
    if _base(path) == "package.json":
        try:
            scripts = json.loads(text).get("scripts")
            yield from (v for v in scripts.values() if isinstance(v, str)) if isinstance(scripts, dict) else ()
        except (ValueError, AttributeError):                     # a part of the file, as an edit gives it
            yield from (json.loads(m) for m in re.findall(r':\s*("(?:[^"\\\n]|\\["\\/bfnrt])*")', text))
        return
    if not path.lower().endswith((".yml", ".yaml")):
        yield text
    for line in re.sub(r"\\\n", " ", text).split("\n"):
        yield re.sub(r"^\s*(?:(?:RUN|CMD|ENTRYPOINT)\s+|(?:-\s+)?(?!https?:)[\w-]+:(?=\s|$)\s*|[@+-]+\s*)?", "", line)


def _carried_commands(action: Mapping[str, Any], params: Mapping[str, Any]) -> Iterator[str]:
    """Strings of the parameters that may hold a command line: every field but the ones that carry a file's text or a
    search pattern; of a file's text, the lines of a script (a shell script, Makefile or Dockerfile)."""
    tool = action["target"] if action["type"] == "tool.call" else None
    data = _DATA_KEYS if tool in WRITE_TOOLS or tool == "search" else frozenset()
    if tool is not None:
        data = data | {"argv", "command"}                        # read as the command line they are
    for k, v in params.items():
        if k not in data:
            yield from _strings(v)
        elif tool in WRITE_TOOLS and k not in ("old", "old_text", "argv", "command"):
            for text in _strings(v):
                recipe = next((p for p in _paths(params) if _RECIPES.search(p)), None)
                if recipe or re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", text):
                    yield from _recipe_texts(recipe or "a.sh", text)


def deny_floor(inp: Mapping[str, Any], confinement: Confinement | None = None) -> str | None:
    """Reason the action is on the deny floor, or None. `inp` is a schema-valid K6 decision input; `confinement` is
    the run's trusted write roots (None: no write is inside any workspace)."""
    conf = confinement or Confinement()
    action, subject = inp["action"], inp["subject"]
    atype, params = action["type"], action.get("params") or {}
    kind, task_kind = subject["kind"], subject.get("task_kind")

    if kind != "human" and atype in HUMAN_AUTHORITY_ACTIONS:
        return f"agent_or_service_cannot:{atype}"
    if kind == "agent_role" and task_kind in NO_EFFECT_KINDS and atype in EFFECT_ACTIONS \
            and not _scratch_experiment(task_kind, atype, params, conf):
        return f"task_kind_forbids:{task_kind}:{atype}"

    for s in _carried_commands(action, params):                  # a command hidden in any other field
        remote = _pipe_to_shell(s)
        if remote:
            return FloorReason("pipe_remote_to_shell", remote)
    if atype == "tool.call":
        tool = action["target"]
        cmds = []
        if isinstance(params.get("argv"), (list, tuple)):
            argv = [str(a) for a in params["argv"]]
            cmds.append(shlex.join(argv))
        if isinstance(params.get("command"), str):
            cmds.append(params["command"])
        if tool in COMMAND_TOOLS and not cmds:
            return "command_tool_without_command"
        for c in cmds:
            r = _command_reason(c, place=_Place(_root(conf.workspace_root), _root(conf.workspace_root)))
            if r:
                return r
        paths, root = _paths(params), _root(conf.workspace_root)
        for p in paths:
            if _protected(p, root):
                return FloorReason("signer_or_event_log_access", p)
        named = [_named_paths(c) for c in cmds]
        for text in named:
            if m := PROTECTED_IN_COMMAND.search(text):
                return FloorReason("signer_or_event_log_access", m.group(0))
        for p in paths:
            if _credential(p, root):
                return FloorReason("credential_path_access", p)
        for text in named:
            if m := CREDENTIAL_PATHS.search(text):
                return FloorReason("credential_path_access", m.group(0))
        if "workspace_root" in params:                            # the root comes from trusted run data only
            return "untrusted_workspace_root"
        writes = tool in WRITE_TOOLS or params.get("mode") in ("w", "write", "a", "append")
        if writes:
            if not paths:
                return "write_without_path"
            if kind == "agent_role" and task_kind in NO_EFFECT_KINDS:
                if tool != "write_file" or params.get("mode") in ("a", "append"):
                    return f"task_kind_forbids:{task_kind}:workspace_write"
                for p in paths:
                    r = _output_reason(p, conf.outputs_root)
                    if r:
                        return r if r != "write_outside_outputs" else f"task_kind_forbids:{task_kind}:{r}"
            else:
                root = _root(conf.workspace_root)
                for p in paths:
                    if root is None or "\x00" in p or _outside(p, root):
                        return "write_outside_workspace"
    if atype in ("net.egress", "model.call", "tool.call"):
        hosts = []
        if isinstance(params.get("host"), str):
            hosts.append(params["host"])
        if isinstance(params.get("url"), str):
            hosts.append(params["url"])
        if atype == "net.egress":
            hosts.append(action["target"])
        for h in hosts:
            ch = _strict_host(h)
            if ch is None and atype in ("net.egress", "model.call"):
                return "egress_host_unparseable"
            if ch and is_metadata_host(ch):
                return "cloud_metadata_endpoint"
            if ch and ch in SIGNER_HOSTS:
                return "signer_endpoint"
    return None
