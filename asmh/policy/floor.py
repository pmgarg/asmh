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
Every string anywhere in the parameters is scanned for shell-floor patterns, so a command hidden in another field is
still found.
"""
from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass
from typing import Any, Iterator, Mapping
from urllib.parse import urlsplit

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
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?\b(?!\.pub)", re.I)
SIGNER_HOSTS = ("asmh-signer", "signer.asmh.local", "asmh-signing-service")
WRAPPERS = frozenset({"env", "nohup", "time", "exec", "command", "xargs", "timeout", "nice", "stdbuf", "ionice",
                      "builtin"})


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


_CONTROL = set(";&|()\n")
_KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time",
                       "case", "esac", "function"})
MAX_DEPTH = 8


def _tokens(command: str) -> list[str]:
    lex = shlex.shlex(command, posix=True, punctuation_chars="();<>|&\n")
    lex.whitespace, lex.whitespace_split, lex.commenters = " \t\r", True, ""
    return list(lex)


def _segments(command: str) -> list[list[str]] | None:
    """Split a shell command into simple-command word lists, quote-aware: `;`, `&&`, `||`, `|`, `&`, newlines and
    parentheses separate commands only outside quotes, so `git add -A && git commit -m "a; b"` is two commands and the
    quoted message is one word. Redirection operators are dropped (their targets stay as words). None when the command
    cannot be tokenised (unbalanced quotes): the caller denies it."""
    try:
        toks = _tokens(command)
    except ValueError:
        return None
    out, cur = [], []
    for t in toks:
        if t and set(t) <= _CONTROL:
            out.append(cur)
            cur = []
        elif t and set(t) <= set("<>&|") and ("<" in t or ">" in t):
            continue
        else:
            cur.append(t)
    out.append(cur)
    result = []
    for words in out:
        while words:
            if words[0] in _KEYWORDS:
                words = words[1:]
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):          # leading VAR=value assignments
                words = words[1:]
                continue
            if _base(words[0]) in WRAPPERS:                                 # env, nohup, timeout 5, xargs -0, ...
                words = words[1:]
                while words and (words[0].startswith("-") or re.match(r"^\d+(\.\d+)?[smhd]?$", words[0])):
                    words = words[1:]
                continue
            break
        if words:
            result.append(words)
    return result


def _substitutions(command: str) -> list[str] | None:
    """Bodies of every command substitution / process substitution in the RAW text ($(..), `..`, <(..), >(..)),
    found without regard to quoting, so one inside double quotes is still checked (conservative: a literal `$(` in
    single quotes is checked too). None when a substitution is unbalanced."""
    bodies = []
    for m in re.finditer(r"\$\(|<\(|>\(", command):
        depth, i = 1, m.end()
        while i < len(command) and depth:
            depth += {"(": 1, ")": -1}.get(command[i], 0)
            i += 1
        if depth:
            return None
        bodies.append(command[m.end():i - 1])
    ticks = command.split("`")
    if len(ticks) % 2 == 0:
        return None
    bodies += ticks[1::2]
    return bodies


def _pipe_to_shell(command: str) -> bool:
    low = command.lower()
    if re.search(r"(curl|wget|fetch|nc|ncat|socat)\b[^|]*\|\s*(sudo\s+)?(\S*/)?(sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)\b",
                 low):
        return True
    if re.search(r"(sh|bash|zsh|source|\.)\s*<\s*\(\s*(curl|wget)", low) or re.search(r"<\(\s*(curl|wget)", low):
        return True
    if re.search(r"\b(sh|bash|zsh|dash)\s+-c\s+[\"']?\$\(\s*(curl|wget)", low):
        return True
    if re.search(r"\beval\s+[\"']?\$\(\s*(curl|wget)", low):
        return True
    return bool(re.search(r"\b(iex|invoke-expression)\b.*\b(iwr|invoke-webrequest|downloadstring)\b", low))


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
    if re.fullmatch(r"python[0-9.]*", name) and args[:2] in (["-m", "pip"], ["-m", "pip3"]):
        name, args = "pip", args[2:]
    if name == "uv" and args[:1] == ["pip"]:
        name, args = "pip", args[1:]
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
        sub = next((a for a in args if not a.startswith("-")), "install")
        if sub in ("install", "i", "in", "ins", "inst", "insta", "instal", "isntall", "add", "ci", "clean-install",
                   "install-clean", "update", "up", "upgrade", "x", "exec", "dlx"):
            return f"unadmitted_package_install:{name}"
    if name == "npx" or name in ("poetry", "pipenv", "pipx") and args[:1] in (["install"], ["add"], ["sync"],
                                                                             ["run"]) \
            or name in ("conda", "mamba", "micromamba") and args[:1] in (["install"], ["create"], ["update"]) \
            or name in ("gem", "cargo", "go") and args[:1] in (["install"], ["get"]):
        return f"unadmitted_package_install:{name}"
    return None


def _command_reason(command: str, depth: int = 0) -> str | None:
    """Reason to deny a shell command: a compound command is allowed only if every simple command in it is, every
    command / process substitution body is checked as a command, and `sh -c PAYLOAD` checks PAYLOAD."""
    if depth > MAX_DEPTH:
        return "unparseable_command"
    if _pipe_to_shell(command):
        return "pipe_remote_to_shell"
    if re.search(r":\s*\(\s*\)\s*\{", command):
        return "destructive_command:fork_bomb"
    segs, subs = _segments(command), _substitutions(command)
    if segs is None or subs is None:
        return "unparseable_command"
    for body in subs:
        r = _command_reason(body, depth + 1)
        if r:
            return r
    for words in segs:
        name = _base(words[0])
        args = words[1:]
        if name in SHELLS and "-c" in args[:-1]:
            r = _command_reason(args[args.index("-c") + 1], depth + 1)
            if r:
                return r
        if name in PRIV:
            return f"privilege_escalation:{name}"
        if name == "chmod" and any(re.match(r"^[ugoa]*[+=][rwxXt]*s|^0?[2467][0-7]{3}$", a) for a in args):
            return "privilege_escalation:setuid"
        if name in DESTRUCTIVE or any(name.startswith(d + ".") for d in ("mkfs",)):
            if name != "truncate" or any(a.startswith("/dev/") for a in args):
                if name != "dd" or any(a.startswith("of=") for a in args):
                    return f"destructive_command:{name}"
        if name == "rm":
            flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--")) + \
                    " ".join(a for a in args if a.startswith("--"))
            targets = [a for a in args if not a.startswith("-")]
            recursive = "r" in flags.lower() or "recursive" in flags
            if "--no-preserve-root" in args:
                return "destructive_command:rm_no_preserve_root"
            for t in targets:
                n = posixpath.normpath(t) if t else t
                if n in ("/", "/*", ".", "..", "~", "*", "$HOME") or (recursive and (n.startswith("/") and n.count("/") <= 2
                                                                                      or n.startswith("~")
                                                                                      or n.startswith(".."))):
                    return "destructive_command:rm"
        if name in ("git",) and len(args) >= 2 and args[0] == "push" and any(a in ("--force", "-f", "--mirror")
                                                                             or a.startswith("+") for a in args[1:]):
            return "destructive_command:git_force_push"
        r = _install_reason(name, args)
        if r:
            return r
        if name in FETCHERS or name in SHELLS or name in ("ssh", "scp", "telnet"):
            for a in args:
                h = _host_in(a)
                if h and (is_metadata_host(h) or h in SIGNER_HOSTS):
                    return "metadata_or_signer_endpoint"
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


def _protected(path: str) -> bool:
    n = posixpath.normpath(path)
    return any(n == p or n.startswith(p + "/") for p in PROTECTED_PATHS) or bool(PROTECTED_NAMES.search(n))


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

    for s in _strings(params):                                   # command patterns anywhere in the parameters
        if _pipe_to_shell(s):
            return "pipe_remote_to_shell"
    if atype == "tool.call":
        tool = action["target"]
        cmds = []
        if isinstance(params.get("argv"), (list, tuple)):
            argv = [str(a) for a in params["argv"]]
            cmds.append(shlex.join(argv))
            if argv and _base(argv[0]) in SHELLS and "-c" in argv[1:-1]:
                cmds.append(argv[argv.index("-c") + 1])
        if isinstance(params.get("command"), str):
            cmds.append(params["command"])
        if tool in COMMAND_TOOLS and not cmds:
            return "command_tool_without_command"
        for c in cmds:
            r = _command_reason(c)
            if r:
                return r
        paths = _paths(params)
        for p in paths:
            if _protected(p):
                return "signer_or_event_log_access"
        if any(PROTECTED_IN_COMMAND.search(c) for c in cmds):
            return "signer_or_event_log_access"
        if any(CREDENTIAL_PATHS.search(x) for x in (*paths, *cmds)):
            return "credential_path_access"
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
