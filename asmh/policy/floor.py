"""Non-overridable deny floor and task-kind authorization rules (FR-POL-09, A-P26-4; K6 sections 2 and 4; LLD C04.1).

Evaluated in the enforcement point BEFORE the policy decision point, so no bundle, profile or autonomy setting can
open anything listed here. Each rule returns a reason; any reason is a DENY. The floor is deliberately conservative:
an argument it cannot parse is a denial, never a pass.

Floor classes (FR-POL-09): destructive filesystem commands, privilege escalation, piping remote content to a shell,
writes outside the workspace, access to the signer or the event log, cloud instance-metadata endpoints (host
canonicalised first, every IPv4 embedding in IPv6 decoded). Task-kind rules (K2 AUTH-1..AUTH-4 as K6 section 2 applies
them): pre-specification task kinds and verification jobs never merge, deploy, add dependencies or write the product
workspace; agent identities never grant approvals or waivers and never change policy (FR-POL-06).

Tool-call parameter shape the shim permission hook supplies (C11): ``{"argv": [..]}`` or ``{"command": ".."}`` for
command tools, ``{"path": ..}`` / ``{"paths": [..]}`` for file tools, ``{"workspace_root": ..}`` always for writes.
Every string anywhere in the parameters is scanned for shell-floor patterns, so a command hidden in another field is
still found.
"""
from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any, Iterator, Mapping
from urllib.parse import urlsplit

from asmh.security.api import canonical_host, is_metadata_host

PRE_SPEC_KINDS = frozenset({"DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"})
NO_EFFECT_KINDS = PRE_SPEC_KINDS | {"VERIFICATION_JOB"}
EFFECT_ACTIONS = frozenset({"git.merge", "deploy", "dep.add"})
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
SIGNER_HOSTS = ("asmh-signer", "signer.asmh.local", "asmh-signing-service")
WRAPPERS = frozenset({"env", "nohup", "time", "exec", "command", "xargs", "timeout", "nice", "stdbuf", "ionice",
                      "builtin"})
_SPLIT = re.compile(r"\|\|?|&&|;|\n|\$\(|`|<\(|>\(")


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


def _segments(command: str) -> list[list[str]] | None:
    """Split a shell command into simple-command word lists; None when it cannot be tokenised (fail closed)."""
    out = []
    for part in _SPLIT.split(command):
        part = part.strip().lstrip("({").rstrip(")}").strip()
        if not part:
            continue
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            return None
        while words:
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
            out.append(words)
    return out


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


def _command_reason(command: str) -> str | None:
    if _pipe_to_shell(command):
        return "pipe_remote_to_shell"
    if re.search(r":\s*\(\s*\)\s*\{", command):
        return "destructive_command:fork_bomb"
    segs = _segments(command)
    if segs is None:
        return "unparseable_command"
    for words in segs:
        name = _base(words[0])
        args = words[1:]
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


def deny_floor(inp: Mapping[str, Any]) -> str | None:
    """Reason the action is on the deny floor, or None. `inp` is a schema-valid K6 decision input."""
    action, subject = inp["action"], inp["subject"]
    atype, params = action["type"], action.get("params") or {}
    kind, task_kind = subject["kind"], subject.get("task_kind")

    if kind != "human" and atype in HUMAN_AUTHORITY_ACTIONS:
        return f"agent_or_service_cannot:{atype}"
    if kind == "agent_role" and task_kind in NO_EFFECT_KINDS and atype in EFFECT_ACTIONS:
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
        writes = tool in WRITE_TOOLS or params.get("mode") in ("w", "write", "a", "append")
        if writes:
            if kind == "agent_role" and task_kind in NO_EFFECT_KINDS:
                return f"task_kind_forbids:{task_kind}:workspace_write"
            root = params.get("workspace_root", "")
            if not paths:
                return "write_without_path"
            for p in paths:
                if _outside(p, root if isinstance(root, str) else ""):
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
