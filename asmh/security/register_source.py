"""CR-0170 point 6 (PROPOSED, not approved): whose key counts, and in which role, as the protected governance branch says it at this moment.

  python -I -B -m asmh.security.register_source --url URL --ref REF        as root's unit starts it, once for each connection of the verification controller
  python -I -B -m asmh.security.register_source --ask SOCKET               prints what the branch says now, as the user that may connect

The verification controller has no way to the network, and gets none. It asks a program of root's unit, over a socket that only its own user may open. That
program runs under a user without a name and without files, knows one address and one branch, and answers with the commit at the head of the branch and the
register in it. It is told which commit the controller has seen, and then sends the register only when the head is another one.

:class:`RegisterNow` is the controller's side. It keeps the last register for at most 24 hours, and no use of it goes without asking for the head of the
branch first: a revocation or a role that was taken away is another commit, so the copy ends with it. No answer is no register: the use is refused.

Trusted, and who can write it: the branch (the owner's, by reviewed changes on GitHub), TLS to that host, and root's unit. git checks that the
register belongs to the commit. Not trusted: the control plane, which has no part in this."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Unavailable

FILE = "governance/reviewers/register.json"
ROLES = ("OWNER_APPROVER", "INDEPENDENT_VERIFIER", "LABELLER", "EXPERT")          # as tools/setup_zones.py reviewers()
KEPT_S, GIT_S, ANSWER_S, MAX_BYTES = 24 * 3600, 40, 150, 4 << 20
COMMIT = re.compile(r"[0-9a-f]{40}")


# ------------------------------------------------------------------------------------------------ root's unit
def _git(*args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    try:
        r = subprocess.run(["git", *args], capture_output=True, text=True, timeout=GIT_S, env=env, cwd="/")
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as e:
        raise Unavailable(f"git {args[0]}: {type(e).__name__}") from None
    if r.returncode != 0:
        raise Unavailable(f"git: {r.stderr.strip()[-300:]}")
    return r.stdout


def head(url: str, ref: str) -> str:
    found = [line.split("\t")[0] for line in _git("ls-remote", "--", url, ref).splitlines() if line.partition("\t")[2] == ref]
    if len(found) != 1 or not COMMIT.fullmatch(found[0]):
        raise Unavailable(f"{url} names no single commit for {ref}")
    return found[0]


def look(url: str, ref: str, known: str) -> dict[str, Any]:
    """{"commit", "register"}: the register's text at the head of the branch; None instead of it when the head is `known`."""
    commit = head(url, ref)
    if commit == known:
        return {"commit": commit, "register": None}
    with tempfile.TemporaryDirectory(prefix="register-") as d:
        _git("init", "-q", "--bare", d)
        for k, v in (("url", url), ("promisor", "true"), ("partialclonefilter", "blob:none")):              # this one file, and not the whole repository
            _git("-C", d, "config", f"remote.origin.{k}", v)
        _git("-C", d, "fetch", "-q", "--depth=1", "--no-tags", "--filter=blob:none", "origin", commit)
        return {"commit": commit, "register": _git("-C", d, "show", f"{commit}:{FILE}")}


def answer(line: str, find: Callable[[str], Mapping[str, Any]]) -> str:
    """One line of JSON for one line of JSON, {"known": commit or ""}."""
    try:
        known = json.loads(line)["known"]
        said = dict(find(known if isinstance(known, str) and COMMIT.fullmatch(known) else ""))
    except AsmhError as e:
        said = {"refused": e.detail}
    except (KeyError, TypeError, ValueError):
        said = {"refused": "one line {\"known\": commit} is expected"}
    return json.dumps(said) + "\n"


# ------------------------------------------------------------------------------------------------ the verification controller
def ask(path: str, known: str) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(ANSWER_S)
        s.connect(path)
        s.sendall(json.dumps({"known": known}).encode() + b"\n")
        with s.makefile("rb") as f:
            raw = f.readline(MAX_BYTES)
    said = json.loads(raw) if raw.endswith(b"\n") else None
    if not isinstance(said, dict):
        raise ValueError("no whole answer")
    return said


class RegisterNow:
    """`path()`: the socket that root's deployment file names now, None: none. `clock()`: the service's time in seconds."""

    def __init__(self, path: Callable[[], str | None], clock: Callable[[], float]):
        self.path, self.clock = path, clock
        self._lock, self._kept = threading.Lock(), None                        # (commit, entries, when it was read)

    def entries(self) -> list[dict[str, Any]]:
        """The entries of the register as they are at the head of the branch now. Every use asks; an outage and no refusal for good when nobody answers."""
        try:
            path = self.path()
            if not path:
                raise ValueError("the deployment names no way to the governance branch")
            with self._lock:
                kept = self._kept if self._kept is not None and 0 <= self.clock() - self._kept[2] <= KEPT_S else None
                self._kept, at = None, self.clock()                               # whatever goes wrong now, no copy is left that nobody confirmed
                said = ask(path, kept[0] if kept else "")
                if "refused" in said:
                    raise ValueError(str(said["refused"])[:400])
                if said["register"] is None:
                    if kept is None or said["commit"] != kept[0]:
                        raise ValueError("the answer is about a register that this service does not hold")
                    self._kept = kept
                else:
                    if not COMMIT.fullmatch(said["commit"]):
                        raise ValueError("the answer names no commit")
                    found = [dict(e) for e in json.loads(said["register"])["entries"] if e.get("role") in ROLES]
                    if not found:
                        raise ValueError("the register names nobody")
                    self._kept = (said["commit"], found, at)
                return [dict(e) for e in self._kept[1]]
        except (OSError, KeyError, TypeError, ValueError, AttributeError) as e:
            raise Unavailable("OWNER: this service cannot establish which keys and roles are in force now, so it decides nothing on a signature: "
                              f"{type(e).__name__}: {str(e)[:500]} (tools/setup_zones.md, \"The register of keys cannot be read\")") from None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url")
    ap.add_argument("--ref")
    ap.add_argument("--ask", metavar="SOCKET")
    a = ap.parse_args(argv)
    if a.ask:
        try:
            for e in RegisterNow(lambda: a.ask, lambda: 0.0).entries():
                print(f"{e['role']}: {e.get('identity')} {e.get('key_id')} {e.get('status')}")
        except Unavailable as e:
            print(e.detail, file=sys.stderr)
            return 1
        return 0
    if not a.url or not a.ref:
        ap.error("--url and --ref, or --ask")
    sys.stdout.write(answer(sys.stdin.readline(200), lambda known: look(a.url, a.ref, known)))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
