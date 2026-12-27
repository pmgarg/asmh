"""A redaction mark that took the place of a value in a candidate's source (owner decision 27 of 27 December 2026, SEC-06).

The model gateway and the runtime replace secrets and personal data in what the model is SHOWN. The files keep the value. A model that
writes a whole file again from what it saw would put the mark where the value was, and nobody would notice: the edit and write
tools refuse that (asmh/adapters/tools.py), but a shell command can still do it. So the verifier looks at the commits: where a
change took out text that redaction replaces with a mark, and put in a line with that same mark, the candidate is refused with that
reason and repaired.

What it trusts: the candidate's own history (git objects) and the redactor of this process. A product that writes such a text on
purpose is not refused, because no value was taken out for it. LIMIT: a new file that a shell command filled from a redacted
view, while the original stays where it was, is not found here."""
from __future__ import annotations

import re
import subprocess
from collections import Counter
from pathlib import Path

from asmh.context.api import SECRET_PATTERNS
from asmh.core.api import AGENT_GIT_ENV, TreeRefused, Unavailable, agent_repository
from asmh.security.api import REDACTION_MARK, redact_text

_MAX_FILES, _MAX_COMMITS = 200, 50
_FIXED = ("[REDACTED_", "[asmh: redacted secret material]")
RUNTIME_MARK = _FIXED[1]


def _git(repo: Path | str, *args: str, ok: tuple[int, ...] = (0,)) -> str:
    r = subprocess.run(["git", "-C", str(repo), "--literal-pathspecs", "-c", "core.quotePath=false", *args], capture_output=True,
                       timeout=120, env=AGENT_GIT_ENV)
    if r.returncode not in ok:
        raise Unavailable(f"git {args[0]} failed: {r.stderr.decode('utf-8', 'replace')[:200]}")
    return r.stdout.decode("utf-8", "surrogateescape")


def _values(text: str) -> Counter[str]:
    """mark -> how many values in `text` redaction replaces with it."""
    out = Counter(REDACTION_MARK.findall(redact_text(text)[0]))
    out.subtract(Counter(REDACTION_MARK.findall(text)))
    out[RUNTIME_MARK] = sum(len(p.findall(text)) for p in SECRET_PATTERNS)
    return +out


def marks_for_values(repo: Path | str, commit: str) -> list[tuple[str, str]]:
    """(file, mark) for each mark in the tree of `commit` that replaced a value in one of the commits before it."""
    named = _git(repo, "grep", "-l", "-z", "-I", "-F", "-e", _FIXED[0], "-e", _FIXED[1], commit, "--", ok=(0, 1))
    out = []
    for name in [n.split(":", 1)[1] for n in named.split("\0") if n][:_MAX_FILES]:
        now = set(REDACTION_MARK.findall(_git(repo, "cat-file", "blob", f"{commit}:{name}")))
        if not now:
            continue
        log = _git(repo, "log", f"-n{_MAX_COMMITS}", "--format=", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
                   "--no-renames", "-G", r"\[(REDACTED_|asmh: redacted)", commit, "--", name)
        for hunk in re.split(r"(?m)^@@ .*$", log)[1:]:
            lines = hunk.split("\ndiff --git ")[0].split("\n")
            old, new = ("\n".join(x[1:] for x in lines if x.startswith(sign)) for sign in "-+")
            put = Counter(REDACTION_MARK.findall(new)) - Counter(REDACTION_MARK.findall(old))
            if set(put) & now:
                lost = _values(old) - _values(new)
                out += [(name, m) for m in sorted(set(put) & now & set(lost)) if (name, m) not in out]
    return out


def require_no_mark_for_a_value(repo: Path | str, commit: str) -> None:
    with agent_repository(repo) as own:                        # P0A-04: the settings of an agent's repository never apply
        bad = marks_for_values(own.dir, commit)
    if bad:
        name, mark = bad[0]
        raise TreeRefused(f"{name}: {mark} was written where the file held a value that is only hidden from you. Restore the original "
                          f"line and change only lines without the mark" + (f" ({len(bad) - 1} more like it)" if bad[1:] else ""))


__all__ = ["marks_for_values", "require_no_mark_for_a_value"]
