"""Who owns a path according to the repository's CODEOWNERS file (S3.1.1, FR-IN-01), read as the host reads it: the first file of .github/,
the root and docs/ on the TARGET branch, the last matching line wins, a line without owners means nobody has to be asked.

The host passes over a line it cannot read, and the paths of that line are then owned by an earlier line or by nobody. Here such a line is a
problem with its number, so that the file's owner corrects it instead of a protection silently missing."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
MAX_BYTES = 3 * 1024 * 1024                       # the host's own limit
MAX_STARS = 6                                     # in one path segment: matching time stays bounded
USER = re.compile(r"@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\[bot\])?\Z")
TEAM = re.compile(r"@[A-Za-z0-9](?:[A-Za-z0-9-]*)/[A-Za-z0-9._-]+\Z")
# characters that other programs read as a new line or a blank, or do not show; the host ends a line at \n only
ODD = re.compile("[^\\S \t]|[\x00-\x08\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s.]+\Z")


@dataclass(frozen=True)
class Rule:
    line: int
    pattern: str
    owners: tuple[str, ...]


@dataclass(frozen=True)
class CodeOwners:
    path: str | None                               # None: the branch has no such file, nobody owns anything
    rules: tuple[Rule, ...] = ()
    problems: tuple[str, ...] = ()

    def rule_of(self, path: str) -> Rule | None:
        return next((r for r in reversed(self.rules) if matches(r.pattern, path)), None)

    def owners_of(self, path: str) -> tuple[str, ...]:
        r = self.rule_of(path)
        return () if r is None else r.owners

    def wanted(self, paths: Iterable[str]) -> dict[Rule, list[str]]:
        """{rule with owners: the changed paths it decides}: one of the rule's owners has to approve."""
        out: dict[Rule, list[str]] = {}
        for p in paths:
            r = self.rule_of(p)
            if r is not None and r.owners:
                out.setdefault(r, []).append(p)
        return out


def _fields(line: str) -> list[str]:
    """The line's fields; ``\\ `` is a blank inside a pattern, a field that starts with # ends the line."""
    out = []
    for f in re.findall(r"(?:\\.|[^\s\\]|\\\Z)+", line):
        if f.startswith("#"):
            break
        out.append(f)
    return out


def parse(text: str, path: str = LOCATIONS[0]) -> CodeOwners:
    rules, problems = [], []
    for n, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if ODD.search(line) and not line.lstrip(" \t").startswith("#"):
            problems.append(f"{path} line {n} has a character that looks like a blank, a new line or nothing: write it again without it")
            continue
        fields = _fields(line)
        if not fields:
            continue
        pattern, owners = fields[0].replace("\\ ", " "), fields[1:]
        why = None
        if pattern.startswith("!") or "[" in pattern or "\\" in pattern:
            why = "uses a form (!, [ ] or \\) that the host does not support"
        elif any(s.count("*") > MAX_STARS for s in pattern.split("/")) or not pattern.strip("/"):
            why = "is no readable pattern"
        elif bad := [o for o in owners if not (USER.match(o) or TEAM.match(o) or EMAIL.match(o))]:
            why = f"names {bad[0][:80]!r}, which is no @user, @organisation/team or mail address"
        if why:
            problems.append(f"{path} line {n} {why}")
        else:
            rules.append(Rule(n, pattern, tuple(owners)))
    return CodeOwners(path, tuple(rules), tuple(problems))


def read(file_of: Callable[[str], bytes | None]) -> CodeOwners:
    """``file_of(path)`` reads a file of the target revision (None: not there)."""
    for path in LOCATIONS:
        raw = file_of(path)
        if raw is None:
            continue
        if len(raw) > MAX_BYTES:
            return CodeOwners(path, (), (f"{path} is above 3 MB: the host does not load it",))
        try:
            return parse(raw.decode("utf-8"), path)
        except UnicodeDecodeError:
            return CodeOwners(path, (), (f"{path} is not UTF-8 text",))
    return CodeOwners(None)


def _segment(pattern: str, name: str) -> bool:
    return re.fullmatch("".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in re.sub(r"\*+", "*", pattern)),
                        name, re.S) is not None


def _walk(pat: Sequence[str], segs: Sequence[str], whole: bool) -> bool:
    """Whether the pattern's segments match the path, or (not ``whole``) a folder the path lies in. One pass per segment."""
    at = {0}
    for i, p in enumerate(pat):
        if p == "**":
            last = i == len(pat) - 1
            at = {n for m in at for n in range(m + (1 if last else 0), len(segs) + 1)}
        else:
            at = {m + 1 for m in at if m < len(segs) and _segment(p, segs[m])}
        if not at:
            return False
    return len(segs) in at if whole else any(m <= len(segs) for m in at)


def matches(pattern: str, path: str) -> bool:
    folder = pattern.endswith("/")
    body = pattern.strip("/")
    pat = [s for s in body.split("/") if s]
    placed = pattern.startswith("/") or "/" in body
    if not placed:                                         # a name without a slash: at any depth
        pat = ["**", *pat]
    segs = path.split("/")
    if folder:                                             # only what lies in the folder, never a file of that name
        return _walk([*pat, "**"], segs, True)
    # `docs/*` names the files of docs, not those of its folders; a name (also *.js) includes what lies under it
    return _walk(pat, segs, placed and "*" in pat[-1] and pat[-1] != "**")


__all__ = ["CodeOwners", "LOCATIONS", "Rule", "matches", "parse", "read"]
