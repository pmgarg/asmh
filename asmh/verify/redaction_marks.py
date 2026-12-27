"""A redaction mark that took the place of a value in a candidate's source (owner decision 27 of 27 December 2026, SEC-06).

The model gateway and the runtime replace secrets and personal data in what the model is SHOWN. The files keep the value. A model that
writes a whole file again from what it saw would put the mark where the value was, and nobody would notice: the edit and write
tools refuse that (asmh/adapters/tools.py), but a shell command can still do it. So the verifier compares the candidate's tree with the
tree its task began with (V-UB-04, V-UB-05: never the commits before it, never the steps between, so what a person did earlier and
a mistake that was put right count for nothing, and a value taken out in one commit with the mark put in by the next is found). The
candidate is refused, with that reason, and repaired, when

* a changed file has a line with a mark that its earlier version (also under another name) did not have,
* a value which redaction shows as that mark is in fewer places of the changed files than before, and
* the line is the one that held the value: at least half of its other words are there, on whatever line it stands now, or one line
  was replaced by one line.

Not refused: the expected value of an assertion (a test of a product that masks such data; written there by mistake, the test itself
fails). Whoever means the mark on any other such line writes it in two parts, or uses a placeholder of its own: the reason says so.

What it trusts: the ids of the task's start commit and of the candidate from the caller's committed records, and the redactor of this
process. The repository is the agent's: every object of both trees and of the history between them is hashed against its id (V-XE-01).
LIMITS: a new file filled from a redacted view while the original stays as it was is not refused, because nothing is lost and
the expected output of a masking product looks the same; a line whose words were all rewritten together with others is not
recognised."""
from __future__ import annotations

import os
import re
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path
from typing import NamedTuple

from asmh.context.api import SECRET_PATTERNS
from asmh.core.api import GitObjects, TreeRefused, agent_repository
from asmh.security.api import REDACTION_MARK, redact_text

RUNTIME_MARK = "[asmh: redacted secret material]"
_WORD = re.compile(r"\w+")
_Q = r"[A-Za-z]?[\"'`]"
_EXPECTED = re.compile(rf"^\s*assert\b.*={{2,3}}\s*{_Q}MARK[\"'`]\s*$"
                       rf"|\bassert\w*(?:\.\w+)?\(.*,\s*{_Q}MARK[\"'`]\)\s*;?\s*$"
                       rf"|\bexpect\(.*\)\.to\w+\({_Q}MARK[\"'`]\)\s*;?\s*$")


class _Value(NamedTuple):
    mark: str
    value: str
    line: str                       # as the model is shown it


def _runtime_view(text: str) -> str:
    for p in SECRET_PATTERNS:
        text = p.sub(RUNTIME_MARK, text)
    return text


def _values(text: str) -> list[_Value]:
    """What redaction replaces in `text`, in either of the two views a model is shown."""
    out = []
    for shown in (redact_text(text)[0], _runtime_view(text)):
        if shown == text:
            continue
        marks, pieces = REDACTION_MARK.findall(shown), REDACTION_MARK.split(shown)
        at, pos = len(pieces[0]), len(pieces[0])                          # in the text; in what is shown of it
        for i, (mark, piece) in enumerate(zip(marks, pieces[1:])):
            last = i == len(marks) - 1
            end = len(text) - len(piece) if last else text.find(piece, at + 1) if piece else at
            if end < at:
                break                                                     # cannot be aligned further
            line = shown[shown.rfind("\n", 0, pos) + 1:].split("\n", 1)[0]
            if text[at:end] and text[at:end] != mark:
                out.append(_Value(mark, text[at:end], line))
            at, pos = end + len(piece), pos + len(mark) + len(piece)
    return out


def _marked(text: str) -> Counter[str]:
    return Counter(line for line in text.split("\n") if REDACTION_MARK.search(line))


def _words(line: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(REDACTION_MARK.sub(" ", line))}


def _expected_value(line: str) -> bool:
    return len(REDACTION_MARK.findall(line)) == 1 and bool(_EXPECTED.search(REDACTION_MARK.sub("MARK", line)))


def _in_its_place(line: str, v: _Value, swapped: dict[str, set[str]]) -> bool:
    if line in swapped and v.line in swapped[line]:
        return True
    old = _words(v.line)
    return bool(old) and 2 * len(old & _words(line)) >= len(old) or line.strip() == v.line.strip()


def _swapped(old: str, new: str) -> dict[str, set[str]]:
    """line of `new` -> the line of `old` (as shown to a model) whose place alone it took."""
    a, b = old.split("\n"), new.split("\n")
    out: dict[str, set[str]] = {}
    for op, i, i2, j, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if len(a) * len(b) <= 4_000_000 else ():
        if op == "replace" and i2 - i == j2 - j == 1:
            out.setdefault(b[j], set()).update((redact_text(a[i])[0], _runtime_view(a[i])))
    return out


def _lines(text: str) -> Counter[str]:
    return Counter(text.splitlines(keepends=True))


def _earlier_name(new: str, oid: str, left: dict[str, tuple[str, str]], texts: dict[str, str]) -> str | None:
    """The deleted file that a new one was made of: the same content, or else the one that shares the most lines, at least half of the
    longer one's characters."""
    same = [n for n, (_mode, o) in sorted(left.items()) if o == oid]
    if same:
        return same[0]
    def shared(n: str) -> float:
        return sum(len(line) * k for line, k in (_lines(new) & _lines(texts[n])).items()) / max(len(new), len(texts[n]), 1)
    best = max(sorted(left), key=shared, default=None)
    return best if best is not None and shared(best) >= 0.5 else None


def marks_for_values(repo: Path | str, base: str | None, commit: str) -> list[tuple[str, str]]:
    """(file, mark) for each mark that stands in the tree of `commit` where the tree of `base` held a value which is gone. `base`: the
    commit the change began with; None: the commit before."""
    with GitObjects(repo) as g:
        commit = g.resolve(commit)
        if base is not None:
            base = g.resolve(base)
            start: str | None = g.fork(base, commit) or base          # no common history: against the start itself
        else:
            start = next(iter(g.commit(commit).parents), None)
        if start is None:
            return []
        trees = g.commit(start).tree, g.commit(commit).tree
        was = {os.fsdecode(n): (mode, oid) for n, mode, oid in g.files(trees[0], trees[1])}
        now = {os.fsdecode(n): (mode, oid) for n, mode, oid in g.files(trees[1], trees[0])}
        new = {n: g.text(*f) for n, f in now.items()}
        put = {n: _marked(t) for n, t in new.items() if REDACTION_MARK.search(t)}
        if not put:
            return []
        old = {n: g.text(*f) for n, f in was.items()}
    left = {n: f for n, f in was.items() if n not in now}
    changes: list[tuple[str | None, str]] = []
    for n in sorted(put):
        o = n if n in was else _earlier_name(new[n], now[n][1], left, old)
        left.pop(o or "", None)
        changes.append((o, n))
    before = {n: _marked(old[o]) for o, n in changes if o is not None}
    held = {o: _values(t) for o, t in old.items()}
    lost = Counter({v: sum(t.count(v.value) for t in old.values()) for vs in held.values() for v in vs})
    lost = Counter({v: n - sum(t.count(v.value) for t in new.values()) for v, n in lost.items()})
    gone = [v for v in +lost]
    out: list[tuple[str, str]] = []
    for o, n in changes:
        if not gone:
            break
        swapped = _swapped(old[o], new[n]) if o is not None else {}
        for line in put[n] - before.get(n, Counter()):
            if _expected_value(line):
                continue
            for mark in REDACTION_MARK.findall(line):
                if (n, mark) not in out and any(v.mark == mark and _in_its_place(line, v, swapped) for v in gone):
                    out.append((n, mark))
    return sorted(out)


def require_no_mark_for_a_value(repo: Path | str, base: str | None, commit: str) -> None:
    with agent_repository(repo) as own:                        # P0A-04: the settings of an agent's repository never apply
        bad = marks_for_values(own.dir, base, commit)
    if bad:
        name, mark = bad[0]
        raise TreeRefused(f"{name}: {mark} was written where the file held a value that is only hidden from you. Restore the original "
                          "line and change only lines without the mark. If the line must hold this very text, write it in two parts; "
                          "if the value must go, use a placeholder of your own"
                          + (f" ({len(bad) - 1} more like it)" if bad[1:] else ""))


__all__ = ["RUNTIME_MARK", "marks_for_values", "require_no_mark_for_a_value"]
