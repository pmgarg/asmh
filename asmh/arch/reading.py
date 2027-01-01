"""What the controller could read of a source file and how sure that is, statement by statement (S2.4.1; LLD C10.2, FR-AC-05).

A :class:`Reading` holds the text, every doubt about it, and for a file with pages where each line and each doubt stands. A statement is
uncertain for the doubts that concern IT: those of the whole file, those of the page(s) where it was found, and of the doubts a reader can
place on a page (a letter whose meaning is not known, a raised digit) those on the lines it was found in. Of several places the best one
counts. A statement that is not found is never certain.

A statement is found only as whole words and whole numbers: "limit is 5" is not in "limit is 50", "5.5", "5,000", "5 000", "5'000", "5/10"
or "-5". What the text around a quotation says ("no", "except", "until 2024") is NOT judged: the designer and the reviewer see the text."""
from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

MAX_PLACES = 5_000                        # places of one statement that are looked at
NOT_FOUND = "the controller does not find these words in what it can read of the file"
_JOIN = "\\-\u2010-\u2015\u2212'\u2019\u02bc"
# what continues a word or number to the left or to the right of a quotation
_LEFT_WORD = re.compile(rf"(?:[^\W_]|[^\W_][_{_JOIN}])\Z")
_RIGHT_WORD = re.compile(rf"[^\W_]|[_{_JOIN}][^\W_]")
_LEFT_NUMBER = re.compile(r"(?:\d[.,:/^*\u00d7\u00b7]|(?:^|[^\w.,)])[.,\-\u2010-\u2015\u2212])\Z")
_RIGHT_NUMBER = re.compile(r"[.,:/^*\u00d7\u00b7]\d")
_THOUSANDS = re.compile(r"\d{3}(?!\d)")
_GROUP = re.compile(r"(?<!\d)\d{1,3}\Z")


def norm(t: Any) -> str:
    return " ".join(unicodedata.normalize("NFKC", str(t or "")).split())


@dataclass(frozen=True)
class Reading:
    """``text`` (None: none) and ``doubts``. ``lines``: (page, bottom, top) of each line of the text; ``spots``: (doubt, page, bottom, top),
    page 0 for the whole file and no bottom for the whole page. Both empty for a file without pages: every doubt is about all of it."""
    text: str | None
    doubts: tuple[str, ...] = ()
    lines: tuple = field(default=(), compare=False, repr=False)
    spots: tuple = field(default=(), compare=False, repr=False)

    @property
    def certain(self) -> bool:
        return self.text is not None and not self.doubts

    @cached_property
    def _flat(self) -> tuple[str, list[int], set[int]]:
        """The text with its spaces normalised, where each line starts in it, and the places that were line breaks."""
        out, starts, breaks, at = [], [], set(), 0
        for line in (self.text or "").split("\n"):
            w = norm(line)
            if w and out:
                breaks.add(at)
                at += 1
            starts.append(at)
            if w:
                out.append(w)
                at += len(w)
        return " ".join(out), starts, breaks

    @cached_property
    def _by_page(self) -> dict[int, list[tuple]]:
        out: dict[int, list[tuple]] = {}
        for s in self.spots:
            out.setdefault(s[1], []).append(s)
        return out

    def _whole(self, have: str, a: int, b: int, breaks: set[int]) -> bool:
        """Whether have[a:b] begins and ends where a word or a number does. In a file with pages two lines are two texts (their places
        were compared by the reader), so a number is not continued in the next one."""
        left, right, first, last = have[max(0, a - 6):a], have[b:b + 6], have[a], have[b - 1]
        if first.isalnum() and _LEFT_WORD.search(left) or last.isalnum() and _RIGHT_WORD.match(right):
            return False
        if first.isdigit() and _LEFT_NUMBER.search(left) or last.isdigit() and _RIGHT_NUMBER.match(right):
            return False
        if last.isdigit() and right[:1] == " " and _THOUSANDS.match(right[1:]) and _GROUP.search(have[max(0, b - 5):b]) \
                and not (self.lines and b in breaks):
            return False
        return not (first.isdigit() and left[-1:] == " " and _THOUSANDS.match(have[a:a + 4]) and _GROUP.search(left[:-1])
                    and not (self.lines and a - 1 in breaks))

    def about(self, said: str) -> tuple[bool, tuple[str, ...]]:
        """(whether the text states ``said``, every doubt that concerns that statement)."""
        want = norm(said)
        have, starts, breaks = self._flat
        best: tuple[str, ...] | None = None
        at, seen = have.find(want) if want else -1, 0
        while at >= 0 and seen < MAX_PLACES:
            seen += 1
            if self._whole(have, at, at + len(want), breaks):
                got = self._doubts(bisect_right(starts, at) - 1, bisect_right(starts, at + len(want) - 1) - 1)
                best = got if best is None or len(got) < len(best) else best
                if not best:
                    break
            at = have.find(want, at + 1)
        return (False, (*self.doubts, NOT_FOUND)) if best is None else (True, best)

    def _doubts(self, i: int, j: int) -> tuple[str, ...]:
        if not self.lines:
            return self.doubts
        where = self.lines[i:j + 1]
        pages = {p for p, _y, _z in where}
        out = {}
        for why, page, low, high in (s for p in (0, *sorted(pages)) for s in self._by_page.get(p, ())):
            if page == 0 or low is None or any(p == page and (y is None or low < z and y < high) for p, y, z in where):
                out[f"{why} (page {page})" if page else why] = None
        return tuple(out)


__all__ = ["NOT_FOUND", "Reading", "norm"]
