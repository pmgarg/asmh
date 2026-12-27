"""The words an agent writes in a list instead of leaving it empty (V-P1B-03). One closed list for every module that reads such a field, compared
whole: a sentence such as "no files are created" claims something and is no such word."""
from __future__ import annotations

from typing import Any

NONE_WORDS = frozenset({"", "-", "no", "none", "nil", "null", "nothing", "n/a", "na", "not applicable", "no side effect", "no side effects",
                        "no event", "no events", "no state change", "no state changes", "no error", "no errors"})


def says_none(text: Any) -> bool:
    return isinstance(text, str) and " ".join(text.lower().split()).strip(" .") in NONE_WORDS
