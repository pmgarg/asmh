"""Searching with a regular expression an agent wrote. Python's matcher backtracks: ``^(a+)+$`` on thirty characters takes minutes and
holds the whole process meanwhile. Only a pattern that surely ends (at most one repetition or choice, in a short text) is searched here;
every other one in a child process that is ended at a time limit."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from re import _constants as _C  # the parse tree is the only place that says what a pattern repeats
from re import _parser as _P
from typing import Any

from asmh.core.interfaces.errors import ValidationError

SECONDS = 5.0
SHORT = 2000                       # characters: one repetition looked for from every place of a long text takes the square of its length
_CHILD = "import json,re,sys; p, f, how, ts = json.load(sys.stdin); r = getattr(re.compile(p, f), how); print(json.dumps([r(t) is not None for t in ts]))"


class PatternTooSlow(Exception):
    """The search did not end within the time limit: whether the text matches is not known."""


def compiled(pattern: str, flags: int = 0) -> re.Pattern:
    """``re.compile``; ValidationError for whatever is no usable pattern."""
    try:
        return re.compile(pattern, flags)
    except (re.error, OverflowError, RecursionError) as e:
        raise ValidationError(f"not a valid regular expression: {e or type(e).__name__}") from e


def can_backtrack(pattern: str) -> bool:
    """Whether a search could take far longer than the text is long: unless the pattern has at most one repetition or choice, of any kind
    and any number of times (FR-01-2: ``^(a{0,20}){0,20}$`` and ``a?`` twenty-four times are as slow as open ones)."""
    def steps(node: Any) -> int:
        return sum((op in (_C.MAX_REPEAT, _C.MIN_REPEAT, _C.POSSESSIVE_REPEAT, _C.BRANCH, _C.GROUPREF, _C.GROUPREF_EXISTS))
                   + sum(steps(x) for x in _inner(arg)) for op, arg in node)
    return steps(_P.parse(pattern)) > 1


def _inner(arg: Any):
    if isinstance(arg, _P.SubPattern):
        yield arg
    elif isinstance(arg, (list, tuple)):
        for x in arg:
            yield from _inner(x)


def matches(pattern: str, texts: list[str], flags: int = 0, seconds: float | None = None, whole: bool = False) -> list[bool]:
    """Whether ``pattern`` is found in each text (``whole``: is the whole text). PatternTooSlow when it cannot be told in time."""
    how = "fullmatch" if whole else "search"
    rx = getattr(compiled(pattern, flags), how)
    if not texts or sum(map(len, texts)) <= SHORT and not can_backtrack(pattern):
        return [rx(t) is not None for t in texts]
    try:
        r = subprocess.run([sys.executable, "-I", "-S", "-c", _CHILD], input=json.dumps([pattern, int(flags), how, texts]).encode(), capture_output=True,
                           timeout=seconds or SECONDS, env={})
    except subprocess.TimeoutExpired:
        raise PatternTooSlow(f"the pattern {pattern[:200]!r} was not searched in {seconds or SECONDS:g} s: write it without a repetition inside a repetition") from None
    if r.returncode:
        raise PatternTooSlow(f"the search with {pattern[:200]!r} broke off: {r.stderr.decode(errors='replace')[-200:]}")
    return json.loads(r.stdout)


__all__ = ["PatternTooSlow", "can_backtrack", "compiled", "matches"]
