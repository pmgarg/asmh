"""Searching with a regular expression an agent wrote. Python's matcher backtracks: ``^(a+)+$`` on thirty characters takes minutes and
holds the whole process meanwhile. A pattern that can do so (two open repetitions, or a choice inside one) is searched in a child
process that is ended at a time limit; every other one is searched here."""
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
MANY = 20                          # a repetition up to this many times is not open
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
    """Whether a search can take far longer than the text is long."""
    open_ones = 0

    def walk(node: Any, inside: bool) -> bool:
        nonlocal open_ones
        for op, arg in node if isinstance(node, _P.SubPattern) else ():
            again = inside
            if op in (_C.MAX_REPEAT, _C.MIN_REPEAT, _C.POSSESSIVE_REPEAT) and arg[1] > MANY:
                open_ones, again = open_ones + 1, True
            if inside and op in (_C.BRANCH, _C.GROUPREF, _C.GROUPREF_EXISTS) or open_ones > 1:
                return True
            if any(walk(x, again) for x in _inner(arg)):
                return True
        return False
    return walk(_P.parse(pattern), False)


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
    if not texts or not can_backtrack(pattern):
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
