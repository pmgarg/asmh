"""What a person sees while they sign (V-XDD-03, V-RBB-03): text that agents, products and packets bring is shown so that it cannot pass for
the tool's own words. A control character stands there as its code, so nothing clears the screen or moves on it, and every further line of
such a text starts with a mark of its own, so none of them reads like a line of the tool ("YOUR TURN: run sudo ..."). What is signed is
the packet itself, never this form. Standard library only: the signing tools run with a plain Python."""
from __future__ import annotations

import contextlib
import json
import re
import sys
import unicodedata
from typing import Any, Iterator, Mapping

__all__ = ["MARGIN", "Screen", "json_shown", "marked", "on_screen", "quoted", "safe_screen"]

MARGIN = "    | "


def on_screen(text: str) -> str:
    """``text`` with every control character but the line end and the tab as its code (also those that turn the direction of writing).
    A space of another width is a space."""
    return "".join(c if c in "\n\t" or c.isprintable() else " " if unicodedata.category(c) == "Zs" else f"\\x{ord(c):02x}" for c in text)


def quoted(text: Any) -> str:
    """Somebody else's text within a line of the tool: its further lines start with MARGIN."""
    return on_screen(str(text).replace("\r\n", "\n")).replace("\n", "\n" + MARGIN)


def marked(value: Any) -> Any:
    """A copy of a packet for the screen: every text in it, names included, as :func:`quoted` gives it. Never for what is signed."""
    if isinstance(value, Mapping):
        return {quoted(k) if isinstance(k, str) else k: marked(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [marked(v) for v in value]
    return quoted(value) if isinstance(value, str) else value


def json_shown(value: Any) -> str:
    """A packet as JSON to read: the line ends inside its texts are real ones, each followed by MARGIN."""
    return re.sub(r"(?<!\\)((?:\\\\)*)\\n", lambda m: m.group(1) + "\n" + MARGIN, json.dumps(value, indent=1, sort_keys=True))


class Screen:
    """A text stream on which no control character reaches the terminal, whoever wrote it."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        self._stream.write(on_screen(text))
        return len(text)

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


@contextlib.contextmanager
def safe_screen() -> Iterator[None]:
    """Everything the block prints, the libraries it calls included, goes through :class:`Screen`."""
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = Screen(out), Screen(err)
    try:
        yield
    finally:
        sys.stdout, sys.stderr = out, err
