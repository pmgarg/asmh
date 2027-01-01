"""A coded reason (cold review 4 N4-03; CP22 cold review C1-08): a refusal or routing reason is text that people and
records read plus a stable ``code`` that decisions read. A decision never reads the wording: a reason may embed text an
author wrote (a trigger ref, an interface id), and a rewording must never change what is decided. Pure; no imports."""
from __future__ import annotations


class Reason(str):
    """A reason: its text (what people and records read) and a stable ``code`` that decisions read. Compares and
    serialises as its text. ``said``: the author's words it is about, where it is about words."""

    code: str
    said: tuple[str, ...]

    def __new__(cls, code: str, text: str, said: tuple[str, ...] = ()) -> "Reason":
        r = super().__new__(cls, text)
        r.code, r.said = code, tuple(said)
        return r

    def __reduce__(self):
        return (Reason, (self.code, str(self), self.said))


__all__ = ["Reason"]
