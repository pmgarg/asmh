"""Personal data in text from outside the harness: an alert, a report, a person's words (FR-OP-08, NFR-PR-01; CR-0135: only public or made-up data).

It finds what has a form: an e-mail address, a telephone number, a payment card, an account number. It cannot know a person's name, so a caller that
does not need to know who somebody is does not record it at all."""
from __future__ import annotations

import re

LEFT_OUT = "[left out: personal data]"
_FORMS = (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b"),
          re.compile(r"(?<![\w+])(?:\+|00)[1-9]\d{0,2}[ ().-]{0,2}\d(?:[ ().-]{0,2}\d){6,11}(?!\d)"),
          re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"))
_CARD = re.compile(r"(?<!\d)[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{3,4}(?!\d)")


def _is_card(text: str) -> bool:
    digits = [int(c) for c in reversed(text) if c.isdigit()]
    return sum(d if n % 2 == 0 else sum(divmod(2 * d, 10)) for n, d in enumerate(digits)) % 10 == 0


def without_personal(text: str) -> str:
    """The text with everything in it that has the form of personal data left out."""
    for form in _FORMS:
        text = form.sub(LEFT_OUT, text)
    return _CARD.sub(lambda m: LEFT_OUT if _is_card(m[0]) else m[0], text)


def has_personal(text: str) -> bool:
    return without_personal(text) != text


__all__ = ["LEFT_OUT", "has_personal", "without_personal"]
