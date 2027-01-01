"""Whether a signer's register entry counts now: the one rule of every register of people's keys (asmh.evals.reviewers, asmh.verify.qa_signers).

An entry says ``status`` ACTIVE or REVOKED and may name ``expires_at`` (YYYY-MM-DDTHH:MM:SSZ), after which it counts no more than a
revoked one: nothing it signed is taken from then on (review finding V-TB-05). An entry whose time can't be read makes its register
unusable, so a typing mistake never means "for ever". The time is the machine's: people sign in real time, whatever a plane's clock says."""
from __future__ import annotations

import unicodedata
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from asmh.core.interfaces import ValidationError

EXPIRES = "expires_at"


def utc_of(value: Any) -> datetime | None:
    """A strict UTC timestamp YYYY-MM-DDTHH:MM:SSZ, else None."""
    if not isinstance(value, str) or len(value) != 20:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def check_expiry(entry: Mapping[str, Any]) -> None:
    if EXPIRES in entry and utc_of(entry[EXPIRES]) is None:
        raise ValidationError(f"register entry {entry.get('key_id')}: {EXPIRES} is a time like 2027-01-31T00:00:00Z, not {entry[EXPIRES]!r}")


def expired(entry: Mapping[str, Any], now: datetime | None = None) -> bool:
    if entry.get(EXPIRES) is None:
        return False
    end = utc_of(entry[EXPIRES])
    return end is None or end <= (now or datetime.now(timezone.utc))


def key_counts(entry: Mapping[str, Any], now: datetime | None = None) -> bool:
    return entry.get("status") == "ACTIVE" and not expired(entry, now)


def one_person(identity: Any) -> str:
    """The identity as it is compared between roles: "Olivia ", "olivia", "OLI VIA", "human:olivia" (a trace's writing) and one with
    characters nobody sees are one person. Every such comparison goes through this function or :func:`named_in`. "" when nothing that can be seen is left: nobody."""
    seen = "".join(c for c in unicodedata.normalize("NFKC", str(identity)) if not _unseen(c))
    return unicodedata.normalize("NFKC", seen.casefold()).removeprefix("human:")


def _unseen(c: str) -> bool:
    return unicodedata.category(c)[0] in "CZ" or c in "\t\n\r" or any(a <= c <= b for a, b in _FILLERS)


# letters and marks that show nothing (Unicode's Default_Ignorable_Code_Point outside the categories C and Z), and the empty Braille cell
_FILLERS = (("\u034f", "\u034f"), ("\u115f", "\u1160"), ("\u17b4", "\u17b5"), ("\u180b", "\u180f"), ("\u2800", "\u2800"), ("\u3164", "\u3164"),
            ("\ufe00", "\ufe0f"), ("\uffa0", "\uffa0"), ("\U000e0100", "\U000e01ef"))
_WRITTEN_TOGETHER = {"HIRAGANA", "KATAKANA", "CJK", "HANGUL", "BOPOMOFO", "KATAKANA-HIRAGANA"}


def check_name(value: Any, what: str) -> None:
    """The name of a person or an identity in a register, one that people can tell from another: text with something to see, in the letters
    of one script. "Olivia" with a Cyrillic o is refused, not taken for a second person (V-ZA-06)."""
    if not isinstance(value, str) or not one_person(value):
        raise ValidationError(f"{what} is a name, not {value!r}")
    scripts = {unicodedata.name(c, "?").split()[0] for c in one_person(value) if unicodedata.category(c) in ("Ll", "Lo")}
    if len(scripts) > 1 and not scripts <= _WRITTEN_TOGETHER:
        raise ValidationError(f"{what} {value!r} mixes the letters of {sorted(scripts)}")


def named_in(identity: Any, people: Iterable[Any]) -> bool:
    """Whether ``identity`` is one of ``people`` under any spelling. Who is not named (None, "", spaces) is nobody."""
    who = one_person(identity) if identity is not None else ""
    return bool(who) and who in {one_person(p) for p in people if p is not None}


__all__ = ["check_expiry", "check_name", "expired", "key_counts", "named_in", "one_person", "utc_of"]
