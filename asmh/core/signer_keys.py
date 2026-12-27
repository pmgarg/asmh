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
    """An identity as it is compared wherever two people must be different, or a name must not be used: "Olivia", "olivia " and
    "human:olivia" are one person, and so are "Neha Security" and "NehaSecurity". Every such comparison goes through this function
    or :func:`is_one_of`. Two names that differ are no proof of two people: a register that states the person says that."""
    text = unicodedata.normalize("NFKC", str(identity)).casefold()
    return "".join(c for c in text if not c.isspace() and unicodedata.category(c) not in ("Cc", "Cf")).removeprefix("human:")


def is_one_of(identity: Any, people: Iterable[Any]) -> bool:
    """Whether ``identity`` is one of ``people`` under any spelling. Who is not named (None, "", spaces) is nobody."""
    who = one_person(identity) if identity is not None else ""
    return bool(who) and who in {one_person(p) for p in people if p is not None}


__all__ = ["check_expiry", "expired", "is_one_of", "key_counts", "one_person", "utc_of"]
