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
    """The identity as it is compared between roles: "Olivia ", "olivia" and "OLI VIA" are one person."""
    return "".join(unicodedata.normalize("NFKC", str(identity)).casefold().split())


def named_in(identity: Any, people: Iterable[Any]) -> bool:
    """Whether ``identity`` is one of ``people``: for "the author never approves it"."""
    return one_person(identity) in {one_person(p) for p in people}


__all__ = ["check_expiry", "expired", "key_counts", "named_in", "one_person", "utc_of"]
