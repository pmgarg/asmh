"""Telemetry redaction pipeline (S1.13.3; NFR-PR-05): secrets, credentials and personal data are removed from traces,
logs and telemetry BEFORE storage.

`redact(value)` walks mappings and lists: values under secret-like keys become "[REDACTED]"; strings are scrubbed of
secret-shaped tokens (API keys, cloud keys, JWTs, private keys, bearer headers), registered exact secret values
(`register_secret`, e.g. what the broker read from the vault) and personal data (e-mail, phone numbers, payment card
numbers (13-19 digits, issuer prefix 22-27 or 3-6, Luhn check; over-redaction is the safe side), US SSNs, IBANs with a valid check sum). `RedactingSink` wraps any log callable. `canary_hits` scans stored
telemetry for seeded canaries (AT-NFR-PR-05: canary secrets and synthetic PII never appear in stored telemetry).
"""
from __future__ import annotations

import re
import threading
from typing import Any, Callable, Iterable, Mapping

SECRET_KEY = re.compile(r"secret|token|passw|credential|api[_-]?key|private[_-]?key|authori[sz]ation|cookie|bearer"
                        r"|session[_-]?id|x-asmh-credential", re.I)
_SECRET = re.compile(
    r"((?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|xox[abpr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    # a private key: the marker with key material behind it (code that only names the marker is not one)
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----(?:(?=[\s\\nr\"'+,]*(?:[\w-]+: [^\n\\]*[\s\\nr]+)*[A-Za-z0-9+/]{16})[\s\S]*?"
    r"(?:-----END [A-Z ]*PRIVATE KEY-----|$)|[A-Za-z0-9+/=\s\\]*-----END [A-Z ]*PRIVATE KEY-----)"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{16,})")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<![\w.+])(\+[1-9]\d{0,2}[\s.-]?\d{1,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)\s?\d{3}-\d{4})(?![\w.])")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b")
# registered IBAN lengths: a string of another country code, length or check sum is an order number, not an account
_IBAN_LENGTH = dict(zip(
    "AD AE AL AT AZ BA BE BG BH BR BY CH CR CY CZ DE DJ DK DO EE EG ES FI FK FO FR GB GE GI GL GR GT HN HR HU IE IL IQ "
    "IS IT JO KW KZ LB LC LI LT LU LV LY MC MD ME MK MN MR MT MU NI NL NO OM PK PL PS PT QA RO RS RU SA SC SD SE SI "
    "SK SM SO ST SV TL TN TR UA VA VG XK YE".split(),
    map(int, "24 23 28 20 28 20 16 22 22 29 28 21 22 28 24 22 27 18 28 20 29 24 18 18 18 27 22 22 23 18 27 28 28 21 28 "
             "22 23 23 26 27 30 30 20 28 32 21 20 20 21 25 27 24 22 19 20 27 31 30 28 18 15 23 24 28 29 25 29 24 22 "
             "33 24 31 18 24 19 24 27 23 25 28 23 24 26 29 22 24 20 30".split()), strict=True))
# issuer prefixes: 2221-2720 (a date such as 20260101120000 is none) and 3 to 6
_ISSUED = re.compile(r"2[2-7]|[3-6]")
_DIGIT_RUN = re.compile(r"\d+(?:[ -]\d+)*")
# a hex digest (32+ lowercase hex characters, standalone): its digit runs are never card numbers. Without this a
# sha256 such as "...3476889916705e0f..." lost a Luhn-valid digit run to [REDACTED_CARD] (about 1 in 500 digests),
# and a policy decision's logged parameters then no longer matched its params digest (A's CI flake, 2026-12-14).
_HEX_DIGEST = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{32,}(?![0-9A-Za-z])")


def is_words(value: str) -> bool:
    """A name made of words (`sk-loading-placeholder-animation`): every part one case of letters, a short number or both (`sha2`).
    Issued keys are random: they mix cases or digits, or run on without a break."""
    parts = re.split(r"[-_.~]+", value.strip("-_.~"))
    return len(parts) > 2 and all(re.fullmatch(r"[a-z]{1,14}|[A-Z]{1,14}|[A-Z][a-z]{1,13}|\d{1,4}|[a-z]{1,8}\d{1,3}", p) for p in parts)


def _iban_end(m: re.Match[str]) -> int | None:
    """End (in the match) of the account number that starts it: its country's length and a valid check sum."""
    text, want = m.group(0), _IBAN_LENGTH.get(m.group(0)[:2])
    if want is None:
        return None
    end = n = 0
    while end < len(text) and n < want:
        n += not text[end].isspace()
        end += 1
    raw = re.sub(r"\s", "", text[:end])
    if n < want or text[end:end + 1].strip() or int("".join(str(int(c, 36)) for c in raw[4:] + raw[:4])) % 97 != 1:
        return None
    return end


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()):
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        for s in secrets:
            self.register_secret(s)

    def register_secret(self, value: str) -> None:
        if isinstance(value, str) and len(value) >= 8:
            with self._lock:
                self._secrets.add(value)

    def registered(self, s: str) -> tuple[str, int]:
        """`s` without the exact secret values registered here."""
        n = 0
        with self._lock:
            known = sorted(self._secrets, key=len, reverse=True)
        for v in known:
            if v in s:
                n += s.count(v)
                s = s.replace(v, "[REDACTED_SECRET]")
        return s, n

    def text(self, s: str) -> tuple[str, int]:
        s, n = self.registered(s)

        def sub(rx: re.Pattern[str], label: str, t: str) -> str:
            nonlocal n
            out, k = rx.subn(label, t)
            n += k
            return out

        def cards(m: re.Match[str]) -> str:
            # any contiguous sub-run of digit groups with 13-19 digits that passes Luhn is a card number
            nonlocal n
            run = m.group(0)
            groups = [(g.start(), g.end()) for g in re.finditer(r"\d+", run)]
            hits = []
            i = 0
            while i < len(groups):
                found = None
                for j in range(len(groups) - 1, i - 1, -1):
                    if any(b - a < 4 for a, b in groups[i:j]):     # a card is written in groups of 4 (or 4-6-5)
                        continue
                    digits = re.sub(r"\D", "", run[groups[i][0]:groups[j][1]])
                    if 13 <= len(digits) <= 19 and _ISSUED.match(digits) and _luhn(digits):
                        found = j
                        break
                if found is None:
                    i += 1
                else:
                    hits.append((groups[i][0], groups[found][1]))
                    i = found + 1
            for a, b in reversed(hits):
                run = run[:a] + "[REDACTED_CARD]" + run[b:]
            n += len(hits)
            return run

        def secret(m: re.Match[str]) -> str:
            nonlocal n
            if m.group(0).startswith("sk-") and is_words(m.group(0)):
                return m.group(0)
            n += 1
            return "[REDACTED_SECRET]"

        def iban(m: re.Match[str]) -> str:
            nonlocal n
            end = _iban_end(m)
            if end is None:
                return m.group(0)
            n += 1
            return "[REDACTED_IBAN]" + m.group(0)[end:]

        s = _SECRET.sub(secret, s)
        s = sub(_EMAIL, "[REDACTED_EMAIL]", s)
        parts, last = [], 0
        for m in _HEX_DIGEST.finditer(s):          # card search runs only outside hex digests
            if re.search(r"[a-f]", m.group(0)):
                parts += [_DIGIT_RUN.sub(cards, s[last:m.start()]), m.group(0)]
                last = m.end()
        s = "".join(parts) + _DIGIT_RUN.sub(cards, s[last:])
        s = sub(_SSN, "[REDACTED_SSN]", s)
        s = _IBAN.sub(iban, s)
        s = sub(_PHONE, "[REDACTED_PHONE]", s)
        return s, n

    def __call__(self, value: Any) -> Any:
        if isinstance(value, Mapping):
            return {k: ("[REDACTED]" if SECRET_KEY.search(str(k)) and value[k] not in (None, "", [], {})
                        else self(v)) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self(v) for v in value]
        if isinstance(value, str):
            return self.text(value)[0]
        return value


DEFAULT = Redactor()


def redact(value: Any) -> Any:
    return DEFAULT(value)


class RedactingSink:
    """Wrap a telemetry sink (log callable): every entry is redacted before it is handed on for storage."""

    def __init__(self, sink: Callable[[Any], Any], redactor: Redactor = DEFAULT):
        self.sink, self.redactor = sink, redactor

    def __call__(self, entry: Any) -> Any:
        return self.sink(self.redactor(entry))


def canary_hits(canaries: Iterable[str], stored: Iterable[str]) -> list[tuple[int, str]]:
    """(index of the stored item, canary) for every canary found in stored telemetry text."""
    cs = [c for c in canaries if c]
    return [(i, c) for i, text in enumerate(stored) for c in cs if c in text]
