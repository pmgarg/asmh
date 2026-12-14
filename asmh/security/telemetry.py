"""Telemetry redaction pipeline (S1.13.3; NFR-PR-05): secrets, credentials and personal data are removed from traces,
logs and telemetry BEFORE storage.

`redact(value)` walks mappings and lists: values under secret-like keys become "[REDACTED]"; strings are scrubbed of
secret-shaped tokens (API keys, cloud keys, JWTs, private keys, bearer headers), registered exact secret values
(`register_secret`, e.g. what the broker read from the vault) and personal data (e-mail, phone numbers, payment card
numbers (13-19 digits, issuer prefix 2-6, Luhn check; over-redaction is the safe side), US SSNs, IBANs). `RedactingSink` wraps any log callable. `canary_hits` scans stored
telemetry for seeded canaries (AT-NFR-PR-05: canary secrets and synthetic PII never appear in stored telemetry).
"""
from __future__ import annotations

import re
import threading
from typing import Any, Callable, Iterable, Mapping

SECRET_KEY = re.compile(r"secret|token|passw|credential|api[_-]?key|private[_-]?key|authori[sz]ation|cookie|bearer"
                        r"|session[_-]?id|x-asmh-credential", re.I)
_SECRET = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|xox[abpr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{16,})")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<![\w.+])(\+\d{1,3}[\s.-]?\d{1,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)\s?\d{3}-\d{4})(?![\w.])")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b")
_DIGIT_RUN = re.compile(r"\d+(?:[ -]\d+)*")
# a hex digest (32+ lowercase hex characters, standalone): its digit runs are never card numbers. Without this a
# sha256 such as "...3476889916705e0f..." lost a Luhn-valid digit run to [REDACTED_CARD] (about 1 in 500 digests),
# and a policy decision's logged parameters then no longer matched its params digest (A's CI flake, 2026-12-14).
_HEX_DIGEST = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{32,}(?![0-9A-Za-z])")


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

    def text(self, s: str) -> tuple[str, int]:
        n = 0
        with self._lock:
            known = sorted(self._secrets, key=len, reverse=True)
        for v in known:
            if v in s:
                n += s.count(v)
                s = s.replace(v, "[REDACTED_SECRET]")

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
                    digits = re.sub(r"\D", "", run[groups[i][0]:groups[j][1]])
                    if 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn(digits):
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

        s = sub(_SECRET, "[REDACTED_SECRET]", s)
        s = sub(_EMAIL, "[REDACTED_EMAIL]", s)
        parts, last = [], 0
        for m in _HEX_DIGEST.finditer(s):          # card search runs only outside hex digests
            if re.search(r"[a-f]", m.group(0)):
                parts += [_DIGIT_RUN.sub(cards, s[last:m.start()]), m.group(0)]
                last = m.end()
        s = "".join(parts) + _DIGIT_RUN.sub(cards, s[last:])
        s = sub(_SSN, "[REDACTED_SSN]", s)
        s = sub(_IBAN, "[REDACTED_IBAN]", s)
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
