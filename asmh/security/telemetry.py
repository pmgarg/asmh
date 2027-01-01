"""Telemetry redaction pipeline (S1.13.3; NFR-PR-05): secrets, credentials and personal data are removed from traces,
logs and telemetry BEFORE storage.

`redact(value)` walks mappings and lists: values under secret-like keys become "[REDACTED]"; strings are scrubbed of
secret-shaped tokens (API keys, cloud keys, JWTs, private keys, bearer headers), registered exact secret values
(`register_secret`, e.g. what the broker read from the vault) and personal data (e-mail, phone numbers, payment card
numbers (13-19 digits, issuer prefix 22-27 or 3-6, Luhn check; over-redaction is the safe side), US SSNs, IBANs with a valid check sum). `RedactingSink` wraps any log callable. `canary_hits` scans stored
telemetry for seeded canaries (AT-NFR-PR-05: canary secrets and synthetic PII never appear in stored telemetry).

V-H3-03: a value written beside a secret-like name (`DB_PASSWORD=..`, `"api_key": ".."`), in a URL's user part or in a chat
webhook's address is removed when it looks issued: random characters, not words, not a sample ("Passw0rd123", "test-..") and
not a UUID, which names things. LIMIT: a short or word-like password that nobody registered cannot be told from test data
of a product and stays; `register_secret` is what removes those.
"""
from __future__ import annotations

import re
import threading
from typing import Any, Callable, Iterable, Mapping

SECRET_KEY = re.compile(r"secret|token|passw|credential|api[_-]?key|private[_-]?key|authori[sz]ation|cookie|bearer"
                        r"|session[_-]?id|x-asmh-credential", re.I)
# what may stand before a line of a key in tool output: a file name and number (grep -n), a diff's or quote's mark, a number
_LINE_MARK = r"[ \t]*(?:[\w./-]{1,200}[:-])?\d{0,6}[ \t:|>#+*\u2192-]{0,12}"
_SECRET = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|xox[abpr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    # a private key: the marker with key material behind it (code that only names the marker is not one)
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----(?:(?=[\s\\nr\"'+,]*(?:[\w-]+: [^\n\\]*[\s\\nr]+)*[A-Za-z0-9+/]{16}"
    rf"|\r?\n(?:{_LINE_MARK}(?:[\w-]+: [^\n]{{0,200}})?\r?\n){{0,6}}{_LINE_MARK}[A-Za-z0-9+/]{{40}})[\s\S]*?"
    r"(?:-----END [A-Z ]*PRIVATE KEY-----|$)|[A-Za-z0-9+/=\s\\]*-----END [A-Z ]*PRIVATE KEY-----)"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{16,}"
    # the address of a chat webhook is its password
    r"|https://(?:hooks\.slack\.com/(?:services|workflows|triggers)/|(?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/|"
    r"[\w-]+\.webhook\.office\.com/|api\.telegram\.org/bot)(?!T0+/B0+/|\w*X{8})[\w/:@.-]{12,})")
# letters that end just before a key without being part of a word: `\\n`, `%3D`, a terminal colour code
_NO_WORD_BEFORE = re.compile(r"(?:\\[abfnrtv]|%[0-9A-Fa-f]{2}|\[[\d;?]*[A-Za-z])$")
_PROVIDER_KEY = re.compile(r"sk-(?:ant|proj|svcacct|admin|or|live|test)-[A-Za-z0-9_-]{16,}")
_NAMED = re.compile(
    r"(?P<head>(?:passw(?:or)?d|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"account[_-]?key|signing[_-]?key|token|credentials?)\d?(?:\\?[\"'])?(?:\s{0,3}(?:=>|[:=])\s{0,3}|(?<=\w)[ \t]+(?=[\w+/]{16}))(?:\\?[\"'])?)(?P<value>[^\s\"'`,;(){}\[\]<>\\&]{8,300})(?![(\[])", re.I)
_USERINFO = re.compile(r"(?P<head>(?<![A-Za-z])[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,80}:)(?P<value>[^\s/@\"'<>]{8,200})(?=@)", re.I)
_ENV_LINE = re.compile(r"(?m)^(?P<head>[ \t]*(?:export[ \t]+)?(?:[A-Z][A-Z0-9_]*)?(?:PASSWORD|PASSWD|PWD|PASSPHRASE|SECRET|(?:API|ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION|ACCOUNT)_?KEY|TOKEN)=[\"']?)"
                       r"(?P<value>[^\s\"'$]{8,300})(?=[\"']?[ \t]*$)")
_SAMPLE = re.compile(r"pass|passw0rd|pwd|word|secret|test|example|demo|sample|dummy|fake|change|your|placeholder|abcd|1234|xxx|redacted", re.I)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,256}+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# V-VE-06: what looks like an address and is none. `https://me@github.com/...` names a user at a host, and `pip download name@place` a
# package. The trajectory audit reads the host and the package, so only the user's name is taken out of the first, nothing of the second.
_IN_URL = re.compile(r"(?<![A-Za-z])[a-z][a-z0-9+.-]{1,20}://[^\s/?#@\"'<>]{0,300}$", re.I)
_PACKAGE = re.compile(r"\b(?:pip3?|npm|yarn|pnpm)[ \t]+(?:download|install|view|pack|add)\b(?:[ \t]+[^\s;|&=]+)*[ \t]+$", re.I)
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


def _issued(value: str, *, short: bool = False) -> bool:
    """Whether a value beside a secret-like name was issued or generated: 16 characters or more, letters and digits mixed in
    several places. `short` (a line of an environment file): 8 or more, of three kinds of character."""
    if _SAMPLE.search(value) or is_words(value) or _UUID.fullmatch(value) or len(set(value)) < min(8, len(value) - 1):
        return False
    if len(value) >= 16 and re.search(r"[A-Za-z]", value) and len(re.findall(r"\d+", value)) > 1:
        return True
    return short and sum(re.search(k, value) is not None for k in ("[a-z]", "[A-Z]", r"\d", r"[^\w/.:-]")) > 2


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
                for j in range(min(len(groups) - 1, i + 5), i - 1, -1):
                    if any(b - a < 4 for a, b in groups[i:j]):     # a card is written in groups of 4 (or 4-6-5): 5 at most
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
            found = m.group(0)
            if found.startswith("sk-"):
                if is_words(found):
                    return found
                before = m.string[max(0, m.start() - 40):m.start()]
                if re.search(r"[A-Za-z]$", before) and not _NO_WORD_BEFORE.search(before):       # "task-3fa8..", "desk-.."
                    key = _PROVIDER_KEY.search(found)
                    if key is None or is_words(key.group(0)):
                        return found
                    n += 1
                    return found[:key.start()] + "[REDACTED_SECRET]" + found[key.end():]
            n += 1
            return "[REDACTED_SECRET]"

        def named(m: re.Match[str]) -> str:
            nonlocal n
            if m["value"].startswith("[REDACTED") or not _issued(m["value"], short=m.re is not _NAMED):
                return m.group(0)
            n += 1
            return m["head"] + "[REDACTED_SECRET]"

        def iban(m: re.Match[str]) -> str:
            nonlocal n
            end = _iban_end(m)
            if end is None:
                return m.group(0)
            n += 1
            return "[REDACTED_IBAN]" + m.group(0)[end:]

        def address(m: re.Match[str]) -> str:
            nonlocal n
            line = m.string[max(m.string.rfind("\n", 0, m.start()) + 1, m.start() - 400):m.start()]
            if _PACKAGE.search(line):
                return m.group(0)
            n += 1
            return "[REDACTED_USER]" + m.group(0)[m.group(0).index("@"):] if _IN_URL.search(line) else "[REDACTED_EMAIL]"

        s = _SECRET.sub(secret, s)
        for rx in (_ENV_LINE, _USERINFO, _NAMED):
            s = rx.sub(named, s)
        s = _EMAIL.sub(address, s)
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


# the marks written in place of a value, here and by the runtime over a tool's output (asmh/adapters/pi/runtime.py REDACTED). A mark
# stands in a copy only; where one appears in a source, the source lost what stood there (owner decision 27, SEC-06)
MARK = re.compile(r"\[REDACTED_[A-Z]{3,8}\]|\[asmh: redacted secret material\]")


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
