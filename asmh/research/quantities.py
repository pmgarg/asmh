"""Quantities stated in a text, for the numeric part of the claim check (FR-RS-06 "numeric recomputation"; LLD C09.5
NUMERIC_RECOMPUTE; review 1 finding R5).

`stated(statement, quote)` holds when every quantity of the statement is stated by the quote as the SAME quantity:
the same number with the same unit. Nothing is guessed: a quantity whose unit, prefix, version or sign differs, or
that the quote gives without its unit, is not stated (the passage is then no valid support; the entailment judge never
sees it). Rules, each with its own test:

* a unit is part of the quantity whether or not a space precedes it (31ms = 31 ms; 31 ms is not 95 ms, 31 s or 31);
  time, data sizes and data rates are compared across SI/IEC prefixes (0.031 s = 31 ms); 95% = 95 percent, never 0.95;
  a hyphen before a unit is a space (a 2-second timeout is 2 seconds); a word after a space that is in none of the tables below
  is no unit ("31 users"): it is not compared here, the judge reads it in the passage;
* magnitude suffixes scale (1.5k = 1500, 2 million = 2,000,000); 10x is not 10;
* thousands separators (1,500; 1 500 with a no-break space; 1_500; 1'500) are not decimals: 1,500 = 1500, never 1.5;
  a comma followed by anything but groups of three digits is a decimal comma (1,5 = 1.5; 0,500 = 0.5);
* signs count (-5 is not 5) but a hyphen after a word or digit is not a sign (10-20 ms is the range 10 and 20);
* exponents (1e3, 1.5E-3, 1.5 x 10^3, 10**3, 10³) are read as numbers;
* versions and other dotted runs (v2.3.1, 2.3.1, v16) and identifiers with digits (p95, HTTP/2, utf-8) are compared as
  names, not as numbers: v2.3.1 is not v1.0.0, p95 is not p99;
* a decimal without a unit may be a version, so its last zero counts: 1.10 is not 1.1 (1.10 s is 1.1 s).
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from decimal import Decimal, InvalidOperation

_SUP = {**{c: str(i) for i, c in enumerate("⁰¹²³⁴⁵⁶⁷⁸⁹")}, "⁻": "-", "⁺": "+"}
_D = Decimal
# unit spelling (casefolded unless listed in _CASED) -> (dimension, factor)
_TIME = {"ns": "1e-9", "nanosecond": "1e-9", "nanoseconds": "1e-9", "us": "1e-6", "µs": "1e-6", "μs": "1e-6",
         "microsecond": "1e-6", "microseconds": "1e-6", "ms": "1e-3", "msec": "1e-3", "msecs": "1e-3",
         "millisecond": "1e-3", "milliseconds": "1e-3", "s": "1", "sec": "1", "secs": "1", "second": "1", "seconds": "1",
         "min": "60", "mins": "60", "minute": "60", "minutes": "60", "h": "3600", "hr": "3600", "hrs": "3600",
         "hour": "3600", "hours": "3600", "day": "86400", "days": "86400", "week": "604800", "weeks": "604800"}
_MONTHS = {"month": "1", "months": "1", "quarter": "3", "quarters": "3", "yr": "12", "yrs": "12", "year": "12", "years": "12", "decade": "120",
           "decades": "120", "century": "1200", "centuries": "1200"}        # no fixed number of days
_SIZE = {"byte": "1", "bytes": "1", "kib": str(2**10), "mib": str(2**20), "gib": str(2**30), "tib": str(2**40),
         "kilobyte": "1e3", "kilobytes": "1e3", "megabyte": "1e6", "megabytes": "1e6", "gigabyte": "1e9",
         "gigabytes": "1e9", "terabyte": "1e12", "terabytes": "1e12", "bit": "0.125", "bits": "0.125",
         "kbit": "125", "kbits": "125", "mbit": "125e3", "mbits": "125e3", "gbit": "125e6", "gbits": "125e6", "tbit": "125e9", "tbits": "125e9",
         "kilobit": "125", "kilobits": "125", "megabit": "125e3", "megabits": "125e3", "gigabit": "125e6", "gigabits": "125e6"}
_RATE = {"kbps": "125", "mbps": "125e3", "gbps": "125e6", "tbps": "125e9"}                                     # bits; with a capital B: _CASED
_CASED = {"B": ("size", "1"), "kB": ("size", "1e3"), "KB": ("size", "1e3"), "MB": ("size", "1e6"), "GB": ("size", "1e9"),
          "TB": ("size", "1e12"), "PB": ("size", "1e15"), "kb": ("size", "125"), "Kb": ("size", "125"), "Mb": ("size", "125000"),
          "Gb": ("size", "125000000"), "k": ("", "1e3"), "K": ("", "1e3"), "M": ("", "1e6"), "MM": ("", "1e6"),
          "kBps": ("size/s", "1e3"), "KBps": ("size/s", "1e3"), "MBps": ("size/s", "1e6"), "GBps": ("size/s", "1e9"),
          "bn": ("", "1e9"), "V": ("V", "1"), "W": ("W", "1"), "Hz": ("Hz", "1"), "kHz": ("Hz", "1e3"),
          "MHz": ("Hz", "1e6"), "GHz": ("Hz", "1e9"), "C": ("C", "1"), "F": ("F", "1"), "m": ("m", "1"), "g": ("g", "1")}
_WORDS = {**{k: ("time", v) for k, v in _TIME.items()}, **{k: ("size", v) for k, v in _SIZE.items()},
          **{k: ("month", v) for k, v in _MONTHS.items()}, **{k: ("size/s", v) for k, v in _RATE.items()},
          "usd": ("USD", "1"), "eur": ("EUR", "1"), "gbp": ("GBP", "1"), "inr": ("INR", "1"), "jpy": ("JPY", "1"), "chf": ("CHF", "1"),
          "dollar": ("USD", "1"), "dollars": ("USD", "1"), "euro": ("EUR", "1"), "euros": ("EUR", "1"), "rupee": ("INR", "1"), "rupees": ("INR", "1"),
          "yen": ("JPY", "1"), "cent": ("cent", "1"), "cents": ("cent", "1"), "db": ("dB", "1"), "rpm": ("/min", "1"), "px": ("px", "1"),
          "pixel": ("px", "1"), "pixels": ("px", "1"), "volt": ("V", "1"), "volts": ("V", "1"), "watt": ("W", "1"), "watts": ("W", "1"),
          "kilowatt": ("W", "1e3"), "kilowatts": ("W", "1e3"), "wh": ("Wh", "1"), "kwh": ("Wh", "1e3"), "mwh": ("Wh", "1e6"), "joule": ("J", "1"),
          "joules": ("J", "1"), "kj": ("J", "1e3"), "gram": ("g", "1"), "grams": ("g", "1"), "kilogram": ("g", "1e3"), "kilograms": ("g", "1e3"),
          "meter": ("m", "1"), "meters": ("m", "1"), "metre": ("m", "1"), "metres": ("m", "1"), "kilometer": ("m", "1e3"), "kilometers": ("m", "1e3"),
          "kilometre": ("m", "1e3"), "kilometres": ("m", "1e3"), "mile": ("mile", "1"), "miles": ("mile", "1"), "foot": ("foot", "1"),
          "feet": ("foot", "1"), "ft": ("foot", "1"), "inch": ("inch", "1"), "inches": ("inch", "1"), "hertz": ("Hz", "1"),
          "megahertz": ("Hz", "1e6"), "gigahertz": ("Hz", "1e9"),
          "%": ("%", "1"), "percent": ("%", "1"), "pct": ("%", "1"), "‰": ("%", "0.1"), "pp": ("pp", "1"), "bps": ("bps", "1"),
          "thousand": ("", "1e3"), "million": ("", "1e6"), "billion": ("", "1e9"), "trillion": ("", "1e12"),
          "x": ("x", "1"), "×": ("x", "1"), "times": ("x", "1"), "fold": ("x", "1"), "-fold": ("x", "1"),
          "°c": ("C", "1"), "°f": ("F", "1"), "°": ("deg", "1"), "km": ("m", "1e3"), "cm": ("m", "1e-2"), "mm": ("m", "1e-3"),
          "kg": ("g", "1e3"), "mg": ("g", "1e-3"), "mv": ("V", "1e-3"), "kv": ("V", "1e3"), "mw": ("W", "1e-3"),
          "kw": ("W", "1e3"), "rps": ("/s", "1"), "qps": ("/s", "1"), "tps": ("/s", "1"), "fps": ("/s", "1"),
          "ppm": ("ppm", "1"), "ppb": ("ppb", "1"), "vcpu": ("vcpu", "1"), "vcpus": ("vcpu", "1")}
# a single letter or an everyday word after a SPACE is a unit only from this list ("3 m wide" is; "4 c files" is not)
_SPACED = (set(_WORDS) - {"x", "°"}) | {"x"} | {"ms", "s", "h", "min"}
_SPACED_CASED = set(_CASED) - {"k", "K", "M", "C", "F", "V", "W", "g"} | {"MM"}
_CURRENCY = {"$": "USD", "€": "EUR", "£": "GBP", "₹": "INR", "¥": "JPY"}
_CODES = ("USD", "EUR", "GBP", "INR", "JPY", "CHF")
_DENOM = {"s": "s", "sec": "s", "second": "s", "min": "min", "minute": "min", "h": "h", "hr": "h", "hour": "h", "day": "day"}

_MANT = r"\d{1,3}(?:(?P<sep>[,\u00a0\u202f\u2009'’_])\d{3})(?:(?P=sep)\d{3})*(?!\d)(?:\.\d+)?|\d+(?:[.,]\d+)?|\.\d+"
_NUMBER = re.compile(
    r"(?P<sign>(?<![\w)\]%.])[-+−](?=[$€£₹¥]?[\d.]))?(?P<cur>[$€£₹¥]|(?<![A-Za-z])(?:" + "|".join(_CODES) + r")\s?)?"
    r"(?P<sign2>(?<=[$€£₹¥])[-−])?(?P<mant>" + _MANT + r")"
    r"(?P<exp>[eE][-+−]?\d+(?![\w])|\s?[x×*·]\s?10(?:\^|\*\*)?\s?\(?[-+−]?\d+\)?(?=\D|$)(?<!10)|(?<=10)(?:\^|\*\*)\(?[-+−]?\d+\)?)?")
# names with digits: versions, dotted runs, and words that carry digits after a letter (p95, HTTP/2, utf-8, sha256)
_VERSION = re.compile(r"(?<![\w.])[vV]\.?\s?\d+(?:\.\d+)*(?:[-+.]?[A-Za-z][\w.]*)?(?![\w])|(?<![\w.])\d+(?:\.\d+){2,}(?:[-+.]?[A-Za-z][\w.-]*)?(?![\w])")
_TOKEN = re.compile(r"[^\W_]+(?:[-/_.][^\W_]+)*", re.U)
_UNIT = re.compile(r"(?P<gap>\s?|-(?=[A-Za-z]))(?P<u>%|‰|°[CcFf]?|×|-fold|[^\W\d_]+)(?:(?:\s?/\s?|(?P<per>\sper\s))(?P<den>[A-Za-z]+))?", re.U)
_RANGE = re.compile(r"\s*(?:-|–|—|\.\.+|to)\s*")


def _norm(text: str) -> str:
    s = "".join(ch for ch in str(text) if unicodedata.category(ch) != "Cf")
    out, run = [], False
    for ch in s:                                    # superscripts first: NFKC would turn 10³ into 103
        if ch in _SUP:
            out.append(("" if run else "^") + _SUP[ch])
            run = True
        else:
            out.append(ch)
            run = False
    keep = {"\u00a0", "\u202f", "\u2009", "µ", "μ", "°", "‰"}
    return "".join(c if c in keep else unicodedata.normalize("NFKC", c) for c in "".join(out))


def _value(mant: str, sep: str | None) -> Decimal:
    if sep and not mant.startswith("0"):
        mant = mant.replace(sep, "")
    return _D(mant.replace(",", "."))


def _unit(text: str, end: int) -> tuple[str, Decimal, int]:
    """(canonical unit, factor, end) of what follows a number; ("", 1, end) when it has none."""
    m = _UNIT.match(text, end)
    if m is None:
        return "", _D(1), end
    u, spaced = m["u"], bool(m["gap"])
    low = u.casefold()
    row = None
    den = _DENOM.get((m["den"] or "").casefold())
    if m["den"] and not (m["per"] and den is None):
        den = den or m["den"].casefold()
    if u in _CASED and (not spaced or u in _SPACED_CASED):
        row = _CASED[u]
    elif low in _WORDS and (not spaced or low in _SPACED):
        row = _WORDS[low]
    if row is None and spaced and den in _DENOM.values():
        return f"/{den}", _D(1), m.end()            # 100 req/s, 100 requests per second
    if row is None:
        # a spaced ordinary word is not a unit ("31 users"); an attached suffix is part of the quantity as written
        return ("", _D(1), end) if spaced else (f"~{low}", _D(1), m.end("u"))
    dim, factor, stop = row[0], _D(row[1]), m.end("u")
    if dim == "" and factor != 1:                   # 2 million bytes, 1.5k ms
        d2, f2, stop2 = _unit(text, stop)
        if d2 and not d2.startswith("~"):
            return d2, factor * f2, stop2
        return "", factor, stop
    if den:
        dim, stop = f"{dim}/{den}", m.end()
    return dim, factor, stop


def _identifier(m: re.Match) -> tuple[int, int] | None:
    """The part of a token that is a name with digits: p95, HTTP/2, utf-8 (of utf-8-encoded), GPT-4; None for a token
    whose digits come first (31ms, 10-20) or that has none."""
    segs = [(m.start() + x.start(), x[0]) for x in re.finditer(r"[^\W_]+", m[0], re.U)]
    has = [i for i, (_, w) in enumerate(segs) if any(c.isdigit() for c in w)]
    if not has:
        return None
    i, j = has[0], has[-1]
    if segs[i][1][0].isdigit():
        if i == 0:
            return None
        i -= 1
    return segs[i][0], segs[j][0] + len(segs[j][1])


def quantities(text: str) -> Counter:
    """The quantities a text states: ("num", value, unit) and ("name", spelling), counted."""
    return Counter(q for q, _, _ in spans(text))


def spans(text: str) -> list[tuple[tuple, int, int]]:
    s, out, taken = _norm(text), [], []

    def free(a: int, b: int) -> bool:
        return all(b <= x or a >= y for x, y in taken)
    for m in _VERSION.finditer(s):
        taken.append(m.span())
        out.append((("name", "version " + re.sub(r"\s", "", m[0]).casefold().rstrip(".-").lstrip("v").lstrip(".")), *m.span()))
    for m in _TOKEN.finditer(s):
        span = _identifier(m)
        if span is not None and free(*span):
            taken.append(span)
            out.append((("name", s[span[0]:span[1]].casefold()), *span))
    pos = 0
    while (m := _NUMBER.search(s, pos)) is not None:
        a, b = m.start(), m.end()
        clash = [y for x, y in taken if not (m.end("mant") <= x or m.start("mant") >= y)]
        if clash:
            pos = max(clash)
            continue
        try:
            v = _value(m["mant"], m["sep"])
            if m["exp"]:
                e = re.search(r"([-+−]?\d+)\)?$", m["exp"])[1].replace("−", "-")
                if m["exp"][0] in "^*":             # 10^3: the mantissa is the base
                    v = _D(10) ** int(e) if v == 10 else v ** int(e)
                else:
                    read, v = v, v * _D(10) ** int(e)
                    if read and not v:             # below the smallest number that can be held: it is not zero
                        raise InvalidOperation
        except (ArithmeticError, ValueError):
            pos = b
            out.append((("name", "unreadable " + m[0]), a, b))     # a number that cannot be read is never "stated"
            continue
        if m["sign"] in ("-", "−") or m["sign2"]:
            v = -v
        dim, factor, stop = _unit(s, b)
        if m["cur"]:
            c = m["cur"].strip()
            dim = _CURRENCY.get(c, c) + (f" {dim}" if dim else "")
        out.append((("num", (v * factor).normalize() if v else _D(0), dim), a, stop))
        pos = max(stop, b)
    out.sort(key=lambda x: x[1])
    for i in range(len(out) - 2, -1, -1):           # 10-20 ms, 10 to 20 ms: the first bound has the range's unit
        (q, a, b), (n, c, _) = out[i], out[i + 1]
        if q[0] == n[0] == "num" and q[2] == "" and n[2] and _RANGE.fullmatch(s[b:c]):
            dim, factor, _stop = _unit(s, b + len(s[b:c]) + len(_NUMBER.match(s, c)["mant"])) if _NUMBER.match(s, c) else ("", _D(1), 0)
            out[i] = (("num", (q[1] * factor).normalize() if q[1] else _D(0), n[2]), a, b) if dim == n[2] else out[i]
    return out


def _spelled(text: str) -> set[tuple]:
    """The quantities of a text, a decimal without a unit with its last zeros."""
    s = _norm(text)
    return {(*q, len(z[0]) if q[0] == "num" and not q[2] and (z := re.search(r"(?<=[.\d])0*$", s[a:b])) and re.search(r"\.\d*$", s[a:b]) else 0)
            for q, a, b in spans(text)}


def stated(statement: str, quote: str) -> bool:
    """Every quantity of the statement is stated by the quote (no quantity = nothing to recompute)."""
    return _spelled(statement) <= _spelled(quote)


def cut_quantity(source: str, start: int, end: int) -> bool:
    """True when source[start:end] begins or ends inside a word or a quantity of `source`: the quote would then state
    something the source does not ("5 ms" cut from "95 ms", "31" cut from "31 ms", "5%" cut from "-5%")."""
    def word(c: str) -> bool:
        return c.isalnum() or c == "_"
    if start > 0 and word(source[start - 1]) and word(source[start]):
        return True
    if end < len(source) and word(source[end - 1]) and word(source[end]):
        return True
    lo, hi = max(0, start - 60), min(len(source), end + 60)
    whole = quantities(source[lo:hi])
    return bool(quantities(source[start:end]) - whole)                   # a quantity the quote states and the source, read in context, does not


__all__ = ["cut_quantity", "quantities", "spans", "stated"]
