"""An independent RFC 8785 (JCS) serialiser written from the RFC text, used as the second implementation in the
cross-implementation canonicalisation test (AT-FR-VR-11). It shares no code with the `rfc8785` package.

Numbers: ECMAScript Number.prototype.toString (RFC 8785 section 3.2.2.3), built from the shortest round-trip digits
that Python's repr produces (both are the shortest digit string that round-trips, per IEEE 754 and ES2019 7.1.12.1).
Strings: RFC 8785 section 3.2.2.2 escaping. Object members sorted by UTF-16 code units (section 3.2.3).
"""
from __future__ import annotations

import math


def _number(x: float | int) -> str:
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > 2 ** 53:
            x = float(x)
        else:
            return str(x)
    if math.isnan(x) or math.isinf(x):
        raise ValueError("NaN and infinities are not allowed")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))                                    # shortest round-trip, e.g. '1e+23', '0.000001', '5e-324'
    if "e" in r:
        mant, exp = r.split("e")
        e = int(exp)
    else:
        mant, e = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    lead_zeros = len(ip + fp) - len((ip + fp).lstrip("0"))
    # decimal exponent n such that value = 0.d1d2... x 10^n
    n = len(ip) + e - lead_zeros
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    ee = n - 1
    es = ("+" if ee > 0 else "-") + str(abs(ee))
    return sign + (digits[0] + ("." + digits[1:] if k > 1 else "")) + "e" + es


_ESC = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        c = ord(ch)
        if c in _ESC:
            out.append(_ESC[c])
        elif c < 0x20:
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(s: str) -> list[int]:
    b = s.encode("utf-16-be")
    return [int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b), 2)]


def dumps(v) -> bytes:
    def enc(x) -> str:
        if x is None:
            return "null"
        if x is True:
            return "true"
        if x is False:
            return "false"
        if isinstance(x, (int, float)):
            return _number(x)
        if isinstance(x, str):
            return _string(x)
        if isinstance(x, (list, tuple)):
            return "[" + ",".join(enc(i) for i in x) + "]"
        if isinstance(x, dict):
            items = sorted(x.items(), key=lambda kv: _utf16_key(kv[0]))
            return "{" + ",".join(_string(k) + ":" + enc(val) for k, val in items) + "}"
        raise TypeError(type(x))
    return enc(v).encode("utf-8")
