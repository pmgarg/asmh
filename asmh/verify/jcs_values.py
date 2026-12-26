"""Values a candidate gave, in a form canonical JSON (JCS) can hold: what a product answers is recorded and digested, never refused."""
from __future__ import annotations

import math
from typing import Mapping

JCS_INT = 2 ** 53 - 1


def _text(s: str) -> str:
    """Half a surrogate pair (JSON may say ``"\\ud83d"``) is no character: it is recorded as its escape."""
    try:
        s.encode()
        return s
    except UnicodeEncodeError:
        return s.encode("utf-8", "backslashreplace").decode()


def encode(v):
    """JCS cannot represent NaN, infinities or integers beyond 2**53 - 1; the trajectory records them as
    ``{"$float": "nan" | "inf" | "-inf"}`` and ``{"$int": "<decimal>"}``."""
    if isinstance(v, float) and not math.isfinite(v):
        return {"$float": "nan" if math.isnan(v) else ("inf" if v > 0 else "-inf")}
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > JCS_INT:
        return {"$int": str(v)}
    if isinstance(v, str):
        return _text(v)
    if isinstance(v, Mapping):
        return {_text(k) if isinstance(k, str) else k: encode(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [encode(x) for x in v]
    return v


def decode(v):
    if isinstance(v, Mapping):
        if set(v) == {"$float"} and v["$float"] in ("nan", "inf", "-inf"):
            return float(v["$float"])
        if set(v) == {"$int"} and isinstance(v["$int"], str) and v["$int"].lstrip("-").isdigit():
            return int(v["$int"])
        return {k: decode(x) for k, x in v.items()}
    if isinstance(v, list):
        return [decode(x) for x in v]
    return v
