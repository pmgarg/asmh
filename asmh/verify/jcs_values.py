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


def readable(v):
    """``v`` as read from JSON, with what lies below 200 levels replaced by its digest ({"$nested": ...}): every later reader (comparison,
    evidence, digest) follows a value to its last level and would run out of its stack. Needs nothing of this module: its text also runs
    alone in the adapter container (product_runtime._HTTP)."""
    import hashlib
    import json
    level = [v]
    for _ in range(200):
        above, level = level, [x for o in level if isinstance(o, (dict, list)) for x in (o.values() if isinstance(o, dict) else o)]
        if not level:
            return v
    for o in above:
        for k, x in list(o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
            if isinstance(x, (dict, list)) and x:
                h, left = hashlib.sha256(), [x]
                while left:
                    y = left.pop()
                    h.update((f"{type(y).__name__}{len(y)}" if isinstance(y, (dict, list)) else json.dumps(y) + ",").encode())
                    left += [z for key in sorted(y) for z in (y[key], key)] if isinstance(y, dict) else y if isinstance(y, list) else ()
                o[k] = {"$nested": "sha256:" + h.hexdigest()}
    return v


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
