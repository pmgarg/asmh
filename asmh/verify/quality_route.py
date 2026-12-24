"""Which non-functional targets a deployed control plane measures (S2.2.3; FR-AC-03, LLD C13.19), and since when.

The capability register refuses to route an obligation that verifies a NON_FUNCTIONAL requirement: a protected test shows
the criterion's behaviour, never that the target is met (Fverify-01). From phase 2 the QUALITY gate measures, on the exact merge
tree: what the controller counts in the files (MEASURED, SIZES), and in the protected tests of the target's criteria an upper bound
of the response time and of the memory and a lower bound of the throughput (:func:`of_run`). A project whose control plane does that says so in one record,
``record:quality_route``, which the phase 2 design compiler writes (:func:`open_route`) before it compiles a design. A
criterion text then carries ``measured`` for such a target (:func:`measured_by`) and the register routes its obligation; the
merge decision of every plane refuses the tree until the target's measurement on it is PASS, and a plane without the gate
that finds the record refuses too. A target of any other metric stays a capability gap the owner decides on.

What it trusts: records only the control plane's service writes. No record: nothing is measured (phase 1)."""
from __future__ import annotations

import math
import re
from typing import Any, Mapping, Sequence

from asmh.core.api import record_digest

ROUTE = "quality_route"
WRITER = {"id": "asmh-verification-controller", "kind": "service"}
MEASURED = {"python modules": "count", "python lines": "count", "max module lines": "count",
            "max function lines": "count", "import cycles": "count", "unparsable files": "count", "files": "count",
            "max python function lines": "count", "python import cycles": "count"}
# what the verifier does not observe on a route: a target it would never have a measurement of is refused with the design, not at the merge
UNSEEN = {"PRODUCT_JOURNEY": ("RESPONSE_TIME", "MEMORY", "THROUGHPUT"), "PROTOCOL_TEST": ("RESPONSE_TIME", "THROUGHPUT"),
          "TEST_HOST_CHECK": ("THROUGHPUT",)}
# the words before "latency" may name the operation, never a load, a percentile this does not read or another number
LATENCY = re.compile(r"^(?:(?P<stat>p\d{2}|max|maximum|mean|average|median)\s+)?(?P<what>(?:[a-z][\w/-]*\s+)*)"
                     r"(?:latency|response time)$", re.I)
_LOAD = re.compile(r"\d|\b(?:load\w*|under|peak|concurren\w*|parallel|throughput|users?|percentile|tail|min\w*|network|cold|sustained|average|mean|leak\w*)\b", re.I)
SIZES = ("source size", "largest file size")                   # of the files of the tree, in one of BYTES
MEMORY = re.compile(r"^(?:(?:peak|max|maximum)\s+)?(?P<what>(?:[a-z][\w/-]*\s+)*)memory(?:\s+(?:usage|use|footprint|consumption))?$", re.I)
THROUGHPUT = re.compile(r"^(?P<what>(?:[a-z][\w/-]*\s+)*)(?:throughput|request rate)$", re.I)
BYTES = {"b": 1, "byte": 1, "bytes": 1, "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3, "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3}
RATE = {f"{n}{sep}{u}": t for u, t in (("s", 1), ("sec", 1), ("second", 1), ("min", 60), ("minute", 60))
        for n in ("requests", "request", "req", "operations", "ops") for sep in ("/", " per ")} | {"rps": 1}
RATE_SAMPLES = 20
MILLISECONDS = {"ms": 1, "millisecond": 1, "milliseconds": 1, "s": 1000, "second": 1000, "seconds": 1000}


def _response_time(metric: Any, unit: Any) -> tuple[str, int] | None:
    m = LATENCY.match(str(metric or "").strip())
    scale = MILLISECONDS.get(str(unit or "").strip().lower())
    return None if m is None or scale is None or _LOAD.search(m["what"]) else ((m["stat"] or "max").lower(), scale)


def latency(metric: Any, unit: Any, samples: Sequence[float]) -> tuple[float | None, str] | None:
    """(value in the target's unit, how) of a response-time metric over the observed answer times; None: the metric is no
    response time. A percentile needs enough samples to have one beyond it (p95: 20, p99: 100); the largest sample stands
    for it below that, which can only be worse than the percentile, never better."""
    if (read := _response_time(metric, unit)) is None:
        return None
    if not samples:
        return None, "the verifier observed no answer time in the tests of this target's criteria"
    (stat, scale), s = read, sorted(samples)
    if stat in ("mean", "average"):
        value, how = sum(s) / len(s), "mean"
    elif stat in ("max", "maximum"):
        value, how = s[-1], "maximum"
    else:
        p = 50 if stat == "median" else int(stat[1:])
        enough = p < 100 and len(s) * (100 - p) >= 100
        value, how = (s[math.ceil(len(s) * p / 100) - 1], stat) if enough else (s[-1], f"maximum, too few samples for {stat}")
    return round(value / scale, 6), f"{how} of {len(s)} answers of the merge tree's protected tests"


def _throughput(metric: Any, unit: Any) -> float | None:
    """Seconds of the target's time unit; None: the metric is no request throughput."""
    m, u = THROUGHPUT.match(str(metric or "").strip()), RATE.get(re.sub(r"\s+", " ", str(unit or "").strip().lower()))
    return None if m is None or u is None or _LOAD.search(m["what"]) else u


def _memory(metric: Any, unit: Any) -> int | None:
    m, u = MEMORY.match(str(metric or "").strip()), BYTES.get(str(unit or "").strip().lower())
    return None if m is None or u is None or _LOAD.search(m["what"]) else u


def _size(metric: Any, unit: Any) -> tuple[str, int] | None:
    name, u = str(metric or "").strip().lower(), BYTES.get(str(unit or "").strip().lower())
    return (name, u) if name in SIZES and u is not None else None


def _kind(metric: Any, operator: Any, unit: Any) -> str | None:
    """How a target is measured. A run of the product shows one side of a bound only: the driver's time, the sandbox's memory
    and a single client's pace include more than the product, so they show that it was fast, small or able enough, never that it
    was not. So response time and memory take an upper bound, throughput a lower one; the tree is counted exactly."""
    if MEASURED.get(str(metric or "").strip().lower()) == (unit or "") or _size(metric, unit):
        return "TREE"
    if operator in ("<", "<="):
        return "RESPONSE_TIME" if _response_time(metric, unit) else "MEMORY" if _memory(metric, unit) else None
    return "THROUGHPUT" if operator in (">", ">=") and _throughput(metric, unit) else None


def of_tree(metric: Any, unit: Any, counts: Mapping[str, int]) -> float | int | None:
    """The value of a TREE target from the controller's counts and sizes (bytes) of the tree; None: not counted there."""
    if (s := _size(metric, unit)) is not None:
        return None if s[0] not in counts else round(counts[s[0]] / s[1], 6)
    return counts.get(str(metric or "").strip().lower())


def of_run(metric: Any, operator: Any, unit: Any, seen: Sequence[Mapping[str, Any] | None]) -> tuple[float | None, str] | None:
    """(value in the target's unit or None, how or why not) from what the verifier observed in each protected test of the
    target's criteria (:func:`asmh.verify.behaviour.measured` and the sandbox's peak memory); None: no run measures it. A test
    without the observation measures nothing for the target, rather than a part of it."""
    how = _kind(metric, operator, unit)
    rows = [dict(x or {}) for x in seen]
    if how == "RESPONSE_TIME":
        if any(not r.get("latency_ms") for r in rows):          # none, or a test that asked the product nothing
            return None, "a test of this target's criteria has no recorded answer times"
        return latency(metric, unit, [v for r in rows for v in r["latency_ms"]])
    if how == "MEMORY":
        if not rows or any(type(r.get("peak_memory_bytes")) is not int or r["peak_memory_bytes"] <= 0 for r in rows):
            return None, "a test of this target's criteria has no recorded memory of the product's sandbox"
        return (round(max(r["peak_memory_bytes"] for r in rows) / _memory(metric, unit), 6),
                f"peak of the product's whole sandbox over {len(rows)} protected tests of the merge tree")
    if how == "THROUGHPUT":
        load = [r.get("load") or {} for r in rows]
        if not load or any(not x.get("answered") or not x.get("span_ms") or not x.get("max_ms") for x in load):
            return None, "a test of this target's criteria has no recorded, answered requests"
        n, span, slowest = sum(x["answered"] for x in load), sum(x["span_ms"] for x in load), max(x["max_ms"] for x in load)
        rate, text = n / span, f"one client, {n} requests answered in {round(span, 1)} ms"
        if n < RATE_SAMPLES:                      # too few to be a pace: the slowest answer stands for all of them
            rate, text = min(rate, 1 / slowest), text + ", at the pace of the slowest"
        return round(rate * 1000 * _throughput(metric, unit), 6), text + " of the merge tree's protected tests"
    return None


def measures(requirement: Mapping[str, Any]) -> str | None:
    """How the phase 2 gate measures this requirement's target: TREE, RESPONSE_TIME, MEMORY, THROUGHPUT, or None (it does not)."""
    from asmh.verify.test_plan import nfr_of_requirement
    n = nfr_of_requirement("", requirement)
    if requirement.get("kind") != "NON_FUNCTIONAL" or not n.get("characteristic"):
        return None
    return _kind(n.get("metric"), n.get("comparator"), n.get("unit"))


def route_open(view: Any, project_id: str) -> bool:
    return any(p.data.get("project_id") == project_id for p in view.projections(f"record:{ROUTE}"))


def unseen(route: str, how: str | None) -> bool:
    """Whether a target measured ``how`` has no observation on this verification route."""
    return how in UNSEEN.get(route, ())


def measured_by(view: Any, project_id: str, requirement: Mapping[str, Any]) -> str | None:
    how = measures(requirement)
    return how if how and route_open(view, project_id) else None


def open_route(engine: Any, project_id: str) -> None:
    from asmh.core.api import ReadView, new_id
    with engine.store.read() as u:
        if route_open(ReadView(u), project_id):
            return
    d = bytes.fromhex(record_digest([ROUTE, project_id])[7:])
    engine.put_record(ROUTE, new_id("art", ms=int.from_bytes(d[:6], "big") % 2 ** 48, rand=d[6:16]),
                      {"project_id": project_id, "metrics": sorted(MEASURED), "sizes": sorted(SIZES), "run": ["memory", "response time", "throughput"]},
                      project_id=project_id, actor=WRITER, idempotency_key=f"quality-route:{project_id}", expected_version=0)


__all__ = ["MEASURED", "ROUTE", "SIZES", "latency", "measured_by", "measures", "of_run", "of_tree", "open_route", "route_open", "unseen"]
