"""Which non-functional targets a deployed control plane measures (S2.2.3; FR-AC-03, LLD C13.19), and since when.

The capability register refuses to route an obligation that verifies a NON_FUNCTIONAL requirement: a protected test shows
the criterion's behaviour, never that the target is met (Fverify-01). From phase 2 the QUALITY gate measures two kinds of
target on the exact merge tree: a metric the controller computes from the files (MEASURED) and an upper bound of the
response time the verifier's own driver saw (:func:`latency`). A project whose control plane does that says so in one record,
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
            "max function lines": "count", "import cycles": "count", "unparsable files": "count"}
# the words before "latency" may name the operation, never a load, a percentile this does not read or another number
LATENCY = re.compile(r"^(?:(?P<stat>p\d{2}|max|maximum|mean|average|median)\s+)?(?P<what>(?:[a-z][\w/-]*\s+)*)"
                     r"(?:latency|response time)$", re.I)
_LOAD = re.compile(r"\d|\b(?:load\w*|under|peak|concurren\w*|parallel|throughput|users?|percentile|tail|min\w*|network|cold)\b", re.I)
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


def measures(requirement: Mapping[str, Any]) -> str | None:
    """How the phase 2 gate measures this requirement's target: TREE, RESPONSE_TIME, or None (it does not)."""
    from asmh.verify.test_plan import nfr_of_requirement
    n = nfr_of_requirement("", requirement)
    name = str(n.get("metric") or "").lower()
    if requirement.get("kind") != "NON_FUNCTIONAL" or not n.get("characteristic"):
        return None
    if name in MEASURED:
        return "TREE" if n["unit"] == MEASURED[name] else None
    # the driver's time includes its own overhead: it can show that an answer was fast enough, never that it was slow
    return "RESPONSE_TIME" if n.get("comparator") in ("<", "<=") and _response_time(name, n.get("unit")) else None


def route_open(view: Any, project_id: str) -> bool:
    return any(p.data.get("project_id") == project_id for p in view.projections(f"record:{ROUTE}"))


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
                      {"project_id": project_id, "metrics": sorted(MEASURED), "response_time": sorted(MILLISECONDS)},
                      project_id=project_id, actor=WRITER, idempotency_key=f"quality-route:{project_id}", expected_version=0)


__all__ = ["MEASURED", "ROUTE", "latency", "measured_by", "measures", "open_route", "route_open"]
