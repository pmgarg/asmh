"""S2.7.2 (FR-RQ-12): the trajectory monitor over an ARCHIVED run log.

The log of a run is its project's hash-chained controller events (K5 envelopes), one JSON object per line in `seq` order: what
`write_log` writes from a store. `read_log` accepts nothing else: a run REPORT (a summary with action names, `asmh-real-model-trial/1`)
names no targets, so no verdict about production access can come from it.

`replay` adds to the monitor's verdict what the log could show at all. A NEVER constraint over tool calls of a log without a tool
call, and a BEFORE whose `then` never happened, hold in every log: they are NOT_EXERCISED, never a pass.

TRUST: the envelopes were written by the controller's store. The chain shows an event altered, removed or inserted after that by
somebody who did not recompute it. Whoever can rewrite the whole file can recompute every hash and can cut off its end, so a caller
that needs more compares ``head`` with the head recorded elsewhere (`expected_head`: the live store, a signed checkpoint)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, genesis_hash, thaw, verify_chain
from asmh.req.trajectory import _ev_match, controller_events, evaluate_trajectory, platform_constraints


def write_log(events: Iterable[Any]) -> str:
    """Stored events (objects with `.envelope`, or envelopes) as archive lines."""
    envs = sorted((thaw(getattr(e, "envelope", e)) for e in events), key=lambda e: e["seq"])
    return "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in envs)


def read_log(text: str, *, expected_head: str | None = None) -> list[dict[str, Any]]:
    """The envelopes of one project's log from its first event on, with an unbroken chain; ValidationError with the reason else."""
    try:
        rows = [json.loads(x) for x in text.splitlines() if x.strip()]
    except ValueError as e:
        raise ValidationError(f"not an event log: {e}") from None
    if not rows:
        raise ValidationError("the event log is empty")
    if not all(isinstance(r, dict) and {"seq", "type", "hash", "prev_hash", "project_id", "payload"} <= set(r) for r in rows):
        raise ValidationError("not an event log: a line is no controller event envelope (a run report has no event to replay)")
    projects = {r["project_id"] for r in rows}
    if len(projects) != 1:
        raise ValidationError(f"the log holds events of {len(projects)} projects")
    if rows[0]["prev_hash"] != genesis_hash(rows[0]["project_id"]):
        raise ValidationError("the log does not begin with the project's first event")
    report = verify_chain(rows)
    if not report.ok:
        raise ValidationError(f"the log's hash chain is broken: {[str(p) for p in report.problems[:3]]}")
    if expected_head is not None and rows[-1]["hash"] != expected_head:
        raise ValidationError("the log does not end with the expected event")
    return rows


def replay(rows: Sequence[Mapping[str, Any]], *, production_hosts: Iterable[str] = (),
           registered: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """{head, events, tool_calls, results [{id, priority, verdict, violations, exercised}], verdict}. `verdict`: FAIL with any violated
    constraint, NOT_EXERCISED when none is violated but one had nothing to judge (or there is no constraint), else PASS."""
    flat = controller_events(rows)
    cons = platform_constraints(production_hosts, registered)
    results = []
    calls = sum(e["type"] == "tool.call" for e in flat)
    for c, r in zip(cons, evaluate_trajectory(flat, cons)["results"]):
        if c["kind"] == "BEFORE":
            n = sum(_ev_match(e, c["then"]) for e in flat)
        else:                                      # the events of the kind it forbids something about
            kind = {k: v for k, v in c["match"].items() if k in ("type", "machine")}
            n = sum(_ev_match(e, kind) for e in flat)
        results.append({**r, "exercised": n, "verdict": "FAIL" if r["verdict"] == "FAIL" else "PASS" if n else "NOT_EXERCISED"})
    seen = {r["verdict"] for r in results} or {"NOT_EXERCISED"}
    return {"head": rows[-1]["hash"], "project_id": rows[0]["project_id"], "events": len(rows), "tool_calls": calls, "results": results,
            "verdict": next(v for v in ("FAIL", "NOT_EXERCISED", "PASS") if v in seen)}


def main(argv: list[str] | None = None) -> int:
    """Replay an archived event log through the trajectory monitor; exit 0 only for PASS."""
    p = argparse.ArgumentParser(prog="python -m asmh.req.trajectory_replay", description=main.__doc__)
    p.add_argument("log", type=Path)
    p.add_argument("--production-host", action="append", default=[])
    p.add_argument("--constraints", type=Path, help="JSON list of trajectory constraints")
    p.add_argument("--expected-head")
    a = p.parse_args(argv)
    try:
        out = replay(read_log(a.log.read_text(), expected_head=a.expected_head), production_hosts=a.production_host,
                     registered=json.loads(a.constraints.read_text()) if a.constraints else ())
    except ValidationError as e:
        out = {"verdict": "REFUSED", "reason": str(e)}
    print(json.dumps(out, indent=1))
    return 0 if out["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["read_log", "replay", "write_log"]
