"""Calibration of the time the verifier's black-box harness measures for an HTTP answer (CR-0061, rest of review finding F4; CR-0022;
FR-DT-07; S2.7.5).

CR-0022 refuses every time limit of a web service, because the test traffic crosses a container network (or a vsock relay) whose own
time is not known. This module makes it known. The controller's own reference service (:data:`REFERENCE`, no product code) is driven by
the controller's own reference test through the SAME harness that drives a candidate (``executor.blackbox(observe=True)``). The service
answers one path at once and another after a stated delay, so a run shows two things: the harness sees time that passes in a service (no
delayed answer is measured shorter than its delay), and how much time the harness adds (:func:`overheads`).

What is measured of a candidate is never less than the time the candidate took: the clock starts before the request is written and stops
after the whole answer was read. So a PASS needs no allowance. A slower answer than the limit is the candidate's fault only beyond what
the harness itself was seen to add; between the two nothing is decided. A limit smaller than :data:`MIN_FACTOR` times that added time
cannot be judged on this machine and stays refused.

Trust. As :mod:`asmh.verify.performance_calibration`: a human QA signs the record (own namespace :data:`NAMESPACE`), the controller
registers it write-once and verifies signature, arithmetic, machine, executor, harness and time at every use, and the newest record is the
only current one. The record holds no limit and names no product: the limit is the approved criterion's, read from the design's contract.
The record of a native call never counts here, nor this one there (another format, namespace and record type).

Fail closed: no record, another machine, executor or harness, an expired record or a revoked key, fewer than :data:`MIN_SAMPLES` answers,
an answer that was not read whole or never came: UNVERIFIABLE, never PASS. The candidate is not bound to a calibration, because a
calibration can never turn its result into a PASS: the limit does not come from it."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import workdirs
from asmh.core.api import ValidationError, record_digest
from asmh.verify import behaviour as BEHAVIOUR
from asmh.verify import performance_calibration as PC

FORMAT = "asmh-http-timing-calibration/1"
NAMESPACE = "asmh-http-timing-calibration"
RECORD = "http_timing_calibration"
MIN_SAMPLES = PC.MIN_SAMPLES                    # answers of one candidate a limit is judged on
MIN_FACTOR = 4                                  # the smallest limit that can be judged, in worst added times
DELAY_MS = 50                                   # the time the reference service lets pass on purpose
PORT = 8080
_KEYS = frozenset({"format", "machine", "image_id", "harness", "workload", "runs", "sample_count", "worst_ms", "min_limit_ms",
                   "calibrated_at", "valid_until", "qa", "use"})

REFERENCE = '''import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/delayed":
            time.sleep(%(delay)d / 1000)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", %(port)d), H).serve_forever()
''' % {"delay": DELAY_MS, "port": PORT}
REFERENCE_TEST = '''import json, os, urllib.request


def test_the_reference_service_answers():
    for _ in range(%(samples)d):
        for path in ("/at-once", "/delayed"):
            with urllib.request.urlopen(os.environ["ASMH_TARGET"] + path, timeout=30) as r:
                assert json.load(r) == {"ok": True}
'''
WORKLOAD = record_digest({"service": REFERENCE, "test": REFERENCE_TEST})


def harness_digest() -> str:
    """What the time is measured with: the recorder, the driver's boot program and the limits both containers run under. What else a
    microVM executor runs is part of its identity (``image_id``)."""
    from asmh.verify.service import BLACKBOX_FLAGS, DRIVER_BOOT
    return record_digest({"recorder": BEHAVIOUR.OBSERVER_DIGEST, "boot": DRIVER_BOOT, "flags": list(BLACKBOX_FLAGS)})


def executor_digest(executor: Any) -> str:
    return record_digest(dict(executor.identity()))


def overheads(run: Mapping[str, Sequence[float]]) -> list[float]:
    """The time the harness added to each answer: all of an answer that was given at once, what exceeds the delay of a delayed one."""
    return [*run["at_once"], *(x - DELAY_MS for x in run["delayed"])]


def _derived(runs: Sequence[Mapping[str, Sequence[float]]]) -> dict:
    worst = max(x for r in runs for x in overheads(r))
    return {"sample_count": sum(len(r["at_once"]) + len(r["delayed"]) for r in runs), "worst_ms": round(worst, 6),
            "min_limit_ms": round(MIN_FACTOR * worst, 6)}


def calibration_body(*, machine: Mapping, executor: str, runs: Sequence[Mapping[str, Sequence[float]]], now: datetime, qa_identity: str,
                     key_id: str, use: str, valid_days: int = PC.MAX_VALID_DAYS, harness: str | None = None, workload: str = WORKLOAD,
                     runs_in: str | None = None) -> dict:
    """The record to sign. Refused when the samples do not show a harness that sees the time a service takes. ``harness``, ``workload``,
    ``runs_in``: of another sandbox (asmh.verify.product_timing)."""
    if why := _run_problems(runs):
        raise ValidationError("calibration refused: " + why)
    body = {"format": FORMAT, "machine": dict(machine), "image_id": executor, "harness": harness or harness_digest(), "workload": workload,
            "runs": [{k: list(r[k]) for k in ("at_once", "delayed")} for r in runs], **_derived(runs),
            "calibrated_at": now.strftime(PC._TIME), "valid_until": (now + timedelta(days=valid_days)).strftime(PC._TIME),
            "qa": {"identity": qa_identity, "kind": "human", "role": "QA", "key_id": key_id}, "use": use,
            **({"runs_in": runs_in} if runs_in is not None else {})}
    if probs := body_problems(body, workload):
        raise ValidationError("calibration refused: " + "; ".join(probs))
    return body


def _run_problems(runs: Any) -> str | None:
    if not isinstance(runs, (list, tuple)) or len(runs) < PC.MIN_RUNS or not all(
            isinstance(r, Mapping) and set(r) == {"at_once", "delayed"} and all(
                isinstance(xs, (list, tuple)) and len(xs) >= MIN_SAMPLES and all(map(PC._number, xs)) for xs in r.values())
            for r in runs):
        return f"at least {PC.MIN_RUNS} runs of at least {MIN_SAMPLES} positive samples of each kind are needed"
    if any(x < DELAY_MS for r in runs for x in r["delayed"]):
        return f"an answer delayed by {DELAY_MS} ms was measured shorter: this harness does not see the time a service takes"
    return None


def body_problems(b: Any, workload: str = WORKLOAD) -> list[str]:
    """Whether the record is complete and its derived values follow from its own samples (empty: yes)."""
    if not isinstance(b, Mapping) or b.get("format") != FORMAT or set(b) - {"runs_in"} != _KEYS:
        return [f"not a {FORMAT} record with exactly the keys {sorted(_KEYS)}"]
    if why := PC.machine_problem(b["machine"]):
        return [why]
    if b["workload"] != workload or not all(isinstance(b[k], str) and b[k] for k in ("image_id", "harness")):
        return ["the executor, the harness and this version's reference service must be named"]
    if why := _run_problems(b["runs"]):
        return [why]
    if {k: b[k] for k in ("sample_count", "worst_ms", "min_limit_ms")} != _derived(b["runs"]):
        return ["the sample count, the added time or the smallest limit do not follow from the samples"]
    return PC.validity_problems(b)


def sign_calibration(body: Mapping, private_key: Path) -> dict:
    from asmh.verify.qa_signers import sign_attestation
    return sign_attestation(body, private_key, namespace=NAMESPACE)


def measure_run(executor: Any, samples: int, timeout_s: int = 300) -> dict[str, list[float]]:
    """One run: a fresh reference service and driver, one unrecorded pair of answers, then ``samples`` measured pairs."""
    with workdirs.held("http-calibrate") as d:
        ws, prot = Path(d) / "ws", Path(d) / "protected"
        for p, name, text in ((ws, "reference.py", REFERENCE), (prot, "test_reference.py", REFERENCE_TEST % {"samples": samples + 1})):
            p.mkdir()
            (p / name).write_text(text)
            (p / name).chmod(0o644)
            p.chmod(0o755)
        Path(d).chmod(0o755)
        res = executor.blackbox(ws, ["python", "-I", "/ws/reference.py"], PORT, prot, ["/protected/test_reference.py"], timeout_s,
                                observe=True)
    if res.exit_code != 0:
        raise ValidationError(f"the reference run failed: {res.log_tail[-400:]}")
    rows = BEHAVIOUR.read_record(res.exchanges)
    out = {k: [x["ms"] for x in rows or () if x["path"] == path and x.get("whole") and x.get("status") == 200][1:]
           for k, path in (("at_once", "/at-once"), ("delayed", "/delayed"))}
    if {len(v) for v in out.values()} != {samples}:
        raise ValidationError("the harness did not record every answer of the reference service")
    return out


def limit_of(contract: Any) -> tuple[float, Mapping] | None:
    """(the limit in ms, the HTTP message it is for) of a contract whose time limit this harness can measure: it states a longest time
    and nothing else, for the answer to one named HTTP message."""
    timing = contract.get("timing") if isinstance(contract, Mapping) else None
    want = BEHAVIOUR.expectations(contract).get("TIMING_BOUND") if isinstance(timing, Mapping) and set(timing) == {"max_ms"} else None
    return (want["max_ms"], want["on"]) if want and want["on"] else None


@dataclass
class HttpTimingCalibrations(PC.PerformanceCalibrations):
    """The HTTP timing calibrations of one project in committed state. ``image_of()``: :func:`executor_digest` of the plane's executor."""
    record = RECORD
    workload = WORKLOAD

    def _envelope_problems(self, env: Any) -> list[str]:
        return PC.envelope_problems(env, self.register_of(), problems=lambda b: body_problems(b, self.workload), namespace=NAMESPACE,
                                    require_use=self._use(), runs_in=self.runs_in)

    def _harness(self) -> str:
        return harness_digest()

    def _store(self, rid: str, data: Mapping, digest: str) -> None:
        self.engine.put_record(RECORD, rid, data, project_id=self.project_id, actor=dict(PC.CONTROLLER), idempotency_key=f"{RECORD}:{digest}")

    def timing_problem(self, obligation: Mapping, criteria_texts: Mapping) -> str | None:
        """Why the time limit of an obligation on the black-box route cannot be judged (None: it can)."""
        limit = limit_of(obligation.get("contract"))
        if limit is None:
            return "the contract does not state one longest time for the answer to one named HTTP message"
        env, why = self.current(self.workload)
        if env is None:
            return why
        least = env["body"]["min_limit_ms"]
        return None if limit[0] >= least else f"the limit {limit[0]} ms is below {least} ms, the smallest this machine's harness can judge"

    def judge_answers(self, contract: Mapping, exchanges: Sequence[Mapping] | None) -> tuple[str, str]:
        """(PASS, FAIL or UNKNOWN; why) of the contract's time limit over the answers the driver recorded. The slowest answer decides,
        whatever its status; only answers with the status the limit is for make up the least number."""
        limit = limit_of(contract)
        why = self.timing_problem({"contract": contract}, {})
        env = None if why else self.current(self.workload)[0]
        if env is None:
            return "UNKNOWN", f"the time limit is not judged (CR-0022): {why or 'the calibration ended'}"
        got = BEHAVIOUR.answers_to(limit[1], exchanges or ())
        if got is None:
            return "UNKNOWN", "an answer the limit is for never came or was not read whole"
        times, good = got
        if good < MIN_SAMPLES:
            return "UNKNOWN", f"{good} answers with the stated status were observed; the limit is judged on at least {MIN_SAMPLES}"
        worst, noise = max(times), env["body"]["worst_ms"]
        facts = f"slowest of {len(times)} answers {worst:.3f} ms, limit {limit[0]} ms, harness up to {noise} ms, calibration {env['body_digest']}"
        if worst <= limit[0]:
            return "PASS", facts
        return ("FAIL", facts) if worst > limit[0] + noise else ("UNKNOWN", f"above the limit by no more than the harness adds: {facts}")


__all__ = ["DELAY_MS", "FORMAT", "HttpTimingCalibrations", "MIN_FACTOR", "MIN_SAMPLES", "NAMESPACE", "RECORD", "WORKLOAD", "body_problems",
           "calibration_body", "executor_digest", "harness_digest", "limit_of", "measure_run", "overheads", "sign_calibration"]
