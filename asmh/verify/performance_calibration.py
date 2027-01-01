"""Calibration of performance checks of a native library (owner decision 9 of 2026-12-24; CR-0022; FR-VR-36).

CR-0022's inventory refuses a PERFORMANCE oracle because the verifier's latencies are not calibrated. This module lifts that for ONE
measured thing only: the wall time of one declared call of a protected test host test, taken by the controller's own measuring runner
(process start-up included; the time the library's process states for itself is never used). The same runner measures the baseline and
the candidate. TEMPORAL oracles, the product sandbox and a design obligation with a timing contract stay
refused, unless a current record names that obligation (``obligation``: its digest with its criteria texts, signed by the QA person),
its bound is not above the contract's, and the obligation's test measures the calibrated call.

The record (:data:`FORMAT`) comes from ``tools/calibrate_performance.py`` on the benchmark machine: machine identity, image content
id, harness digest, workload digest (the test's library declaration and call), baseline commit, EVERY sample of at least
:data:`MIN_RUNS` runs, and the median, spread and bound that follow from them. The ratio of the bound to the baseline is an input of the
tool, so it is fixed before anything is measured. A bound that lies within the spread of the baseline is refused: it cannot be judged.

Trust. A human QA signs the record with their registered key (:mod:`asmh.verify.qa_signers`, namespace :data:`NAMESPACE`); neither the
builder nor the operator holds one. The controller registers it write-once in committed state (:meth:`PerformanceCalibrations.register`)
and re-verifies signature and arithmetic at every read, so a record altered together with its digest does not count. The newest record
of a machine, image and workload is the current one; an older copy is not accepted after it. The first measurement of a candidate binds
the calibration in force BEFORE the first sample; the same candidate is never judged with another one.

Fail closed: no record, another machine, image or harness, an expired record, a revoked key, or a candidate whose own samples scatter
wider than the distance between baseline and bound is UNVERIFIABLE, never PASS."""
from __future__ import annotations

import hashlib
import math
import os
import platform
import statistics
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, ClassVar, Mapping, Sequence

from asmh.core.api import Conflict, ReadView, ValidationError, record_digest, thaw
from asmh.verify.environments import CONTROLLER, environment_record_id
from asmh.verify.jcs_values import encode
from asmh.verify.regression_scenarios import committed_writes

FORMAT = "asmh-performance-calibration/1"
NAMESPACE = "asmh-performance-calibration"
RECORD, MEASUREMENT = "performance_calibration", "performance_measurement"
MIN_RUNS, MIN_SAMPLES, MAX_SAMPLES = 3, 20, 200          # MIN_SAMPLES: the PERFORMANCE oracle's own default
PRODUCT_SESSION = "PRODUCT_SESSION"                      # ``runs_in`` of a record made in the sandbox of whole-product sessions (asmh.verify.product_timing)
MAX_VALID_DAYS = 90                                      # as a judge calibration (asmh.verify.judges)
_KEYS = frozenset({"format", "machine", "image_id", "harness", "workload", "baseline_commit", "runs", "sample_count", "median_ms",
                   "spread_ms", "bound", "calibrated_at", "valid_until", "qa", "use"})
_MACHINE = ("name", "machine_id", "cpu_model", "cpus", "memory_kb", "kernel", "arch")
_TIME = "%Y-%m-%dT%H:%M:%SZ"


def machine_identity(root: Path = Path("/")) -> dict:
    """The identity of the machine this process runs on, without its operator-chosen name. Raises when it has no machine id."""
    ident = (root / "etc/machine-id").read_text().strip()
    if not ident:
        raise ValidationError("this machine has no /etc/machine-id: a calibration cannot name it")
    cpu = next((ln.split(":", 1)[1].strip() for ln in (root / "proc/cpuinfo").read_text().splitlines()
                if ln.startswith(("model name", "Model"))), platform.processor() or "unknown")
    mem = next(int(ln.split()[1]) for ln in (root / "proc/meminfo").read_text().splitlines() if ln.startswith("MemTotal:"))
    return {"machine_id": "sha256:" + hashlib.sha256(ident.encode()).hexdigest(), "cpu_model": cpu, "cpus": os.cpu_count() or 0,
            "memory_kb": mem, "kernel": platform.release(), "arch": platform.machine()}


def harness_digest() -> str:
    """What takes the time: the measuring runner, the generated host around the call, and the container settings."""
    from asmh.verify.cli_runtime import HARDENING, LIMITS, RUNNER_C
    from asmh.verify.testhost_runtime import _HOST_PRELUDE
    return record_digest({"runner": RUNNER_C, "host": _HOST_PRELUDE, "flags": [*HARDENING, *LIMITS]})


def workload_digest(library: Mapping, action: Mapping) -> str:
    return record_digest(encode({"library": thaw(dict(library)), "action": thaw(dict(action))}))


def obligation_digest(obligation: Mapping, criteria_texts: Mapping) -> str:
    """The time-bounded obligation a calibration is for, with the approved texts of its criteria as the design is routed with."""
    return record_digest({"obligation": thaw(dict(obligation)),
                          "criteria": {c: thaw(criteria_texts.get(c)) for c in sorted(map(str, obligation.get("criteria") or ()))}})


def statistics_of(runs: Sequence[Sequence[float]]) -> tuple[float, float]:
    """(median, spread) of the baseline: the spread is the larger of the pooled interquartile range and the range of the runs'
    medians, so a machine that drifts between runs is not called steady."""
    pooled = [x for r in runs for x in r]
    return round(statistics.median(pooled), 6), round(max(_iqr(pooled), max(map(statistics.median, runs)) - min(
        map(statistics.median, runs))), 6)


def _iqr(xs: Sequence[float]) -> float:
    q = statistics.quantiles(xs, n=4)
    return q[2] - q[0]


def _number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x > 0


def machine_now() -> datetime:
    return datetime.now(timezone.utc)


def calibration_body(*, machine: Mapping, image_id: str, workload: str, baseline_commit: str, runs: Sequence[Sequence[float]],
                     ratio: float, now: datetime, qa_identity: str, key_id: str, use: str, valid_days: int = MAX_VALID_DAYS,
                     obligation: str | None = None, runs_in: str | None = None) -> dict:
    """The record to sign. Refused when the samples cannot carry the bound."""
    median, spread = statistics_of(runs)
    body = {"format": FORMAT, "machine": dict(machine), "image_id": image_id, "harness": harness_digest(), "workload": workload,
            "baseline_commit": baseline_commit, "runs": [list(r) for r in runs], "sample_count": sum(map(len, runs)),
            "median_ms": median, "spread_ms": spread, "bound": {"ratio_to_baseline": ratio, "max_ms": round(median * ratio, 6)},
            "calibrated_at": now.strftime(_TIME), "valid_until": (now + timedelta(days=valid_days)).strftime(_TIME),
            "qa": {"identity": qa_identity, "kind": "human", "role": "QA", "key_id": key_id}, "use": use,
            **({"obligation": obligation} if obligation is not None else {}), **({"runs_in": runs_in} if runs_in is not None else {})}
    probs = body_problems(body)
    if probs:
        raise ValidationError("calibration refused: " + "; ".join(probs))
    return body


def machine_problem(m: Any) -> str | None:
    ok = isinstance(m, Mapping) and set(m) == set(_MACHINE) and all(m[k] for k in _MACHINE)
    return None if ok else f"the machine identity needs {list(_MACHINE)}"


def validity_problems(b: Mapping) -> list[str]:
    try:
        start, end = (datetime.strptime(b[k], _TIME) for k in ("calibrated_at", "valid_until"))
    except (TypeError, ValueError):
        return ["calibrated_at and valid_until must be UTC times"]
    return [] if start < end <= start + timedelta(days=MAX_VALID_DAYS) else [f"a calibration is valid for at most {MAX_VALID_DAYS} days"]


def body_problems(b: Any) -> list[str]:
    """Whether the record is complete and its derived values follow from its own samples (empty: yes)."""
    if not isinstance(b, Mapping) or b.get("format") != FORMAT or set(b) - {"obligation", "runs_in"} != _KEYS:
        return [f"not a {FORMAT} record with exactly the keys {sorted(_KEYS)}"]
    runs, bound = b["runs"], b["bound"]
    if why := machine_problem(b["machine"]):
        return [why]
    if not all(isinstance(b[k], str) and b[k] for k in ("image_id", "harness", "workload", "baseline_commit")):
        return ["the image, harness, workload and baseline commit must be named"]
    if "obligation" in b and not (isinstance(b["obligation"], str) and b["obligation"].startswith("sha256:")):
        return ["the obligation is named by its digest"]
    if not isinstance(runs, (list, tuple)) or len(runs) < MIN_RUNS or not all(
            isinstance(r, (list, tuple)) and len(r) >= MIN_SAMPLES and all(map(_number, r)) for r in runs):
        return [f"at least {MIN_RUNS} runs of at least {MIN_SAMPLES} positive samples each are needed"]
    if (b["sample_count"], (b["median_ms"], b["spread_ms"])) != (sum(map(len, runs)), statistics_of(runs)):
        return ["sample count, median or spread do not follow from the samples"]
    if not isinstance(bound, Mapping) or set(bound) != {"ratio_to_baseline", "max_ms"} or not _number(bound["ratio_to_baseline"]) \
            or bound["max_ms"] != round(b["median_ms"] * bound["ratio_to_baseline"], 6):
        return ["the bound does not follow from the baseline median and its ratio"]
    if probs := validity_problems(b):
        return probs
    if abs(bound["max_ms"] - b["median_ms"]) <= b["spread_ms"]:
        return [f"the bound {bound['max_ms']} ms lies within the spread {b['spread_ms']} ms of the baseline median "
                f"{b['median_ms']} ms: it cannot be told from noise on this machine"]
    return []


def sign_calibration(body: Mapping, private_key: Path) -> dict:
    from asmh.verify.qa_signers import sign_attestation
    return sign_attestation(body, private_key, namespace=NAMESPACE)


def envelope_problems(env: Any, register: Any, *, problems: Callable[[Any], list[str]] | None = None, namespace: str = NAMESPACE,
                      require_use: str | None = None, runs_in: str | None = None) -> list[str]:
    """Problems of a signed record (empty: an ACTIVE human QA key signed exactly this complete record). ``problems`` and ``namespace``:
    of another kind of calibration (asmh.verify.http_timing). ``require_use``: the use a qualified check needs (owner point 8:
    a development key never yields what a qualified trial accepts). ``runs_in``: which sandbox the record has to be of."""
    from asmh.verify.qa_signers import signature_valid
    if register is None:
        return ["no QA signer register composed (fail closed)"]
    if not isinstance(env, Mapping) or set(env) != {"body", "body_digest", "signature"}:
        return ["not a signed calibration ({body, body_digest, signature})"]
    probs = (problems or body_problems)(env["body"])
    if probs:
        return probs
    body = thaw(dict(env["body"]))
    if body.get("runs_in") != runs_in:
        return [f"it was made in {body.get('runs_in') or 'the sandbox of the protected tests'}, not in {runs_in or 'the sandbox of the protected tests'}"]
    qa = body["qa"] if isinstance(body["qa"], Mapping) else {}
    entry = register.active(qa.get("identity"), qa.get("key_id"))
    if entry is None or qa.get("kind") != "human" or qa.get("role") != "QA" or body["use"] != entry["use"]:
        return ["the signer is not an ACTIVE QA key of the register for this use"]
    if require_use is not None and body["use"] != require_use:
        return [f"a {body['use']} calibration where {require_use} is required (owner point 8)"]
    d = record_digest(body)
    if env["body_digest"] != d or not signature_valid(entry["public_key"], d, env["signature"], namespace=namespace):
        return ["the QA signature does not verify over this exact record"]
    return []


@dataclass(frozen=True)
class TimingPort:
    """The routers' ``timing`` port of one project (asmh.verify.capabilities): a call answers for a native library's calibrated call,
    ``http`` for the answers of a web service. The two never answer for each other."""
    calibrations: "PerformanceCalibrations"

    def read(self) -> "TimingPort":
        return TimingPort(self.calibrations.read())

    def __call__(self, obligation: Mapping, criteria_texts: Mapping) -> str | None:
        return self.calibrations.timing_problem(obligation, criteria_texts)

    def http(self, obligation: Mapping, criteria_texts: Mapping) -> str | None:
        own = self.calibrations.http
        return "no HTTP timing calibrations are composed" if own is None else own.timing_problem(obligation, criteria_texts)


@dataclass
class PerformanceCalibrations:
    """The calibrations of one project in committed state. ``register_of()``: the protected QA signer register in force;
    ``image_of()``: the content id of the image the calls run in; ``machine_of()``: this machine."""
    engine: Any
    project_id: str
    register_of: Callable[[], Any]
    image_of: Callable[[], str]
    now: Callable[[], datetime] = machine_now      # a person's key signed it in real time, whatever time the trial's plane keeps
    machine_of: Callable[[], Mapping] = machine_identity
    qualified_of: Callable[[], bool] = lambda: False       # whether the project is a registered evaluation project
    http: Any = None                    # the project's asmh.verify.http_timing.HttpTimingCalibrations
    held: Any = None                    # the committed records as :meth:`read` found them, or the Conflict it met
    product: Any = None                 # the project's asmh.verify.product_timing.ProductTimings: the same records for whole-product sessions
    record: ClassVar[str] = RECORD
    runs_in: ClassVar[str | None] = None            # a record counts only for sessions of the sandbox it was made in, and says which

    @property
    def port(self) -> TimingPort:
        return TimingPort(self)

    def taker(self, body: Any, http: bool) -> "PerformanceCalibrations":
        """The register a record belongs to by what it says of itself: of which measurement it is and in which sandbox it was made."""
        if isinstance(body, Mapping) and body.get("runs_in") == PRODUCT_SESSION and self.product is not None:
            return self.product.answers if http else self.product.calls
        return self.http if http else self

    def _envelope_problems(self, env: Any) -> list[str]:
        return envelope_problems(env, self.register_of(), require_use=self._use(), runs_in=self.runs_in)

    def required_use(self) -> str | None:
        return self._use()

    def handed(self) -> dict[str, Any]:
        """What the verification controller's service needs to judge by these calibrations: the signed records, which it checks itself."""
        def signed(of: Any) -> list[dict] | None:
            try:
                return None if of is None else of.envelopes()
            except Conflict:                                                 # an altered record counts for nothing
                return []
        return {"calibrations": signed(self), "http_calibrations": signed(self.http), "use": self.required_use()}

    def envelopes(self) -> list[dict]:
        """Every signed record of the project, oldest first, whichever sandbox it was made in."""
        return [r["envelope"] for r in self._rows()]

    def _own(self) -> list[dict]:
        """The records of this sandbox."""
        return [r for r in self._rows() if r["envelope"]["body"].get("runs_in") == self.runs_in]

    def _use(self) -> str | None:
        """The use a signer must have: what the register's own port requires (the production one: QUALIFIED), and QUALIFIED for a
        registered evaluation project whatever the port says, as for its product validation manifest."""
        return "QUALIFIED" if self.qualified_of() else getattr(self.register_of, "require_use", None)

    def _harness(self) -> str:
        return harness_digest()

    def read(self) -> "PerformanceCalibrations":
        """These calibrations with everything from the state store read now: for a call of the protected store, inside which the state store
        is never read (LOCK_ORDER)."""
        try:
            held: Any = self._rows()
        except Conflict as e:
            held = e
        qualified = self.qualified_of()
        return replace(self, held=held, qualified_of=lambda: qualified, http=None if self.http is None else self.http.read(),
                       product=None if self.product is None else self.product.read())

    def _rows(self) -> list[dict]:
        if isinstance(self.held, Conflict):
            raise self.held
        if self.held is not None:
            return self.held
        with self.engine.store.read() as u:
            view = ReadView(u)
            rows = [committed_writes(view, self.record, p.entity_id, self.project_id)[-1] for p in view.projections(f"record:{self.record}")
                    if p.data.get("project_id") == self.project_id]
        return sorted(rows, key=lambda r: r["envelope"]["body"]["calibrated_at"])

    def register(self, envelope: Mapping) -> str:
        """Record a signed calibration made on THIS machine with the image and harness in force; returns its digest."""
        env = thaw(dict(envelope))
        probs = self._envelope_problems(env) or self._stale(env["body"])
        if probs:
            raise ValidationError("calibration refused: " + "; ".join(probs))
        body, digest = env["body"], env["body_digest"]
        for r in self._own():
            have = r["envelope"]["body"]
            if r["envelope"]["body_digest"] == digest:
                return digest
            if have["workload"] == body["workload"] and have["calibrated_at"] >= body["calibrated_at"]:
                raise ValidationError("calibration refused: a calibration of this workload as new or newer is registered")
        self._store(environment_record_id(self.project_id, digest), {"envelope": env}, digest)
        return digest

    def _store(self, rid: str, data: Mapping, digest: str) -> None:
        self.engine.put_record(RECORD, rid, data, project_id=self.project_id, actor=dict(CONTROLLER), idempotency_key=f"{RECORD}:{digest}")

    def _stale(self, body: Mapping) -> list[str]:
        """Why the record is not current for this machine, image, harness and time."""
        out = []
        try:
            here = dict(self.machine_of())
        except (OSError, ValueError, StopIteration, ValidationError) as e:
            return [f"the identity of this machine cannot be read ({type(e).__name__})"]
        if {k: v for k, v in body["machine"].items() if k != "name"} != here:
            out.append(f"it was made on another machine or configuration than this one ({body['machine']['name']})")
        if body["image_id"] != self.image_of():
            out.append("it was made with another image")
        if body["harness"] != self._harness():
            out.append("it was made with another measuring harness")
        at = self.now().astimezone(timezone.utc).strftime(_TIME)
        if not body["calibrated_at"] <= at < body["valid_until"]:
            out.append("it is expired or not yet valid")
        return out

    def current(self, workload: str) -> tuple[dict | None, str]:
        """(the newest calibration's envelope, "") when it is authentic and current, else (None, why)."""
        try:
            rows = [r["envelope"] for r in self._own() if r["envelope"]["body"]["workload"] == workload]
        except Conflict as e:
            return None, f"a calibration record was altered: {e}"
        if not rows:
            return None, "no calibration of this call is registered"
        probs = self._envelope_problems(rows[-1]) or self._stale(rows[-1]["body"])
        return (None, "its newest calibration does not count: " + "; ".join(probs)) if probs else (rows[-1], "")

    def problem(self, library: Mapping, action: Mapping) -> str | None:
        """For admission of a test (``uncalibrated`` of :func:`asmh.verify.testhost_tests.parse`)."""
        return self.current(workload_digest(library, action))[1] or None

    def _for_obligation(self, obligation: Mapping, criteria_texts: Mapping) -> tuple[dict | None, str]:
        """(the current calibration a QA person signed for exactly this obligation and its criteria texts, "") or (None, why)."""
        digest = obligation_digest(obligation, criteria_texts)
        try:
            rows = [r["envelope"]["body"] for r in self._own()]
        except Conflict as e:
            return None, f"a calibration record was altered: {e}"
        named = [b for b in rows if b.get("obligation") == digest]
        if not named:
            return None, "no calibration of this obligation is registered"
        env, why = self.current(named[-1]["workload"])
        if env is None:
            return None, why
        body, limit = env["body"], (obligation.get("contract") or {}).get("timing") or {}
        if body.get("obligation") != digest:
            return None, "a newer calibration of the same call is not for this obligation"
        if set(limit) != {"max_ms"} or not _number(limit["max_ms"]) or body["bound"]["max_ms"] > limit["max_ms"]:
            return None, f"the calibrated bound {body['bound']['max_ms']} ms does not show the obligation's bound {dict(limit)}"
        return env, ""

    def timing_problem(self, obligation: Mapping, criteria_texts: Mapping) -> str | None:
        """``timing`` port of the routers (asmh.verify.capabilities): None when a current calibration covers the obligation's bound."""
        return self._for_obligation(obligation, criteria_texts)[1] or None

    def test_problem(self, obligation: Mapping, criteria_texts: Mapping, body: bytes) -> str | None:
        """Why ``body`` does not measure the call this obligation's calibration is of (a test without it would leave the bound untested)."""
        from asmh.verify.testhost_tests import PERFORMANCE, parse
        env, why = self._for_obligation(obligation, criteria_texts)
        if env is None:
            return why
        spec, probs = parse(body, self.problem)
        if spec is None:
            return "; ".join(probs)
        if not any(c["oracle"] == PERFORMANCE and workload_digest(spec["library"], c["actions"][0]) == env["body"]["workload"]
                   for c in spec["checks"] if "library" in spec):
            return "the obligation has a time bound: its test needs the PERFORMANCE check of the calibrated call"
        return None

    def _bind(self, candidate: str, workload: str, digest: str) -> bool:
        """Whether ``candidate`` is measured under ``digest``; the first call for a candidate and workload decides it."""
        rid = environment_record_id(self.project_id, record_digest({MEASUREMENT: candidate, "workload": workload}))
        for _ in range(2):
            with self.engine.store.read() as u:
                view = ReadView(u)
                if view.projection(f"record:{MEASUREMENT}", rid) is not None:
                    return committed_writes(view, MEASUREMENT, rid, self.project_id)[0].get("calibration") == digest
            try:
                self.engine.put_record(MEASUREMENT, rid, {"candidate": candidate, "workload": workload, "calibration": digest},
                                       project_id=self.project_id, actor=dict(CONTROLLER), idempotency_key=f"{MEASUREMENT}:{rid}")
            except Conflict:
                pass                                        # bound at the same time: read what it was bound to
        return False

    def judge(self, candidate: str, library: Mapping, action: Mapping, act: Callable[[dict], Mapping]
              ) -> tuple[str, str | None, str]:
        """Measure ``action`` on the installed candidate as often as one calibration run did and compare its median with the bound."""
        workload = workload_digest(library, action)
        env, why = self.current(workload)
        if self.runs_in is not None:                         # the same call in another sandbox is another measurement
            workload = record_digest({"workload": workload, "runs_in": self.runs_in})
        if env is None:
            return "UNVERIFIABLE", "NOT_RUN", f"performance is not calibrated (CR-0022): {why}"
        body = env["body"]
        if not self._bind(candidate, workload, env["body_digest"]):
            return "UNVERIFIABLE", "NOT_RUN", "this candidate was first measured under another calibration"
        xs = []
        for _ in range(min(MAX_SAMPLES, min(map(len, body["runs"])))):
            o = act(dict(action))
            if o.get("outcome") != "RETURNED":
                bad = o.get("outcome") in ("CRASH", "TIMEOUT", "EXITED", "EXCEPTION", "SETUP_EXCEPTION")
                return ("FAIL", "TIMEOUT" if o.get("outcome") == "TIMEOUT" else "TEST_FAILED", f"a measured call ended {o.get('outcome')}") \
                    if bad else ("UNVERIFIABLE", "NOT_RUN", f"a measured call was not observed ({o.get('outcome')})")
            if not _number(o.get("process_ms")):
                return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", "a measured call has no time"
            xs.append(o["process_ms"])
        got, spread, limit = statistics.median(xs), _iqr(xs), body["bound"]["max_ms"]
        facts = f"median {got:.3f} ms of {len(xs)} calls, spread {spread:.3f} ms, bound {limit} ms, calibration {env['body_digest']}"
        if spread > abs(limit - body["median_ms"]):
            return "UNVERIFIABLE", "NOT_RUN", f"the measurement is too noisy for its bound: {facts}"
        return ("PASS", None, facts) if got <= limit else ("FAIL", "TEST_FAILED", facts)


__all__ = ["FORMAT", "MEASUREMENT", "NAMESPACE", "PRODUCT_SESSION", "PerformanceCalibrations", "RECORD", "TimingPort", "body_problems", "calibration_body", "machine_now",
           "envelope_problems", "harness_digest", "machine_identity", "machine_problem", "obligation_digest", "sign_calibration", "statistics_of",
           "validity_problems", "workload_digest"]
