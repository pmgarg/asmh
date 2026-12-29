"""Time limits in the check of a whole product (FR-VR-33, FR-VR-36; CR-0105 clause 1; CR-0022, CR-0058, CR-0061).

CR-0022 refuses a PERFORMANCE check in a runtime manifest because the time measured in the product sandbox says nothing until it is
calibrated. The protected tests of single tasks have calibrated measurements since CR-0058 (one call of a native library) and CR-0061 (the
answers of a web service). From phase 2 the check of the whole product uses the same two measurements, by the same rules, with calibrations that
were made in the sandbox the product session runs in:

* **channel API**: at least :data:`MIN_ANSWERS` requests to one operation (method and path) and a ``max_ms``. Every answer must have come whole
  within it; the slowest decides. Slower by more than the harness was seen to add is a FAIL, in between nothing is decided. The record is
  CR-0061's: :data:`FILES`, a product of the controller's own that answers one path at once and another after a stated delay, is built, installed,
  started and asked in the same sandbox by the same client as a product (:func:`measure_answers`);
* **channel TEST_HOST**: one declared call. It is measured as often as a calibration run measured the baseline, and its median is compared
  with the calibrated bound. The record is CR-0058's (:func:`measure_calls`). A ``max_ms`` in the check only refuses a calibration whose bound is above it.

A record says where it was made (``runs_in``), so that one of the protected tests' sandbox never counts here, nor this one there. Everything
else of the records is as those two modules say: a QA person's signature, this machine, this engine and image, this measuring code, at most
90 days, the newest one alone.

Fail closed: no calibration, any other channel, a journey step, a TEMPORAL oracle: refused when the manifest is registered, and
UNVERIFIABLE if a session meets it all the same (:func:`undecided`). The calibrations a session was judged by are part of its environment identity
(:meth:`ProductTimings.in_force`), so a session made before a calibration came or ended is not current."""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import Unavailable, ValidationError, record_digest, workdirs
from asmh.verify import http_timing as HT
from asmh.verify import oracles as OR
from asmh.verify import performance_calibration as PC

PERFORMANCE = "PERFORMANCE"
MIN_ANSWERS = HT.MIN_SAMPLES
WAIT_MS = 5000                                  # the sandbox's client waits this long for an answer: a longer limit could never be seen kept
FILES = {
    "server.py": HT.REFERENCE,
    "build.sh": 'set -eu\nmkdir -p "$ASMH_BUILD_OUT/dist"\ntar -czf "$ASMH_BUILD_OUT/dist/reference.tar.gz" server.py\n',
    "install.sh": 'set -eu\nmkdir -p "$2"\ntar -xzf "$1" -C "$2"\n'}
MANIFEST = {"build": {"command": ["sh", "build.sh"], "artifact": "dist/reference.tar.gz"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "-I", "server.py"], "env": {}}, "dependencies": [], "readiness": {"port": HT.PORT, "timeout_s": 30},
            "interfaces": {}, "journeys": [], "checks": [], "resource_budgets": {}, "monitoring": {}, "cleanup": {}, "environment": {}}
WORKLOAD = record_digest({"product": FILES, "manifest": MANIFEST})


def harness_digest() -> str:
    """What the time of an answer is measured with in a product session: the client and the limits both containers run under."""
    from asmh.verify.product_runtime import _HTTP, HARDENING
    return record_digest({"client": _HTTP, "flags": list(HARDENING)})


def sandbox_digest(engine: Any, image: str) -> str:
    """The engine of the product sessions and the content id of the image that is measured in it."""
    from asmh.verify.product_vm import host_image_id
    return record_digest({"sandbox": dict(engine.identity()), "image_id": host_image_id(image)})


def session_digests(engine: Any) -> dict[str, str]:
    """:func:`sandbox_digest` of the two kinds of product session that measure time."""
    from asmh.verify.cli_runtime import CXX_IMAGE
    from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable
    try:
        return {"calls": sandbox_digest(engine, CXX_IMAGE), "answers": sandbox_digest(engine, RUNNER_IMAGE)}
    except (ExecutorUnavailable, OSError) as e:
        raise Unavailable(f"the product sandbox is not usable: {e}"[:600]) from e


def timed_checks(manifest: Mapping) -> list[Mapping]:
    return [c for c in manifest.get("checks") or [] if isinstance(c, Mapping) and (c.get("oracle") or {}).get("type") == PERFORMANCE]


def none_in_force(manifest: Mapping) -> dict[str, None]:
    return {str(c.get("id")): None for c in timed_checks(manifest)}


def undecided(why: str = "no calibrated measurement is composed") -> Callable[..., tuple[str, str | None, str]]:
    return lambda check, observations, act: ("UNVERIFIABLE", None, f"performance is not calibrated (CR-0022): {why}")


# ------------------------------------------------------------------------------------------------------ the two kinds of calibration
@dataclass
class ProductCalls(PC.PerformanceCalibrations):
    """CR-0058's calibrations made in the sandbox of a library product. ``image_of()``: :func:`sandbox_digest` of its image."""
    runs_in = PC.PRODUCT_SESSION


@dataclass
class ProductAnswers(HT.HttpTimingCalibrations):
    """CR-0061's calibrations made in the sandbox of a web product. ``image_of()``: :func:`sandbox_digest` of its image."""
    runs_in = PC.PRODUCT_SESSION
    workload = WORKLOAD

    def _harness(self) -> str:
        return harness_digest()

    def limit_problem(self, max_ms: float) -> str | None:
        env, why = self.current(self.workload)
        if env is None:
            return why
        least = env["body"]["min_limit_ms"]
        return None if max_ms >= least else f"the limit {max_ms} ms is below {least} ms, the smallest this machine's harness can judge"

    def judge_requests(self, max_ms: float, observations: Sequence[Mapping]) -> tuple[str, str | None, str]:
        """(verdict, failure class, why) of the limit over the answers the sandbox's client measured."""
        why = self.limit_problem(max_ms)
        env = None if why else self.current(self.workload)[0]
        if env is None:
            return undecided(why or "the calibration ended")(None, observations, None)
        noise = env["body"]["worst_ms"]
        said = {ms: OR.decide({"type": PERFORMANCE, "max_ms": ms, "quantile": 1, "min_samples": MIN_ANSWERS}, list(observations))
                for ms in (max_ms, max_ms + noise)}
        facts = f"limit {max_ms} ms for each of {len(observations)} answers, harness up to {noise} ms, calibration {env['body_digest']}"
        v, why = said[max_ms + noise]
        if v == "FAIL":
            broken = OR.failure_class(v, observations) == "RUNTIME_ERROR"
            return "FAIL", "RUNTIME_ERROR" if broken else "TIME_LIMIT", f"{why}; {facts}"
        if any(o["observation"].get("truncated") for o in observations):
            return "UNVERIFIABLE", None, f"an answer was not read whole: {facts}"
        if not all(type(o["observation"].get("code")) is int for o in observations):
            return "UNVERIFIABLE", None, f"a request without a recorded answer: {facts}"
        v, why = said[max_ms] if v == "PASS" else (v, why)
        if v == "FAIL":
            return "UNVERIFIABLE", None, f"above the limit by no more than the harness adds: {why}; {facts}"
        slowest = max(o["latency_ms"] for o in observations) if v == "PASS" else None
        return v, None, f"slowest {slowest} ms; {facts}" if v == "PASS" else f"{why}; {facts}"


# ------------------------------------------------------------------------------------------------------ the checks of a manifest
def _library(manifest: Mapping) -> Mapping | None:
    lib = (manifest.get("interfaces") or {}).get("library")
    return lib if isinstance(lib, Mapping) else None


def shape_problem(check: Mapping, manifest: Mapping) -> str | None:
    """Why no calibrated measurement can judge ``check`` as it is written."""
    from asmh.verify.manifest import withheld
    o, acts, channel = check.get("oracle") or {}, check.get("actions"), check.get("channel")
    if withheld(check) is not None:
        return "its content is withheld, so nobody can see what it measures"
    if check.get("limits") or check.get("corroborate") or check.get("corroboration_oracle"):
        return "a check of time has no resource limits and no corroboration"
    if not isinstance(acts, (list, tuple)) or not all(isinstance(a, Mapping) for a in acts):
        return "it names no actions"
    limit = o.get("max_ms")
    if channel == "TEST_HOST":
        if set(o) - {"type", "field", "max_ms"} or o.get("field", "latency_ms") != "latency_ms" or not (limit is None or PC._number(limit)):
            return "its oracle says PERFORMANCE and at most the longest time max_ms (CR-0058: the calibration holds the bound)"
        if len(acts) != 1 or acts[0].get("op") != "call" or _library(manifest) is None:
            return "it measures exactly one declared call of the library"
        return None
    if channel != "API":
        return f"no time of channel {channel} is calibrated: only answers of a web service (API) and one call of a native library (TEST_HOST) are"
    if (manifest.get("readiness") or {}).get("transport") == "TCP":
        return "only answers over HTTP are calibrated, and this product speaks its own TCP protocol"
    if set(o) != {"type", "max_ms"} or not PC._number(limit) or limit >= WAIT_MS:
        return f"its oracle says PERFORMANCE and max_ms, a time below {WAIT_MS} ms that every answer keeps: no average, percentile or share (CR-0061)"
    asked = {(str(a.get("method") or "GET").upper(), str(a.get("path")).split("?")[0]) for a in acts}
    if len(acts) < MIN_ANSWERS or len(asked) != 1 or not all(a.get("op") == "api" and str(a.get("path") or "").startswith("/") for a in acts):
        return f"it sends at least {MIN_ANSWERS} requests, all to one operation (method and path)"
    return None


@dataclass(frozen=True)
class ProductTimings:
    """The calibrations of one project's product sessions."""
    calls: ProductCalls
    answers: ProductAnswers

    def read(self) -> "ProductTimings":
        return replace(self, calls=self.calls.read(), answers=self.answers.read())

    def _current(self, check: Mapping, manifest: Mapping) -> tuple[dict | None, str]:
        """(the signed record that covers the check, "") or (None, why)."""
        if why := shape_problem(check, manifest):
            return None, why
        limit = check["oracle"].get("max_ms")
        if check["channel"] == "API":
            why = self.answers.limit_problem(limit)
            return (None, why) if why else self.answers.current(self.answers.workload)
        env, why = self.calls.current(PC.workload_digest(_library(manifest), check["actions"][0]))
        if env is not None and limit is not None and env["body"]["bound"]["max_ms"] > limit:
            return None, f"the calibrated bound {env['body']['bound']['max_ms']} ms does not show the limit {limit} ms"
        return env, why

    def problems(self, manifest: Mapping) -> list[str]:
        """Why the PERFORMANCE checks of a manifest cannot be registered (empty: a current calibration covers every one)."""
        out = [f"FR-VR-36 (CR-0022): the PERFORMANCE oracle of a step of journey {j.get('id')} is refused: only a check of its own is calibrated"
               for j in manifest.get("journeys") or [] if isinstance(j, Mapping)
               and any(isinstance(s, Mapping) and (s.get("oracle") or {}).get("type") == PERFORMANCE for s in j.get("steps") or [])]
        for c in timed_checks(manifest):
            env, why = self._current(c, manifest)
            if env is None:
                out.append(f"FR-VR-36 (CR-0022, CR-0105): the PERFORMANCE oracle of check {c.get('id')} is refused: {why}")
        return out

    def in_force(self, manifest: Mapping) -> dict[str, str | None]:
        """Which calibration covers each PERFORMANCE check now, by digest."""
        return {str(c.get("id")): None if (env := self._current(c, manifest)[0]) is None else env["body_digest"] for c in timed_checks(manifest)}

    def judge(self, candidate: str, manifest: Mapping) -> Callable[..., tuple[str, str | None, str]]:
        """``timing`` port of :func:`asmh.verify.oracles.run_checks` for one session of ``candidate`` (its digest)."""
        def decide(check: Mapping, observations: Sequence[Mapping], act: Callable[[dict], Mapping]) -> tuple[str, str | None, str]:
            env, why = self._current(check, manifest)
            if env is None:
                return undecided(why)(check, observations, act)
            if check["channel"] == "API":
                return self.answers.judge_requests(check["oracle"]["max_ms"], observations)
            last: dict = {}

            def call(a: dict) -> Mapping:
                last.clear()
                last.update(act(a))
                return last
            v, _, why = self.calls.judge(candidate, _library(manifest), check["actions"][0], call)
            slow = last.get("outcome") in ("RETURNED", "TIMEOUT")
            return v, (None if v != "FAIL" else "TIME_LIMIT" if slow else "RUNTIME_ERROR"), why
        return decide


def plane_timings(engine: Any, project_id: str, register_of: Callable[[], Any], digests_of: Callable[[], Mapping[str, str]],
                  qualified_of: Callable[[], bool]) -> ProductTimings:
    """``digests_of()``: :func:`session_digests` of the engine that runs the product sessions."""
    return ProductTimings(*(cls(engine, project_id, register_of, lambda kind=kind: digests_of()[kind], qualified_of=qualified_of)
                            for cls, kind in ((ProductCalls, "calls"), (ProductAnswers, "answers"))))


# ------------------------------------------------------------------------------------------------------ the calibration itself
def _reference(where: Path) -> Any:
    from asmh.verify.service import freeze
    repo = where / "repo"
    repo.mkdir()
    for name, text in FILES.items():
        (repo / name).write_text(text)
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent",
           **{f"GIT_{who}_{what}": v for who in ("AUTHOR", "COMMITTER") for what, v in (("NAME", "calibration"), ("EMAIL", "none"))}}
    for args in (("init", "-q"), ("add", "."), ("commit", "-q", "-m", "reference")):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env, timeout=60)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True, env=env, timeout=60)
    return freeze(repo, head.stdout.strip(), where / "tree")


def _started(sandbox: Any, manifest: Mapping, what: str) -> None:
    from asmh.verify.product_runtime import run_lifecycle
    got = run_lifecycle(sandbox.act, manifest)
    if got.get("HEALTH") != "PASS":
        raise ValidationError(f"{what} did not start in the product sandbox: {got}")


def measure_answers(engine: Any, samples: int) -> dict[str, list[float]]:
    """One run of the HTTP calibration: the reference product in a fresh session, one unrecorded pair of answers, then ``samples`` pairs."""
    from asmh.verify.product_runtime import ProductSandbox
    out: dict[str, list[float]] = {"at_once": [], "delayed": []}
    with workdirs.held("product-calibrate") as d:
        with ProductSandbox(_reference(Path(d)), MANIFEST, {}, engine=engine) as sb:
            _started(sb, MANIFEST, "the reference product")
            for _ in range(samples + 1):
                for kind, path in (("at_once", "/at-once"), ("delayed", "/delayed")):
                    o = sb.act({"op": "api", "method": "GET", "path": path, "timed": True})
                    if o.get("code") != 200 or not PC._number(o.get("latency_ms")):
                        raise ValidationError(f"the reference product did not answer {path}: {o}")
                    out[kind].append(o["latency_ms"])
    return {k: v[1:] for k, v in out.items()}


def measure_calls(engine: Any, baseline: Any, manifest: Mapping, check_id: str, samples: int) -> tuple[str, list[float]]:
    """(workload, samples) of one run of the call that check ``check_id`` measures, on the ``baseline`` in a fresh session."""
    from asmh.verify.testhost_runtime import TestHostSandbox
    check = next((c for c in timed_checks(manifest) if c.get("id") == check_id and c.get("channel") == "TEST_HOST"), None)
    why = "the manifest has no such PERFORMANCE check of a library" if check is None else shape_problem(check, manifest)
    if why:
        raise ValidationError(f"check {check_id}: {why}")
    call, out = check["actions"][0], []
    with TestHostSandbox(baseline, manifest, engine=engine) as sb:
        _started(sb, manifest, "the baseline")
        for _ in range(samples + 1):
            o = sb.act(dict(call))
            if o.get("outcome") != "RETURNED":
                raise ValidationError(f"the baseline call ended {o.get('outcome')}: {o.get('error') or o.get('exception')}")
            out.append(o["process_ms"])
    return PC.workload_digest(_library(manifest), call), out[1:]


__all__ = ["FILES", "MANIFEST", "MIN_ANSWERS", "ProductAnswers", "ProductCalls", "ProductTimings", "WAIT_MS", "WORKLOAD", "harness_digest",
           "measure_answers", "measure_calls", "none_in_force", "plane_timings", "sandbox_digest", "session_digests", "shape_problem", "timed_checks", "undecided"]
