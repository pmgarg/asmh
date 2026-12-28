"""Health of a deployed release, measured at the target by the plane itself (FR-RL-06; K2 L11, L12, L14; avoid-list 40).

What is asked: the readiness and health paths of the runtime manifest inside the deployed release file, and every GET operation it declares
that takes no identifier. The door's own counts of the real requests to this revision are judged beside the answers.

The verdict trusts the target's door and the product's own answers, nothing the product says about itself in words: a health path that says
"UP" does not help a page that answers 500."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Conflict, new_id, thaw
from asmh.release.model import CONTROLLER, PRODUCTION

HEALTH = "release_health"                      # record:release_health, id = release id: the running series of readings of one revision
HEALTHY, FAILED, UNKNOWN = "HEALTHY", "FAILED", "UNKNOWN"


@dataclass(frozen=True)
class HealthRule:
    """What is within the service level, and how long it must hold (K2: "for the observation window")."""
    rounds: int = 5                            # each question is put this many times
    failed_share: float = 0.01                 # of the questions, and of the real requests
    slowest_ms: float = 2000.0
    least_traffic: int = 20                    # real requests before their share of failures says anything
    window_s: float = 300.0                    # healthy readings without a gap for this long
    gap_s: float = 120.0                       # two readings further apart are not one series; the last one is no older than this


@dataclass(frozen=True)
class HealthReading:
    environment: str
    release_id: str
    revision: str | None                       # the intent id of the deployment that answered
    percent: int                               # share of the traffic this revision had while it was measured
    asked: int
    failed: int
    slowest_ms: float
    started_at: str
    ended_at: str
    verdict: str                               # HEALTHY | FAILED (reached, answered wrongly or too late) | UNKNOWN (could not ask)
    reason: str


def questions(runtime: Mapping[str, Any]) -> list[str]:
    ready = runtime.get("readiness") or {}
    paths = [ready.get("ready_path", "/ready"), ready.get("health_path", "/health")]
    for o in (runtime.get("interfaces") or {}).get("api") or []:
        h = {**o, **(o.get("http") or {})}
        path = h.get("path")
        if str(h.get("method") or "GET").upper() == "GET" and isinstance(path, str) and path.startswith("/") and "{" not in path:
            paths.append(path)
    return list(dict.fromkeys(paths))


class HealthWatch:
    def __init__(self, engine: Any, target: Any, *, rule: HealthRule = HealthRule(), clock: Callable[[], datetime] | None = None):
        self.engine, self.target, self.rule = engine, target, rule
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def read(self, release_id: str, environment: str) -> HealthReading:
        """Asks real questions of the product at the target now. Records nothing."""
        started, rule = self._now(), self.rule
        key, percent, answers, counts, why = None, 0, [], {}, ""
        try:
            here = next((r for r in self.target.running(environment) if r.release_id == release_id), None)
            if here is None:
                why = f"{release_id} has no revision in {environment}"
            else:
                key, percent = here.key, here.percent
                paths = questions(self.target.runtime(here.digests[0])) if here.digests else ["/"]
                got = self.target.ask(environment, release_id, [{"path": p, "timeout": rule.slowest_ms / 1000} for p in paths] * rule.rounds)
                answers = list(zip(paths * rule.rounds, got["answers"]))
                counts = self.target.traffic(environment)["counts"].get(key, {})
        except (AsmhError, OSError, ValueError, KeyError, TypeError) as e:
            why = f"it could not be asked: {type(e).__name__}: {e}"[:400]
        wrong = [f"{p}: {a.get('code') or a.get('error')} after {a['ms']} ms" for p, a in answers
                 if not 200 <= (a.get("code") or 0) < 400 or a["ms"] > rule.slowest_ms]
        real, bad = counts.get("asked", 0), counts.get("failed", 0)
        if why or not answers:
            verdict = UNKNOWN
        elif len(wrong) > rule.failed_share * len(answers):
            verdict, why = FAILED, f"{len(wrong)} of {len(answers)} questions: {'; '.join(dict.fromkeys(wrong))}"[:400]
        elif real >= rule.least_traffic and bad > rule.failed_share * real:
            verdict, why = FAILED, f"{bad} of {real} real requests failed"
        else:
            verdict, why = HEALTHY, f"{len(answers)} questions and {real} real requests are within the limits"
        return HealthReading(environment, release_id, key, percent, len(answers), len(wrong), max((a["ms"] for _, a in answers), default=0.0),
                             started, self._now(), verdict, why)

    def observe(self, release_id: str) -> HealthReading:
        """`read` for a release that is exposed to production, kept as a record that `health_ok` reads."""
        r = self.read(release_id, PRODUCTION)
        for _ in range(3):
            with self.engine.store.read() as u:
                p, release = u.projections.get(f"record:{HEALTH}", release_id), u.projections.get("release", release_id)
            old = thaw(p.data) if p else {}
            last = old.get("last") or {}
            goes_on = r.verdict == HEALTHY and old.get("since") and last.get("revision") == r.revision and \
                (_time(r.started_at) - _time(last["ended_at"])).total_seconds() <= self.rule.gap_s
            data = {"last": asdict(r), "since": old["since"] if goes_on else r.started_at if r.verdict == HEALTHY else None}
            try:
                self.engine.put_record(HEALTH, release_id, data, project_id=release.data["project_id"], actor=CONTROLLER,
                                       idempotency_key=new_id("evt"), expected_version=p.version if p else 0)
                return r
            except Conflict:
                continue                                        # another reading was written meanwhile: this one follows it
        raise Conflict(f"the health record of {release_id} changes faster than it can be written")

    def _now(self) -> str:
        return self.clock().isoformat()


def health_refusal(view: Any, release_id: str, revision: str | None, rule: HealthRule, now: datetime) -> str | None:
    """Why this revision of the release is not known to be healthy for the whole window, or None. The record must be the release
    controller's own; a release nobody asked is not healthy."""
    p = view.projection(f"record:{HEALTH}", release_id)
    if p is None or revision is None:
        return "no health reading of the deployed revision"
    if any(dict(e.envelope["actor"]) != CONTROLLER for e in view.record_provenance(f"record:{HEALTH}", release_id)):
        return "the health record was not written by the release controller"
    d = thaw(p.data)
    last = d["last"]
    if last["revision"] != revision or last["environment"] != PRODUCTION:
        return "the last reading is of another deployment"
    if last["verdict"] != HEALTHY or not d["since"]:
        return f"the last reading is {last['verdict']}: {last['reason']}"
    age = (now - _time(last["ended_at"])).total_seconds()
    if not 0 <= age <= rule.gap_s:
        return f"the last reading is {age:.0f} s old"
    held = (_time(last["ended_at"]) - _time(d["since"])).total_seconds()
    return None if held >= rule.window_s else f"healthy for {held:.0f} s of the {rule.window_s:.0f} s of the observation window"


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)


__all__ = ["FAILED", "HEALTH", "HEALTHY", "HealthReading", "HealthRule", "HealthWatch", "UNKNOWN", "health_refusal", "questions"]
