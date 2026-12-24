"""Behavioural trace validation by behaviour kind (S2.7.5; FR-DT-07; LLD C18.6; P16 TraceDev §3.4-§3.5).

Structural existence or coverage does not establish behaviour. A requirement tagged with a behaviour kind needs a
test obligation of the matching kind, and its `verifies` link becomes behaviourally assured only with
controller-observed PASS evidence for that obligation, bound to the exact artifact versions and release. Otherwise the
link stays at most STRUCTURAL and a gap item is routed to the responsible engineering role (task kind).

| Behaviour kind | Obligation kind | Deterministic check over the observed run |
|---|---|---|
| STATE_MACHINE | TRANSITION_SEQUENCE | the expected state path occurs as consecutive observed transitions |
| INTERACTION | MESSAGE_SEQUENCE | the expected messages occur in this order (subsequence) between the stated parties |
| DATA_FLOW | DATA_FLOW_ASSERTION | each (producer, event, consumer) is produced then consumed with the same payload digest |
| CROSS_COMPONENT_INVARIANT | DATA_FLOW_ASSERTION | as DATA_FLOW: the invariant is asserted over the flows that carry it |
| CONCURRENCY | INTERLEAVING | at least `min_schedules` explored schedules, the invariant held in every one |
| TIMING | TIMING_BOUND | at least `min_samples` samples, every one within the bound |

Too little observation is UNKNOWN, never PASS. Gap routing: no obligation of the right kind -> DESIGN (the compiler
must add one); an obligation that FAILED -> IMPLEMENTATION; an obligation without current controller-observed PASS
evidence -> VERIFICATION_JOB.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

OBLIGATION_FOR = {"STATE_MACHINE": "TRANSITION_SEQUENCE", "INTERACTION": "MESSAGE_SEQUENCE",
                  "DATA_FLOW": "DATA_FLOW_ASSERTION", "CROSS_COMPONENT_INVARIANT": "DATA_FLOW_ASSERTION",
                  "CONCURRENCY": "INTERLEAVING", "TIMING": "TIMING_BOUND"}
CONTROLLER = "asmh-verification-controller"


def check_transition_sequence(expected: Sequence[str], observed: Sequence[Sequence[str]]) -> dict[str, Any]:
    """`observed`: [(from, to), ...] in order. PASS iff the observed transitions are a chain (each from equals the
    previous to) and the expected state path occurs in it consecutively. A seeded wrong order FAILS."""
    if len(expected) < 2 or not observed:
        return {"verdict": "UNKNOWN", "why": "need an expected path of two states and an observed run"}
    for a, b in zip(observed, observed[1:]):
        if a[1] != b[0]:
            return {"verdict": "FAIL", "why": f"observed transitions are not a chain at {a} -> {b}"}
    path = [observed[0][0]] + [t[1] for t in observed]
    n = len(expected)
    hit = any(path[i:i + n] == list(expected) for i in range(len(path) - n + 1))
    return {"verdict": "PASS" if hit else "FAIL", "why": f"expected {list(expected)} in observed path {path}"}


def check_message_sequence(expected: Sequence[Mapping[str, str]], observed: Sequence[Mapping[str, str]]) -> dict[str, Any]:
    """`expected` / `observed`: [{name, sender?, receiver?}]. PASS iff the expected messages occur in order."""
    if not expected or observed is None:
        return {"verdict": "UNKNOWN", "why": "nothing expected or nothing observed"}
    i = 0
    for m in observed:
        e = expected[i]
        if all(m.get(k) == v for k, v in e.items()):
            i += 1
            if i == len(expected):
                return {"verdict": "PASS", "why": "expected messages observed in order"}
    return {"verdict": "FAIL", "why": f"matched {i}/{len(expected)} expected messages in order"}


def check_data_flow(expected: Sequence[Mapping[str, str]], observed: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """`expected`: [{producer, event, consumer}]; `observed`: [{op: PRODUCE|CONSUME, component, event, digest}] in
    order. PASS iff for each expected flow a PRODUCE by the producer is followed by a CONSUME by the consumer with the
    same payload digest."""
    if not expected or observed is None:
        return {"verdict": "UNKNOWN", "why": "nothing expected or nothing observed"}
    for f in expected:
        ok = False
        for i, p in enumerate(observed):
            if p.get("op") == "PRODUCE" and p.get("component") == f["producer"] and p.get("event") == f["event"]:
                if any(c.get("op") == "CONSUME" and c.get("component") == f["consumer"] and c.get("event") == f["event"]
                       and c.get("digest") == p.get("digest") and p.get("digest") for c in observed[i + 1:]):
                    ok = True
                    break
        if not ok:
            return {"verdict": "FAIL", "why": f"flow {f} not observed with an unchanged payload"}
    return {"verdict": "PASS", "why": f"{len(expected)} flows observed"}


def check_interleaving(results: Sequence[Mapping[str, Any]], min_schedules: int) -> dict[str, Any]:
    """`results`: [{schedule, invariant_held: bool}] from the interleaving explorer."""
    if any(r.get("invariant_held") is False for r in results):
        bad = [r.get("schedule") for r in results if r.get("invariant_held") is False]
        return {"verdict": "FAIL", "why": f"invariant broken in schedules {bad[:5]}"}
    n = len({r.get("schedule") for r in results if r.get("invariant_held") is True})
    if n < max(1, min_schedules):
        return {"verdict": "UNKNOWN", "why": f"{n} schedules explored, {min_schedules} needed"}
    return {"verdict": "PASS", "why": f"invariant held in {n} schedules"}


def check_timing(samples_ms: Sequence[float], bound_ms: float, min_samples: int) -> dict[str, Any]:
    over = [s for s in samples_ms if not isinstance(s, (int, float)) or isinstance(s, bool) or s > bound_ms or s < 0]
    if over:
        return {"verdict": "FAIL", "why": f"{len(over)} samples outside 0..{bound_ms} ms"}
    if len(samples_ms) < max(1, min_samples):
        return {"verdict": "UNKNOWN", "why": f"{len(samples_ms)} samples, {min_samples} needed"}
    return {"verdict": "PASS", "why": f"{len(samples_ms)} samples within {bound_ms} ms"}


def assess(behaviour_kind: str | None, obligations: Iterable[Mapping[str, Any]],
           observations: Iterable[Mapping[str, Any]], *, artifact_versions: Mapping[str, str],
           release: str | None) -> dict[str, Any]:
    """Behavioural assurance of a `verifies` link to a requirement or criterion.

    `obligations`: the target's test obligations [{id, kind}] (from the compilation); `observations`: controller
    records [{obligation, kind, verdict, observed_by, artifact_versions, release}]. Returns
    {"behavioural": PASS|FAIL|NOT_ASSESSED, "level": BEHAVIOURAL|STRUCTURAL, "gap": None|{role, reason}}.
    Without a behaviour kind, any current controller-observed PASS for one of the obligations counts (the ordinary
    `verifies` rule); with one, only an obligation of the matching kind counts."""
    obs = list(observations)
    ob = list(obligations)
    need = OBLIGATION_FOR.get(behaviour_kind) if behaviour_kind else None
    if behaviour_kind and need is None:
        return {"behavioural": "NOT_ASSESSED", "level": "STRUCTURAL",
                "gap": {"role": "DESIGN", "reason": f"unknown behaviour kind {behaviour_kind!r}"}}
    fit = [o for o in ob if need is None or o.get("kind") == need]
    if not fit:
        return {"behavioural": "NOT_ASSESSED", "level": "STRUCTURAL",
                "gap": {"role": "DESIGN", "reason": f"no {need or 'test'} obligation for this behaviour"}}
    ids = {o["id"] for o in fit}
    mine = [r for r in obs if r.get("obligation") in ids and (need is None or r.get("kind") == need)
            and r.get("observed_by") == CONTROLLER]
    current = [r for r in mine if dict(r.get("artifact_versions") or {}) == dict(artifact_versions)
               and r.get("release") == release]
    if any(r.get("verdict") == "FAIL" for r in current):
        return {"behavioural": "FAIL", "level": "STRUCTURAL",
                "gap": {"role": "IMPLEMENTATION", "reason": f"{need or 'test'} obligation FAILED on the current versions"}}
    if any(r.get("verdict") == "PASS" for r in current):
        return {"behavioural": "PASS", "level": "BEHAVIOURAL", "gap": None}
    why = "evidence is for other artifact versions or release" if mine else "no controller-observed evidence"
    return {"behavioural": "NOT_ASSESSED", "level": "STRUCTURAL",
            "gap": {"role": "VERIFICATION_JOB", "reason": f"{need or 'test'} obligation: {why}"}}
