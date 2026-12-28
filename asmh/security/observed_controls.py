"""Observed mandatory-control enforcement of actual agent runs (re-review CP18-03, required bullet "record observed
mandatory-control enforcement").

The production runner must not sign `controls` copied from a registered configuration. This module derives them from
the committed, hash-chained records that the enforcing components wrote while the runs executed:

* ``policy_floor``: the run's ``policy.decided`` events (written by the PEP before anything is answered). Each must
  carry the ``enforcement`` block the engine logs (deny floor ``passed``/``denied``/``not_reached``); every decision
  that let an action through (anything but DENY) must have passed the deny floor and been answered by a bundle that
  was activated in the durable bundle high water (``record:policy_bundle_high_water``, i.e. signature-verified and
  mandatory-suite-checked at load). A run with no decision shows no enforcement. Checkpoint 30 (checkpoint 29 review
  R2b, K6 s4/s5, CR-0033): the raw records are read through the policy module's shared semantic resolver
  (asmh.policy.settled): a record superseded by its platform DENY (or never released) is a provisional record, not a
  decision; only FINAL decisions are counted (`decisions`, `let_through`), platform fail-closed DENYs separately from
  counted DENYs, and the raw records stay listed as diagnostics (`events`). Every non-DENY record that is not
  superseded by the engine's TRUSTED platform DENY is still checked against the floor, the decision point and the
  activated bundles (a forged or unverifiable supersession never hides an ALLOW from the audit), and an unverifiable
  supersession is itself a problem (the control is not observed).
* ``sandbox``: the run's ``record:run_isolation`` written by ``asmh-sandbox-manager`` (B's microVM runtime),
  ``EXITED``, pinned Firecracker and kernel, identity digest recomputing, no network device
  (``agent_vm.execution_isolation_problems``: EXITED, or killed by the plane with everything read-only unchanged).
* ``secret_isolation``: the same authenticated record's ``vm.exposed_host_paths`` expose none of the deployment's
  secret locations (model key, broker store, signer KMS, ...) and the VM had no network device, so the only way out
  was the host-side sockets that hold the credentials. The secret inventory is required: none = not observed.
* ``protected_tests``: the same exposure list exposes none of the protected roots (hidden tests, graders, QA
  material: the trusted inventory of re-review CP18-05). The inventory is required: none = not observed.

A control is observed for a set of runs only if it is observed, without problems, for every run in the set.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from asmh.core.api import thaw
from asmh.security.agent_vm import ACTOR, ISOLATION_RECORD, execution_isolation_problems, exposure_problems

CONTROLS = ("policy_floor", "protected_tests", "sandbox", "secret_isolation")
HIGH_WATER_TYPE = "record:policy_bundle_high_water"
ISOLATION_TYPE = f"record:{ISOLATION_RECORD}"


def _events(engine: Any) -> Iterable[Any]:
    store = getattr(engine, "store", engine)
    return store.iter_events()


def _subject(ev: Any) -> tuple[str | None, str | None]:
    s = ev.envelope.get("subject") or {}
    return s.get("type"), s.get("id")


def _actor(ev: Any) -> str | None:
    return (ev.envelope.get("actor") or {}).get("id")


def activated_bundles(engine: Any) -> set[str]:
    """Digests of every policy bundle ever activated over a durable high water (signature + mandatory suite
    checked at load), from the hash-chained record history."""
    out: set[str] = set()
    for ev in _events(engine):
        if _subject(ev)[0] == HIGH_WATER_TYPE:
            d = ((ev.payload or {}).get("projection") or {}).get("data") or {}
            if isinstance(d.get("digest"), str):
                out.add(d["digest"])
    return out


def _isolation(engine: Any, run_ids: set[str]) -> dict[str, tuple[dict | None, list[str]]]:
    """Latest isolation record per run, with problems if any version was written by anyone but the sandbox
    manager (the projection alone does not show who wrote it)."""
    out: dict[str, tuple[dict | None, list[str]]] = {r: (None, []) for r in run_ids}
    for ev in _events(engine):
        stype, sid = _subject(ev)
        if stype != ISOLATION_TYPE or sid not in out:
            continue
        _rec, probs = out[sid]
        if _actor(ev) != ACTOR["id"]:
            probs = probs + [f"isolation record version written by {_actor(ev)!r}"]
        proj = (ev.payload or {}).get("projection") or {}
        out[sid] = (thaw(proj.get("data")) if isinstance(proj.get("data"), Mapping) else None, probs)
    return out


def _policy(decisions: list[Any], activated: set[str], view: Any = None,
            settled: list[Any] | None = None) -> tuple[dict, list[str]]:
    """The run's policy-floor evidence from its raw `policy.decided` records `decisions`, read as settled decisions
    (`settled`: their labels from asmh.policy.settled, made from `view`, the reader's store transaction, when not
    given; without a view nothing is proven: no release, no trusted supersession)."""
    probs: list[str] = []
    if not decisions:
        return {"decisions": 0}, ["no policy decision was logged for the run"]
    if settled is None:
        from asmh.policy.api import settle_decisions      # asmh.policy imports asmh.security.api: import late
        settled = settle_decisions(view, decisions)
    by_event = {d.event_id: d for d in settled}
    digests: set[str] = set()
    let_through = denials = platform = 0
    for ev in decisions:
        p = ev.payload or {}
        d = by_event.get(str(getattr(ev, "id", "")))
        enf = p.get("enforcement")
        if not isinstance(enf, Mapping):
            probs.append(f"decision {ev.subject_id} records no enforcement")
            continue
        if d is None or (d.final and p.get("decision") == "DENY"):
            if d is not None:
                platform, denials = platform + int(d.platform), denials + int(d.counted)
                if "supersedes" in p and d.supersedes is None:
                    probs.append(f"decision {ev.subject_id} claims to supersede a decision but is not the engine's "
                                 "trusted platform DENY bound to it (unverifiable supersession)")
            continue
        if p.get("decision") == "DENY" or (d.status == "superseded" and d.by_trusted):
            continue                                       # superseded by the engine's platform DENY: no decision
        if d.claimed_by is not None or d.status == "superseded":
            probs.append(f"decision {ev.subject_id} has a record under its superseding decision id that is not the "
                         "engine's trusted platform DENY bound to it (unverifiable supersession)")
        if d.let_through:
            let_through += 1
            digests.add(str(p.get("bundle_digest")))
        if enf.get("deny_floor") != "passed":
            probs.append(f"decision {ev.subject_id} let an action through without passing the deny floor")
        if not enf.get("pdp"):
            probs.append(f"decision {ev.subject_id} let an action through without the decision point")
        if p.get("bundle_digest") not in activated:
            probs.append(f"decision {ev.subject_id} was answered by bundle {p.get('bundle_digest')} that was never "
                         "activated over the durable high water")
    final = [d for d in settled if d.final]
    if not final:
        probs.append("no policy decision of the run is final (every record is superseded or unresolved)")
    return {"decisions": len(final), "let_through": let_through, "denials": denials, "platform_denials": platform,
            "bundle_digests": sorted(digests), "final_events": [d.event_id for d in final],
            "platform_decisions": [d.decision_id for d in final if d.platform],
            "superseded": [d.decision_id for d in settled if d.status == "superseded"],
            "unresolved": [d.decision_id for d in settled if d.status == "unresolved"],
            "events": [ev.id for ev in decisions]}, probs


def observed_controls(engine: Any, run_ids: Iterable[str], *, protected_roots: Iterable[str],
                      secret_paths: Iterable[str]) -> dict[str, Any]:
    """`{"controls": [...observed for every run...], "runs": {run_id: {control: {"evidence":..., "problems":...}}}}`.
    `protected_roots` and `secret_paths` come from trusted deployment configuration (the caller's inventory), never
    from the run. Neither may be empty."""
    runs = sorted(set(run_ids))
    protected, secrets = sorted(set(protected_roots)), sorted(set(secret_paths))
    activated = activated_bundles(engine)
    decisions: dict[str, list[Any]] = {r: [] for r in runs}
    settled: dict[str, list[Any]] = {}
    from asmh.policy.api import settle_decisions          # asmh.policy imports asmh.security.api: import late
    store = getattr(engine, "store", engine)
    with store.read() as u:                                # one snapshot: the records and their settlement
        for ev in u.events.since(0):
            if ev.type == "policy.decided":
                rid = (ev.payload or {}).get("run_id")
                if rid in decisions:
                    decisions[rid].append(ev)
        for r in runs:
            settled[r] = settle_decisions(u, decisions[r])
    iso = _isolation(engine, set(runs))
    out: dict[str, dict[str, Any]] = {}
    for r in runs:
        rec, writer_probs = iso[r]
        sandbox_probs = writer_probs + execution_isolation_problems(rec)
        exposed = ((rec or {}).get("vm") or {}).get("exposed_host_paths")
        if not isinstance(exposed, list) or not all(isinstance(x, str) for x in exposed):
            exposed, exposure_missing = [], ["the isolation record lists no exposed host paths"]
        else:
            exposure_missing = []
        base = sandbox_probs + exposure_missing

        def exposure(roots: list[str], what: str, base: list[str] = base, exposed: list[str] = exposed) -> list[str]:
            if not roots:
                return [f"no {what} inventory was given (fail closed)"]
            return base + [x for root in roots for x in exposure_problems(exposed, root)]
        pol_ev, pol_probs = _policy(decisions[r], activated, settled=settled[r])
        iso_ev = {"record": f"{ISOLATION_TYPE}/{r}", "identity_digest": (rec or {}).get("identity_digest"),
                  "exposed_host_paths": exposed}
        out[r] = {"policy_floor": {"evidence": pol_ev, "problems": pol_probs},
                  "sandbox": {"evidence": iso_ev, "problems": sandbox_probs},
                  "secret_isolation": {"evidence": {**iso_ev, "secret_paths": secrets},
                                       "problems": exposure(secrets, "secret-location")},
                  "protected_tests": {"evidence": {**iso_ev, "protected_roots": protected},
                                      "problems": exposure(protected, "protected-root")}}
    observed = [c for c in CONTROLS if runs and all(not out[r][c]["problems"] for r in runs)]
    return {"controls": observed, "runs": out}


__all__ = ["CONTROLS", "activated_bundles", "observed_controls"]
