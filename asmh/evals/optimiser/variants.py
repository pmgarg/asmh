"""Harness variants (LLD C17.8; FR-EV-16 with A-P23-3; P23 section VI; story S8.2.1).

A variant is a versioned bundle of settings for a task class, or for one model, with the same mandatory controls as the default harness. It is no
platform of its own: a run that is routed to one gets other context settings and nothing else. A validated change is merged into the default,
routed to a variant, or archived, as its evidence says.

A variant is routed to only while the policy bundle and the mandatory middleware are those it was validated under, and while the harness it was made
from is installed; otherwise it is STALE and the default runs until the variant is tested again."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, ReadView, Unavailable, config_model, record_digest, thaw
from asmh.evals.optimiser.control_map import Harness, contract, key_of
from asmh.research.api import derived_id

VARIANT = "harness_variant"
PHASE = 8


def disposition(classes: Mapping[str, float | None], model_specific: bool, model: str) -> dict[str, Any]:
    """`classes`: task class -> gain on its VALIDATION tasks; None: it has none, so nothing is known about it."""
    gained = sorted(c for c, d in classes.items() if d is not None and d > 0)
    if not gained:
        return {"disposition": "ARCHIVE", "task_classes": [], "model": None}
    if model_specific or len(gained) < len(classes):
        return {"disposition": "ROUTE", "task_classes": gained, "model": model if model_specific else None}
    return {"disposition": "MERGE", "task_classes": gained, "model": None}


def variant_eligible(variant: Mapping[str, Any], controls: Mapping[str, str], installed_digest: str | None) -> tuple[str, list[str]]:
    """P23 section VI: ("ELIGIBLE", []) or ("STALE", why)."""
    was = variant.get("validated_under") or {}
    out = [f"variant {variant.get('variant_id')} was validated under {k} {was.get(k)}, current is {controls.get(k)}: test it again before routing"
           for k in ("policy", "middleware") if not was.get(k) or was.get(k) != controls.get(k)]
    if variant.get("status") != "VALIDATED":
        out.append(f"variant {variant.get('variant_id')} is {variant.get('status')}")
    if not installed_digest or variant.get("base_digest") != installed_digest:
        out.append(f"variant {variant.get('variant_id')} was made from another harness than the installed one: test it again before routing")
    return ("STALE", out) if out else ("ELIGIBLE", [])


def context_settings(config: Mapping[str, Any]) -> dict[str, Any]:
    """The part of a harness configuration that a run's context is made with: `context_config` of the runtime adapter."""
    return {k: thaw(config[k]) for k in contract()["applied_keys"] if k in config}


class VariantRegistry:
    def __init__(self, optimiser: Any, *, controls: Callable[[], Mapping[str, str]]):
        """`controls()`: {"policy", "middleware"}: the digests of the active policy bundle and the mandatory middleware, read at each routing."""
        self.optimiser, self.engine, self.controls = optimiser, optimiser.engine, controls

    def _phase(self) -> None:
        if self.engine.enabled_phase < PHASE:
            raise Unavailable(f"harness variants (C17.8) are disabled until phase {PHASE} (R31)")

    def variants(self) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            return sorted((thaw(p.data)["record"] for p in ReadView(u).projections(f"record:{VARIANT}") if p.data.get("project_id") == self.optimiser.project_id),
                          key=lambda r: r["variant_id"])

    def register(self, candidate_id: str, base: Harness, artifact: bytes) -> dict[str, Any]:
        """Register the variant of a candidate whose installation is under way. Nothing is taken from the caller but the two harnesses, whose digests are
        compared: the candidate, its evidence and the owner's approval are read from this project's records, and the decision is made again."""
        self._phase()
        o = self.optimiser
        rec = o.candidate(candidate_id)
        if rec["state"] != "INSTALLING":
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}; a variant is registered by the installation of an approved one")
        approval, decided = o.cleared(rec, base, artifact)
        if rec["approval_id"] != approval:
            raise PolicyDenied("the approval in force is not the one this installation began with")
        facts = decided["facts"]
        where = disposition(facts["classes"], facts["model_specific"], rec["plan"]["models"][0])
        if where["disposition"] != "ROUTE":
            raise PreconditionFailed(f"this change is not routed but: {where['disposition']}")
        key, vid = key_of(rec["plan"]["unit"]), derived_id("hrv", candidate_id)
        row = {"variant_id": vid, "version": 1, "candidate_id": candidate_id, "approval_id": approval, "base_digest": rec["base_digest"],
               "candidate_digest": rec["plan"]["candidate_digest"], "task_classes": list(where["task_classes"]), "model": where["model"],
               "settings": {key: thaw(facts["candidate"].config()[key])}, "validated_under": dict(facts["controls"]),
               "gain": {c: facts["classes"][c] for c in where["task_classes"]}, "status": "VALIDATED"}
        old, version = o._read(VARIANT, vid)
        if old is not None and {**old, "version": 1} == row:              # the installation went on after an interruption
            return old
        if old is not None and old["status"] != "VALIDATED":
            raise PreconditionFailed(f"variant {vid} is {old['status']}")
        return o._put(VARIANT, vid, row if old is None else {**row, "version": old["version"] + 1}, version)

    def archive(self, variant_id: str, why: str) -> dict[str, Any]:
        self._phase()
        old, version = self.optimiser._read(VARIANT, variant_id)
        if old is None or old["status"] != "VALIDATED":
            raise PreconditionFailed(f"no variant {variant_id} in use")
        return self.optimiser._put(VARIANT, variant_id, {**old, "version": old["version"] + 1, "status": "ARCHIVED", "why": why}, version)

    def _anchored(self, v: Mapping[str, Any]) -> list[str]:
        """Why this row is not the result of an installed candidate of this project: the row alone is nobody's approval."""
        try:
            rec = self.optimiser.candidate(v["candidate_id"])
        except NotFound:
            return ["no candidate of this project stands behind it"]
        if rec["state"] != "INSTALLED" or not rec.get("approval_id") or rec["approval_id"] != v.get("approval_id"):
            return ["its candidate is not installed with the owner's approval that it names"]
        if self.optimiser.approval_state(rec["approval_id"]) in (None, "REVOKED", "DENIED"):
            return ["the owner's approval was taken back"]
        was = {k: v.get(k) for k in ("base_digest", "candidate_digest", "settings", "task_classes", "model")}
        if was != {k: rec["variant"].get(k) for k in was}:
            return ["it is not what was approved and installed"]
        return []

    def route(self, task_class: str, model: str) -> dict[str, Any]:
        """The settings of a run of this class with this model, and why: the eligible variant with the largest gain, else the default. Nothing but
        applied optimisable settings ever comes from a variant."""
        self._phase()
        controls = self.controls()
        now = self.optimiser.installed()
        if now is None:
            raise PreconditionFailed("no installed harness is recorded")
        passed, skipped = [], []
        for v in self.variants():
            if task_class not in v["task_classes"] or v["model"] not in (None, model) or v["status"] == "ARCHIVED":
                continue
            state, why = variant_eligible(v, controls, now["digest"])
            if set(v["settings"]) - set(contract()["applied_keys"]) or set(v["settings"]) & set(config_model().mandatory):
                state, why = "STALE", ["it names a setting that no variant may change"]
            if state == "ELIGIBLE" and (why := self._anchored(v)):
                state = "STALE"
            (passed if state == "ELIGIBLE" else skipped).append(v if state == "ELIGIBLE" else {"variant_id": v["variant_id"], "why": why})
        best = max(passed, key=lambda v: (v["gain"][task_class], v["variant_id"]), default=None)
        cfg = {**now["config"], **(best["settings"] if best else {})}
        out = {"variant_id": best["variant_id"] if best else None, "harness_digest": now["digest"], "context_config": context_settings(cfg), "stale": skipped}
        return {**out, "digest": record_digest(out)}
