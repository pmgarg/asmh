"""Core gate catalogue (C14, FR-GT-01/02): gates.yaml, verbatim from the baseline, validated against the K5
gate-catalogue schema on load. The core catalogue contains no domain-specific item (FR-AD-01).

Approved gate-item overlays (owner decision 6, 2026-12-23; CR-0041 once the governance PR merges): the frozen gates.yaml
is never edited. An overlay's runtime copy (asmh/core/overlays/<name>, byte-identical to its governance copy) names the
frozen file by sha256 and version and ADDS items, each decided by a named controller check (`GateItem.check`) instead of
signed evidence. `with_gate_item_overlays` is applied by the composition root to every catalogue a gate service
evaluates (ControlPlane.gates); anything the overlay does not allow (another base, a clash, an unknown check, a
waivable or optional item, a changed copy of the item) is refused (ValidationError, fail closed)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping

import yaml

from asmh.core.api import RUNTIME_PHASE, FrozenDict, ValidationError, freeze, record_digest
from asmh.schemas import k5


@dataclass(frozen=True)
class GateItem:
    gate: str
    id: str
    text: str
    mandatory: bool
    waivable: bool
    weight: float | None
    source: str                      # "core", "profile:<profile_id>@<version>", "threat-model:..." or "overlay:<CR>"
    check: str | None = None         # controller check that decides the item (overlay items); None: signed evidence


@dataclass(frozen=True)
class GateCatalogue:
    version: str
    digest: str
    gates: Mapping[str, Mapping[str, Any]]          # gate id -> gate definition without items (deep-frozen)
    items: tuple[GateItem, ...]

    def item_ids(self) -> frozenset[str]:
        return frozenset(i.id for i in self.items)

    def items_of(self, gate: str) -> list[GateItem]:
        return [i for i in self.items if i.gate == gate]


def build_catalogue(doc: dict) -> GateCatalogue:
    k5().validate("artifacts/gate-catalogue.schema.json", doc)
    gates, items, seen = {}, [], set()
    for g in doc["gates"]:
        if g["id"] in gates:
            raise ValidationError(f"gate catalogue: duplicate gate {g['id']}")
        gates[g["id"]] = freeze({k: v for k, v in g.items() if k != "items"})
        for it in g["items"]:
            if it["id"] in seen:
                raise ValidationError(f"gate catalogue: duplicate item {it['id']}")
            seen.add(it["id"])
            items.append(GateItem(g["id"], it["id"], it["text"], it["mandatory"], it["waivable"], it.get("weight"),
                                  "core"))
    return GateCatalogue(str(doc["version"]), record_digest(doc), FrozenDict(gates), tuple(items))


@lru_cache(maxsize=1)
def core_catalogue() -> GateCatalogue:
    text = resources.files("asmh.gates").joinpath("contracts", "gates.yaml").read_text(encoding="utf-8")
    return build_catalogue(yaml.safe_load(text))


# ------------------------------------------------------------------ approved gate-item overlays (owner decision 6)
GATE_ITEM_OVERLAYS = ("CR-0041.gate-high-residual-risk.json", "CR-0121.gate-product-validation.json")
FROM_PHASE = {"CR-0121.gate-product-validation.json": 3}                      # the text says from when its item counts; one that is not named here: from phase 1
# the approved bytes of each runtime copy: an overlay file edited without this pin (and its review) is refused
GATE_ITEM_OVERLAY_SHA256 = {"CR-0041.gate-high-residual-risk.json":
                            "ee2273bdca1b5d87c6c1355ee9c6f92e5650f29842f8887ebe476b7415ea6747",
                            "CR-0121.gate-product-validation.json":
                            "7afa6efa77d04d4a652eced13eb523e50607b6e0bdddc03d95032cf6b71141e7"}
# the controller checks an overlay item may name (each is computed by the composition root from committed records)
KNOWN_CHECKS = frozenset({"risk_register.high_residual_accepted", "product_validation.accepted"})
_OVERLAY_FIELDS = {"cr", "status", "decision", "contract", "base", "base_version", "base_sha256", "add_items"}
_ITEM_FIELDS = {"gate", "id", "text", "mandatory", "waivable", "check"}


def _frozen_gates_sha256() -> str:
    return hashlib.sha256(resources.files("asmh.gates").joinpath("contracts", "gates.yaml").read_bytes()).hexdigest()


def read_gate_item_overlay(name: str) -> dict:
    """An approved gate-item overlay's runtime copy (asmh/core/overlays/<name>), only with its pinned bytes; absent ->
    FileNotFoundError, other bytes -> ValidationError."""
    raw = resources.files("asmh.core").joinpath("overlays", name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != GATE_ITEM_OVERLAY_SHA256.get(name):
        raise ValidationError(f"gate-item overlay {name}: not the approved bytes (pinned sha256 differs)")
    return json.loads(raw.decode("utf-8"))


def _overlay_items(ov: Any) -> list[GateItem]:
    if not isinstance(ov, dict) or set(ov) != _OVERLAY_FIELDS or not isinstance(ov.get("add_items"), list) \
            or not ov["add_items"]:
        raise ValidationError(f"gate-item overlay {ov.get('cr') if isinstance(ov, dict) else ov!r}: not a gate-item "
                              "overlay (exact fields, at least one item)")
    cr = ov["cr"]
    base = yaml.safe_load(resources.files("asmh.gates").joinpath("contracts", "gates.yaml").read_text("utf-8"))
    if ov["base"] != "asmh/gates/contracts/gates.yaml" or ov["base_version"] != str(base["version"]) \
            or ov["base_sha256"] != _frozen_gates_sha256():
        raise ValidationError(f"gate-item overlay {cr}: names another gates.yaml than the frozen one (stale overlay)")
    out = []
    for it in ov["add_items"]:
        if not isinstance(it, dict) or set(it) != _ITEM_FIELDS:
            raise ValidationError(f"gate-item overlay {cr}: item {it!r} does not have exactly {sorted(_ITEM_FIELDS)}")
        if it["check"] not in KNOWN_CHECKS:
            raise ValidationError(f"gate-item overlay {cr}: unknown controller check {it['check']!r}")
        if it["mandatory"] is not True or it["waivable"] is not False:
            raise ValidationError(f"gate-item overlay {cr}: a controller-check item is mandatory and non-waivable")
        if not isinstance(it["id"], str) or not it["id"] or not isinstance(it["text"], str) or not it["text"]:
            raise ValidationError(f"gate-item overlay {cr}: item id and text are required")
        out.append(GateItem(it["gate"], it["id"], it["text"], True, False, None, f"overlay:{cr}", it["check"]))
    return out


def apply_gate_item_overlay(cat: GateCatalogue, ov: Any) -> GateCatalogue:
    """`cat` plus the overlay's items (never changes or removes an item). Refused: an item id the catalogue already
    holds, a gate it does not have, anything `_overlay_items` refuses."""
    items = _overlay_items(ov)
    taken = cat.item_ids()
    for i in items:
        if i.gate not in cat.gates:
            raise ValidationError(f"gate-item overlay {ov['cr']}: unknown gate {i.gate}")
        if i.id in taken:
            raise ValidationError(f"gate-item overlay {ov['cr']}: item {i.id} already exists")
    return GateCatalogue(cat.version, record_digest({"catalogue": cat.digest, "overlay": ov}), cat.gates,
                         (*cat.items, *items))


def with_gate_item_overlays(cat: GateCatalogue, phase: int = RUNTIME_PHASE) -> GateCatalogue:
    """Every approved gate-item overlay in force at `phase` applied to `cat` (the composition root's catalogue for a gate service). A
    catalogue that already holds an overlay item holds it exactly as approved (else refused); it is not added twice."""
    for name in GATE_ITEM_OVERLAYS:
        if phase < FROM_PHASE.get(name, 1):
            continue
        ov = read_gate_item_overlay(name)
        items = _overlay_items(ov)
        have = {i.id: i for i in cat.items}
        present = [i for i in items if i.id in have]
        if present:
            if len(present) != len(items) or any(have[i.id] != i for i in present):
                raise ValidationError(f"gate-item overlay {ov['cr']}: the catalogue holds a changed copy of its items")
            continue
        cat = apply_gate_item_overlay(cat, ov)
    return cat
