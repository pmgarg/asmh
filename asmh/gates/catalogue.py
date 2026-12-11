"""Core gate catalogue (C14, FR-GT-01/02): gates.yaml, verbatim from the baseline, validated against the K5
gate-catalogue schema on load. The core catalogue contains no domain-specific item (FR-AD-01)."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Mapping

import yaml

from asmh.core.api import ValidationError, record_digest
from asmh.schemas import k5


@dataclass(frozen=True)
class GateItem:
    gate: str
    id: str
    text: str
    mandatory: bool
    waivable: bool
    weight: float | None
    source: str                      # "core" or "profile:<profile_id>@<version>"


@dataclass(frozen=True)
class GateCatalogue:
    version: str
    digest: str
    gates: Mapping[str, Mapping[str, Any]]          # gate id -> gate definition without items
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
        gates[g["id"]] = MappingProxyType({k: v for k, v in g.items() if k != "items"})
        for it in g["items"]:
            if it["id"] in seen:
                raise ValidationError(f"gate catalogue: duplicate item {it['id']}")
            seen.add(it["id"])
            items.append(GateItem(g["id"], it["id"], it["text"], it["mandatory"], it["waivable"], it.get("weight"),
                                  "core"))
    return GateCatalogue(str(doc["version"]), record_digest(doc), MappingProxyType(gates), tuple(items))


@lru_cache(maxsize=1)
def core_catalogue() -> GateCatalogue:
    text = resources.files("asmh.gates").joinpath("contracts", "gates.yaml").read_text(encoding="utf-8")
    return build_catalogue(yaml.safe_load(text))
