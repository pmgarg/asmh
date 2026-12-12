"""Approved K5 schema overlays (CR-0005). The frozen K5 files are never edited: an overlay derives a new, separately
versioned schema (its own $id and schema_version) from a frozen base schema, so a document is valid either against the
frozen schema or against the overlay, never ambiguously against both. The overlay descriptor in
asmh/schemas/overlays/ is a byte-identical copy of design/overlays/ (checked by tests)."""
from __future__ import annotations

import copy
import json
from functools import lru_cache
from importlib import resources

from asmh.core.interfaces import ValidationError
from asmh.schemas.registry import SchemaSet, load_k5_files

APPROVED_SCHEMA_OVERLAYS = ("CR-0005.eval-manifest-public-dev.json",)
FIELDS = {"cr", "status", "base_schema", "overlay_key", "overlay_id", "schema_version", "add_set_values",
          "add_properties", "rules"}


def read_overlay(name: str) -> dict:
    return json.loads(resources.files("asmh.schemas").joinpath("overlays", name).read_text(encoding="utf-8"))


def derive(base: dict, ov: dict) -> dict:
    if set(ov) != FIELDS:
        raise ValidationError(f"overlay {ov.get('cr')}: unexpected or missing fields")
    s = copy.deepcopy(base)
    s["$id"] = ov["overlay_id"]
    s["title"] = f"{base.get('title', '')} ({ov['cr']} overlay)"
    s["properties"]["schema_version"] = {"const": ov["schema_version"]}
    enum = s["properties"]["set"]["enum"]
    clash = set(ov["add_set_values"]) & set(enum)
    if clash:
        raise ValidationError(f"overlay {ov['cr']}: values already present {sorted(clash)}")
    s["properties"]["set"]["enum"] = enum + list(ov["add_set_values"])
    for k, v in ov["add_properties"].items():
        if k in s["properties"]:
            raise ValidationError(f"overlay {ov['cr']}: property {k} already exists")
        s["properties"][k] = v
    s["allOf"] = list(s.get("allOf", [])) + list(ov["rules"])
    return s


@lru_cache(maxsize=1)
def k5_with_overlays() -> SchemaSet:
    files = load_k5_files()
    for name in APPROVED_SCHEMA_OVERLAYS:
        ov = read_overlay(name)
        if ov["overlay_key"] in files:
            raise ValidationError(f"overlay {ov['cr']}: key {ov['overlay_key']} collides with a frozen schema")
        files[ov["overlay_key"]] = derive(files[ov["base_schema"]], ov)
    return SchemaSet(files)
