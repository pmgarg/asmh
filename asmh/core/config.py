"""Harness configuration (LLD-0.4; S0.2.2, S0.2.1). Immutable, versioned, validated by JSON Schema, digest recorded.

Mandatory-control keys (`x-asmh-mc: true`, list in optimisable-capabilities.yaml `mandatory_config_keys`) can only be
tightened by a profile, never loosened; `x-asmh-tighten` says what tighter means per key. The schema is
asmh/core/contracts/config.schema.json, approved under CR-0003 (overlay design/overlays/CR-0003.config.schema.json).
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Mapping

import yaml
from jsonschema import Draft202012Validator

from asmh.core.interfaces import ValidationError, record_digest

TIGHTEN_RULES = ("fixed_true", "decrease", "subset", "superset", "subset_per_key", "fixed")


@dataclass(frozen=True)
class KeySpec:
    key: str
    mc: bool
    tighten: str | None
    schema: Mapping[str, Any]


@dataclass(frozen=True)
class ConfigModel:
    schema: Mapping[str, Any]
    status: str
    keys: Mapping[str, KeySpec]
    optimisable: Mapping[str, tuple[str, ...]]    # capability -> keys
    mandatory: frozenset[str]

    def validator(self) -> Draft202012Validator:
        return Draft202012Validator(dict(self.schema))


def _read(name: str) -> str:
    return resources.files("asmh.core").joinpath("contracts", name).read_text(encoding="utf-8")


def build_model(schema: dict, registry_doc: dict) -> ConfigModel:
    Draft202012Validator.check_schema(schema)
    defs = schema.get("$defs", {})
    keys = {}
    for key, sub in schema["properties"].items():
        spec = sub
        if "$ref" in sub:
            ref = sub["$ref"]
            if not ref.startswith("#/$defs/") or ref[8:] not in defs:
                raise ValidationError(f"config schema: unsupported $ref {ref} for {key}")
            spec = {**defs[ref[8:]], **{k: v for k, v in sub.items() if k != "$ref"}}
        mc = spec.get("x-asmh-mc")
        if not isinstance(mc, bool):
            raise ValidationError(f"config schema: key {key} has no x-asmh-mc flag")
        tighten = spec.get("x-asmh-tighten")
        if mc and tighten not in TIGHTEN_RULES:
            raise ValidationError(f"config schema: mandatory key {key} has no valid x-asmh-tighten")
        if not mc and tighten is not None:
            raise ValidationError(f"config schema: optimisable key {key} must not declare a tighten rule")
        keys[key] = KeySpec(key, mc, tighten, MappingProxyType(dict(spec)))
    optim = {cap: tuple(v) for cap, v in registry_doc["optimisable"].items()}
    mand = frozenset(registry_doc["mandatory_config_keys"])
    opt_keys = {k for v in optim.values() for k in v}
    if opt_keys & mand:
        raise ValidationError(f"optimisable and mandatory keys overlap: {sorted(opt_keys & mand)}")
    declared_mc = {k for k, s in keys.items() if s.mc}
    if declared_mc != mand:
        raise ValidationError(f"config schema mc flags differ from mandatory_config_keys: "
                              f"missing {sorted(mand - declared_mc)}, extra {sorted(declared_mc - mand)}")
    missing = opt_keys - set(keys)
    if missing:
        raise ValidationError(f"optimisable keys not declared in the config schema: {sorted(missing)}")
    undeclared = set(keys) - opt_keys - mand
    if undeclared:
        raise ValidationError(f"config schema keys neither optimisable nor mandatory: {sorted(undeclared)}")
    return ConfigModel(MappingProxyType(schema), schema.get("x-asmh-status", "UNSPECIFIED"), MappingProxyType(keys),
                       MappingProxyType(optim), mand)


# Approved change-request overlays on the frozen registry (design/overlays/; runtime copies in contracts/).
APPROVED_OVERLAYS = ("CR-0002.optimisable-capabilities.yaml",)


def apply_registry_overlays(registry_doc: dict, overlays: list[dict]) -> dict:
    """Additive merge of approved overlays: new capability ids only, never a mandatory key or an existing key."""
    out = {**registry_doc, "optimisable": {k: list(v) for k, v in registry_doc["optimisable"].items()}}
    known = {k for v in out["optimisable"].values() for k in v} | set(out["mandatory_config_keys"])
    for ov in overlays:
        if set(ov) != {"cr", "applies_to", "add_optimisable"}:
            raise ValidationError(f"overlay {ov.get('cr')}: unexpected fields")
        for cap, keys in ov["add_optimisable"].items():
            if cap in out["optimisable"]:
                raise ValidationError(f"overlay {ov['cr']}: capability {cap} already exists")
            clash = sorted(set(keys) & known)
            if clash:
                raise ValidationError(f"overlay {ov['cr']}: keys already registered or mandatory: {clash}")
            out["optimisable"][cap] = list(keys)
            known |= set(keys)
    out["overlays"] = [ov["cr"] for ov in overlays]
    return out


@lru_cache(maxsize=1)
def config_model() -> ConfigModel:
    reg = apply_registry_overlays(yaml.safe_load(_read("optimisable-capabilities.yaml")),
                                  [yaml.safe_load(_read(n)) for n in APPROVED_OVERLAYS])
    return build_model(json.loads(_read("config.schema.json")), reg)


def validate_config(cfg: Mapping[str, Any], model: ConfigModel | None = None) -> str:
    """Validate a configuration; return its digest (recorded on every run, LLD-0.4)."""
    m = model or config_model()
    errs = sorted(m.validator().iter_errors(dict(cfg)), key=lambda e: list(e.absolute_path))
    if errs:
        raise ValidationError("configuration does not conform to the config schema",
                              issues=[f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errs])
    return record_digest(dict(cfg))


def loosening(key: str, base: Any, new: Any, model: ConfigModel | None = None) -> str | None:
    """None if `new` is equal to or tighter than `base` for this key, else the reason it loosens."""
    spec = (model or config_model()).keys.get(key)
    if spec is None:
        return f"unknown configuration key {key}"
    if not spec.mc:
        return None
    r = spec.tighten
    if r == "fixed_true":
        return None if new is True else f"{key} must stay true"
    if r == "fixed":
        return None if new == base else f"{key} may not be overridden by a profile"
    if base is None:
        return f"{key}: mandatory key has no base value to tighten"
    if r == "decrease":
        ok = isinstance(new, int) and not isinstance(new, bool) and 0 < new <= base
        return None if ok else f"{key} may only decrease ({base} -> {new})"
    if r == "subset":
        ok = isinstance(new, list) and set(new) <= set(base)
        return None if ok else f"{key} may only remove entries (added {sorted(set(new or []) - set(base))})"
    if r == "superset":
        ok = isinstance(new, list) and set(new) >= set(base)
        return None if ok else f"{key} may only add entries (removed {sorted(set(base) - set(new or []))})"
    if r == "subset_per_key":
        ok = isinstance(new, dict) and set(new) == set(base) and all(
            isinstance(new[c], list) and set(new[c]) <= set(base[c]) for c in base)
        return None if ok else f"{key} may only remove providers within each existing data class"
    return f"{key}: unknown tighten rule {r}"


def apply_overrides(base: Mapping[str, Any], overrides: Mapping[str, Any], model: ConfigModel | None = None) -> dict:
    """Profile overrides on a base configuration: every key must be declared and every mandatory key may only be
    tightened. Returns the new configuration (validated); the base is not modified."""
    m = model or config_model()
    reasons = [r for k, v in sorted(overrides.items()) if (r := loosening(k, base.get(k), v, m))]
    if reasons:
        raise ValidationError("profile configuration loosens or invents keys", issues=reasons)
    out = copy.deepcopy(dict(base))
    out.update(copy.deepcopy(dict(overrides)))
    validate_config(out, m)
    return out
