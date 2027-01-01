"""Profile bundles (FR-AD-01, LLD C10.9; S0.2.1): plug-in bundles that only add checks and applicability on top of
the core gates and can never remove or weaken a mandatory control.

Bundle format `asmh-profile-bundle/1` (builder interpretation, see governance/handoffs/batch-02b.md): a directory with
  bundle.yaml    {format, profile_id, version, files: {name: "sha256:<hex>"}}   (closed file set, digests checked)
  profile.json   K5 ProfileDefinition (removes_core_control const false)
  config.yaml    optional configuration overrides, applied tighten-only through asmh.core (LLD-0.4, approved CR-0003)
Any other file, sub-directory, symlink or digest mismatch is refused. Loading never modifies the core catalogue.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

from asmh.core.api import (NON_WAIVABLE_ITEMS, FrozenDict, PolicyDenied, ValidationError, apply_overrides, bytes_digest,
                           config_model, freeze, record_digest, thaw, validate_config, validate_partial)
from asmh.gates.catalogue import GateCatalogue, GateItem, core_catalogue
from asmh.gates.waivers import tighten_waivability
from asmh.schemas.overlays import PROFILE_DEFINITION, k5_with_overlays

FORMAT = "asmh-profile-bundle/1"
MANIFEST = "bundle.yaml"
ALLOWED_FILES = {"profile.json", "config.yaml"}
REQUIRED_FILES = {"profile.json"}
_MANIFEST_KEYS = {"format", "profile_id", "version", "files"}


@dataclass(frozen=True)
class ProfileBundle:
    profile_id: str
    version: int
    digest: str                                 # record digest of the manifest (which pins every file digest)
    definition: FrozenDict
    config_overrides: FrozenDict = field(default_factory=FrozenDict)

    @property
    def source(self) -> str:
        return f"profile:{self.profile_id}@{self.version}"


def _refuse(msg: str, issues: list[str] | None = None) -> None:
    raise PolicyDenied(msg, **({"issues": issues} if issues else {}))


def read_bundle(path: str | Path) -> ProfileBundle:
    root = Path(path)
    if not root.is_dir() or root.is_symlink():
        raise ValidationError(f"profile bundle {root} is not a directory")
    entries = {p.name: p for p in root.iterdir()}
    odd = sorted(n for n, p in entries.items() if p.is_symlink() or not p.is_file())
    if odd:
        _refuse("profile bundle contains symlinks or directories", odd)
    if MANIFEST not in entries:
        raise ValidationError("profile bundle has no bundle.yaml")
    man = yaml.safe_load(entries[MANIFEST].read_bytes())
    if not isinstance(man, dict) or set(man) != _MANIFEST_KEYS or man.get("format") != FORMAT:
        raise ValidationError(f"bundle.yaml must have exactly {sorted(_MANIFEST_KEYS)} and format {FORMAT}")
    files = man["files"]
    if not isinstance(files, dict) or not set(files) <= ALLOWED_FILES or not REQUIRED_FILES <= set(files):
        raise ValidationError(f"bundle files must include {sorted(REQUIRED_FILES)} and only {sorted(ALLOWED_FILES)}")
    present = set(entries) - {MANIFEST}
    if present != set(files):
        _refuse("profile bundle file set differs from its manifest",
                [f"unlisted: {n}" for n in sorted(present - set(files))] +
                [f"missing: {n}" for n in sorted(set(files) - present)])
    blobs = {n: entries[n].read_bytes() for n in files}
    bad = [n for n in sorted(files) if bytes_digest(blobs[n]) != files[n]]
    if bad:
        _refuse("profile bundle file digest mismatch", bad)
    definition = json.loads(blobs["profile.json"])
    k5_with_overlays().validate(PROFILE_DEFINITION, definition)
    if definition["profile_id"] != man["profile_id"] or definition["version"] != man["version"]:
        raise ValidationError("bundle.yaml profile_id/version differ from profile.json")
    overrides = yaml.safe_load(blobs["config.yaml"]) if "config.yaml" in blobs else {}
    if not isinstance(overrides, dict):
        raise ValidationError("config.yaml must be a mapping of configuration keys")
    validate_partial(overrides)
    return ProfileBundle(man["profile_id"], man["version"], record_digest(man), freeze(definition), freeze(overrides))


def check_definition(defn: Mapping[str, Any], catalogue: GateCatalogue) -> None:
    """Additive-only and internal-consistency rules beyond the K5 schema."""
    problems = []
    if defn.get("removes_core_control") is not False:
        problems.append("removes_core_control must be false")
    core_ids = catalogue.item_ids()
    seen: set[str] = set()
    for add in defn.get("gate_additions", []):
        if add["gate"] not in catalogue.gates:
            problems.append(f"gate addition names unknown gate {add['gate']}")
        if add["item"] in core_ids:
            problems.append(f"gate addition {add['item']} reuses a core item id (redefining a core item)")
        if add["item"] in seen:
            problems.append(f"gate addition {add['item']} appears twice")
        seen.add(add["item"])
    kinds = set(defn["interface_kinds"])
    flat = [k for layer in defn["layer_order"] for k in layer]
    if len(flat) != len(set(flat)):
        problems.append("layer_order lists an interface kind more than once")
    if set(flat) - kinds:
        problems.append(f"layer_order uses kinds not declared: {sorted(set(flat) - kinds)}")
    vm = [v["interface_kind"] for v in defn["verification_methods"]]
    if set(vm) - kinds:
        problems.append(f"verification_methods for undeclared kinds: {sorted(set(vm) - kinds)}")
    if len(vm) != len(set(vm)):
        problems.append("verification_methods lists an interface kind more than once")
    if problems:
        _refuse("profile is not additive-only or not consistent", problems)


@dataclass(frozen=True)
class EffectiveProfile:
    catalogue: GateCatalogue
    config: FrozenDict                 # deep-immutable; config_digest is the digest of exactly this value
    config_digest: str
    profiles: tuple[str, ...]


def apply_profiles(base_config: Mapping[str, Any], bundles: list[ProfileBundle] = (),
                   catalogue: GateCatalogue | None = None) -> EffectiveProfile:
    """Core gates and base configuration plus each profile's additions, in order. With no profile the result is the
    core catalogue and the base configuration unchanged."""
    cat = catalogue or core_catalogue()
    items = list(cat.items)
    cfg = thaw(base_config)
    validate_config(cfg)
    ids = set(cat.item_ids())
    for b in bundles:
        check_definition(b.definition, GateCatalogue(cat.version, cat.digest, cat.gates, tuple(items)))
        for add in b.definition.get("gate_additions", []):
            items.append(GateItem(add["gate"], add["item"], add["item"], add["mandatory"],
                                  False if add["mandatory"] else True, None if add["mandatory"] else 1.0, b.source))
            ids.add(add["item"])
        if b.config_overrides:
            cfg = apply_overrides(cfg, b.config_overrides, config_model())
    for core in cat.items:            # postcondition: every core item survives unchanged
        if core not in items:
            raise PolicyDenied(f"core gate item {core.id} would be removed or changed")
    eff = GateCatalogue(cat.version, record_digest({"core": cat.digest, "profiles": [b.digest for b in bundles]}),
                        cat.gates, tuple(items))
    eff = tighten_waivability(eff, cfg[NON_WAIVABLE_ITEMS])          # DEC28-06: the catalogue says what the configuration closes
    frozen = freeze(cfg)
    return EffectiveProfile(eff, frozen, validate_config(frozen), tuple(b.source for b in bundles))


def builtin_bundle_path(name: str) -> Path:
    p = Path(__file__).parent / "profiles" / name
    if not p.is_dir():
        raise ValidationError(f"no built-in profile bundle {name}")
    return p
