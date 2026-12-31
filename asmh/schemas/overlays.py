"""Approved K5 schema overlays (CR-0005; CR-0028 patch overlay and the owner decision 4 patch-overlay set, below). The frozen K5 files are never edited: an overlay derives a new, separately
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
# CR-0028 (owner decision 2026-12-21 11:07:41 UTC): the K5 usage record carries the gateway settlement. A PATCH overlay
# on a frozen K5 schema: its normative copy is governance/change-requests/<name>, its runtime copy asmh/core/overlays/
# <name> (byte-identical, checked by tests/dev/test_cp27_cr0028_usage_settlement.py). Each operation names the frozen
# text it changes (`replace` carries the exact `from`; `add` never overwrites; `append` never repeats), so an overlay
# applied to a base that has moved fails closed instead of silently deriving another schema.
APPROVED_PATCH_OVERLAYS = ("CR-0028.usage-record-settlement.overlay.json",)
# Owner decision 4 (2026-12-23, decision list 1-11: approve cp24-CR-DRAFT-DT-01 item 1 option A plus item 2; CR record
# CR-0039 on the governance branch): a patch-overlay SET, one file with two patches on frozen K5 entities, each applied
# exactly like a single patch overlay. 1. entities/execution-run: runtime, model, policy_bundle, config_digest and
# context_bundle_digest are required once the run has started (RUNNING, SUSPENDED, RESUMING, COMPLETED), not before.
# 2. entities/approval: a waiver DENIED by the fixed rule (K2 W02 rule.non_waivable) records `denial_rule` instead of a
# human approver. The engine validates execution runs, approvals and waivers against the derived schemas
# (asmh.core.entities ENTITY_OVERLAY_SCHEMAS).
# CR-0062: a profile definition may mark safety-critical components (LLD C08.3), which the frozen artifact has no field for.
# CR-0121: a discovery report may hold a product validation plan. CR-0122: the further kinds and fields of a knowledge note. Both add to the body of a proposal
# from enabled phase 3 on (asmh/core/proposal_kinds.py changed_body_key); the schemas themselves are there at every phase.
APPROVED_PATCH_OVERLAY_SETS = ("CR-0039.k5-required-when.json", "CR-0062.profile-safety-critical.json", "CR-0121.k5-validation-plan.json", "CR-0122.k5-knowledge-kinds.json")
PROFILE_DEFINITION = "artifacts/profile-definition.cr-0062.schema.json"
SET_FIELDS = {"cr", "status", "patches"}
PATCH_FIELDS = {"cr", "status", "base_schema", "base_id", "overlay_key", "overlay_id", "operations"}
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


def read_core_overlay(name: str) -> dict:
    """An approved patch overlay's runtime copy (asmh/core/overlays/<name>)."""
    return json.loads(resources.files("asmh.core").joinpath("overlays", name).read_text(encoding="utf-8"))


def core_overlay_patches(name: str) -> list[dict]:
    """The patches of an approved patch-overlay set (asmh/core/overlays/<name>), each a single patch overlay (its
    set's `cr` and `status` with its own base, key, id and operations). Fail closed on any other shape."""
    ov = read_core_overlay(name)
    if not isinstance(ov, dict) or set(ov) != SET_FIELDS or not isinstance(ov.get("patches"), list) \
            or not ov["patches"]:
        raise ValidationError(f"overlay set {name}: not a K5 patch-overlay set")
    out = []
    for p in ov["patches"]:
        if not isinstance(p, dict) or set(p) != PATCH_FIELDS - {"cr", "status"}:
            raise ValidationError(f"overlay set {ov.get('cr')}: a patch with unexpected or missing fields")
        out.append({"cr": ov["cr"], "status": ov["status"], **p})
    return out


def _pointer(path: str) -> list[str]:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValidationError(f"overlay path {path!r} is not a JSON pointer")
    return [p.replace("~1", "/").replace("~0", "~") for p in path[1:].split("/")]


def apply_schema_patch(base: dict, ov: dict) -> dict:
    """Derive the overlaid schema from the frozen `base` (never changed): a new $id (`overlay_id`) and the operations
    applied in order. Fail closed (ValidationError) on any field, operation or path the overlay does not allow, on a
    base that is not the one it names, on a `replace` whose frozen `from` text is not the base's, on an `add` that
    would overwrite a member and on an `append` that repeats a value."""
    if not isinstance(ov, dict) or set(ov) != PATCH_FIELDS or not isinstance(ov.get("operations"), list) \
            or not ov["operations"]:
        raise ValidationError(f"overlay {ov.get('cr') if isinstance(ov, dict) else ov!r}: not a K5 patch overlay")
    cr = ov["cr"]
    if base.get("$id") != ov["base_id"]:
        raise ValidationError(f"overlay {cr}: base is {base.get('$id')!r}, the overlay applies to {ov['base_id']!r}")
    s = copy.deepcopy(base)
    s["$id"] = ov["overlay_id"]
    s["title"] = f"{base.get('title', '')} ({cr} overlay)"
    for op in ov["operations"]:
        kind = op.get("op") if isinstance(op, dict) else None
        allowed = {"replace": {"op", "path", "from", "value"}, "add": {"op", "path", "value"},
                   "append": {"op", "path", "values"}}.get(kind)
        if allowed is None or set(op) != allowed:
            raise ValidationError(f"overlay {cr}: operation {op!r} is not replace/add/append with exactly its fields")
        *head, last = _pointer(op["path"])
        parent = s
        for k in head:
            if not isinstance(parent, dict) or k not in parent:
                raise ValidationError(f"overlay {cr}: {op['path']} names no member of the base schema")
            parent = parent[k]
        if not isinstance(parent, dict):
            raise ValidationError(f"overlay {cr}: {op['path']} is not inside an object")
        if kind == "replace":
            if parent.get(last) != op["from"]:
                raise ValidationError(f"overlay {cr}: {op['path']} is {parent.get(last)!r}, not the frozen text "
                                      f"{op['from']!r} the overlay replaces (stale or misapplied overlay)")
            parent[last] = copy.deepcopy(op["value"])
        elif kind == "add":
            if last in parent:
                raise ValidationError(f"overlay {cr}: {op['path']} already exists (an add never overwrites)")
            parent[last] = copy.deepcopy(op["value"])
        else:
            cur = parent.get(last)
            vals = op["values"]
            if not isinstance(cur, list) or not isinstance(vals, list) or not vals or set(vals) & set(cur) \
                    or len(set(vals)) != len(vals):
                raise ValidationError(f"overlay {cr}: cannot append {vals!r} to {op['path']}")
            parent[last] = cur + list(vals)
    return s


@lru_cache(maxsize=1)
def k5_with_overlays() -> SchemaSet:
    files = load_k5_files()
    for name in APPROVED_SCHEMA_OVERLAYS:
        ov = read_overlay(name)
        if ov["overlay_key"] in files:
            raise ValidationError(f"overlay {ov['cr']}: key {ov['overlay_key']} collides with a frozen schema")
        files[ov["overlay_key"]] = derive(files[ov["base_schema"]], ov)
    for name in APPROVED_PATCH_OVERLAYS:
        ov = read_core_overlay(name)
        if ov["overlay_key"] in files:
            raise ValidationError(f"overlay {ov['cr']}: key {ov['overlay_key']} collides with a K5 schema")
        files[ov["overlay_key"]] = apply_schema_patch(files[ov["base_schema"]], ov)
    for name in APPROVED_PATCH_OVERLAY_SETS:
        for ov in core_overlay_patches(name):
            if ov["overlay_key"] in files:
                raise ValidationError(f"overlay {ov['cr']}: key {ov['overlay_key']} collides with a K5 schema")
            files[ov["overlay_key"]] = apply_schema_patch(files[ov["base_schema"]], ov)
    return SchemaSet(files)
