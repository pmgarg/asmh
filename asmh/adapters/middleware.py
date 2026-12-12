"""Middleware baseline binding (S1.16.7; FR-RT-16; SR-22, SR-23; LLD C11.2; middleware-baseline.yaml).

The approved baseline is a byte-identical packaged copy of the frozen contract (a test compares it with
design/baseline). `sr22_problems` is the reference kernel's SR-22 (semantic.sr22_middleware) plus the hook-order rule:
every mandatory entry is present, protected, BLOCKING at its hook, pinned to the baseline digest and enforced outside
the worker (never RUNTIME_NATIVE); optional entries carry a version and an evaluation record unless RUN-scoped; within
a hook mandatory entries come first, in baseline order. `sr23_problems` rejects an optimisation change that touches a
mandatory implementation path, whatever the candidate's own flag says.

`adapter_manifest` builds the manifest an adapter binds, from where each mandatory entry is enforced by this
implementation: policy, secret scan and checkpoint in the SHIM (outside the runtime process), budget at the model
gateway, completion gate and compaction guard in the CONTROL_PLANE (result validation, bundle builder).
"""
from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any, Iterable, Mapping

import yaml

from asmh.core.interfaces import ValidationError, record_digest
from asmh.schemas import k5

SCHEMA = "artifacts/middleware-manifest.schema.json"
SITES = {"mw.policy": "SHIM", "mw.budget": "CONTROL_PLANE", "mw.secret_scan": "SHIM",
         "mw.completion_gate": "CONTROL_PLANE", "mw.compaction_guard": "CONTROL_PLANE", "mw.checkpoint": "SHIM"}


@lru_cache(maxsize=1)
def baseline() -> dict[str, Any]:
    return yaml.safe_load(resources.files("asmh.adapters").joinpath("contracts/middleware-baseline.yaml")
                          .read_text(encoding="utf-8"))


def baseline_bytes() -> bytes:
    return resources.files("asmh.adapters").joinpath("contracts/middleware-baseline.yaml").read_bytes()


def adapter_manifest(*, project_id: str, produced_by: Mapping[str, Any], created_at: str,
                     optional: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    b = baseline()
    entries = [{"id": m["id"], "hook": m["hook"], "version": m["version"], "digest": m["digest"], "mode": "BLOCKING",
                "may_mutate": m["id"] == "mw.policy", "protected": True, "enforcement_site": SITES[m["id"]],
                "order": n, "scope": "ORG"} for n, m in enumerate(b["mandatory"])]
    base = len(entries)
    entries += [dict(e, order=base + n) for n, e in enumerate(optional)]
    man = {"artifact_type": "MiddlewareManifest", "schema_version": "1.0.0-draft.3", "project_id": project_id,
           "version": 1, "created_at": created_at, "produced_by": dict(produced_by),
           "contract_version": b["contract_version"], "entries": entries}
    issues = k5().issues(SCHEMA, man)
    if issues:
        raise ValidationError(f"middleware manifest invalid: {issues[:3]}")
    return man


def sr22_problems(manifest: Mapping[str, Any], base: Mapping[str, Any] | None = None) -> list[str]:
    base = base or baseline()
    issues = k5().issues(SCHEMA, dict(manifest))
    if issues:
        return [f"SR-22: manifest invalid: {issues[:2]}"]
    errs: list[str] = []
    if manifest["contract_version"] != base["contract_version"]:
        errs.append(f"SR-22: contract version {manifest['contract_version']} is not {base['contract_version']}")
    ent: dict[str, Mapping[str, Any]] = {}
    for e in manifest["entries"]:
        if e["id"] in ent:
            errs.append(f"SR-22: {e['id']} listed twice")
        ent[e["id"]] = e
    for b in base["mandatory"]:
        e = ent.get(b["id"])
        if not e:
            errs.append(f"SR-22: mandatory middleware {b['id']} missing")
            continue
        if not e["protected"]:
            errs.append(f"SR-22: {b['id']} not protected")
        if e["hook"] != b["hook"] or e["mode"] != "BLOCKING":
            errs.append(f"SR-22: {b['id']} must be a BLOCKING {b['hook']} hook")
        if e["enforcement_site"] == "RUNTIME_NATIVE":
            errs.append(f"SR-22: {b['id']} enforced inside the worker")
        if e["version"] != b["version"]:
            errs.append(f"SR-22: {b['id']} version {e['version']} is not the approved {b['version']}")
        if e.get("digest") != b["digest"]:
            errs.append(f"SR-22: {b['id']} digest differs from the approved baseline")
    mandatory = [m["id"] for m in base["mandatory"]]
    for e in ent.values():
        if e["id"] in mandatory:
            continue
        if e["protected"]:
            errs.append(f"SR-22: {e['id']} claims protection but is not in the approved baseline")
        if not e.get("evaluation_ref") and e["scope"] != "RUN":
            errs.append(f"SR-22: optional middleware {e['id']} has no evaluation record")
    for hook in base["hooks"]:
        at = sorted((e for e in manifest["entries"] if e["hook"] == hook), key=lambda e: e["order"])
        ids = [e["id"] for e in at]
        mand = [i for i in mandatory if i in ids]
        if ids[:len(mand)] != mand:
            errs.append(f"SR-22: at {hook} mandatory entries must run first in baseline order (got {ids})")
    return errs


def sr23_problems(changed_files: Iterable[str], base: Mapping[str, Any] | None = None) -> list[str]:
    base = base or baseline()
    prot = {m["implementation_path"]: m["id"] for m in base["mandatory"] if m.get("implementation_path")}
    hit = sorted({prot[f] for f in changed_files if f in prot})
    return [f"SR-23: candidate changes mandatory middleware {hit}; mandatory controls are never optimised"] if hit else []


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    return record_digest(dict(manifest))
