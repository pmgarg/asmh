"""Contract-conditioned file generation with provenance (S5.2.3; LLD C09.12 Generate; FR-RS-07; P20 section 3.3).

Files are generated in the order of `depends_on_files`. What a file's author is given is fixed here (`generation_input`): the file contract, the
units it realises, the evidence of its own package for those units, and the files it depends on as they were written. Another package's reference
code is never part of it. Every contracted file comes back with a K5 implementation-provenance record that says which lines realise which unit,
from which evidence, and what the author had to infer; `provenance_problems` holds that statement against the files themselves.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import RUNTIME_PHASE, ValidationError
from asmh.research.paper.contract import _rules, active
from asmh.schemas import k5


def generation_input(frozen: Mapping[str, Any], path: str, written: Mapping[str, str]) -> dict[str, Any]:
    """All that the author of `path` gets. `frozen`: the record of the frozen contract; `written`: the files generated so far."""
    fc = next((f for f in frozen["file_contracts"] if f["path"] == path), None)
    if fc is None:
        raise ValidationError(f"{path} has no file contract")
    if missing := [d for d in fc["depends_on_files"] if d not in written]:
        raise ValidationError(f"{path} is generated after {missing}")
    c = frozen["contract"]
    return {"file_contract": fc, "units": [u for u in c["units"] if u["unit_id"] in fc["units"]],
            "evidence": [e for e in c["reference_evidence"] if e["evidence_id"] in fc["evidence_ids"]],
            "dependencies": {d: written[d] for d in fc["depends_on_files"]}}


def generate_files(frozen: Mapping[str, Any], produce: Callable[[Mapping[str, Any]], tuple[str, list[dict[str, Any]]]], *,
                   helpers: Mapping[str, str] | None = None, phase: int = RUNTIME_PHASE) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Every contracted file, in order, from `produce(generation_input) -> (text, regions)`. `helpers`: the files of the tree that realise no unit.
    Returns the files and all provenance regions; an author that answers with a region of another file, unit or package is refused."""
    _rules().require_phase(phase, "generate_files", "S5.2.3")
    files, regions = dict(helpers or {}), []
    contracted = {f["path"] for f in frozen["file_contracts"]}
    if both := sorted(contracted & files.keys()):
        raise ValidationError(f"{both} have a file contract and are generated, not handed in as helpers")
    for fc in frozen["file_contracts"]:
        text, own = produce(generation_input(frozen, fc["path"], files))
        files[fc["path"]] = text
        if odd := [r for r in own if r.get("path") != fc["path"]]:
            raise ValidationError(f"the author of {fc['path']} stated provenance for {sorted({str(r.get('path')) for r in odd})}")
        if wrong := region_problems(frozen, own, files):
            raise ValidationError("; ".join(wrong), problems=wrong)
        regions += own
    return files, regions


def region_problems(frozen: Mapping[str, Any], regions: Iterable[Mapping[str, Any]], files: Mapping[str, str]) -> list[str]:
    """What is not so in stated provenance: lines the file does not have, a unit of another file, evidence of another package."""
    schema = k5().schema("artifacts/implementation-provenance.schema.json")["properties"]["regions"]["items"]
    by_path = {f["path"]: f for f in frozen["file_contracts"]}
    out = []
    for r in regions:
        if set(schema["required"]) - set(r) or set(r) - set(schema["properties"]):
            out.append(f"a region of {r.get('path')} does not have the K5 fields")
            continue
        fc, path = by_path.get(r["path"]), r["path"]
        if path not in files:
            out.append(f"{path} is not in the candidate")
            continue
        a, _, b = str(r["lines"]).partition("-")
        if not (a.isdecimal() and b.isdecimal() and len(a + b) < 16 and 1 <= int(a) <= int(b) <= max(1, len(files[path].splitlines()))):
            out.append(f"{path} has no lines {r['lines']}")
        if fc is None:
            continue                                        # a helper file: it may state what it does, and counts for no unit
        units = {u["unit_id"] for u in active(frozen["contract"])}
        if other := sorted(x for x in r["realises"] if x in units and x not in fc["units"]):
            out.append(f"{path} says it realises {other}, which its file contract does not hold")
        if other := sorted(set(r["evidence_ids"]) - set(fc["evidence_ids"])):
            out.append(f"{path} was written from {other}, which is not evidence of its package")
    return out


def provenance_problems(frozen: Mapping[str, Any], regions: Iterable[Mapping[str, Any]], files: Mapping[str, str]) -> list[dict[str, str]]:
    """The preservation invariant without its verdict part (LLD C09.12): for every active unit own(u), proj(u) and prov(u) are not empty.
    Returns K5 invariant violations {unit_id, predicate}."""
    regions = list(regions)
    by_path = {f["path"]: f for f in frozen["file_contracts"]}
    good = [r for r in regions if r.get("path") in by_path and not region_problems(frozen, [r], files)]
    out = []
    for u in active(frozen["contract"]):
        uid, paths = u["unit_id"], u.get("file_contracts") or []
        if not u.get("owner_packages"):
            out.append({"unit_id": uid, "predicate": "OWNERSHIP"})
        if not paths or any(p not in files for p in paths):
            out.append({"unit_id": uid, "predicate": "FILE_PROJECTION"})
        if any(not any(r["path"] == p and uid in r["realises"] for r in good) for p in paths) or not paths:
            out.append({"unit_id": uid, "predicate": "PROVENANCE"})
    return out
