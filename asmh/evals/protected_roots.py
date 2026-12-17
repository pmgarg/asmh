"""The protected-root inventory of an evaluation deployment (checkpoint 18 review CP18-05; LLD C17, NFR-SE protected
evaluation material; FR-EV-09 hidden material never reaches builders).

Where the evaluator keeps material that no agent run may see is deployment configuration, not a caller's argument:
the evaluator store (hidden variants), the frozen grader material, D's protected test store and the human QA's
reference criteria. The deployment writes them once into a protected file of format `asmh-protected-roots/1`:

    {"format": "asmh-protected-roots/1",
     "roots": [{"purpose": "evaluator_store", "path": "/abs/path"}, ... one per purpose in PURPOSES]}

Its digest is bound into the slice qualification (the hidden-variants store probe booted every agent run kind with
a canary planted in EVERY root and found none reachable or mounted), so a qualified trial can only run against the
inventory it was qualified on: a missing, partial, relative or substituted inventory is refused before the trial
starts, and every agent run's recorded host exposure is checked against every root before an execution is signed.
"""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, record_digest, thaw

FORMAT = "asmh-protected-roots/1"
PURPOSES = ("evaluator_store", "grader_material", "protected_tests", "qa_reference")


def problems(inv: Any) -> list[str]:
    """Why `inv` is not a complete protected-root inventory (empty = it is)."""
    inv = thaw(inv) if isinstance(inv, Mapping) else inv
    if not isinstance(inv, Mapping) or inv.get("format") != FORMAT:
        return [f"not an {FORMAT} inventory"]
    roots = inv.get("roots")
    if not isinstance(roots, list) or not roots:
        return ["the inventory names no protected root"]
    out, seen = [], {}
    for r in roots:
        if not isinstance(r, Mapping) or set(r) != {"purpose", "path"}:
            out.append(f"malformed root entry {r!r}")
            continue
        purpose, path = r.get("purpose"), r.get("path")
        if purpose not in PURPOSES:
            out.append(f"unknown root purpose {purpose!r}")
        elif purpose in seen:
            out.append(f"root purpose {purpose} listed twice")
        if not isinstance(path, str) or not PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts \
                or PurePosixPath(path) == PurePosixPath("/"):
            out.append(f"root {purpose}: {path!r} is not an absolute path below /")
        seen[purpose] = path
    missing = sorted(set(PURPOSES) - set(seen))
    if missing:
        out.append(f"the inventory has no root for {missing}")
    paths = [PurePosixPath(p) for p in seen.values() if isinstance(p, str)]
    for a in paths:
        for b in paths:
            if a != b and (a in b.parents):
                out.append(f"root {b} is inside root {a}: each purpose needs its own root")
    return out


def normalised(inv: Mapping[str, Any]) -> dict:
    why = problems(inv)
    if why:
        raise PolicyDenied("protected-root inventory refused (CP18-05): " + "; ".join(why), issues=why)
    return {"format": FORMAT, "roots": sorted(({"purpose": r["purpose"], "path": str(PurePosixPath(r["path"]))}
                                               for r in inv["roots"]), key=lambda r: r["purpose"])}


def digest(inv: Mapping[str, Any]) -> str:
    return record_digest(normalised(inv))


def paths(inv: Mapping[str, Any]) -> dict[str, str]:
    return {r["purpose"]: r["path"] for r in normalised(inv)["roots"]}


def summary(inv: Mapping[str, Any]) -> dict:
    """What a qualification report carries: the format, the digest and the purposes (the paths stay with the
    deployment; they are in the digest)."""
    n = normalised(inv)
    return {"format": FORMAT, "digest": record_digest(n), "purposes": [r["purpose"] for r in n["roots"]]}


def load(path: str | Path) -> dict:
    """The deployment's inventory file. Refused when unreadable, incomplete or malformed."""
    try:
        inv = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyDenied(f"protected-root inventory {path} unreadable ({type(e).__name__}) (CP18-05)") from e
    return normalised(inv)


def binding_problems(inv: Any, qualified_digest: str | None) -> list[str]:
    """A trial may run only on the inventory its slice was qualified on."""
    why = problems(inv)
    if why:
        return [f"protected roots: {w} (CP18-05)" for w in why]
    if not qualified_digest:
        return ["protected roots: the slice qualification binds no protected-root inventory (CP18-05)"]
    d = digest(inv)
    if d != qualified_digest:
        return [f"protected roots: the deployment inventory {d} is not the one the slice was qualified on "
                f"{qualified_digest} (missing or substituted roots) (CP18-05)"]
    return []


__all__ = ["FORMAT", "PURPOSES", "binding_problems", "digest", "load", "normalised", "paths", "problems", "summary"]
