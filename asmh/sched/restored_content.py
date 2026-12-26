"""What a restored backup's state names is really there (SEC-02; NFR-PR-07: "restores state, event log and evidence").

The restore drill calls :func:`restored_content_problems` on the clean directory, with the per-project cipher over the KMS restored from
the custodian (never the live KMS): every evidence id the restored records name must be a row of a restored evidence store, and every
restored evidence row and artifact object must open under its project's key and still match its digest. Content of a project whose key was
revoked or shredded is withheld by design and not counted."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterator, Mapping

from asmh.core.api import AsmhError, SqliteStateStore, thaw
from asmh.thread.api import ArtifactStore, open_evidence_rows

EVIDENCE_ID = re.compile(r"^evd_[0-9A-HJKMNP-TV-Z]{26}$")


def _named(value: Any, under: bool = False) -> Iterator[str]:
    """Every evidence id a record names: an `evd_` id at or below a field whose name says evidence (other records use the same id
    form for their own, e.g. a deletion proof)."""
    if isinstance(value, Mapping):
        for k, v in value.items():
            yield from _named(v, under or "evidence" in str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _named(v, under)
    elif under and isinstance(value, str) and EVIDENCE_ID.match(value):
        yield value


def evidence_ids_named(state: SqliteStateStore) -> dict[str, str]:
    """evidence id -> the record of the restored state that names it (the current records of every readable project)."""
    out: dict[str, str] = {}
    with state.read() as u:
        for p in u.projections.list():
            for eid in _named(thaw(p.data)):
                out.setdefault(eid, f"{p.entity_type}/{p.entity_id}")
    return out


def restored_content_problems(clean: Path, manifest: Mapping[str, Any], cipher: Any) -> list[str]:
    clean, problems, held = Path(clean), [], set()
    trees = manifest.get("trees") or {}
    files = [clean / m["file"] for m in manifest["stores"].values() if "evidence" in m["counts"]]
    files += [clean / name / rel for name, fs in trees.items() for rel, m in fs.items() if "evidence" in (m.get("counts") or {})]
    for f in files:
        if not f.is_file():
            continue                                             # already a problem of the copy
        try:
            ids, bad = open_evidence_rows(f, cipher)
        except sqlite3.Error as e:
            ids, bad = set(), [f"cannot be read ({type(e).__name__})"]
        held |= ids
        problems += [f"restored evidence store {f.name}: {b}" for b in bad[:5]]
    named: dict[str, str] = {}
    for m in manifest["stores"].values():
        if "events" not in m["counts"] or not (clean / m["file"]).is_file():
            continue
        state = SqliteStateStore(clean / m["file"], verify_on_open=False)
        try:
            state.content_cipher = cipher
            named = {**evidence_ids_named(state), **named}
        finally:
            state.close()
    missing = sorted(set(named) - held)
    if missing:
        problems.append(f"{len(missing)} evidence record(s) the restored state names are in no restored evidence store, e.g. "
                        f"{missing[0]} (named by {named[missing[0]]})")
    for rel in trees.get("artifacts") or {}:
        project, _sep, rest = rel.partition("/")
        if rel.endswith(".class") or not project.startswith("prj_") or not cipher.readable(project):
            continue
        try:
            ArtifactStore(clean / "artifacts" / project, project_id=project, cipher=cipher).get("sha256:" + rest.rpartition("/")[2])
        except (AsmhError, OSError, ValueError) as e:
            problems.append(f"restored artifact {rel} does not open: {type(e).__name__}: {e}"[:300])
    return problems


__all__ = ["evidence_ids_named", "restored_content_problems"]
