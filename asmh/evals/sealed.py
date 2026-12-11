"""Set registry and Z6 sealed store (FR-EV-05 mandatory control, FR-EV-02 mandatory control; LLD C17.3; S0.3.3).

* Sets: TRAINING and VALIDATION may be used for iteration; each SEALED-n set is used for exactly one final
  comparison and is then RETIRED (a second use is refused). The registry records which comparison and which
  configurations consumed each sealed set.
* Z6 store: hidden tests and sealed-set material are read only through `SealedStore.read`, which checks the caller's
  identity against the zone policy and appends every attempt, granted or denied, to a hash-chained access log.
  Selection (best-of-N), optimiser and builder identities are denied (FR-EV-02: selection uses only tier 1 results
  and sanitized tier 2 reports).
* Persistence: one JSON file for the registry and one JSONL file for the log, written atomically; the chain lets an
  auditor detect edits or deletions of log entries.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from asmh.core.api import Conflict, PolicyDenied, ValidationError, record_digest

EVALUATION_SERVICE = "asmh-evaluation-service"
DENIED_IDENTITIES = ("asmh-selection", "asmh-optimiser", "agent:builder", "agent:planner", "agent:qa")
ZONE_POLICY = {"Z6": frozenset({EVALUATION_SERVICE})}       # allow-list; everything else is denied
GENESIS = "sha256:" + "0" * 64


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class AccessLog:
    def __init__(self, path: Path):
        self.path = path
        if not path.exists():
            path.write_text("", encoding="utf-8")

    def entries(self) -> list[dict]:
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]

    def append(self, identity: str, action: str, resource: str, granted: bool, reason: str = "") -> dict:
        es = self.entries()
        prev = es[-1]["digest"] if es else GENESIS
        body = {"seq": len(es) + 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "identity": identity,
                "action": action, "resource": resource, "granted": granted, "reason": reason, "prev": prev}
        body["digest"] = record_digest(body)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(body, sort_keys=True) + "\n")
        return body

    def verify(self) -> list[str]:
        prev, problems = GENESIS, []
        for i, e in enumerate(self.entries(), 1):
            d = e.get("digest")
            body = {k: v for k, v in e.items() if k != "digest"}
            if e.get("seq") != i or e.get("prev") != prev or record_digest(body) != d:
                problems.append(f"access log broken at entry {i}")
                break
            prev = d
        return problems


class SealedStore:
    """Z6: tier 3 material (hidden tests, sealed-set tasks). `root` is the store directory."""

    def __init__(self, root: Path, log: AccessLog):
        self.root, self.log = Path(root), log

    def read(self, identity: str, relpath: str) -> bytes:
        target = (self.root / relpath).resolve()
        if self.root.resolve() not in target.parents:
            self.log.append(identity, "read", relpath, False, "path outside store")
            raise PolicyDenied("path outside the sealed store")
        if identity not in ZONE_POLICY["Z6"]:
            self.log.append(identity, "read", relpath, False, "identity not allowed in Z6")
            raise PolicyDenied(f"{identity} may not read the sealed store (Z6)")
        if not target.is_file():
            self.log.append(identity, "read", relpath, False, "not found")
            raise ValidationError(f"{relpath} not in the sealed store")
        self.log.append(identity, "read", relpath, True)
        return target.read_bytes()


@dataclass
class SetEntry:
    id: str
    kind: str                       # TRAINING | VALIDATION | SEALED
    tasks: list[str]
    state: str = "AVAILABLE"        # AVAILABLE | RETIRED (sealed only)
    used_by: dict | None = None


class SetRegistry:
    def __init__(self, path: Path, log: AccessLog):
        self.path, self.log = Path(path), log
        self.sets: dict[str, SetEntry] = {}
        if self.path.exists():
            for s in json.loads(self.path.read_text(encoding="utf-8"))["sets"]:
                self.sets[s["id"]] = SetEntry(**s)

    def _save(self) -> None:
        _atomic_write(self.path, json.dumps({"sets": [vars(s) for s in self.sets.values()]}, indent=1,
                                            sort_keys=True) + "\n")

    def register(self, set_id: str, kind: str, tasks: Iterable[str]) -> None:
        tasks = sorted(tasks)
        if kind not in ("TRAINING", "VALIDATION", "SEALED"):
            raise ValidationError(f"unknown set kind {kind}")
        if set_id in self.sets:
            raise Conflict(f"set {set_id} already registered")
        overlap = {t for s in self.sets.values() for t in s.tasks} & set(tasks)
        if overlap:
            raise Conflict(f"tasks already in another set: {sorted(overlap)}")
        if kind == "SEALED" and not set_id.startswith("SEALED-"):
            raise ValidationError("sealed set ids are SEALED-<n>")
        self.sets[set_id] = SetEntry(set_id, kind, tasks)
        self._save()

    def iteration_tasks(self, identity: str, set_ids: Iterable[str]) -> list[str]:
        out = []
        for sid in set_ids:
            s = self.sets.get(sid)
            if s is None:
                raise ValidationError(f"unknown set {sid}")
            if s.kind == "SEALED":
                self.log.append(identity, "iterate", sid, False, "sealed sets are for final comparisons only")
                raise PolicyDenied(f"{sid} is sealed: iteration may use TRAINING and VALIDATION sets only")
            out += s.tasks
        return out

    def use_for_final_comparison(self, identity: str, set_id: str, comparison_id: str,
                                 configurations: list[str]) -> list[str]:
        s = self.sets.get(set_id)
        if s is None or s.kind != "SEALED":
            raise ValidationError(f"{set_id} is not a sealed set")
        if identity != EVALUATION_SERVICE:
            self.log.append(identity, "final_use", set_id, False, "identity not allowed")
            raise PolicyDenied(f"{identity} may not consume a sealed set")
        if s.state != "AVAILABLE":
            self.log.append(identity, "final_use", set_id, False, f"already used by {s.used_by}")
            raise Conflict(f"{set_id} was already used for {s.used_by['comparison_id']} and is retired")
        s.state = "RETIRED"
        s.used_by = {"comparison_id": comparison_id, "configurations": sorted(configurations)}
        self._save()
        self.log.append(identity, "final_use", set_id, True, comparison_id)
        return list(s.tasks)

    def audit(self) -> list[str]:
        """Every RETIRED sealed set used exactly once, and the log agrees."""
        p = self.log.verify()
        uses: dict[str, int] = {}
        for e in self.log.entries():
            if e["action"] == "final_use" and e["granted"]:
                uses[e["resource"]] = uses.get(e["resource"], 0) + 1
        for s in self.sets.values():
            if s.kind == "SEALED":
                n = uses.get(s.id, 0)
                if (s.state == "RETIRED") != (n == 1) or n > 1:
                    p.append(f"{s.id}: state {s.state} but {n} granted final uses in the log")
        return p
