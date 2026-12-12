"""Autonomy policy matrix per profile, tighten-only (S1.4.6; FR-POL-11; LLD C04.4; K6 section 4).

A profile carries `autonomy.yaml`:

    profile: web-saas
    version: 1
    rows:
      - {id: impl-dep-high, task_kind: IMPLEMENTATION, action_type: dep.add, risk_class: HIGH, decision: ASK,
         required_role: security_approver}

`load_matrix` validates it; `compile_into(bundle_dir, matrix)` writes the rows into the bundle's `data.json`
(`config.autonomy`) BEFORE the bundle is signed, so the matrix is part of what the author and the security approver
sign, and `asmh.autonomy` evaluates it as one more verdict for `worst_of` (decisions cite `autonomy_matrix:<row id>`).
The bundle registry re-runs `check_rows` on every load, so a signed bundle whose data loosens anything is refused too.

Tighten-only rule: a row may only say ASK or DENY. An ALLOW row is refused at load: it cannot tighten anything, and
its one designed use (staging-deploy readiness without a STAGING_DEPLOY approval, LLD C10 L03) belongs to the release
paths that stay disabled until phase 4 (risk R31). ASK rows name a role that may decide ASK approvals.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

from asmh.core.api import ValidationError, record_digest
from asmh.policy.approvals import APPROVER_ROLES


def _enum(path: str) -> frozenset[str]:
    from asmh.schemas import k5
    if path == "action_type":
        s = k5().schema("policy/decision-input.schema.json")["properties"]["action"]["properties"]["type"]
    else:
        s = k5().schema("common.schema.json")["$defs"][path]
    return frozenset(s["enum"])


ROW_KEYS = {"id", "task_kind", "action_type", "risk_class", "decision", "required_role", "note"}


class MatrixRefused(ValidationError):
    title, type_uri = "Autonomy matrix refused", "urn:asmh:problem:autonomy-matrix-refused"


@dataclass(frozen=True)
class AutonomyMatrix:
    profile: str
    version: int
    rows: tuple[Mapping[str, Any], ...]

    def data(self) -> dict[str, Any]:
        body = {"profile": self.profile, "version": self.version, "rows": [dict(r) for r in self.rows]}
        return {**body, "digest": record_digest(body)}


def check_rows(rows: Any) -> list[str]:
    """Problems with a list of rows (empty = acceptable). Used at profile load and at bundle load."""
    if not isinstance(rows, list):
        return ["rows must be a list"]
    kinds, actions, risks = _enum("taskKind"), _enum("action_type"), _enum("riskClass")
    problems, seen = [], set()
    for i, r in enumerate(rows):
        where = f"row {i} ({r.get('id') if isinstance(r, Mapping) else '?'})"
        if not isinstance(r, Mapping):
            problems.append(f"{where}: not a mapping")
            continue
        extra = set(r) - ROW_KEYS
        if extra:
            problems.append(f"{where}: unknown keys {sorted(extra)}")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid or rid in seen:
            problems.append(f"{where}: id missing or duplicated")
        seen.add(rid)
        for key, allowed in (("task_kind", kinds), ("action_type", actions), ("risk_class", risks)):
            if r.get(key) != "*" and r.get(key) not in allowed:
                problems.append(f"{where}: {key} {r.get(key)!r} is not '*' or one of the contract values")
        d = r.get("decision")
        if d == "ALLOW":
            problems.append(f"{where}: ALLOW rows would loosen the base bundle or the floor; only ASK and DENY "
                            f"rows are accepted (staging-deploy autonomy is phase 4, risk R31)")
        elif d not in ("ASK", "DENY"):
            problems.append(f"{where}: decision {d!r} is not ASK or DENY")
        if d == "ASK" and r.get("required_role") not in APPROVER_ROLES["ASK"]:
            problems.append(f"{where}: ASK rows need required_role in {sorted(APPROVER_ROLES['ASK'])}")
        if d != "ASK" and "required_role" in r:
            problems.append(f"{where}: required_role is only meaningful on ASK rows")
    return problems


def load_matrix(path: str | Path) -> AutonomyMatrix:
    doc = yaml.safe_load(Path(path).read_text("utf-8"))
    if not isinstance(doc, Mapping) or set(doc) - {"profile", "version", "rows"}:
        raise MatrixRefused(f"{path}: expected exactly profile, version, rows")
    if not isinstance(doc.get("profile"), str) or not isinstance(doc.get("version"), int) or doc["version"] < 1:
        raise MatrixRefused(f"{path}: profile (string) and version (integer >= 1) are required")
    problems = check_rows(doc.get("rows"))
    if problems:
        raise MatrixRefused(f"{path}: autonomy matrix refused: {problems}", problems=problems)
    return AutonomyMatrix(doc["profile"], doc["version"], tuple(dict(r) for r in doc["rows"]))


def compile_into(bundle_dir: str | Path, matrix: AutonomyMatrix) -> None:
    """Write the matrix into an UNSIGNED bundle's data.json (config.autonomy); sign afterwards."""
    p = Path(bundle_dir) / "data.json"
    data = json.loads(p.read_text("utf-8"))
    data.setdefault("config", {})["autonomy"] = matrix.data()
    p.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", "utf-8")


def bundle_problems(data: Mapping[str, Any]) -> list[str]:
    """Bundle-load check: the bundle's config.autonomy must be a valid tighten-only matrix (rows may be empty)."""
    if not isinstance(data, Mapping) or not isinstance(data.get("config"), Mapping):
        return ["data.json has no config object"]
    a = data["config"].get("autonomy")
    if not isinstance(a, Mapping):
        return ["config.autonomy missing"]
    return check_rows(a.get("rows"))
