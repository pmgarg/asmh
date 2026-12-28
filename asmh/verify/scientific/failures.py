"""Why a paper-to-code candidate failed, and what may be done about it (S5.3.4, S5.2.3; LLD C09.12, C13.10, C13.12; FR-VR-08, FR-VR-21).

`diagnose` is the verification controller's: it reads the class of each failed runtime check as `runtime.py` observed it and the verdicts that count
for the units, gives them the rule labels every other failure gets (asmh.verify.recovery.rule_labels) and maps them with the one table of C13.10. No
word of an agent is an input. An observation without a class gives UNKNOWN, and UNKNOWN is never a repair.

A unit whose verdict is not PASS, or that breaks the preservation invariant, is a failed obligation without a class of its own: TEST_FAILED, as in
asmh.verify.failure_route.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, record_digest
from asmh.verify.diagnosis import build_diagnosis, map_diagnosis
from asmh.verify.recovery import failure_key, rule_labels

UNIT_FAILED = "TEST_FAILED"


def diagnose(*, project_id: str, task_id: str, contract_digest: str, commit: str, attempt: int, created_at: str, verdicts: Mapping[str, Mapping[str, Any]],
             violations: Iterable[Mapping[str, str]], runtime: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """{failure_key, recovery_class, recovery_action, mapping_rule, record}. `record` is the K5 diagnosis, bound to contract and commit by its
    evidence; None when nothing observed has a class. `failure_key` names exactly this failure of this commit under this contract."""
    seen: dict[str, set[str]] = {}
    for unit, v in verdicts.items():
        if v["verdict"] != "PASS":
            seen.setdefault(UNIT_FAILED, set()).add(f"{unit}: {v['verdict']}")
    for v in violations:
        seen.setdefault(UNIT_FAILED, set()).add(f"{v['unit_id']}: {v['predicate']}")
    for c in runtime:
        if c["outcome"] != "PASS":
            seen.setdefault(str(c.get("observed") or "NOT_OBSERVED"), set()).add(f"{c['check']}: {c['log_digest']}")
    if not seen:
        raise PolicyDenied(f"commit {commit} has not failed: there is nothing to diagnose")
    where = [f"contract:{contract_digest}", f"commit:{commit}"]
    labels = [{**x, "evidence": [*x["evidence"], *where, *sorted(seen[x["evidence"][0].partition(":")[2]])]} for x in rule_labels(seen)]
    m = map_diagnosis(labels, classifier_calibrated=False)
    key = record_digest({"failure": failure_key(task_id, attempt, commit, seen), "contract": contract_digest, "seen": {k: sorted(v) for k, v in seen.items()}})
    rec = build_diagnosis(project_id=project_id, version=1, created_at=created_at, task_id=task_id, labels=labels, classifier_calibrated=False) if labels else None
    return {"failure_key": key, **{k: m[k] for k in ("recovery_class", "recovery_action", "mapping_rule")}, "record": rec}


__all__ = ["diagnose"]
