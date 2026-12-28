"""Model escalation on repeated failure (S5.1.2; LLD C05.1 phase 5 paragraph, C05.2, C13.10; FR-MR-02).

After AFTER (2, TBC) consecutive failures of the same recovery class on one entry of the routing table, the task's next run is routed to the
next entry of its task type's fallback list (`alternatives`) that every data class of the task and the task's declared model needs allow. A
diagnosis whose own action is SWITCH_MODEL_OR_STRATEGY asks for that at once. An entry that is not allowed is passed over, never used. When
no allowed entry is left, `escalate` refuses, and RoutedModels stays on the last allowed one: the task's own attempts bound it.

What it trusts: the failures are the verification controller's diagnoses as the event log holds them (`diagnosed`), never what an agent or a
run says about itself; the entries are the table's own, which passed the evaluation gate of FR-MR-03. The route is a function of both, so the
launch, the start gate and the context builder of one run read the same one. No provider name is compared with anything but the allow lists."""
from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, thaw

PHASE = 5
STORIES = ("S5.1.2",)
AFTER = 2
SWITCH = "SWITCH_MODEL_OR_STRATEGY"
DIAGNOSED = "diagnosis.recorded"                 # the note of asmh.verify.recovery DiagnosisBook on the task's event
CONTROLLER = "asmh-verification-controller"


def diagnosed(store: Any) -> Callable[[str], list[dict[str, Any]]]:
    """task id -> the diagnosed failures of the task in the order they happened, one per failure: {key, recovery_class, recovery_action}."""
    def of(task_id: str) -> list[dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        with store.read() as u:
            events = list(u.events.of_subject("task", task_id))
        for ev in events:
            pl = thaw(ev.payload) or {}
            if pl.get("note") != DIAGNOSED or (ev.as_dict().get("actor") or {}).get("id") != CONTROLLER:
                continue
            cd = ((pl.get("projection") or {}).get("data") or {}).get("current_diagnosis") or {}
            result = cd.get("result") or {}
            if cd.get("failure_key"):
                out.setdefault(cd["failure_key"], {"key": cd["failure_key"], "recovery_class": result.get("recovery_class"),
                                                   "recovery_action": result.get("recovery_action")})
        return list(out.values())
    return of


def due(failures: Sequence[Mapping[str, Any]]) -> bool:
    """The failures since the current entry was taken call for another one."""
    last = [f.get("recovery_class") for f in failures[-AFTER:]]
    return bool(failures) and (failures[-1].get("recovery_action") == SWITCH or
                               (len(last) == AFTER and last[0] is not None and len(set(last)) == 1))


def escalate(entries: Sequence[Mapping[str, Any]], *, failures: Sequence[Mapping[str, Any]],
             allowed: Callable[[Mapping[str, Any]], bool]) -> tuple[Mapping[str, Any], int]:
    """(the entry the next run is routed to, how often the task was escalated). `entries`: the task type's entry and its fallback list in
    order, the first being where the task began. PolicyDenied when a further entry is due and no allowed one remains."""
    at, steps, since = 0, 0, []
    for f in failures:
        since.append(f)
        if not due(since):
            continue
        at = next((i for i in range(at + 1, len(entries)) if allowed(entries[i])), -1)
        if at < 0:
            raise PolicyDenied(f"no further model of the fallback list is allowed for this task after {steps} escalations (FR-MR-02)")
        steps, since = steps + 1, []
    return entries[at], steps


__all__ = ["AFTER", "diagnosed", "due", "escalate"]
