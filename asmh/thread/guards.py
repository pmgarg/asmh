"""K2 guard `evidence_current_signed` over the signed evidence store (T12; S1.10.2, S1.12.2; K3 sections 1 to 3).

The task's obligation set (recorded on the task by the verification controller) lists observations
{obligation_id, evidence_id, outcome, current, channel}. The guard holds only if:

* an IMPLEMENTATION or REPAIR task has at least one current CONTROLLER_OBSERVED observation (missing or
  invalidated evidence blocks);
* every CONTROLLER_OBSERVED observation that claims to be current resolves in the project's EvidenceStore, which
  re-verifies the DSSE signature, signer identity and statement binding on every read (unsigned, tampered or
  foreign-signed evidence is not served);
* that evidence is CURRENT now (not REVOKED, not STALE against the versions in force: requirement, commit, artifacts,
  suite, environment, policy bundle), is about the candidate under verification, and has the outcome the observation
  claims;
* (CR-0020) it was produced under the launch configuration its obligation requires: an expected[] entry without
  `launch_settings` accepts only the default launch; one with them needs the observation to name the configuration
  the test required (`launch_configuration_digest`) and the signed record to bind exactly that digest.

Anything that cannot be established (no store, unreadable evidence) fails closed with a reason. Observations that do
not claim to be current, and CANDIDATE_REPORTED ones, are left to the obligation guards (they never satisfy an
obligation that needs controller observation).
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, thaw
from asmh.thread.evidence import (CONTROLLER, CurrentVersions, evidence_status, obligation_launch_problem,
                                  stale_reasons)

BUILD_KINDS = ("IMPLEMENTATION", "REPAIR")


def evidence_current_signed(task: Mapping[str, Any], store: Any, current: CurrentVersions) -> tuple[bool, str]:
    obs_set = task.get("obligation_set")
    if obs_set is None or obs_set.get("by") != CONTROLLER:
        return False, "no obligation set recorded by the verification controller"
    observed = list(obs_set.get("observed") or [])
    if task.get("kind") in BUILD_KINDS and not any(o.get("current") and o.get("channel") == "CONTROLLER_OBSERVED"
                                                   for o in observed):
        return False, "no evidence" if not observed else "no current controller-observed evidence"
    if store is None:
        return False, "no evidence store for the project (fail closed)"
    candidate = obs_set.get("candidate")
    try:
        revoked = store.revoked_ids()
    except AsmhError as e:
        return False, f"revocations unreadable: {e}"
    expected = {e.get("id"): e for e in obs_set.get("expected") or [] if isinstance(e, Mapping)}
    bad: list[str] = []
    for o in observed:
        if o.get("channel") != "CONTROLLER_OBSERVED" or not o.get("current"):
            continue
        eid = o["evidence_id"]
        try:
            rec = store.get(eid)
        except AsmhError as e:
            bad.append(f"{eid}: not signed evidence in the store ({type(e).__name__})")
            continue
        status = evidence_status(rec, current, revoked)
        if status != "CURRENT":
            why = stale_reasons(rec, current) if status == "STALE" else []
            bad.append(f"{eid}: {status}{' ' + ','.join(why) if why else ''}")
        elif candidate is not None and rec["subject"]["source_commit"] != candidate:
            bad.append(f"{eid}: evidence of another candidate")
        elif rec["result"]["outcome"] != o.get("outcome"):
            bad.append(f"{eid}: observation claims {o.get('outcome')}, signed evidence says {rec['result']['outcome']}")
        else:
            lp = obligation_launch_problem(rec, expected.get(o.get("obligation_id")), o)
            if lp:
                bad.append(f"{eid}: {lp}")
    return (not bad), ("; ".join(bad) if bad else "all controller evidence signed and current")


def evidence_guards(store_of: Callable[[str], Any],
                    current_of: Callable[[str, Mapping[str, Any]], CurrentVersions]) -> dict[str, Callable]:
    """Guard registry entry for the composition root. store_of(project_id) -> EvidenceStore | None;
    current_of(project_id, task data) -> the CurrentVersions in force for that task."""
    def guard(ctx):
        d = thaw(ctx.entity.data)
        pid = d.get("project_id") or ctx.command.project_id
        return evidence_current_signed(d, store_of(pid), current_of(pid, d))
    return {"evidence_current_signed": guard}
