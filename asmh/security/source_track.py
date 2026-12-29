"""SLSA Source L1 and L2 on protected branches (S1.17.10; NFR-SE-09; trust policy v3 `slsa.source_levels.from_phase_1`).

* L1: version control (git), every protected-branch revision is a commit.
* L2: retained history (a protected branch only moves forward: the old head must be an ancestor of the new one) and
  SOURCE PROVENANCE for every revision: a record, written by the integration controller when it merges, naming the
  repository, branch, previous and new revision, tree, parents, merge request, merge intent and the gate evidence it
  merged on. Records are stored through the core TransitionEngine (`put_record("source_provenance", ...)`), so each
  one is a hash-chained, checkpointed event (tamper-evident), never an editable file.
* Merges only through the integration controller: `ProtectedBranchGuard.check` refuses a protected-branch update
  without a matching provenance record written by the controller identity, a non-fast-forward update, or a record
  whose parents/tree differ from the commit actually pushed. The git host calls it before every protected-branch
  ref update (`guarded_update`).

These records are unsigned entries of the log. The signed statement of a settled merge, which Source L3 needs from phase 4, is CR-0131
(asmh/security/source_statements.py); it is in force only under a trust policy that names it. So each entry says under which trust policy the
merge was made: an entry from before is never signed later.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, new_id, thaw
from asmh.security.signer import active_trust_policy

RECORD = "source_provenance"
INTEGRATION_CONTROLLER = "asmh-integration-controller"
PREDICATE = "https://slsa.dev/source_provenance/v1"
_SHA = re.compile(r"^[0-9a-f]{40}\Z|^[0-9a-f]{64}\Z")


def _sha(x: Any, what: str) -> str:
    if not isinstance(x, str) or not _SHA.match(x):
        raise ValidationError(f"{what} must be a full git object id")
    return x


class SourceProvenanceLog:
    def __init__(self, engine: Any, *, controller_id: str = INTEGRATION_CONTROLLER):
        self.engine, self.controller_id = engine, controller_id

    def record(self, *, project_id: str, repo: str, branch: str, old: str | None, new: str, tree: str,
               parents: Iterable[str], merge_request: str, intent_id: str, gate_evidence: Iterable[str],
               actor: Mapping[str, str], at: str, candidate: str | None = None, policy_version: Any = None,
               task: str | None = None, integration: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """``candidate``: the verified commit that was merged (the host may have brought it up to date with the branch); ``policy_version``: of the
        policy bundle that authorised the merge; ``task``, ``integration``: whose merge it is, and the integration attempt that it was authorised on."""
        if dict(actor) != {"id": self.controller_id, "kind": "service"}:
            raise PolicyDenied("source provenance is written only by the integration controller")
        ps = [_sha(p, "parent") for p in parents]
        rec = {"predicate_type": PREDICATE, "repo": repo, "branch": branch,
               "old": None if old is None else _sha(old, "old revision"), "new": _sha(new, "new revision"),
               "tree": _sha(tree, "tree"), "parents": ps, "merge_request": merge_request, "intent_id": intent_id,
               "gate_evidence": sorted(gate_evidence), "controller": self.controller_id, "at": at,
               "source_level": ["L1", "L2"], "trust_policy": active_trust_policy()["digest"],
               **({} if candidate is None else {"candidate": _sha(candidate, "candidate"), "policy_version": policy_version,
                                               "task": task, "integration": thaw(dict(integration or {}))})}
        if old is not None and old not in ps:
            raise ValidationError("a merge onto a protected branch has the previous head as a parent")
        if not rec["gate_evidence"]:
            raise ValidationError("a protected-branch merge names the gate evidence it merged on")
        self.engine.put_record(RECORD, new_id("art"), rec, project_id=project_id, actor=actor,
                               idempotency_key=f"{repo}:{branch}:{new}")
        return rec

    def find(self, repo: str, branch: str, new: str) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            items = u.projections.list(f"record:{RECORD}")
        return [thaw(p.data) for p in items if p.data.get("repo") == repo and p.data.get("branch") == branch
                and p.data.get("new") == new]

    def recorded_by_controller(self, rec: Mapping[str, Any]) -> bool:
        """The event that wrote the record carries the controller as actor (not just the field)."""
        with self.engine.store.read() as u:
            for p in u.projections.list(f"record:{RECORD}"):
                if thaw(p.data) == dict(rec):
                    evs = [e.envelope for e in u.events.since(0)
                           if e.envelope["subject"].get("type") == f"record:{RECORD}" and e.subject_id == p.entity_id]
                    return bool(evs) and all(dict(e["actor"]) == {"id": self.controller_id, "kind": "service"}
                                             for e in evs)
        return False


class ProtectedBranchGuard:
    """`is_ancestor(a, b)`, `parents_of(commit)`, `tree_of(commit)` come from the git host (never from the
    requester)."""

    def __init__(self, log: SourceProvenanceLog, protected: Iterable[str], *,
                 is_ancestor: Callable[[str, str], bool], parents_of: Callable[[str], list[str]],
                 tree_of: Callable[[str], str]):
        self.log, self.protected = log, frozenset(protected)
        self.is_ancestor, self.parents_of, self.tree_of = is_ancestor, parents_of, tree_of

    def check(self, repo: str, branch: str, old: str | None, new: str) -> dict[str, Any] | None:
        if branch not in self.protected:
            return None
        if old is not None and not self.is_ancestor(old, new):
            raise PolicyDenied(f"{branch}: history must be retained (non-fast-forward update refused)")
        recs = [r for r in self.log.find(repo, branch, new) if r.get("old") == old]
        if not recs:
            raise PolicyDenied(f"{branch}: no source provenance record from the integration controller for {new}")
        rec = recs[-1]
        if not self.log.recorded_by_controller(rec):
            raise PolicyDenied(f"{branch}: provenance record for {new} was not written by the integration controller")
        if sorted(rec["parents"]) != sorted(self.parents_of(new)) or rec["tree"] != self.tree_of(new):
            raise PolicyDenied(f"{branch}: provenance record does not describe the pushed commit {new}")
        return rec


def guarded_update(guard: ProtectedBranchGuard, update: Callable[[str, str, str | None], None], *, repo: str,
                   branch: str, new: str, expected_old: str | None) -> dict[str, Any] | None:
    """Check, then move the ref (compare-and-swap in `update`)."""
    rec = guard.check(repo, branch, expected_old, new)
    update(branch, new, expected_old)
    return rec
