"""The control plane's part of the signed source provenance (CR-0131, proposed; NFR-SE-09): for each settled merge of the event log it asks the verification
controller for its statement and keeps it as ``record:source_statement``. It signs nothing and decides nothing: a statement that is refused is missing, and
a release without a whole chain is refused (asmh/release/deploy_verifier.py).

Asked in the order of the merges, one after the other, and only about entries that were made under the trust policy in force: an older entry stays what it
is, an unsigned one, and the chain then begins at a baseline that the owner signs anew."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ReadView, record_digest, thaw
from asmh.security.api import SETTLED, merge_statement, source_statements_required

from asmh.sched.phase2_constraints import Change, derived
from asmh.verify.api import Held, attempts_of, evidence_row, expected_of, live_tasks, merge_needs, merge_parents

RECORD, LOG = "source_statement", "record:source_provenance"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
FIELDS = ("branch", "old", "new", "candidate", "tree", "parents", "merge_request", "intent_id", "gate_evidence", "policy_version", "trust_policy", "at", "task",
          "integration")


def statements(view: Any, project_id: str) -> list[dict[str, Any]]:
    """The envelopes that are kept for the project."""
    return [thaw(p.data)["envelope"] for p in view.projections(f"record:{RECORD}") if p.data.get("project_id") == project_id]


def own_records(cp: Any, project_id: str, claim: Mapping[str, Any], facts: Mapping[str, Any], repo: Path, *, publisher: Any) -> Held:
    """What a plane that signs itself holds about a merge: the same that the verification controller's service reads from its ledger
    (asmh/verify/controller_source.py), here from the event log and the evidence store."""
    task, design = claim["task"], cp._compilation(project_id) or {}
    with cp.store.read() as u:
        tasks = live_tasks(ReadView(u), project_id)
    if task not in tasks:
        raise PolicyDenied(f"task {str(task)[:80]} is none of the build tasks in force")
    if (said := cp.phase2.constraints.decided(Change(task, facts["tree"], facts["candidate"], facts["old"]))) not in (None, "PASS"):
        raise PolicyDenied(f"the accepted constraints on the tree {facts['tree'][:12]} are {said}")
    constraints = {f"{c['id']}@{c['version']}" for c in cp.phase2.constraints.applicable(project_id, task)}
    criteria = tasks[task]["acceptance_criteria_refs"]
    by_id = {o["id"]: o for o in design.get("test_obligations") or ()}
    must = merge_needs(design, {}, criteria, constraints, phase=cp.deployed_phase)
    alone = {c for _o, c in must.journeys}
    must = replace(must, obligations={e["id"]: tuple(c for c in by_id[e["id"]].get("criteria") or () if c not in alone)
                                      for e in expected_of(tasks, design, task, phase=cp.deployed_phase)})
    attempts = [a for a in attempts_of(cp.engine, project_id) if a["status"] == "EXECUTED" and not a["problems"]]
    published = {i: a["id"] for a in attempts for i in (a["data"].get("evidence_ids") or {}).values()}
    mine = [a for a in attempts if a["data"].get("subject") == {"kind": "merge_request", "id": claim["merge_request"]}]
    at = next((n for n, a in enumerate(mine) if a["id"] == claim["integration"].get("attempt_id")), None)
    attempt, later = None, []
    if at is not None:
        d = mine[at]["data"]
        tree, parents = merge_parents(repo, d["candidate"])
        attempt = {"id": mine[at]["id"], "run": d["run_id"], "commit": d["candidate"], "tree": tree, "parents": parents, "task": task, "outcome": d["outcome"]}
        later = [a["data"]["outcome"] for a in mine[at + 1:] if merge_parents(repo, a["data"]["candidate"])[1] == parents]
    current, _why, ref = cp.products[project_id].merge_check(project_id)(task, facts["tree"])
    session = cp.products[project_id].current_merge_session(project_id, facts["tree"]) if current and ref else None
    return Held(must, attempt, later, [{**evidence_row(r), "attempt": published.get(r["id"]), "covers": sorted(constraints)} for r in publisher.store.all_evidence()],
                None if session is None else {"id": session.id, "record": session.record["evidence_digest"], "outcome": session.verdict, "bundle": None}, publisher.bundle_in_force()["digest"])


class SourceSigning:
    """`sign(claim)`: the verification controller's signed statement of one merge; `records`: what opens it; `policy`: the approved trust policy."""

    def __init__(self, engine: Any, project_id: str, *, sign: Callable[[Mapping[str, Any]], Mapping[str, Any]], records: Any, policy: Mapping[str, Any]):
        self.engine, self.project_id, self.sign, self.records, self.policy = engine, project_id, sign, records, policy
        self.why: str | None = None                                   # why the next merge has no statement yet

    def signed(self) -> list[dict[str, Any]]:
        """The verified records so far, in their order."""
        with self.engine.store.read() as u:
            kept = statements(ReadView(u), self.project_id)
        return sorted((merge_statement(e, self.records, project_id=self.project_id) for e in kept), key=lambda r: r["sequence"])

    def _due(self) -> list[tuple[str, dict[str, Any], str | None]]:
        with self.engine.store.read() as u:
            view, digest = ReadView(u), record_digest(dict(self.policy))
            have = {p.entity_id for p in view.projections(f"record:{RECORD}")}
            rows = [(p.entity_id, thaw(p.data)) for p in view.projections(LOG)]
            rows = [(i, d) for i, d in rows if d.get("project_id") == self.project_id and d.get("trust_policy") == digest and derived("art", RECORD, i) not in have]
            state = {i: getattr(view.projection("side_effect_intent", str(d["intent_id"])), "state", None) for i, d in rows}
        return [(i, d, state[i]) for i, d in sorted(rows, key=lambda x: (x[1]["at"], x[0]))]

    def work(self) -> list[dict[str, Any]]:
        if not source_statements_required(self.policy):
            return []
        out: list[dict[str, Any]] = []
        self.why = None
        for rid, entry, state in self._due():
            if state not in SETTLED:
                self.why = f"the merge intent {entry['intent_id']} is {state}"
            else:
                claim = {**{k: entry.get(k) for k in FIELDS}, "repository": entry["repo"], "intent_state": state,
                         "log_record": {"id": rid, "digest": record_digest(entry)}}
                try:
                    envelope = self.sign(claim)
                    merge_statement(envelope, self.records, project_id=self.project_id)
                    self.engine.put_record(RECORD, derived("art", RECORD, rid), {"project_id": self.project_id, "commit": entry["new"], "envelope": envelope},
                                           project_id=self.project_id, actor=CONTROLLER, idempotency_key=f"source-statement:{rid}", expected_version=0)
                except AsmhError as e:
                    self.why = e.detail
            if self.why is not None:                                   # the later ones follow this one
                out.append({"action": "SOURCE_NOT_SIGNED", "commit": entry["new"], "reason": self.why[:600]})
                break
            out.append({"action": "SOURCE_SIGNED", "commit": entry["new"]})
        return out


__all__ = ["RECORD", "SourceSigning", "own_records", "statements"]
