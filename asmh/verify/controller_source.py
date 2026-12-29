"""The signed source provenance of merges in the verification controller's service (CR-0131, proposed; NFR-SE-09). One job, ``source_provenance``, about one
settled merge, and one call, ``latest_source``: which merge was signed here last.

The service takes from the control plane that the protected branch of the repository moved, and when, and by which merge request and intent; the statement
says so. The commit, its tree and its parents it reads from the commits that were handed over; the evidence must be its own, by its own ledger.

A merge is signed for the exact integration attempt that verified it, a run of this service on the prospective merge of these two commits for this task, and
only when the evidence is complete. The caller names the attempt; which evidence is mandatory the service works out itself from the requirements, the design
and the constraints that persons approved, and it looks every piece up in its own ledger, under the policy bundle of the session's scope. How the build is cut into
tasks is the control plane's word, as for every evidence (asmh/verify/controller_approved.py).

What it signed stands in its ledger in full: the next statement follows it, a repeated question gets the same words, and the answer about the newest one is no
word of the control plane. That answer is given for one operation of the asker, and once; evidence that was revoked in this ledger ends it."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, documents, record_digest
from asmh.security.api import TRUST_FILE, source_evidence, source_statements_required, verified_trust_policy
from asmh.verify import source_records as S
from asmh.verify.controller_approved import PHASE, approved, mandatory
from asmh.verify.controller_constraints import accepted_constraints, applying
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_reviews import scope_problems

SOURCE, ANSWERED = "SOURCE", "SOURCE-ANSWERED"


def _policy() -> dict[str, Any]:
    return verified_trust_policy(documents.read(TRUST_FILE, "the trust policy"))


def _before(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [e["record"] for e in entries if e["kind"] == SOURCE]


def _revoked(entries: Sequence[Mapping[str, Any]]) -> set[str]:
    return {e["evidence"] for e in entries if e["kind"] == REVOCATION}


def _own(entries: Sequence[Mapping[str, Any]], shown: Sequence[Any]) -> tuple[list[dict[str, Any]], set[str]]:
    """(the records of the envelopes, each signed here by the ledger; the ids that were revoked)."""
    mine = {e["envelope"] for e in entries if e["kind"] == "EVIDENCE"}
    if any(record_digest(x) not in mine for x in shown):
        raise PolicyDenied("a merge rests on evidence that this service signed, never on another record")
    return [json.loads(base64.b64decode(x["payload"]))["predicate"] for x in shown], _revoked(entries)


def _must(session: Any, task: str, tasks: Mapping[str, Mapping[str, Any]] | None, accepted: Sequence[Mapping[str, Any]]) -> S.Must:
    """What the merge of the build task needs, by what persons approved."""
    what = approved(session, design=True)
    obligations = mandatory(session, SimpleNamespace(task_kind="IMPLEMENTATION", task_id=task), tasks).obligations
    return S.merge_needs(what.design, obligations, (c for c in tasks[task].get("acceptance_criteria_refs") or () if c in what.criteria),
                         applying(accepted_constraints(session, accepted), what.versions, task, tasks), phase=PHASE)


def _held(session: Any, claim: Mapping[str, Any], facts: Mapping[str, Any], must: S.Must, entries: Sequence[Mapping[str, Any]]) -> S.Held:
    """What this service's own ledger and log hold about the merge."""
    published = [e for e in entries if e["kind"] == "EVIDENCE" and "says" in e]                                  # a line from before says not what it shows
    number = next((e["run"] for e in published if e["attempt"] == claim["integration"].get("attempt_id")), None)
    runs = [{k: r[k] for k in ("run", "candidate", "tree", "parents", "task", "outcome")} for r in session.service.details.read(session.project) if r.get("parents") is not None]
    at = next((n for n, r in enumerate(runs) if r["run"] == number), None)
    same = [r["outcome"] for r in runs[at + 1:] if (r["parents"], r["task"]) == (runs[at]["parents"], runs[at]["task"])] if at is not None else []
    covers = {e["run"]: e["constraints"] for e in entries if e["kind"] == "CONSTRAINTS" and "shipped" not in e and e["target"] == facts["old"]}
    product = next((e for e in reversed(entries) if e["kind"] == "PRODUCT" and e["counts"] and e["tree"] == facts["tree"]), None)
    return S.Held(
        must, None if at is None else {"id": claim["integration"]["attempt_id"], "run": number, "commit": runs[at]["candidate"], "tree": runs[at]["tree"],
                                       "parents": runs[at]["parents"], "task": runs[at]["task"], "outcome": runs[at]["outcome"]},
        same, [{**e["says"], "attempt": e["attempt"], "covers": covers.get(e["run"], ())} for e in published],
        None if product is None else {"id": product["run"], "record": product["result"], "outcome": product["verdict"], "bundle": None}, session.scope["policy_digest"])


def source_provenance(session: Any, job: Any, *, repository: str, claim: Mapping[str, Any], evidence: Sequence[Any], tasks: Mapping[str, Mapping[str, Any]] | None,
                      accepted: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """``claim``: asmh/verify/source_records.py CLAIM; ``evidence``: what the merge decision rested on; ``tasks``: the build tasks in force; ``accepted``: {packet,
    signed} of the owner's acceptance of every constraint."""
    service, c = session.service, S.claim_of(claim, _policy())
    facts = S.merge_facts(session.repository(repository), c)
    with session.scope_lock:
        entries = service.entries(session.project)
        shown, revoked = _own(entries, evidence)
        found = S.evidence_facts(c, shown, revoked, session.project)
        if problems := scope_problems(session, found[1]):
            raise PolicyDenied("no source provenance for this merge: " + "; ".join(problems), issues=problems)
        same = next((r for r in _before(entries) if r["observed"]["log_record"] == c["log_record"] and r["verified"]["commit"] == facts["commit"]), None)
        if same is not None and not source_evidence(same) & revoked:  # asked again after a lost answer: the same words, whatever was approved since
            return S.signed(session.signing, same)
        must = _must(session, c["task"], tasks, accepted)
        entries = service.entries(session.project)                   # an acceptance that was shown now stands there too
        before = _before(entries)
        record = S.statement_record(session.project, c, facts, evidence=found, whole=S.complete(c, facts, _held(session, c, facts, must, entries), revoked), before=before,
                                    at=S.second(datetime.fromtimestamp(service.clock(), timezone.utc)))
        if record not in before:                                     # there before the signature leaves: no second statement follows the same commit
            service.ledger(session.project, {"kind": SOURCE, "session": session.id, "record": record})
    return S.signed(session.signing, record)


def latest_source(session: Any, *, branch: str, repository: str, operation: str) -> dict[str, Any]:
    if not source_statements_required(_policy()):
        raise PolicyDenied("the trust policy in force knows no signed source provenance (CR-0131)")
    if not isinstance(branch, str) or not isinstance(repository, str):
        raise ValidationError("the newest merge is asked for by branch and repository")
    service = session.service
    with session.scope_lock:
        entries = service.entries(session.project)
        record = S.latest_record(session.project, branch, repository, operation, _before(entries), _revoked(entries),
                                 S.second(datetime.fromtimestamp(service.clock(), timezone.utc)))
        if any(e["kind"] == ANSWERED and e["operation"] == operation for e in entries):
            raise PolicyDenied(f"the operation {operation} has its answer already: ask with a new one")
        service.ledger(session.project, {"kind": ANSWERED, "session": session.id, "operation": operation, "latest": record["latest"]})
    return S.signed(session.signing, record)


CALLS: dict[str, Callable[..., Any]] = {"latest_source": latest_source}
JOBS: dict[str, Callable[..., Any]] = {"source_provenance": source_provenance}
__all__ = ["CALLS", "JOBS", "latest_source", "source_provenance"]
