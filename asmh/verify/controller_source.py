"""The signed source provenance of merges in the verification controller's service (CR-0131, proposed; NFR-SE-09). One job, ``source_provenance``, about one
settled merge, and one call, ``latest_source``: which merge was signed here last.

The service takes from the control plane that the protected branch of the repository moved, and when, and by which merge request and intent; the statement
says so. The commit, its tree and its parents it reads from the commits that were handed over; the evidence must be its own, by its own ledger; the
runs of the tree are those of its own log. What it signed stands in its ledger in full: the next statement follows it, a repeated question gets the same
words, and the answer about the newest one is no word of the control plane."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, documents, record_digest
from asmh.security.api import TRUST_FILE, source_statements_required, verified_trust_policy
from asmh.verify import source_records as S
from asmh.verify.controller_orders import REVOCATION

SOURCE = "SOURCE"


def _policy() -> dict[str, Any]:
    return verified_trust_policy(documents.read(TRUST_FILE, "the trust policy"))


def _before(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [e["record"] for e in entries if e["kind"] == SOURCE]


def _own(entries: Sequence[Mapping[str, Any]], shown: Sequence[Any]) -> tuple[list[dict[str, Any]], set[str]]:
    """(the records of the envelopes, each signed here by the ledger; the ids that were revoked)."""
    mine = {e["envelope"] for e in entries if e["kind"] == "EVIDENCE"}
    if any(record_digest(x) not in mine for x in shown):
        raise PolicyDenied("a merge rests on evidence that this service signed, never on another record")
    return [json.loads(base64.b64decode(x["payload"]))["predicate"] for x in shown], {e["evidence"] for e in entries if e["kind"] == REVOCATION}


def source_provenance(session: Any, job: Any, *, repository: str, claim: Mapping[str, Any], evidence: Sequence[Any]) -> dict[str, Any]:
    service, c = session.service, S.claim_of(claim, _policy())
    facts = S.merge_facts(session.repository(repository), c)
    runs = [{"attempt": e["run"], "outcome": e["outcome"]} for e in service.details.read(session.project) if e.get("tree") == facts["tree"]]
    with session.scope_lock:
        entries = service.entries(session.project)
        shown, revoked = _own(entries, evidence)
        before = _before(entries)
        record = S.statement_record(session.project, c, facts, evidence=S.evidence_facts(c, shown, revoked, session.project), runs=runs, before=before,
                                    at=S.second(datetime.fromtimestamp(service.clock(), timezone.utc)))
        if record not in before:                                     # there before the signature leaves: no second statement follows the same commit
            service.ledger(session.project, {"kind": SOURCE, "session": session.id, "record": record})
    return S.signed(session.signing, record)


def latest_source(session: Any, *, branch: str, repository: str) -> dict[str, Any]:
    if not source_statements_required(_policy()):
        raise PolicyDenied("the trust policy in force knows no signed source provenance (CR-0131)")
    if not isinstance(branch, str) or not isinstance(repository, str):
        raise ValidationError("the newest merge is asked for by branch and repository")
    return S.signed(session.signing, S.latest_record(session.project, branch, repository, _before(session.service.entries(session.project)),
                                                     S.second(datetime.fromtimestamp(session.service.clock(), timezone.utc))))


CALLS: dict[str, Callable[..., Any]] = {"latest_source": latest_source}
JOBS: dict[str, Callable[..., Any]] = {"source_provenance": source_provenance}
__all__ = ["CALLS", "JOBS", "latest_source", "source_provenance"]
