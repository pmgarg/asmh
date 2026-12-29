"""The signed statement of a merge, and the chain of them that a release rests on (CR-0131, proposed; NFR-SE-09, SLSA Source L3; K3 section 10).

A typed verification record of the kind "source provenance", signed by the verification controller with the project's key. It keeps two things apart:

* ``verified``: what the verification controller established itself: the commit, its tree, its parents, the merged candidate, that the tree is
  its own merge of the two, the exact integration attempt that verified this merge, and all evidence that is mandatory for it;
* ``observed``: the integration controller's word, taken from the event log: that the protected branch of this repository moved to the commit.

``follows`` names the statement before it by digest. :func:`merge_chain` walks from the exact released commit back to the source baseline that the
owner authorised (`source_baseline` of the signed trust record) and refuses a gap, a circle, a fork, another project, repository or branch, revoked
evidence and another signer. Entries of the log from before this kind of record are no statements: the chain has a gap there, and only the owner
ends it, with a new signed baseline.

A true older statement can be shown instead of the newest one. So the service also answers which one is the head of its ledger, for one operation of the
asker: ``LATEST``, :func:`latest_statement`. The asker makes the operation's id itself, at random, right before it needs the answer, and takes one answer to it; so
an answer that was issued earlier establishes nothing, however young it is. A merge that was never shown to the service is not in that answer.

``records`` everywhere: an asmh.thread EvidenceVerifier that opens a statement for one project (asmh.release BuildRecords.statement)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from functools import lru_cache
from importlib import resources
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, record_digest, thaw, utc_of
from asmh.schemas import k5, validator_for
from asmh.security.signer import SOURCE_KIND, SOURCE_SCHEMA, TYPED_RECORD_PREDICATE

FORMAT, MERGE, LATEST = "asmh-source-provenance/1", "MERGE", "LATEST"
SETTLED = ("CONFIRMED", "RECONCILED")                # the states of a merge intent whose merge was seen as present
SIGNER = "asmh-verification-controller"
OPERATION = re.compile(r"[a-z]{3}_[0-9a-f]{32}\Z")   # of the asker of a LATEST, used once
MAX_AGE, CLOCK_SKEW = timedelta(hours=1), timedelta(minutes=5)


@lru_cache(maxsize=1)
def _form() -> Any:
    return validator_for(json.loads(resources.files("asmh.schemas").joinpath("overlays", "CR-0131.source-provenance.schema.json").read_text(
        encoding="utf-8")), registry=k5().registry)


def source_statements_required(policy: Mapping[str, Any]) -> bool:
    """Whether the trust policy in force knows the signed statement. Before that the log alone is checked, and Source L3 is claimed by nobody."""
    return SOURCE_KIND in (policy.get("typed_record_schemas") or ())


def _problem(record: Any) -> str | None:
    bad = sorted(_form().iter_errors(record), key=lambda e: list(map(str, e.path)))
    return f"{'.'.join(map(str, bad[0].path))}: {bad[0].message}"[:300] if bad else None


def source_statement(record: Mapping[str, Any]) -> dict[str, Any]:
    """The in-toto statement of a record, in the form of every typed verification record (asmh/verify/typed_records.py)."""
    rec = thaw(dict(record))
    if why := _problem(rec):
        raise ValidationError(f"no source provenance: {why}")
    bindings = {"project_id": rec["project_id"]}
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": n, "digest": {"sha256": record_digest(x).split(":", 1)[1]}} for n, x in ((f"record:{SOURCE_SCHEMA}", rec), ("bindings", bindings))],
            "predicateType": TYPED_RECORD_PREDICATE, "predicate": {"artifact_schema": SOURCE_SCHEMA, "record": rec, "bindings": bindings}}


def _opened(envelope: Mapping[str, Any], records: Any, project_id: str, kind: str) -> dict[str, Any]:
    """The record of a statement that the verification controller signed for this project."""
    if records.record_signers.get(TYPED_RECORD_PREDICATE) != frozenset({SIGNER}):
        raise PolicyDenied(f"the trust policy lets others than {SIGNER} sign such a record")
    try:
        st = records.statement(envelope, project_id)
        rec = st["predicate"]["record"]
        if st["predicateType"] != TYPED_RECORD_PREDICATE or st != source_statement(rec) or rec["kind"] != kind:
            raise ValidationError(f"it is no {kind} statement of source provenance")
    except AsmhError as e:
        raise PolicyDenied(f"no signed source provenance: {e.detail}"[:600]) from None
    except (KeyError, TypeError, AttributeError):
        raise PolicyDenied("no signed source provenance: the statement has another form") from None
    if rec["project_id"] != project_id:
        raise PolicyDenied(f"the source provenance is of the project {rec['project_id']}, not {project_id}")
    return rec


def merge_statement(envelope: Mapping[str, Any], records: Any, *, project_id: str) -> dict[str, Any]:
    """The record of one signed merge, or PolicyDenied. What it says of itself agrees; whether it is the right merge is :func:`merge_chain`'s."""
    rec = _opened(envelope, records, project_id, MERGE)
    v, o, f = rec["verified"], rec["observed"], rec["follows"]
    if v["parents"][0] != v["old"] or o["moved"] != {"from": v["old"], "to": v["commit"]}:
        raise PolicyDenied(f"the move of {rec['branch']} that was observed is not the merge {v['commit'][:12]} that was verified")
    if f is not None and f["commit"] != v["old"]:
        raise PolicyDenied(f"the statement of {v['commit'][:12]} follows another commit than its parent")
    return rec


def source_evidence(rec: Mapping[str, Any]) -> set[str]:
    """The ids of all evidence that a merge rests on."""
    return {e["id"] for part in ("evidence", "mandatory") for e in rec["verified"][part]}


def same_repository(name: str, source: str) -> bool:
    """Whether the name under which merges are recorded ("owner/name", or the last part alone, or the whole address) is that of the owner's `source_repository`."""
    parts = [x for x in urlsplit(str(source)).path.removesuffix(".git").split("/") if x]
    mine = [x for x in str(name).split("/") if x]
    return bool(mine) and (name == source or [x.casefold() for x in parts[-len(mine):]] == [x.casefold() for x in mine])


def merge_chain(envelopes: Iterable[Mapping[str, Any]], records: Any, *, project_id: str, branch: str, repository: str, commit: str, baseline: str | None,
                tree: str | None = None, revoked: Iterable[str] = ()) -> list[dict[str, Any]]:
    """The merges from the owner's ``baseline`` (without it) to exactly ``commit``, the oldest first, or PolicyDenied. ``revoked``: ids of evidence."""
    if baseline is None:
        raise PolicyDenied("OWNER: no source baseline is authorised, so the signed provenance has no beginning (the project's signed trust record names it)")
    gone, mine = set(revoked), {}
    for envelope in envelopes:
        rec = merge_statement(envelope, records, project_id=project_id)
        if mine.setdefault(rec["verified"]["commit"], rec) != rec:
            raise PolicyDenied(f"two different signed statements are about the commit {rec['verified']['commit']}")
    out: list[dict[str, Any]] = []
    at, expected = commit, None
    while at != baseline:
        rec = mine.pop(at, None)                                       # taken once: a circle ends as a gap
        if rec is None:
            raise PolicyDenied(f"the revision {at} of {branch} has no signed source provenance; an entry of the log without a signature is none. "
                               f"The chain goes from {commit[:12]} back to the owner's baseline {baseline[:12]} without a gap")
        v, o = rec["verified"], rec["observed"]
        bad = [why for why, wrong in (
            (f"is about the branch {rec['branch']}", rec["branch"] != branch), (f"is about the repository {o['repository']}", not same_repository(o["repository"], repository)),
            (f"names the tree {v['tree']}", not out and tree is not None and v["tree"] != tree),
            ("is not the one that the next statement follows", expected is not None and record_digest(rec) != expected),
            (f"rests on evidence that was revoked: {sorted(gone & source_evidence(rec))}", bool(gone & source_evidence(rec)))) if wrong]
        if bad:
            raise PolicyDenied(f"the signed source provenance of {at} {bad[0]}")
        out.append(rec)
        at = v["old"]
        if at != baseline and rec["follows"] is None:
            raise PolicyDenied(f"the signed source provenance of {v['commit']} follows no other one, and its parent {at} is not the owner's baseline")
        expected = None if rec["follows"] is None else rec["follows"]["digest"]
    if not out:
        raise PolicyDenied("nothing was merged after the owner's baseline")
    return out[::-1]


def latest_statement(envelope: Mapping[str, Any], records: Any, *, project_id: str, branch: str, repository: str, operation: str, now: datetime,
                     max_age: timedelta = MAX_AGE) -> dict[str, Any] | None:
    """{commit, digest, sequence} of the merge that was signed last, None: none was. ``operation``: the one that the caller made for this very use; the answer to
    another one is refused, and so is one that is older than ``max_age``, which is an upper limit and no permission to use an answer again."""
    rec = _opened(envelope, records, project_id, LATEST)
    if rec["branch"] != branch or not same_repository(rec["repository"], repository):
        raise PolicyDenied(f"the answer is about {rec['branch']} of {rec['repository']}")
    if not isinstance(operation, str) or rec["operation"] != operation:
        raise PolicyDenied("the answer about the newest signed merge was given for another operation: ask again")
    at = utc_of(rec["signed_at"])
    if at is None or not now - max_age <= at <= now + CLOCK_SKEW:
        raise PolicyDenied(f"the answer about the newest signed merge is of {rec['signed_at']}: ask again")
    return rec["latest"]


__all__ = ["LATEST", "MERGE", "OPERATION", "SETTLED", "latest_statement", "merge_chain", "merge_statement", "same_repository", "source_evidence", "source_statement", "source_statements_required"]
