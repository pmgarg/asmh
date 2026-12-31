"""CR-0137 (PROPOSED, not approved: what is signed here counts for no acceptance before the owner's yes). One call, ``release_standing``: which of this service's own
records about a release file are the newest that nobody revoked, what became of the records that an approval binds, and which persons' signed reviews of the
product's source it holds, for one deployment or one way back (FR-RL-03, FR-VR-11, FR-POL-06).

A true older record can be shown in the place of a newer FAIL, and a revocation can be left out. So the deployer asks with a one-time number of its own, and this
service answers from its own ledger, signed, about every check of the file that it ever signed. Of the control plane it takes which file it is and which records an
approval binds; one that this service did not sign is UNKNOWN. A new signature on this answer makes no older record current: of each one it says the policy bundle under
which that record itself was signed, and one of another bundle than the one in force does not stand (K3 sections 3 and 5). It says nothing about approvals: those are
a person's signature, which the deployer reads itself (asmh/release/deploy_permit.py). The reviewers are those of every review whose signature this service verified in this project, also of an attempt that was not
merged and whatever they said: that is never fewer than reviewed the release. Beside them stands who
answered the security review of exactly this commit (CR-0132)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, one_person, record_digest
from asmh.thread.api import EvidenceProducer
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_reviews import PERSON, REVIEWED, scope_problems
from asmh.verify.sign_in_review import ANSWERED
from asmh.verify.signed_evidence import EvidencePublisher

SUITE = "asmh-release-standing"
OPERATION, DIGEST, OBJECT = re.compile(r"dpl_[0-9a-f]{32}"), re.compile(r"sha256:[0-9a-f]{64}"), re.compile(r"[0-9a-f]{40}")
EVIDENCE = re.compile(r"evd_[0-9A-Za-z]{1,40}")
MOST = 2000                                                      # records that one question names


def _policy(entry: Mapping[str, Any]) -> str:
    """The digest of the policy bundle in the signed record itself, not of who asks now; "": the ledger does not say it, so no bundle fits."""
    return str((entry.get("says") or {}).get("bundle") or "")


def void(entries: Sequence[Mapping[str, Any]], policy: str) -> set[tuple[str, str]]:
    """{(run, check)} of the records that were revoked or signed under another policy bundle than ``policy``. What such a run found is signed again under
    no newer bundle: the check itself is made again."""
    revoked = {e["evidence"] for e in entries if e["kind"] == REVOCATION}
    return {(e["run"], e["key"].partition("#")[0]) for e in entries if e["kind"] == "EVIDENCE" and (e["evidence"] in revoked or _policy(e) != policy)}


def newest(entries: Sequence[Mapping[str, Any]], *, commit: str, tree: str, file: str) -> dict[str, dict[str, str]]:
    """{check: {id, outcome, at, policy}} by the ledger, whatever bundle the newest one is of: an older one of the right bundle does not
    hide it. A record of another file of the same commit is of another release and says nothing."""
    revoked = {e["evidence"] for e in entries if e["kind"] == REVOCATION}
    runs = {e["run"] for e in entries if e["kind"] == "GATE" and (e["candidate"], e["tree"]) == (commit, tree) and f"file {file}" in e["taken"]}
    return {e["key"].partition("#")[0]: {"id": e["evidence"], "outcome": (e.get("says") or {}).get("outcome", "UNKNOWN"), "at": e["created_at"],
                                              "policy": _policy(e)}
            for e in entries if e["kind"] == "EVIDENCE" and e["run"] in runs and e["evidence"] not in revoked}


def standing(entries: Sequence[Mapping[str, Any]], ids: Sequence[str], *, commit: str, policy: str) -> dict[str, str]:
    """{evidence id: STANDS | REPLACED | OTHER_POLICY | REVOKED | UNKNOWN}. A record stands when this service signed it about this commit under the bundle ``policy``,
    nobody revoked it and it signed none of the same check since. UNKNOWN: this service signed no such record, or of another commit. A replaced record of another
    bundle is OTHER_POLICY: a way back may rest on a replaced one."""
    revoked, last, about, other = {e["evidence"] for e in entries if e["kind"] == REVOCATION}, {}, {}, set()
    for e in entries:
        if e["kind"] == "EVIDENCE" and e["candidate"] == commit:
            shown = (e["key"].partition("#")[0], *(e.get("says") or {}).get("about", ()))
            about[e["evidence"]] = shown
            if _policy(e) != policy:
                other.add(e["evidence"])
            if e["evidence"] not in revoked:
                last[shown] = e["evidence"]
    return {i: "REVOKED" if i in revoked else "UNKNOWN" if i not in about else "OTHER_POLICY" if i in other
            else "STANDS" if last[about[i]] == i else "REPLACED" for i in ids}


def release_standing(session: Any, *, operation: str, environment: str, commit: str, tree: str, file: str, evidence: Sequence[str], policy_bundle: Mapping[str, str]) -> dict[str, Any]:
    if not all(isinstance(x, str) and rule.fullmatch(x) for x, rule in ((operation, OPERATION), (commit, OBJECT), (tree, OBJECT), (file, DIGEST))) or \
            environment not in ("STAGING", "PRODUCTION") or not isinstance(evidence, (list, tuple)) or not 0 < len(evidence) <= MOST or \
            not all(isinstance(i, str) and EVIDENCE.fullmatch(i) for i in evidence):
        raise ValidationError("the standing of a release is asked for by the number of the deployment, its environment, commit, tree, file and the records that the approval binds")
    if problems := scope_problems(session, policy_bundle):
        raise PolicyDenied("nothing is said about the evidence of this release: " + "; ".join(problems), issues=problems)
    service, key = session.service, f"DEPLOYMENT#{operation}"
    at = datetime.fromtimestamp(service.clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    with session.scope_lock:
        entries = service.entries(session.project)
        if any(e["kind"] == "EVIDENCE" and e["key"] == key for e in entries):
            raise PolicyDenied("this question of the deployer was answered already: single use")
        details = canonical_json({"operation": operation, "environment": environment, "file": file, "newest": newest(entries, commit=commit, tree=tree, file=file),
                                  "evidence": standing(entries, evidence, commit=commit, policy=str(policy_bundle["digest"])),
                                  "reviewers": sorted({one_person(e["person"]) for e in entries if e["kind"] in (PERSON, REVIEWED)
                                                       or (e["kind"], e.get("candidate")) == (ANSWERED, commit)})}).decode()
        publisher = EvidencePublisher(EvidenceProducer(session.signing), None, session.project, lambda: at, dict(policy_bundle), session.harness_version)
        record = publisher.tree_record(
            scope="GATE_ITEM", gate_item={"gate": "OPERATIONS", "item": "STANDING"}, commit=commit, tree=tree, outcome="PASS",
            suite={"suite_id": SUITE, "digest": record_digest({"suite": SUITE, "evidence": sorted(evidence)})}, environment_digest=record_digest(session.verification_identity()),
            details=details, logs_digest=bytes_digest(details.encode()))
        record["result"]["details"] = details                    # whole: a word on 70 records is longer than what a check says of itself, and half of it would read as nothing
        envelope = publisher.producer.produce(record)
        session.signed_evidence(run=operation, attempt=operation, key=key, candidate=commit, envelope=envelope, bundle=policy_bundle, created_at=at)
    return envelope


CALLS = {"release_standing": release_standing}
__all__ = ["CALLS", "SUITE", "newest", "release_standing", "standing", "void"]
