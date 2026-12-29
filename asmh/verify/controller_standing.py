"""CR-0137 (PROPOSED, not approved: what is signed here counts for no acceptance before the owner's yes). One call, ``release_standing``: which of this service's own
records about a release file are the newest that nobody revoked, for one deployment (FR-RL-03, FR-VR-11).

A true older record can be shown in the place of a newer FAIL, and a revocation can be left out. So the deployer asks with a one-time number of its own, and this
service answers from its own ledger, signed. Of the control plane it takes the names that are asked about and which file it is; a name that it signed nothing
of is missing in the answer. It says nothing about approvals: those are a person's signature, which the deployer reads itself (asmh/release/deploy_permit.py)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, record_digest
from asmh.thread.api import EvidenceProducer
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_reviews import scope_problems
from asmh.verify.signed_evidence import EvidencePublisher

SUITE = "asmh-release-standing"
OPERATION, DIGEST, OBJECT = re.compile(r"dpl_[0-9a-f]{32}"), re.compile(r"sha256:[0-9a-f]{64}"), re.compile(r"[0-9a-f]{40}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,40}")


def newest(entries: Sequence[Mapping[str, Any]], *, commit: str, tree: str, file: str, names: Sequence[str]) -> dict[str, str]:
    """{name: evidence id} by the ledger. A record of another file of the same commit is of another release and says nothing."""
    revoked = {e["evidence"] for e in entries if e["kind"] == REVOCATION}
    runs = {e["run"] for e in entries if e["kind"] == "GATE" and (e["candidate"], e["tree"]) == (commit, tree) and f"file {file}" in e["taken"]}
    out: dict[str, str] = {}
    for e in entries:
        if e["kind"] == "EVIDENCE" and e["run"] in runs and e["evidence"] not in revoked and (name := e["key"].partition("#")[0]) in names:
            out[name] = e["evidence"]
    return out


def release_standing(session: Any, *, operation: str, environment: str, commit: str, tree: str, file: str, names: Sequence[str], policy_bundle: Mapping[str, str]) -> dict[str, Any]:
    if not all(isinstance(x, str) and rule.fullmatch(x) for x, rule in ((operation, OPERATION), (commit, OBJECT), (tree, OBJECT), (file, DIGEST))) or \
            environment not in ("STAGING", "PRODUCTION") or not isinstance(names, (list, tuple)) or not 0 < len(names) <= 20 or \
            not all(isinstance(n, str) and NAME.fullmatch(n) for n in names):
        raise ValidationError("the standing of a release is asked for by the number of the deployment, its environment, commit, tree, file and the names of the checks")
    if problems := scope_problems(session, policy_bundle):
        raise PolicyDenied("nothing is said about the evidence of this release: " + "; ".join(problems), issues=problems)
    service, key = session.service, f"DEPLOYMENT#{operation}"
    at = datetime.fromtimestamp(service.clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    with session.scope_lock:
        entries = service.entries(session.project)
        if any(e["kind"] == "EVIDENCE" and e["key"] == key for e in entries):
            raise PolicyDenied("this question of the deployer was answered already: single use")
        found = newest(entries, commit=commit, tree=tree, file=file, names=names)
        details = canonical_json({"operation": operation, "environment": environment, "file": file, "newest": found}).decode()
        publisher = EvidencePublisher(EvidenceProducer(session.signing), None, session.project, lambda: at, dict(policy_bundle), session.harness_version)
        envelope = publisher.producer.produce(publisher.tree_record(
            scope="GATE_ITEM", gate_item={"gate": "OPERATIONS", "item": "STANDING"}, commit=commit, tree=tree, outcome="PASS",
            suite={"suite_id": SUITE, "digest": record_digest({"suite": SUITE, "names": sorted(names)})}, environment_digest=record_digest(session.verification_identity()),
            details=details, logs_digest=bytes_digest(details.encode())))
        session.signed_evidence(run=operation, attempt=operation, key=key, candidate=commit, envelope=envelope, bundle=policy_bundle, created_at=at)
    return envelope


CALLS = {"release_standing": release_standing}
__all__ = ["CALLS", "SUITE", "newest", "release_standing"]
