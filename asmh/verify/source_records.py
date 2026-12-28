"""What the verification controller establishes about a merge before it signs its source provenance (CR-0131, proposed; NFR-SE-09), the same in its own
service (asmh/verify/controller_source.py) and on a plane that signs itself (:class:`SourceSigner`).

``claim`` is the integration controller's word about one settled merge, from its entry in the event log. Everything about the commits is read here
from the commits; what remains of the claim stands under ``observed`` in the statement. A difference is signed by nobody."""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, canonical_json, record_digest, thaw
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, INTEGRATION_CONTROLLER, SETTLED, source_statement, source_statements_required
from asmh.verify.controller_constraints import git, merged_tree

SIGNER = "asmh-verification-controller"
CLAIM = {"repository": str, "branch": str, "old": str, "new": str, "candidate": str, "tree": str, "parents": (list, tuple), "merge_request": str, "intent_id": str,
         "intent_state": str, "gate_evidence": (list, tuple), "policy_version": (str, int), "trust_policy": str, "at": str, "log_record": Mapping}
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DECIDED = ("PASS", "UNVERIFIABLE")                   # of a run of the tree, as for its trace: not FAIL, and what was open stands in the gates


def second(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def claim_of(claim: Any, policy: Mapping[str, Any]) -> dict[str, Any]:
    """The claim, complete and about a settled merge that was made under the trust policy in force."""
    if not isinstance(claim, Mapping) or set(claim) != set(CLAIM) or not all(isinstance(claim[k], t) for k, t in CLAIM.items()):
        raise ValidationError(f"a merge is named with exactly {sorted(CLAIM)}")
    c = thaw(dict(claim))
    if not source_statements_required(policy):
        raise PolicyDenied("the trust policy in force knows no signed source provenance (CR-0131)")
    if c["intent_state"] not in SETTLED:
        raise PolicyDenied(f"the merge intent {c['intent_id']} is {c['intent_state']}: only a merge that is CONFIRMED, or RECONCILED as present, is signed")
    if c["trust_policy"] != record_digest(dict(policy)):
        raise PolicyDenied("the merge was made under another trust policy: an entry from before is not signed later (the owner authorises a new source baseline)")
    return c


def merge_facts(repo: Path, claim: Mapping[str, Any]) -> dict[str, Any]:
    """{commit, tree, parents, old, candidate} as the commits themselves say, or PolicyDenied."""
    commit, old, candidate = claim["new"], claim["old"], claim["candidate"]
    if not all(COMMIT.match(x) for x in (commit, old, candidate)):
        raise ValidationError("a commit is named by its full id")
    r = git(repo, "rev-list", "--parents", "-n", "1", commit, "--")
    line = r.stdout.decode().split()
    if r.returncode or not line or line[0] != commit:
        raise PolicyDenied(f"the commit {commit[:12]} was not handed over")
    parents, tree = line[1:], git(repo, "rev-parse", f"{commit}^{{tree}}").stdout.decode().strip()
    if len(parents) != 2 or parents[0] != old:
        raise PolicyDenied(f"the old commit {old[:12]} is not the first of the two parents of {commit[:12]}: {[p[:12] for p in parents]}")
    if (own := merged_tree(repo, old, candidate)) != tree:
        raise PolicyDenied(f"the candidate {candidate[:12]} merged into {old[:12]} is the tree {own[:12]} here, and {commit[:12]} holds {tree[:12]}")
    # the host may have brought the candidate up to date with the branch first: then the second parent is that merge, of the same tree
    if parents[1] != candidate and (git(repo, "merge-base", "--is-ancestor", candidate, parents[1]).returncode
                                    or git(repo, "rev-parse", f"{parents[1]}^{{tree}}").stdout.decode().strip() != tree):
        raise PolicyDenied(f"the second parent of {commit[:12]} is not the verified candidate {candidate[:12]}")
    if (list(claim["parents"]), claim["tree"]) != (parents, tree):
        raise PolicyDenied(f"the log says another tree or other parents of {commit[:12]} than the commit itself")
    return {"commit": commit, "tree": tree, "parents": parents, "old": old, "candidate": candidate}


def evidence_facts(claim: Mapping[str, Any], shown: Sequence[Mapping[str, Any]], revoked: Iterable[str], project: str) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """({id, digest} of each record that the merge rested on, the policy bundle they were made under). ``shown``: the records, whose signature is
    verified. Each is a PASS about exactly the candidate, that nobody revoked, and none of the claim is missing."""
    gone, rows, bundles = set(revoked), {}, []
    for rec in shown:
        why = [w for w, bad in (("it is of another project", rec["project_id"] != project), ("it was revoked", rec["id"] in gone), ("it is no PASS", rec["result"]["outcome"] != "PASS"),
                                ("it is about another commit", rec["subject"].get("source_commit") != claim["candidate"])) if bad]
        if why:
            raise PolicyDenied(f"the evidence {rec['id']} does not carry the merge {claim['new'][:12]}: {'; '.join(why)}")
        rows[rec["id"]] = record_digest(rec)
        bundles += [b] if (b := dict(rec["policy_bundle"])) not in bundles else []
    if not rows or set(rows) != set(claim["gate_evidence"]):
        raise PolicyDenied(f"the merge {claim['new'][:12]} rested on {sorted(claim['gate_evidence'])[:20]}, and shown were {sorted(rows)[:20]}")
    if len(bundles) != 1 or bundles[0]["version"] != claim["policy_version"]:
        raise PolicyDenied(f"the evidence was made under the policy bundles {[b['version'] for b in bundles]}, the merge under {claim['policy_version']}")
    return [{"id": i, "digest": d} for i, d in sorted(rows.items())], bundles[0]


def follows(before: Sequence[Mapping[str, Any]], facts: Mapping[str, Any], branch: str, repository: str) -> tuple[int, dict[str, str] | None, dict[str, Any] | None]:
    """(the number of the next statement, what it follows, the statement of this very commit when there is one already). ``before``: the records signed
    for the project, oldest first. A branch only moves forward: two merges onto one commit, or one onto an older merge, are not signed."""
    mine = [r for r in before if (r["branch"], r["observed"]["repository"]) == (branch, repository)]
    same = next((r for r in mine if r["verified"]["commit"] == facts["commit"]), None)
    if same is not None:
        return same["sequence"], same["follows"], dict(same)
    last = mine[-1] if mine else None
    if any(r["verified"]["old"] == facts["old"] for r in mine) or last is not None and facts["old"] in {r["verified"]["commit"] for r in mine[:-1]}:
        raise PolicyDenied(f"another merge onto {facts['old'][:12]} was signed before: the branch {branch} only moves forward")
    joins = last is not None and last["verified"]["commit"] == facts["old"]
    return 1 if last is None else last["sequence"] + 1, {"commit": facts["old"], "digest": record_digest(last)} if joins else None, None


def statement_record(project: str, claim: Mapping[str, Any], facts: Mapping[str, Any], *, evidence: tuple[list[dict[str, str]], dict[str, Any]],
                     runs: Sequence[Mapping[str, Any]], before: Sequence[Mapping[str, Any]], at: str) -> dict[str, Any]:
    if not runs or runs[-1]["outcome"] not in DECIDED:
        raise PolicyDenied(f"the verification controller has no own run of exactly the tree {facts['tree'][:12]} that did not fail: {[r['outcome'] for r in runs][-5:]}")
    number, link, same = follows(before, facts, claim["branch"], claim["repository"])
    if same is not None:
        return same                                                                     # asked again: the same words, signed again
    return {"format": "asmh-source-provenance/1", "kind": "MERGE", "project_id": project, "branch": claim["branch"], "sequence": number, "signed_at": at,
            "verified": {**facts, "evidence": evidence[0], "tree_runs": [{"run": str(r["attempt"]), "outcome": str(r["outcome"])} for r in runs]},
            "observed": {"by": INTEGRATION_CONTROLLER, "repository": claim["repository"], "moved": {"from": claim["old"], "to": claim["new"]},
                         "merge_request": claim["merge_request"], "intent": {"id": claim["intent_id"], "state": claim["intent_state"]}, "at": claim["at"],
                         "log_record": dict(claim["log_record"])},
            "follows": link, "policy": {"bundle": evidence[1], "trust_policy": claim["trust_policy"]}}


def latest_record(project: str, branch: str, repository: str, before: Sequence[Mapping[str, Any]], at: str) -> dict[str, Any]:
    mine = [r for r in before if (r["branch"], r["observed"]["repository"]) == (branch, repository)]
    return {"format": "asmh-source-provenance/1", "kind": "LATEST", "project_id": project, "branch": branch, "repository": repository, "signed_at": at,
            "latest": {"commit": mine[-1]["verified"]["commit"], "digest": record_digest(mine[-1]), "sequence": mine[-1]["sequence"]} if mine else None}


def signed(signing: Any, record: Mapping[str, Any]) -> dict[str, Any]:
    return signing.sign(SIGNER, canonical_json(source_statement(record)), IN_TOTO_PAYLOAD_TYPE)


class SourceSigner:
    """The same on a plane that signs itself: `signing`: the verification controller's session; `store`: its evidence store; `runs(tree, merge request)`: its
    recorded runs of the tree; `before()`: the records signed so far, whose signature the caller verified."""

    def __init__(self, project_id: str, signing: Any, *, store: Any, policy: Mapping[str, Any], runs: Callable[[str, str], Sequence[Mapping[str, Any]]],
                 before: Callable[[], Sequence[Mapping[str, Any]]], now: Callable[[], datetime]):
        self.project_id, self.signing, self.store, self.policy, self.runs, self.before, self.now = project_id, signing, store, policy, runs, before, now

    def merge(self, repo: Path, claim: Mapping[str, Any]) -> dict[str, Any]:
        c = claim_of(claim, self.policy)
        facts = merge_facts(repo, c)
        shown = [self.store.get(i) for i in sorted(set(c["gate_evidence"]))]
        return signed(self.signing, statement_record(
            self.project_id, c, facts, evidence=evidence_facts(c, shown, self.store.revoked_ids(), self.project_id), runs=self.runs(facts["tree"], c["merge_request"]),
            before=self.before(), at=second(self.now())))

    def latest(self, branch: str, repository: str) -> dict[str, Any]:
        return signed(self.signing, latest_record(self.project_id, branch, repository, self.before(), second(self.now())))


__all__ = ["CLAIM", "SourceSigner", "claim_of", "evidence_facts", "latest_record", "merge_facts", "second", "signed", "statement_record"]
