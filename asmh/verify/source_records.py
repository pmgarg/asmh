"""What the verification controller establishes about a merge before it signs its source provenance (CR-0131, proposed; NFR-SE-09), the same in its own
service (asmh/verify/controller_source.py) and on a plane that signs itself (:class:`SourceSigner`).

``claim`` is the integration controller's word about one settled merge, from its entry in the event log. Everything about the commits is read here
from the commits; what remains of the claim stands under ``observed`` in the statement. A difference is signed by nobody.

A merge is signed for its exact integration attempt and its complete mandatory evidence (:func:`complete`). What is mandatory comes from what is approved
(:class:`Must`) and what there is from the signer's own records (:class:`Held`), never from a list that the control plane chose."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, canonical_json, record_digest, thaw
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, INTEGRATION_CONTROLLER, OPERATION, SETTLED, same_repository, source_evidence, source_statement, source_statements_required
from asmh.verify.controller_constraints import git, merged_tree
from asmh.verify.obligations import cli_only_criteria

SIGNER = "asmh-verification-controller"
CLAIM = {"repository": str, "branch": str, "old": str, "new": str, "candidate": str, "tree": str, "parents": (list, tuple), "merge_request": str, "intent_id": str,
         "intent_state": str, "gate_evidence": (list, tuple), "policy_version": (str, int), "trust_policy": str, "at": str, "log_record": Mapping,
         "task": str, "integration": Mapping}
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DECIDED = ("PASS", "UNVERIFIABLE")                   # of the integration run, as merge_tree_passes: not FAIL, and what was open stands in the gates
GATES = ("ARC-1", "ARC-3", "QLT-1")                  # what is evaluated on every merge tree before the merge (asmh.sched.phase2_gates.ITEMS)
CANDIDATE, MERGE, CONSTRAINTS, PRODUCT = "CANDIDATE", "MERGE", "CONSTRAINTS", "PRODUCT"
RUNNABLE = frozenset({"UI_VIEW", "API_OPERATION", "CLI_COMMAND", "JOB", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "HARDWARE_INTERFACE", "DATA_PIPELINE_STAGE", "LIBRARY_API"})


@dataclass(frozen=True)
class Must:
    """What a merge of the task needs by what is approved. `obligations`: obligation -> its criteria that protected tests show; `journeys`: (obligation,
    criterion) that only a journey of the product shows; `constraints`: the accepted constraints that apply; `product`: whether there is a product to run."""
    obligations: Mapping[str, Sequence[str]]
    journeys: Sequence[tuple[str, str]]
    constraints: frozenset[str]
    product: bool


@dataclass(frozen=True)
class Held:
    """What the signer holds itself. `attempt`: {id, run, commit, tree, parents, task, outcome} of the integration attempt that the claim names, None: it
    has none; `later`: the outcomes of its later runs of the same merge; `rows`: its signed evidence as :func:`evidence_row`, the oldest first, with
    the `attempt` it was published for, and `covers` of the constraints; `product`: its newest session of the tree, as a row."""
    must: Must
    attempt: Mapping[str, Any] | None
    later: Sequence[str]
    rows: Sequence[Mapping[str, Any]]
    product: Mapping[str, Any] | None
    bundle: str                                      # digest of the policy bundle in force


def evidence_row(rec: Mapping[str, Any]) -> dict[str, Any]:
    """What an evidence record shows, and of what."""
    subject = rec["subject"]
    return {"id": rec["id"], "record": record_digest(thaw(dict(rec))), "candidate": subject.get("source_commit"), "obligation": rec.get("obligation_id"),
            "shows": (subject.get("gate_item") or {}).get("item") or (subject.get("requirement") or {}).get("criterion_id") or rec.get("scope"),
            "about": sorted(subject.get("artifact_digests") or ()), "outcome": rec["result"]["outcome"], "bundle": rec["policy_bundle"]["digest"]}


def merge_needs(design: Mapping[str, Any], obligations: Mapping[str, Sequence[str]], criteria: Iterable[str], constraints: Iterable[str], *, phase: int) -> Must:
    """`criteria`: of the build task; `obligations`: those that protected tests must show for it."""
    cli, mine = cli_only_criteria(design.get("interfaces"), phase=phase), set(criteria)
    kinds = {i.get("kind") for i in design.get("interfaces") or ()}
    return Must(obligations, sorted((str(o["id"]), str(c)) for o in design.get("test_obligations") or () for c in o.get("criteria") or () if c in cli & mine),
                frozenset(constraints), not kinds or bool(kinds & RUNNABLE))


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


def merge_parents(repo: Path, commit: str) -> tuple[str, list[str]]:
    """(the tree, the parents) of a commit."""
    r = git(repo, "log", "-1", "--format=%T %P", commit, "--")
    if r.returncode or not r.stdout.strip():
        raise PolicyDenied(f"the commit {str(commit)[:12]} was not handed over")
    tree, *parents = r.stdout.decode().split()
    return tree, parents


def complete(claim: Mapping[str, Any], facts: Mapping[str, Any], held: Held, revoked: Iterable[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(the integration attempt that this merge is, every piece of its mandatory evidence), or PolicyDenied. The attempt ran the prospective merge of exactly
    these two commits for this task; another run that met the same tree is none. Of each piece the newest that nobody revoked decides."""
    said, a, gone = claim["integration"], held.attempt, set(revoked)
    if a is None or a["id"] != said.get("attempt_id"):
        raise PolicyDenied(f"the verification controller has no own integration attempt {said.get('attempt_id')} of the merge {facts['commit'][:12]}")
    bad = [why for why, wrong in (
        (f"ran the commit {a['commit'][:12]}, and the merge names {str(said.get('commit'))[:12]}", a["commit"] != said.get("commit")),
        (f"ran the tree {str(a['tree'])[:12]}", a["tree"] != facts["tree"]),
        (f"ran a commit with the parents {[p[:12] for p in a['parents']]}: it is no merge of {facts['candidate'][:12]} into {facts['old'][:12]}",
         list(a["parents"]) != [facts["old"], facts["candidate"]]),
        (f"was for the task {a['task']}, not {claim['task']}", a["task"] != claim["task"]),
        (f"ended {a['outcome']}", a["outcome"] not in DECIDED),
        (f"was followed by a run of the same merge that ended {[x for x in held.later if x not in DECIDED][:3]}", any(x not in DECIDED for x in held.later))) if wrong]
    if bad:
        raise PolicyDenied(f"the integration attempt {a['id']} {bad[0]}")
    tree, out, open_ = record_digest({"git_tree": facts["tree"]}), [], []

    def take(what: str, on: str, rows: Iterable[Mapping[str, Any]], allowed: Sequence[str] = ("PASS",)) -> None:
        r = next((r for r in reversed(list(rows)) if r["id"] not in gone), None)
        if r is None:
            open_.append(f"{what} on the {on.lower()}: none")
        elif r["outcome"] not in allowed:
            open_.append(f"{what} on the {on.lower()}: {r['outcome']} in {r['id']}")
        elif r["bundle"] not in (None, held.bundle):
            open_.append(f"{what} on the {on.lower()}: {r['id']} was made under another policy bundle than the one in force")
        else:
            out.append({"shows": what, "on": on, "id": r["id"], "digest": r["record"], "outcome": r["outcome"]})
    mine = [r for r in held.rows if r["candidate"] == facts["candidate"]]
    own = [r for r in held.rows if r["attempt"] == a["id"] and r["candidate"] == a["commit"]]
    for o, criteria in sorted(held.must.obligations.items()):
        for c in criteria:
            for on, rows in ((CANDIDATE, mine), (MERGE, own)):
                take(f"{o}#{c}", on, [r for r in rows if (r["obligation"], r["shows"]) == (o, c)])
    for o, c in held.must.journeys:
        take(f"{o}#{c}", CANDIDATE, [r for r in mine if (r["obligation"], r["shows"]) == (o, c)])
    on_tree = [r for r in mine if r["about"] == [tree]]
    for item in GATES:
        take(item, MERGE, [r for r in on_tree if r["shows"] == item], DECIDED)
    if held.must.constraints:
        take(CONSTRAINTS, MERGE, [r for r in on_tree if r["shows"] == CONSTRAINTS and held.must.constraints <= set(r.get("covers") or ())])
    if held.must.product:
        take(PRODUCT, MERGE, [held.product] if held.product else [])
    if open_ or not held.must.obligations and not held.must.journeys:
        raise PolicyDenied(f"the mandatory evidence of the merge {facts['commit'][:12]} is not complete: {'; '.join(open_[:12]) or 'the task has no obligation'}")
    return {"attempt": a["id"], "run": a["run"], "commit": a["commit"], "task": a["task"], "outcome": a["outcome"]}, out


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
                     whole: tuple[dict[str, Any], list[dict[str, Any]]], before: Sequence[Mapping[str, Any]], at: str) -> dict[str, Any]:
    """``whole``: of :func:`complete`."""
    number, link, same = follows(before, facts, claim["branch"], claim["repository"])
    if same is not None:
        return same                                                                     # asked again: the same words, signed again
    return {"format": "asmh-source-provenance/1", "kind": "MERGE", "project_id": project, "branch": claim["branch"], "sequence": number, "signed_at": at,
            "verified": {**facts, "evidence": evidence[0], "integration": whole[0], "mandatory": whole[1]},
            "observed": {"by": INTEGRATION_CONTROLLER, "repository": claim["repository"], "moved": {"from": claim["old"], "to": claim["new"]},
                         "merge_request": claim["merge_request"], "intent": {"id": claim["intent_id"], "state": claim["intent_state"]}, "at": claim["at"],
                         "log_record": dict(claim["log_record"])},
            "follows": link, "policy": {"bundle": evidence[1], "trust_policy": claim["trust_policy"]}}


def latest_record(project: str, branch: str, repository: str, operation: str, before: Sequence[Mapping[str, Any]], revoked: Iterable[str], at: str) -> dict[str, Any]:
    """The head of the ledger for one operation of the asker. Evidence that was revoked under the newest merge, or under one that it follows, ends the
    authority of all of them: then nothing is stated."""
    if not isinstance(operation, str) or not OPERATION.match(operation):
        raise ValidationError("the newest merge is asked for by one operation of the asker: three letters, an underscore and 32 hexadecimal digits")
    # by the owner's address of the repository too: another spelling of the same one is not answered with "none was merged" (CR-0130, asmh.release.source_proof)
    mine, gone = [r for r in before if r["branch"] == branch and same_repository(r["observed"]["repository"], repository)], set(revoked)
    for r in reversed(mine):
        if bad := sorted(gone & source_evidence(r)):
            raise PolicyDenied(f"the merge {r['verified']['commit'][:12]} rests on evidence that was revoked: {bad[:5]}. No source of {branch} is stated as the newest one")
        if r["follows"] is None:
            break
    return {"format": "asmh-source-provenance/1", "kind": "LATEST", "project_id": project, "branch": branch, "repository": repository, "operation": operation, "signed_at": at,
            "latest": {"commit": mine[-1]["verified"]["commit"], "digest": record_digest(mine[-1]), "sequence": mine[-1]["sequence"]} if mine else None}


def signed(signing: Any, record: Mapping[str, Any]) -> dict[str, Any]:
    return signing.sign(SIGNER, canonical_json(source_statement(record)), IN_TOTO_PAYLOAD_TYPE)


class SourceSigner:
    """The same on a plane that signs itself: `signing`: the verification controller's session; `store`: its evidence store; `held(claim, facts, repository)`: the
    :class:`Held` of its own records; `before()`: the records signed so far, whose signature the caller verified."""

    def __init__(self, project_id: str, signing: Any, *, store: Any, policy: Mapping[str, Any], held: Callable[[Mapping[str, Any], Mapping[str, Any], Path], Held],
                 before: Callable[[], Sequence[Mapping[str, Any]]], now: Callable[[], datetime]):
        self.project_id, self.signing, self.store, self.policy, self.held, self.before, self.now = project_id, signing, store, policy, held, before, now
        self.answered: set[str] = set()                                                 # operations; an asker makes a new one each time

    def merge(self, repo: Path, claim: Mapping[str, Any]) -> dict[str, Any]:
        c = claim_of(claim, self.policy)
        facts, gone = merge_facts(repo, c), self.store.revoked_ids()
        shown = [self.store.get(i) for i in sorted(set(c["gate_evidence"]))]
        return signed(self.signing, statement_record(
            self.project_id, c, facts, evidence=evidence_facts(c, shown, gone, self.project_id), whole=complete(c, facts, self.held(c, facts, repo), gone),
            before=self.before(), at=second(self.now())))

    def latest(self, branch: str, repository: str, operation: str) -> dict[str, Any]:
        record = latest_record(self.project_id, branch, repository, operation, self.before(), self.store.revoked_ids(), second(self.now()))
        if operation in self.answered:
            raise PolicyDenied(f"the operation {operation} has its answer already: ask with a new one")
        self.answered.add(operation)
        return signed(self.signing, record)


__all__ = ["CLAIM", "GATES", "Held", "Must", "SourceSigner", "claim_of", "complete", "evidence_facts", "evidence_row", "latest_record", "merge_facts", "merge_needs", "merge_parents", "second",
           "signed", "statement_record"]
