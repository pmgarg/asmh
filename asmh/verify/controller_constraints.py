"""The accepted constraints of a merge tree in the verification controller's service (asmh/verify/controller_service.py): evaluated and signed here
(FR-RQ-09, FR-VR-11; LLD C06.3). The control plane evaluates them too (asmh/sched/phase2_constraints.py); its result is never signed. This service makes
the evaluation again with the same code and signs only its own result, and only when the control plane asks for exactly that one.

What it establishes itself:

* **which constraints are accepted, and their words**: from the owner's signed decision of each approval review. The ledger keeps every one, so none is
  forgotten: one that is left out, or shown in an older version or with other words, ends the call. A newer version replaces an older one.
* **which of them apply**: the rule is asmh.req.constraint_evidence.covers, over the approved versions of the requirements. The caller may name more,
  never fewer.
* **the tree**: this service's own merge of the candidate into the target revision, from the commits that were handed over; what it changes, holds and
  says is read from there.
* **a check that a person makes**: from that person's signed decision about this constraint, this tree and this commit.

What it takes from the control plane, and the signed text says so: which revision the candidate is merged into, how the build is cut into tasks (as for
every evidence), and the tool calls of the task's runs, which only the control plane's log knows (HLD section 8).

Whatever it finds is signed: PASS, FAIL or UNVERIFIABLE. An UNVERIFIABLE one decides nothing: it says that no merge can rest on this evaluation. The
evidence is of one change (P2-IR01): its subject names the candidate commit and the tree, its suite's digest covers the constraints, the task, the
target revision and the runs with their tool calls."""
from __future__ import annotations

import secrets
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, bytes_digest, extract_tree, record_digest, thaw, tree_archive, workdirs
from asmh.thread.api import EvidenceProducer
from asmh.verify.controller_approved import approved
from asmh.verify.controller_reviews import scope_problems, trust
from asmh.verify.signed_evidence import EvidencePublisher

ACCEPTED = "CONSTRAINT"
_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}


def _key(c: Mapping[str, Any]) -> str:
    return f"{c['id']}@{c['version']}"


def person_decided(session: Any, shown: Any, kind: str, record: str, role: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """(the signed decision's body, the record it is about) of an approval review of the subject type ``kind``."""
    from asmh.evals.api import verify_approval_review
    try:
        packet, a = shown["packet"], shown["packet"]["approval"]
        body = verify_approval_review(shown["signed"], packet, trust(session.service))
        about, binds = packet["content"][f"record:{record}/{a['subject']['id']}"], a["binds"]
        if (packet["project_id"], a["project_id"], a["kind"], a["subject"]["type"], a["required_role"]) != (session.project, session.project, "REVIEW", kind, role):
            raise PolicyDenied("it is the decision of another approval")
        if record_digest(binds) != packet["binds_digest"]:
            raise PolicyDenied("its approval names another content than it binds")
        return body, {"about": thaw(about), "binds": thaw(binds)}
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        raise PolicyDenied(f"OWNER: the signed decision about a {kind.replace('_', ' ')} does not count: {type(e).__name__}: {e}"[:600]) from None


def accepted_constraints(session: Any, shown: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """{id@version: constraint} of every constraint in force."""
    service, project = session.service, session.project
    with session.scope_lock:
        known = {e["constraint"]: e["content"] for e in service.entries(project) if e["kind"] == ACCEPTED}
        out: dict[str, dict[str, Any]] = {}
        for s in shown:
            c = _newest(s)
            digest = record_digest({"constraint": c})
            if known.get(_key(c)) not in (None, digest):
                raise PolicyDenied(f"constraint {_key(c)} was accepted with other words")
            if known.get(_key(c)) is None:                                      # taken once: a key that is revoked later takes no constraint away
                body, what = person_decided(session, s, "constraint", "constraint", "owner")
                if body["verdict"] != "APPROVE" or what["binds"] != {"artifact_digests": [digest]} or c.get("project_id") != project:
                    raise PolicyDenied(f"OWNER: the signed decision does not accept constraint {_key(c)} as it is shown")
                service.ledger(project, {"kind": ACCEPTED, "session": session.id, "constraint": _key(c), "content": digest, "decision": record_digest(body),
                                         "person": body["reviewer"]["identity"]})
                known[_key(c)] = digest
            out[_key(c)] = c
        newest: dict[str, int] = {}
        for k in known:
            i, _, v = k.rpartition("@")
            newest[i] = max(newest.get(i, 0), int(v))
        if missing := sorted(k for k in (f"{i}@{v}" for i, v in newest.items()) if k not in out):
            raise PolicyDenied(f"the constraints {missing[:5]} were accepted and are not shown")
        return {k: c for k, c in out.items() if int(c["version"]) == newest[c["id"]]}


def _newest(shown: Any) -> dict[str, Any]:
    """The constraint that an approval review of its record is about: the newest version in it."""
    try:
        versions = shown["packet"]["content"][f"record:constraint/{shown['packet']['approval']['subject']['id']}"]["versions"]
        c = thaw(versions[max(versions, key=int)]["constraint"])
        if not isinstance(c["id"], str) or c["id"] != shown["packet"]["approval"]["subject"]["id"] or not isinstance(c["version"], int):
            raise ValueError("it is about another constraint")
        return c
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise ValidationError(f"an accepted constraint comes as the packet and the owner's signed decision ({type(e).__name__}: {e})"[:300]) from None


def applying(in_force: Mapping[str, Mapping[str, Any]], versions: Mapping[str, int], task: str, tasks: Mapping[str, Mapping[str, Any]], named: Sequence[str] = ()) -> set[str]:
    """The constraints ``in_force`` that apply to the build task, with the members of every composite among them and among those ``named``."""
    from asmh.req import api as RQ
    mine = RQ.constraint_names({"id": task, "criteria": list(tasks[task].get("acceptance_criteria_refs") or ())})
    must = {k for k, c in in_force.items() if RQ.constraint_covers(c, mine, current=lambda i: versions.get(i.split(".", 1)[0]), dead=lambda t: t not in tasks)}
    return must | {f"{m['id']}@{m['version']}" for k in {*must, *named} for m in ((in_force.get(k) or {}).get("relation") or {}).get("members") or ()} & set(in_force)


def _checks(session: Any, shown: Sequence[Mapping[str, Any]], constraints: Mapping[str, Mapping], commit: str, tree: str, target: str) -> dict[str, dict[str, str]]:
    """What persons decided about this change: {id@version: {verdict, ref}}, as the control plane records it."""
    out = {}
    for s in shown:
        body, what = person_decided(session, s, "constraint_check", "constraint_check_request", "reviewer")
        a, c = what["about"], constraints.get(str(what["about"].get("constraint")))
        if c is None or c.get("relation") or c.get("check_kind") not in ("MANUAL", "LLM_JUDGE"):
            raise PolicyDenied(f"no person decides {str(a.get('constraint'))[:80]} here")
        asked = {k: v for k, v in a.items() if k != "project_id"}
        if asked != {"constraint": _key(c), "statement": c["statement"], "tree": tree, "commit": commit, "target": target} or what["binds"] != {"artifact_digests": [record_digest(a)]}:
            raise PolicyDenied(f"the signed check of {_key(c)} is about another tree, commit, target or text")
        out[_key(c)] = {"verdict": "PASS" if body["verdict"] == "APPROVE" else "FAIL", "ref": f"check by {body['reviewer']['identity']}"}
    return out


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=120, env=_ENV)


def merged_tree(repo: Path, target: str, commit: str) -> str:
    """The tree of this service's own merge, as asmh.sched.integration.githost.GitHost.merge_tree makes it."""
    for sha in (target, commit):
        if not isinstance(sha, str) or len(sha) != 40 or git(repo, "cat-file", "-e", f"{sha}^{{commit}}").returncode:
            raise ValidationError(f"the commit {str(sha)[:60]} was not handed over")
    if git(repo, "merge-base", "--is-ancestor", commit, target).returncode == 0:
        raise PolicyDenied(f"the target revision {target[:12]} holds the candidate {commit[:12]} already, so nothing of it would be checked")
    r = git(repo, "merge-tree", "--write-tree", "--name-only", "--no-messages", "-z", target, commit)
    if r.returncode:
        raise PolicyDenied(f"the candidate {commit[:12]} does not merge into {target[:12]} without a conflict")
    return r.stdout.split(b"\0")[0].decode().strip()


def _holds(repo: Path, shipped: Any, tree: str, target: str, own: str) -> None:
    """``shipped`` has the tree ``tree`` and holds the merge of the candidate: a commit on its first-parent history has this service's own merge tree ``own``
    and ``target`` as its first parent, so nobody can name another target under which less would have changed."""
    if not isinstance(shipped, str) or len(shipped) != 40 or git(repo, "cat-file", "-e", f"{shipped}^{{commit}}").returncode:
        raise ValidationError(f"the commit {str(shipped)[:60]} was not handed over")
    if (has := git(repo, "rev-parse", f"{shipped}^{{tree}}").stdout.decode().strip()) != tree:
        raise PolicyDenied(f"the commit {shipped[:12]} holds the tree {has[:12]}, not {str(tree)[:12]}")
    r = git(repo, "log", "--first-parent", "--format=%T %P", shipped)
    if r.returncode or not any(line.split()[:2] == [own, target] for line in r.stdout.decode().splitlines()):
        raise PolicyDenied(f"no merge into {target[:12]} with the tree {own[:12]} is in the history of {shipped[:12]}")


def _calls(calls: Any) -> dict[str, list]:
    ok = isinstance(calls, Mapping) and set(calls) == {"runs", "commands", "network"} and all(isinstance(calls[k], (list, tuple)) for k in calls) and all(
        isinstance(c, Mapping) and isinstance(c.get("seq"), int) for k in ("commands", "network") for c in calls[k]) and all(isinstance(r, str) for r in calls["runs"])
    if not ok:
        raise ValidationError("the tool calls of the task's runs are named as {runs, commands, network}")
    return {k: [thaw(x) for x in calls[k]] for k in calls}


def constraint_evidence(session: Any, job: Any, *, repository: str, commit: str, target: str, tree: str, task: str, tasks: Mapping[str, Mapping[str, Any]] | None,
                        accepted: Sequence[Mapping[str, Any]], checks: Sequence[Mapping[str, Any]], evaluated: Sequence[str], calls: Mapping[str, Any],
                        said: Mapping[str, Any], environment_digest: str, phase: int, native: Any, policy_bundle: Mapping[str, str], created_at: str, shipped: str | None = None) -> dict[str, Any]:
    """The signed CONSTRAINTS evidence of the merge tree ``tree`` of ``commit`` into ``target`` for the build task ``task``.
    ``accepted``, ``checks``: {packet, signed} of the owner's acceptances and of the persons' checks. ``evaluated``: the constraints that the control plane
    evaluated; ``said``: the {outcome, suite, details} it asks evidence for. ``shipped``: a later commit that holds this merge; then ``tree`` is its tree, the
    change is still that of this service's own merge, and the evidence says so and is no evidence of a merge (R31 P13-c)."""
    from asmh.req import api as RQ
    if problems := scope_problems(session, policy_bundle):
        raise PolicyDenied("no evidence for these constraints: " + "; ".join(problems), issues=problems)
    in_force, versions = accepted_constraints(session, accepted), approved(session).versions
    if not isinstance(tasks, Mapping) or task not in tasks:
        raise PolicyDenied(f"task {str(task)[:80]} is none of the build tasks that were shown")
    must = applying(in_force, versions, task, tasks, evaluated)
    if unknown := sorted(set(evaluated) - set(in_force)):
        raise PolicyDenied(f"{unknown[:5]} are no constraints that the owner's signature accepted")
    if left := sorted(must - set(evaluated)):
        raise PolicyDenied(f"the constraints {left[:5]} apply to this task and were not evaluated")
    constraints = sorted((in_force[k] for k in set(evaluated)), key=lambda c: (c["id"], c["version"]))
    repo, facts = session.repository(repository), _calls(calls)
    own = merged_tree(repo, target, commit)
    if shipped is not None:
        _holds(repo, shipped, tree, target, own)
    elif own != tree:
        raise PolicyDenied(f"the candidate merged into {target[:12]} is the tree {own[:12]} here, not {str(tree)[:12]}")
    recorded = _checks(session, checks, {_key(c): c for c in constraints}, commit, tree, target)
    with workdirs.held("constraints", session._sub("verify")) as d:
        root = Path(d) / "tree"
        root.mkdir()
        extract_tree(tree_archive(repo, tree)[0], root, outside=False)
        evidence = RQ.checked_evidence(repo, target=target, tree=own, commit=commit, files=RQ.tree_texts(root), **facts, on=tree)
    found = RQ.constraint_evaluation(constraints, evidence, recorded)
    mine_said = RQ.constraint_statement(found, constraints, task=task, commit=commit, tree=tree, target=target, shipped=shipped,
                                        calls=(called := RQ.constraint_calls(**facts)))
    if {k: said.get(k) for k in ("outcome", "suite", "details")} != {k: mine_said[k] for k in ("outcome", "suite", "details")}:
        raise PolicyDenied(f"this service finds {mine_said['outcome']} for the constraints of tree {tree[:12]}, with other results than the control plane: "
                           f"{RQ.constraint_verdict(found, constraints) or 'every mandatory one passed'}: {mine_said['details']}"[:1000])
    if (env := record_digest(session.verification_identity(phase, native))) != environment_digest:
        raise PolicyDenied(f"the verification environment here is {env}, not {str(environment_digest)[:80]}")
    number = "cons_" + secrets.token_hex(12)
    later = "" if shipped is None else f", as the later commit {shipped} ships it, which is no evidence for a merge"
    aside = sorted(set(in_force) - set(evaluated))
    text = (f"{len(constraints)} accepted constraints on the merge into {target}{later}; not of task {task} as the control plane cut the build: "
            f"{', '.join(aside) or 'none'}; tool calls as the control plane's log has them ({len(facts['commands'])} "
            f"commands of {len(facts['runs'])} runs, {called}): ")
    session.service.ledger(session.project, {
        "kind": "CONSTRAINTS", "session": session.id, "run": number, "candidate": commit, "target": target, "tree": tree, "task": task, "set": mine_said["suite"]["digest"],
        "constraints": [_key(c) for c in constraints], "outcome": mine_said["outcome"], "aside": aside, "calls": called, "persons": {k: r["ref"] for k, r in recorded.items()},
        **({} if shipped is None else {"shipped": shipped})})
    publisher = EvidencePublisher(EvidenceProducer(session.signing), None, session.project, lambda: created_at, dict(policy_bundle), session.harness_version)
    envelope = publisher.producer.produce(publisher.tree_record(
        scope=mine_said["scope"], commit=commit, tree=tree, outcome=mine_said["outcome"], suite=mine_said["suite"], environment_digest=env,
        details=text + mine_said["details"], logs_digest=bytes_digest(mine_said["details"].encode())))
    session.signed_evidence(run=number, attempt=number, key=f"CONSTRAINTS#{tree}" if shipped is None else f"CONSTRAINTS-SHIPPED#{tree}", candidate=commit, envelope=envelope, bundle=policy_bundle, created_at=created_at)
    return envelope


JOBS: dict[str, Callable[..., Any]] = {"constraint_evidence": constraint_evidence}
__all__ = ["JOBS", "accepted_constraints", "applying", "constraint_evidence"]
