"""What the rule checkers are given of one candidate, and what an evaluation states (LLD C06.3; FR-RQ-09, FR-VR-11). The control plane evaluates with
this (asmh/sched/phase2_constraints.py), and the verification controller's service evaluates again with the same code from its own copy of the commits
before it signs (asmh/verify/controller_constraints.py), so that neither has rules of its own.

* :func:`checked_evidence`: the evidence of one merge tree: what it changes of its target revision, its files, the candidate's commit message, its
  declared dependencies, and the tool calls of the task's runs, which only the control plane's log knows.
* :func:`covers`: whether an accepted constraint applies to a task.
* :func:`verdict_of` and :func:`statement_of`: what an evaluation says, as the merge decision reads it and as its evidence states it."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Collection, Mapping, Sequence

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.repo.api import git_text
from asmh.req.constraint_graph import NOT_READ, NOT_SHOWN, CheckEvidence, diff_evidence

UNREADABLE = "UNREADABLE"             # what the checks lack is not in the tree, which only its builder can change
SUITE = "asmh-constraints"
SHIPPED_SUITE = "asmh-constraints-shipped"           # of a tree that ships later changes too (R31 P13-c); no merge looks for it
MAX_LINKED = 20_000                    # entries reached through links of one tree; past it no link counts as read
_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}


# ----------------------------------------------------------------------------------------------- the tree
def tree_texts(root: Any) -> dict[str, str]:
    """{path: text} of an exported tree (bytes that are not UTF-8 are replaced, in a name escaped as git's listing gives it). A symbolic link is what the running product finds there:
    the text of the file it leads to, or every file below the folder it leads to, under the link's own path. A link that leads nowhere, out of
    the tree or to nothing that can be read is not in the result (:func:`outside` names it)."""
    root = Path(root)
    base, out, linked, steps = root.resolve(), {}, {}, 0

    def below(d: Path, at: str, seen: tuple[Path, ...], into: dict[str, str]) -> None:
        nonlocal steps
        for p in sorted(d.iterdir()):
            name = f"{at}{p.name}"
            steps += into is linked
            if into is linked and steps > MAX_LINKED:                            # the tree's own files are always read
                return
            if p.is_symlink():
                try:
                    to = p.resolve(strict=True)
                except (OSError, RuntimeError):                                  # it leads nowhere, or in a circle
                    continue
                if not to.is_relative_to(base):
                    continue
                if to.is_dir():
                    if to not in seen:                                           # a folder within itself is read once
                        below(to, name + "/", (*seen, to), linked)
                elif to.is_file():
                    linked[name] = to.read_text(encoding="utf-8", errors="replace")
            elif p.is_dir():
                below(p, name + "/", seen, into)
            elif p.is_file():
                into[name] = p.read_text(encoding="utf-8", errors="replace")
    below(root, "", (), out)
    return dict(sorted((git_text(os.fsencode(f)), t) for f, t in (out if steps > MAX_LINKED else {**linked, **out}).items()))


def tree_entries(repo: Any, tree: str) -> list[list[str]]:
    """[mode, type, object, size, path] of every entry of a tree."""
    r = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-l", "-z", tree], capture_output=True, timeout=120, env=_ENV)
    if r.returncode:
        raise ValidationError(f"git ls-tree failed: {git_text(r.stderr)[:300]}")
    return [[*e.split("\t", 1)[0].split(), e.split("\t", 1)[1]] for e in git_text(r.stdout).split("\0") if e]


def outside(repo: Any, tree: str, files: Mapping[str, str]) -> list[str]:
    """What the tree only points at, so that no count of it covers the product: submodules, symbolic links that lead to nothing in the tree
    (``files`` holds what the others lead to, under the link's path) and Git LFS pointers."""
    held = {p[:i] for p in files for i in (*(n for n, c in enumerate(p) if c == "/"), len(p))}
    return [r[4] for r in tree_entries(repo, tree) if r[1] == "commit" or r[0] == "120000" and r[4] not in held] + sorted(
        p for p, t in files.items() if t.startswith("version https://git-lfs.github.com/spec/"))


def commit_message(repo: Any, commit: str) -> str | None:
    r = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%B", commit], capture_output=True,
                       text=True, encoding="utf-8", errors="backslashreplace",
                       timeout=60)
    return r.stdout if r.returncode == 0 else None


def checked_evidence(repo: Any, *, target: str, tree: str, commit: str, files: Mapping[str, str], commands: Sequence[Mapping[str, Any]],
                     network: Sequence[Mapping[str, Any]], runs: Sequence[str], on: str | None = None) -> CheckEvidence:
    """The evidence of the merge tree ``tree`` of ``commit`` into ``target``. ``files``: :func:`tree_texts` of it; ``commands``, ``network``: the tool
    calls of ``runs``, from the control plane's log. ``on``: another tree that holds the change (a release's), whose files these are."""
    deps = None
    if "asmh.deps.json" in files:
        try:
            doc = json.loads(files["asmh.deps.json"])
            deps = {str(e["name"]): str(e["version"]) for e in doc["dependencies"]}
        except (ValueError, KeyError, TypeError):
            deps = None                                                         # unreadable: not collected
    return CheckEvidence(changed=diff_evidence(str(repo), target, tree), files=files, commands=commands, network=network,
                         commit_message=commit_message(repo, commit), unread=outside(repo, on or tree, files), dependencies=deps,
                         source={"DIFF": f"{target}..{tree}", "SOURCE": on or tree, "TRAJECTORY": f"runs {list(runs)}", "COMMIT_MESSAGE": commit,
                                 **({"dependencies": "asmh.deps.json"} if deps is not None else {})})


# ----------------------------------------------------------------------------------------------- which constraints apply
def named_by(task: Mapping[str, Any]) -> set[str]:
    """What a constraint may name to apply to ``task`` ({"id", "requirements": [id@v], "criteria": [id]}): it, its criteria and the requirements of both."""
    criteria = list(task.get("criteria") or [])
    return {task["id"], *(task.get("requirements") or []), *criteria, *(c.split(".", 1)[0] for c in criteria if "." in c)}


def covers(constraint: Mapping[str, Any], mine: Collection[str], *, current: Callable[[str], int | None], dead: Callable[[str], bool]) -> bool:
    """Whether an accepted constraint applies to the task that ``mine`` (:func:`named_by`) describes. No scope, a scope naming a superseded requirement or
    criterion, or a scope naming only tasks that are no more: every task."""
    refs = [(s["id"], s["version"]) for s in constraint.get("applies_to") or []]
    if not refs or any(not i.startswith("tsk_") and current(i) not in (None, v) for i, v in refs):
        return True
    return all(i.startswith("tsk_") and dead(i) for i, _ in refs) or any(i in mine or f"{i}@{v}" in mine for i, v in refs)


# ----------------------------------------------------------------------------------------------- what an evaluation states
def _ref(r: Mapping[str, Any]) -> str:
    return f"{r['constraint']['id']}@{r['constraint']['version']}"


def verdict_of(evaluation: Mapping[str, Any], constraints: Sequence[Mapping[str, Any]]) -> str | None:
    """None: every mandatory check passed; "FAIL"; else why it is undecided."""
    if evaluation.get("strict_all_mandatory") == "PASS":
        return None
    mandatory = {f"{c['id']}@{c['version']}" for c in constraints if str(c.get("priority")).strip().upper() != "PREFERRED"}
    results = evaluation.get("results") or []
    bad = {v: [_ref(r) for r in results if r["verdict"] == v and _ref(r) in mandatory] for v in ("FAIL", "UNVERIFIABLE")}
    if not bad["FAIL"] and (gone := sorted({e for r in results for e in r["evidence"] if r["verdict"] == "UNVERIFIABLE"
                                            and e.startswith((NOT_READ, NOT_SHOWN)) and _ref(r) in mandatory})):
        how = [text for start, text in ((NOT_READ, "put the content into the repository or remove the path"),
                                        (NOT_SHOWN, "run a required command by itself, as a tool call of its own"))
               if any(e.startswith(start) for e in gone)]
        return f"{UNREADABLE}: {gone[:10]}: {'; '.join(how)}"
    return "FAIL" if bad["FAIL"] else f"UNVERIFIABLE: {bad['UNVERIFIABLE'] or evaluation.get('conflicts')}"


def calls_digest(runs: Sequence[str], commands: Sequence[Mapping[str, Any]], network: Sequence[Mapping[str, Any]]) -> str:
    """What the task's runs did, by the control plane's log: the runs and their tool calls that an evaluation was made over."""
    return record_digest({"runs": list(runs), "commands": list(commands), "network": list(network)})


def statement_of(evaluation: Mapping[str, Any], constraints: Sequence[Mapping[str, Any]], *, task: str, commit: str, tree: str, target: str, calls: str,
                 shipped: str | None = None) -> dict[str, Any]:
    """What the evidence of an evaluation says: the same at every call, so a repeat signs nothing twice. ``target``: the revision that ``commit`` was merged
    into; ``calls``: :func:`calls_digest`. The digest of the suite covers both and the task beside the constraints, as what a constraint finds in a change depends on them. ``shipped``: the later
    commit whose tree this is; without it, ``tree`` is the merge tree of ``commit``."""
    undecided = any(r["verdict"] == "UNVERIFIABLE" for r in evaluation["results"]) and verdict_of(evaluation, constraints) != "FAIL"
    return {"scope": "CONSTRAINTS", "commit": commit, "tree": tree,
            "outcome": "PASS" if evaluation["strict_all_mandatory"] == "PASS" else "UNVERIFIABLE" if undecided else "FAIL",
            "suite": {"suite_id": SUITE if shipped is None else SHIPPED_SUITE,
                      "digest": record_digest({"constraints": evaluation["constraint_set_digest"], "task": task, "target": target, "calls": calls})},
            "details": ("" if shipped is None else f"on the tree of the later commit {shipped}: ") + json.dumps(
                [{k: thaw(r[k]) for k in ("constraint", "verdict", "evidence")} for r in evaluation["results"]], sort_keys=True)}


__all__ = ["SUITE", "UNREADABLE", "calls_digest", "checked_evidence", "commit_message", "covers", "named_by", "outside", "statement_of", "tree_entries", "tree_texts", "verdict_of"]
