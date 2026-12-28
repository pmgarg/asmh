"""The starting point of a new product whose repository holds the rules of its code host but no product (CR-0151, PROPOSED; FR-CX-05, FR-IN-01).

CR-0010 starts a new product from an empty commit. A repository on a code host is not empty when the harness gets it: the file that names who
approves changes, and the checks, have to be on the release branch before anybody can be made to use them. From phase 3 such a repository is a
starting point too, when it holds nothing but the host's rules (`RULES`) and the few files that a code host or the connection check of the harness
puts into a new repository (`BESIDE`), when its release branch is protected, and when the owner said yes to exactly this repository, commit and
content. Anything else in it is an existing product, which is taken in with a repository baseline index (brownfield).

What it trusts: the commit and its files as Git has them in the plane's own mirror; the host's answer about the repository's name and number, the
branch's head and its protection; and the owner's decision of the question that names them. The question's key is the digest of these facts, so
another repository, another commit or another content is another question. The protection is read again when the product starts.

Files that earlier commits held and this one does not (an earlier product that was taken away) are named in the question, and no builder gets them:
the history of its checkout begins at this commit (asmh.context.warmstart.checkout_baseline)."""
from __future__ import annotations

import re
import time
from typing import Any

from asmh.core.api import AsmhError, ReadView, record_digest

PHASE = 3
OWNERS = ".github/CODEOWNERS"
# the host's rules: who approves, the checks, the updates of their versions, the forms for issues and pull requests
RULES = re.compile(r"\.github/(CODEOWNERS|workflows/[\w.-]+\.ya?ml|dependabot\.ya?ml|ISSUE_TEMPLATE/[\w.-]+\.(md|ya?ml)|(pull_request_template|PULL_REQUEST_TEMPLATE)\.md)")
# what GitHub offers for a new repository, and the test that the connection check adds (tools/repository_host_check.py)
BESIDE = frozenset({"README.md", "LICENSE", ".gitignore", "tests/test_code_owners.py"})
MAX_FILES, MAX_BYTES = 20, 64_000            # a person reads them before the yes; one file, in bytes
KIND = "GREENFIELD_HOST_RULES"
BASELINE = "record:verified_baseline"
# what the owner's yes confirms, in the question and in the digest that the yes binds (CR-0151 clause 3)
CONFIRMS = ("the permitted files contain only repository administration, documentation, licensing and repository-protection checks, and no "
            "implementation of the requested product or its acceptance-test solutions")
OTHERWISE = "a repository containing such implementation follows the existing-product intake path"


def key_of(facts: dict[str, Any]) -> str:
    return f"intake:{record_digest(facts)}"


def host_rules(host: Any, commit: str) -> dict[str, str] | None:
    """{path: blob id} of the commit when it holds host rules and nothing of a product, else None (nobody named who approves, another file, a link
    or a submodule, more or larger files than a person reads)."""
    files = host.regular_files(commit)
    if OWNERS not in files or set(files) != set(host.entries(commit)) or len(files) > MAX_FILES \
            or not all(p in BESIDE or RULES.fullmatch(p) for p in files):
        return None
    return files if all(len(x) <= MAX_BYTES for x in host.blobs(set(files.values())).values()) else None


def facts_of(adapter: Any, host: Any, commit: str, branch: str) -> tuple[dict[str, Any], list[str]]:
    """(what the owner's yes binds, what speaks against a start now). Asks the code host; an outage is an AsmhError."""
    repo, files = adapter.config.repository, host_rules(host, commit)
    got = adapter.client.get(f"/repos/{repo}")
    said = got.body if got.status == 200 and isinstance(got.body, dict) else {}
    if type(said.get("id")) is not int or not isinstance(said.get("full_name"), str):
        return {}, [f"the code host does not say which repository {repo} is: {got.message}"]
    earlier = sorted(host.paths_in_history(commit) - set(files or ()))
    before = {"number": len(earlier), "digest": record_digest({"paths": earlier}), "first": earlier[:20]}
    facts = {"repository": {"host": adapter.config.host, "name": said["full_name"], "number": said["id"]}, "branch": branch, "commit": commit,
             "tree": host.tree_of(commit), "files": files, "earlier_files": before, "owner_confirms": CONFIRMS}
    out = [] if said["full_name"].casefold() == repo.casefold() else [f"{repo} is now called {said['full_name']}: the configuration names another one"]
    if branch != adapter.config.release_branch:
        out.append(f"{branch} is not the release branch {adapter.config.release_branch} of {repo}")
    elif (there := adapter.release_head()) != commit:
        out.append(f"{branch} of {repo} is at {there}, not at {commit}")
    out += [f"branch protection of {branch} in {repo}: {p}" for p in adapter.branch_protection(branch)["problems"]]
    return facts, out


def accepted(engine: Any, waits: Any, host: Any, project_id: str, commit: str, *, adapter: Any = None,
             branch: str = "main") -> tuple[dict[str, Any] | None, str]:
    """({the owner's approval of this starting point, the repository it names}, "") or (None, why there is none)."""
    if engine.enabled_phase < PHASE or waits is None or host_rules(host, commit) is None:
        return None, "greenfield head is not the empty initial commit"
    if adapter is None:
        return None, "the repository is not empty, and no code host is composed that says which repository it is and how it is protected"
    try:
        facts, against = facts_of(adapter, host, commit, branch)
    except AsmhError as e:
        return None, f"the code host's answer is missing: {e.detail}"
    if against:
        return None, "; ".join(against)
    said = waits.owner_decision(project_id, key_of(facts))
    if said is None:
        return None, f"the owner has not said yet whether the product starts from {commit} of {facts['repository']['name']}"
    if not waits.owner_granted(project_id, key_of(facts)):
        return None, f"the owner refused {commit} as the product's starting point; {OTHERWISE}"
    return {"intake_approval_id": said[1], "repository": facts["repository"]}, ""


def question(facts: dict[str, Any]) -> str:
    """What the owner reads. The wait keeps 1,000 characters of it: what the yes binds and confirms comes first, the lists last."""
    repo, files, earlier = facts["repository"], facts["files"], facts["earlier_files"]["number"]
    return (f"start the new product from commit {facts['commit']} (tree {facts['tree']}) of {repo['host']} repository {repo['name']}, number {repo['number']}? "
           f"GRANTED starts the product from this commit and confirms that {CONFIRMS}. DENIED starts no builder: {OTHERWISE}. "
           f"Read the {len(files)} file(s), your yes binds their content: https://github.com/{repo['name']}/tree/{facts['commit']} . "
           + (f"Earlier commits held {earlier} other file(s), which no builder gets. " if earlier else "")
           + f"Files: {', '.join(sorted(files))}")


def ask(engine: Any, waits: Any, host: Any, project_id: str, *, adapter: Any = None, branch: str = "main") -> list[dict[str, Any]]:
    """Asks the owner once, as soon as there is a discovery report, so that the answer is there before the first builder needs it. A repository
    whose branch is not protected is not asked about: the round says what is missing. The host is asked again after the adapter's poll time."""
    if engine.enabled_phase < PHASE or waits is None or adapter is None:
        return []
    with engine.store.read() as u:
        view = ReadView(u)
        project = view.projection("project", project_id)
        report = None if project is None else project.data.get("discovery_report")
        if not report or report.get("brownfield_baseline") or any(b.data.get("project_id") == project_id for b in view.projections(BASELINE)):
            return []
    commit = host.head(branch)
    if commit is None or host_rules(host, commit) is None:
        return []
    seen = getattr(adapter, "intake_seen", None)
    if seen is not None and seen[1] == commit and time.monotonic() - seen[0] < adapter.poll_s:
        return list(seen[2])
    try:
        facts, against = facts_of(adapter, host, commit, branch)
    except AsmhError as e:
        facts, against = {}, [f"the code host's answer is missing: {e.detail}"]
    out = [{"action": "WAITING", "reason": f"the product's starting point: {'; '.join(against)}"[:900]}] if against else []
    adapter.intake_seen = (time.monotonic(), commit, out)
    if against:
        return out
    key = key_of(facts)
    if waits.record(project_id, key) is not None:
        return []
    why = question(facts)
    waits.escalate(project_id, key, why, details=facts, hold=False, deny_ends=True)
    return [{"action": "OWNER_ASKED", "reason": why}]


__all__ = ["CONFIRMS", "KIND", "OTHERWISE", "accepted", "ask", "facts_of", "host_rules", "key_of", "question"]
