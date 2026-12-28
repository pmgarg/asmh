"""The starting point of a new product whose repository holds the rules of its code host but no product (CR-0151, PROPOSED; FR-CX-05, FR-IN-02).

CR-0010 starts a new product from an empty commit. A repository on a code host is not empty when the harness gets it: the file that names who
approves changes, and the checks, have to be on the release branch before anybody can be made to use them. From phase 3 such a repository is a
starting point too, when every file of it is a plain file below ``.github/`` or one of the few that a code host or the connection check of the
harness puts into a new repository (`BESIDE`), and the owner said yes to exactly this commit. Anything else in it is an existing product, which is
taken in with a repository baseline index (brownfield).

What it trusts: the commit and its files as Git has them in the plane's own mirror, and the owner's decision of the question that names them. A
moved branch is another commit, and so another question."""
from __future__ import annotations

from typing import Any

from asmh.core.api import ReadView

PHASE = 3
RULES = ".github/"
# what GitHub offers for a new repository, and the test that the connection check adds (tools/repository_host_check.py)
BESIDE = frozenset({"README.md", "LICENSE", ".gitignore", "tests/test_code_owners.py"})
KIND = "GREENFIELD_HOST_RULES"
BASELINE = "record:verified_baseline"


def key_of(commit: str) -> str:
    return f"intake:{commit}"


def host_rules(host: Any, commit: str) -> dict[str, str] | None:
    """{path: blob id} of the commit when it holds host rules and nothing of a product, else None (no rules, another file, a link or a submodule)."""
    files = host.regular_files(commit)
    rules = [p for p in files if p.startswith(RULES)]
    return files if rules and set(files) == set(host.entries(commit)) and set(files) <= {*rules, *BESIDE} else None


def accepted(engine: Any, waits: Any, host: Any, project_id: str, commit: str) -> tuple[str | None, str]:
    """(the owner's approval of this starting commit, "") or (None, why there is none)."""
    if engine.enabled_phase < PHASE or waits is None or host_rules(host, commit) is None:
        return None, "greenfield head is not the empty initial commit"
    said = waits.owner_decision(project_id, key_of(commit))
    if said is None:
        return None, f"the owner has not said yet whether the product starts from {commit}"
    return (said[1], "") if waits.owner_granted(project_id, key_of(commit)) else (None, f"the owner refused {commit} as the product's starting point")


def ask(engine: Any, waits: Any, host: Any, project_id: str, *, branch: str = "main") -> list[dict[str, Any]]:
    """Asks the owner once, as soon as there is a discovery report, so that the answer is there before the first builder needs it."""
    if engine.enabled_phase < PHASE or waits is None:
        return []
    with engine.store.read() as u:
        view = ReadView(u)
        project = view.projection("project", project_id)
        report = None if project is None else project.data.get("discovery_report")
        if not report or report.get("brownfield_baseline") or any(b.data.get("project_id") == project_id for b in view.projections(BASELINE)):
            return []
    commit = host.head(branch)
    files = None if commit is None else host_rules(host, commit)
    if files is None or waits.record(project_id, key_of(commit)) is not None:
        return []
    why = (f"the repository of this new product is not empty: {branch} holds {len(files)} file(s) of the code host and "
           f"no product: {', '.join(sorted(files))}, commit {commit}. GRANTED starts the product from this commit; DENIED does not, and no "
           "builder starts")
    waits.escalate(project_id, key_of(commit), why, details={"commit": commit, "tree": host.tree_of(commit), "files": files}, hold=False, deny_ends=True)
    return [{"action": "OWNER_ASKED", "reason": why}]


__all__ = ["KIND", "accepted", "ask", "host_rules", "key_of"]
