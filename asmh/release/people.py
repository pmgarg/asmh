"""Who made the change of a release and who reviewed it (FR-POL-06: the author of a change, its reviewer and its release approver are distinct).

Both are read from the records of the merges the manifest names and never from the release's command. The rule itself is C04's guard
`separation_of_duties` on the RELEASE approval; this module tells it whom it has to keep apart."""
from __future__ import annotations

import re
from typing import Any, Mapping

from asmh.core.api import PreconditionFailed, thaw

RUN = re.compile(r"run_[0-9A-Z]{26}")


def makers(view: Any, manifest: Mapping[str, Any]) -> dict[str, list[str]]:
    """{"authors", "reviewers"} of everything that was merged for this release. A merge nobody has a record of refuses: who made it would be
    unknown, and an unknown author could approve.

    authors: every run that worked on a merged task, whether or not its commit was the one taken. reviewers: every person who decided a review
    of one of those merge requests, tasks or commits, or the security review of the released commit (CR-0132), for or against, also when the decision has lapsed since."""
    pid, wanted = manifest["project_id"], set(manifest["merges"])
    requests = {p.entity_id: thaw(p.data) for p in view.projections("record:merge_request")
                if p.data.get("intent") in wanted and p.data.get("project_id") == pid}
    if missing := sorted(wanted - {d["intent"] for d in requests.values()}):
        raise PreconditionFailed(f"nobody knows who made the changes of {', '.join(missing[:5])}: their merge requests are not on record")
    tasks = {d["task"] for d in requests.values()}
    authors = {p.entity_id for p in view.projections("execution_run") if p.data.get("task_id") in tasks}
    if silent := sorted(tasks - {p.data.get("task_id") for p in view.projections("execution_run")}):
        raise PreconditionFailed(f"nobody knows who made the changes of {', '.join(silent[:5])}: no run of the task is on record")
    commits = {manifest["source_commit"]} | {d.get("requested_commit") for d in requests.values()} | {
        c for d in requests.values() if (c := (d.get("integration") or {}).get("commit"))} | {
        c for d in requests.values() if (c := (d.get("reconciliation") or {}).get("merge_commit"))}
    reviews = {p.entity_id: thaw(p.data) for p in view.projections("record:judged_review")
               if p.data.get("project_id") == pid and p.data.get("commit") in commits}
    about = {("merge_request", i) for i in requests} | {("task", t) for t in tasks} | {("judged_review", i) for i in reviews} | {
        ("sign_in_review", p.entity_id) for p in view.projections("record:sign_in_review_request")
        if p.data.get("project_id") == pid and p.data.get("commit") == manifest["source_commit"]}
    said = [x.get("decided_by") for d in reviews.values() for x in (d, *(d.get("superseded") or ()))]
    for p in view.projections("approval"):
        subject = p.data.get("subject") or {}
        if p.data.get("project_id") == pid and p.data.get("kind") == "REVIEW" and (subject.get("type"), subject.get("id")) in about:
            said.append(p.data.get("approver"))
    return {"authors": sorted(authors), "reviewers": sorted({str(w["id"]) for w in said if isinstance(w, Mapping) and w.get("kind") == "human" and w.get("id")})}


def kept_apart(approval: Mapping[str, Any]) -> list[str]:
    """The persons who may not give this approval of a release, by its record: who reviewed a change of it, and who asked. Its authors are runs of agents, and no
    agent holds an owner's key; a person among them is named too."""
    asked = approval.get("created_by") or {}
    return sorted({*map(str, approval.get("reviewers") or ()), *(str(a) for a in approval.get("authors") or () if not RUN.fullmatch(str(a))),
                   *([str(asked["id"])] if asked.get("kind") == "human" else ())})


__all__ = ["kept_apart", "makers"]
