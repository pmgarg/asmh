"""C01.2 integrations: repository host and issue tracker (S3.1.1, S3.1.2; FR-IN-01, FR-IN-02; LLD C01.2).
PHASE 3 SKELETON.

Phase 1 already merges through a local bare repository (`asmh.sched` integration GitHost / MergeAdapter, the MERGE
intent target, with the SLSA source-track guard of workstream B). Phase 3 puts the remote host behind the same
TargetAdapter protocol (asmh.core.api: `perform`, `observe`): branches `asmh/<task-id>`, pull requests linked to
requirement and evidence ids, required checks mapped to gates, branch protection and code owners respected, and CI
results read as extra level 1 evidence only when the CI runner identity is in the trust policy. A merge stays a MERGE
intent executed by the side-effect executor (C02.6) after the integration controller authorises it (C03.10); this
adapter never merges on its own. The issue tracker maps issues to PROJECT_REQUEST artifacts and posts status through
TICKET intents (external-operations.yaml: KEY_LOOKUP by external_id = intent id).

Every operation refuses with `Unavailable` until phase 3 is authorised and built. An executor or reconciler holding
these adapters gets a refusal (fail closed), never a receipt or an ABSENT observation.

File placement: C01 lives in asmh/api (LLD-0.1). asmh/api is workstream C's phase 1 package; this is a new file only.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.interfaces import Unavailable

BRANCH_PREFIX = "asmh/"            # task branches asmh/<task-id> (C01.2)
MERGE_INTENT = "MERGE"
TICKET_INTENT = "TICKET"


@dataclass(frozen=True)
class HostConfig:
    host: str                      # e.g. github
    repository: str                # owner/name; must equal the trust policy's expected repository
    release_branch: str
    required_checks: Mapping[str, str]   # host check name -> gate id
    ci_runner_identities: Sequence[str]  # accepted only if also in the trust policy


@dataclass(frozen=True)
class TrackerConfig:
    tracker: str
    project_key: str


def _refuse(story: str, what: str, op: str) -> NoReturn:
    raise Unavailable(f"C01 {what} {op}: phase 3 is not authorised; {story} is a fail-closed skeleton",
                      story=story, phase=3)


class RepositoryHostAdapter:
    """S3.1.1. The executor's MERGE target for a remote host, plus the read operations the controller needs."""

    STORY = "S3.1.1"

    def __init__(self, config: HostConfig, credentials: Any) -> None:
        self._config = config
        self._credentials = credentials

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        _refuse(self.STORY, "repository host", "perform")

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        _refuse(self.STORY, "repository host", "observe")

    def push_task_branch(self, task_id: str, commit: str) -> str:
        _refuse(self.STORY, "repository host", "push_task_branch")

    def open_pull_request(self, task_id: str, *, requirement_ids: Sequence[str],
                          evidence_ids: Sequence[str]) -> Mapping[str, Any]:
        _refuse(self.STORY, "repository host", "open_pull_request")

    def branch_protection(self, branch: str) -> Mapping[str, Any]:
        _refuse(self.STORY, "repository host", "branch_protection")

    def code_owners(self, revision: str, paths: Sequence[str]) -> Mapping[str, Sequence[str]]:
        _refuse(self.STORY, "repository host", "code_owners")

    def ci_evidence(self, revision: str) -> Sequence[Mapping[str, Any]]:
        """Existing CI results as additional level 1 evidence, only for trusted CI runner identities."""
        _refuse(self.STORY, "repository host", "ci_evidence")


class IssueTrackerAdapter:
    """S3.1.2. The executor's TICKET target, plus issue intake."""

    STORY = "S3.1.2"

    def __init__(self, config: TrackerConfig, credentials: Any) -> None:
        self._config = config
        self._credentials = credentials

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        _refuse(self.STORY, "issue tracker", "perform")

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        _refuse(self.STORY, "issue tracker", "observe")

    def import_issue(self, issue_key: str) -> Mapping[str, Any]:
        """An issue becomes a PROJECT_REQUEST artifact (request.submit path, never a direct state write)."""
        _refuse(self.STORY, "issue tracker", "import_issue")

    def links(self, issue_key: str) -> Mapping[str, Sequence[str]]:
        """Issue -> task -> PR links (AT-FR-IN-02)."""
        _refuse(self.STORY, "issue tracker", "links")
