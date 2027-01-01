"""The control plane's side of asmh/verify/controller_science.py: what computes and signs nothing here, and asks the verification controller's process.

* :class:`RemoteScience` gives the paper stage its runtime checks and :class:`RemoteReplays`, which stands where ScientificReplays does. The replays
  and their seeds are the service's; the records of the control plane are copies, which count by the service's signature alone.
* :func:`remote_calibration` has a judge calibrated there. The service asks for the judge's answer to one example at a time."""
from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from typing import Any, Callable, ContextManager, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, quotas, record_digest, thaw
from asmh.verify.controller_client import VerificationService, packed
from asmh.verify.scientific import Dataset, ScientificReplays
from asmh.verify.scientific.phase import require_phase
from asmh.verify.scientific.replay import REPLAY, STORY

HELD = ("contract", "rubric", "digest")


class RemoteScience:
    """`repo_of(project)`: where the candidates' commits lie; `bundle_of()`: the policy bundle in force; `free()`: a block in which the plane's
    lock is open, for a run of the service takes long and touches no state of the plane."""

    def __init__(self, service: VerificationService, *, repo_of: Callable[[str], Any], bundle_of: Callable[[], Mapping[str, str] | None],
                 free: Callable[[], ContextManager[Any]] = nullcontext):
        self.service, self.repo_of, self.bundle_of, self.free = service, repo_of, bundle_of, free

    def _job(self, kind: str, held: Mapping[str, Any], commit: str, datasets: Sequence[Dataset], timeout_s: int, **more: Any) -> Any:
        files = {d.digest: d.path for d in datasets if d.path is not None}
        with self.free():
            return self.service.job(kind, {
                "repository": packed(self.service, self.repo_of(self.service.project), commit), "commit": commit, "held": {k: thaw(held[k]) for k in HELD},
                "datasets": [{"name": d.name, "digest": d.digest, "substituted": d.substituted, "there": d.path is not None} for d in datasets],
                "timeout_s": timeout_s, **more},
                answer=lambda q: Path(files[q["digest"]]).read_bytes() if q["kind"] == "dataset" and q["digest"] in files else None)

    def runtime(self, held: Mapping[str, Any], commit: str, datasets: Sequence[Dataset], timeout_s: int) -> list[dict[str, Any]]:
        return self._job("paper_runtime", held, commit, datasets, timeout_s)

    def replay(self, held: Mapping[str, Any], contract_id: str, commit: str, units: Mapping[str, str], datasets: Sequence[Dataset], timeout_s: int) -> dict[str, Any]:
        return self._job("scientific_replay", held, commit, datasets, timeout_s, contract_id=contract_id, units=dict(units), policy_bundle=self._bundle())

    def decide(self, signed: Mapping[str, Any]) -> dict[str, Any]:
        return self.service.ask("replay_decision", envelope=thaw(signed), policy_bundle=self._bundle())

    def _bundle(self) -> dict[str, str]:
        return dict(self.bundle_of() or {})

    def replays(self, engine: Any, **ports: Any) -> "RemoteReplays":
        return RemoteReplays(self, engine, **ports)


class RemoteReplays(ScientificReplays):
    """ScientificReplays whose runs, seeds, verdicts and signatures are the service's."""

    def __init__(self, science: RemoteScience, engine: Any, **ports: Any):
        super().__init__(engine, **ports)
        self.science = science

    def replay(self, *, project_id: str, contract_id: str, commit: str) -> tuple[str, dict[str, Any]]:
        require_phase(self.phase, "replay", STORY)
        held = self.contract_of(project_id, contract_id)
        rid = self.id_of(held["digest"], commit)
        data, version = self._get(project_id, rid)
        if data is not None and data["status"] != "OPEN" and data["record"]["verdict"] != "UNVERIFIABLE":
            return rid, data
        return rid, self._copy(project_id, rid, version, commit, held["digest"], self.science.replay(
            held, contract_id, commit, self.unit_verdicts(project_id, contract_id, commit), self.datasets_of(project_id, contract_id), self.timeout_s))

    def _copy(self, project_id: str, rid: str, version: int, commit: str, digest: str, got: Mapping[str, Any], **who: Any) -> dict[str, Any]:
        data = thaw(got["data"])
        if got["replay_id"] != rid or (data["commit"], data["contract_digest"], data["record"]["project_id"]) != (commit, digest, project_id):
            raise ValidationError("the verification service answered for another replay than the one asked for")
        self._put(project_id, rid, data, version, **who)
        return data

    @quotas.one_act
    def review(self, *, project_id: str, replay_id: str, expected_digest: str, principal: Mapping[str, str], signed: Mapping[str, Any] | None = None,
               **decision: Any) -> dict[str, Any]:
        """The service reads the decision from the signed file. What is given beside it must be the same."""
        require_phase(self.phase, "review", STORY)
        if signed is None:
            raise PolicyDenied("OWNER: with the verification controller's own process an expert's decision counts with their signature only: sign it with "
                               "tools/reviewer_cli.py owner-operation --capability REPLAY_DECISION --operation decide")
        if principal.get("kind") != "human" or "expert" not in set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))):
            raise PolicyDenied("a scientific replay is reviewed by a registered person with the role expert")
        data = self.get(project_id, replay_id)
        if data["status"] == "AWAITING_EXPERT" and expected_digest != record_digest(data["record"]):
            raise ValidationError("the replay changed since it was read")
        _, version = self._get(project_id, replay_id)
        return self._copy(project_id, replay_id, version, data["commit"], data["contract_digest"], self.science.decide(signed), actor={"id": str(principal["id"]), "kind": "human"})


def remote_calibration(service: VerificationService, registry: Any, *, family: str, examples: Mapping[str, Any], files: Sequence[Mapping[str, Any]],
                       attestations: Sequence[Mapping[str, Any]], item_sets: Sequence[str], judge: Mapping[str, Any], ask: Callable[[Mapping[str, Any]], str], thresholds: Mapping[str, float],
                       policy_bundle: Mapping[str, str] | None) -> str:
    """The id of the report, which the service computed from the signed files and the plane's register then took in. An exception of `ask` (no
    provider, no budget) ends the run there and here, without a report."""
    got = service.job("calibrate", {
        "family": family, "examples": thaw(examples), "files": [thaw(f) for f in files], "attestations": [thaw(f) for f in attestations], "item_sets": list(item_sets), "judge": thaw(judge), "thresholds": dict(thresholds),
        "policy_bundle": dict(policy_bundle or {})},
        answer=lambda q: str(ask(q["content"])) if q["kind"] == "judge_item" else None)
    return registry.adopt(got["report_id"], got["report"], got["envelope"])


__all__ = ["REPLAY", "RemoteReplays", "RemoteScience", "remote_calibration"]
