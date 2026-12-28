"""CR-0130 (PROPOSED, not approved): what shows the build service that it builds the project's source and not only a commit that somebody named (FR-RL-02, NFR-SE-09).

The control plane hands over signed words of others, and none of its own:

* the owner's signed trust record of the project (asmh.release.trust). Its `source_baseline` is the start of the release branch that the owner authorised;
* the verification controller's signed answer which merge into that branch it signed last, not older than an hour, and its statements of the merges
  back to the baseline (CR-0131). They exist only under version 4 of the trust policy: before that nothing but the baseline can be shown.

Trusted, and who can write it: the owners are in root's file of the zones, the project's repository and branch too; the signer's published keys. What was built last
is this service's own state (lost, it begins anew), so an older trust record or an older merge handed over again is refused although its signature is good. The person who
approves a release is not asked here: this says where the source is from, and not that it may be released."""
from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, Unavailable, documents, record_digest
from asmh.release.targets import replace_file
from asmh.release.trust import verified_trust
from asmh.security.api import latest_statement, merge_chain

PROOF = {"trust", "merges", "latest"}
NOTHING_OLDER = "the build service built a later source of this project already"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SourceProof:
    """`state`: a file of this service alone. `owner()`: the register of the owners' keys as it is now. `policy`: the approved trust policy. `records`: BuildRecords."""

    def __init__(self, state: Path, *, owner: Callable[[], Any], policy: Mapping[str, Any], records: Any, now: Callable[[], datetime] = _now):
        self.state, self.owner, self.policy, self.records, self.now, self._turn = Path(state), owner, policy, records, now, threading.Lock()

    def shown(self, project_id: str, *, repository: str, branch: str, commit: str, tree: str, proof: Any) -> None:
        """Returns when this commit is the owner's baseline or the newest settled merge; PolicyDenied otherwise. Then an older source is not built again."""
        if not isinstance(proof, Mapping) or set(proof) != PROOF or not isinstance(proof["trust"], Mapping) or not isinstance(proof["merges"], (list, tuple)):
            raise PolicyDenied(f"{commit} was only named: without the owner's trust record and the signed record of its merge it is built for no release")
        record = proof["trust"].get("record")
        version = record.get("version") if isinstance(record, Mapping) else None
        if type(version) is not int:
            raise PolicyDenied("the owner's trust record that was handed over has no version")
        trust = verified_trust(proof["trust"], project_id, version, owner=self.owner(), policy=self.policy)
        if (trust["source_repository"], trust["release_branch"]) != (repository, branch):
            raise PolicyDenied("the owner's trust record is about another repository or branch than this service builds for the project")
        with self._turn:
            kept = self._kept()
            last = kept.get(where := f"{project_id} {branch} {repository}") or {"trust": 0, "baseline": None, "sequence": 0, "commit": None}
            if version < last["trust"]:
                raise PolicyDenied(f"{NOTHING_OLDER} under version {last['trust']} of the owner's trust record, and version {version} was handed over")
            baseline = trust["source_baseline"]
            if version == last["trust"] and baseline != last["baseline"]:
                raise PolicyDenied(f"version {version} of the owner's trust record named another baseline before")
            sequence = self._merged(project_id, trust, commit, tree, proof) if baseline is None or commit != baseline else last["sequence"]
            # a baseline that the owner did not set anew is the past as soon as a merge on it was built
            if commit != last["commit"] and (sequence < last["sequence"] or commit == baseline == last["baseline"]):
                raise PolicyDenied(f"{NOTHING_OLDER}: {last['commit']}, merge {last['sequence']}")
            replace_file(self.state, {**kept, where: {"trust": version, "baseline": baseline, "sequence": sequence, "commit": commit}})

    def _merged(self, project_id: str, trust: Mapping[str, Any], commit: str, tree: str, proof: Mapping[str, Any]) -> int:
        about = {"project_id": project_id, "branch": trust["release_branch"], "repository": trust["source_repository"]}
        if not isinstance(proof["latest"], Mapping):
            raise PolicyDenied(f"{commit} is not the baseline that the owner authorised, and no signed answer about the newest merge was handed over")
        latest = latest_statement(proof["latest"], self.records, now=self.now(), **about)
        if latest is None or latest["commit"] != commit:
            raise PolicyDenied(f"{commit} is not the newest settled merge into {about['branch']}: that is {latest and latest['commit']}")
        chain = merge_chain(proof["merges"], self.records, commit=commit, tree=tree, baseline=trust["source_baseline"], **about)
        if record_digest(chain[-1]) != latest["digest"]:
            raise PolicyDenied("the signed record of the merge is another one than the verification controller's newest")
        return int(latest["sequence"])

    def _kept(self) -> dict[str, Any]:
        if not self.state.exists():
            return {}
        kept = documents.read(self.state, "what the build service built last", refuse=Unavailable)
        if not all(isinstance(v, dict) and set(v) == {"trust", "baseline", "sequence", "commit"} for v in kept.values()):
            raise Unavailable("what the build service built last cannot be read, so nothing is built for a release")
        return kept


__all__ = ["PROOF", "SourceProof"]
