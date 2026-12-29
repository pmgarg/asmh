"""CR-0130 (PROPOSED, not approved): what shows the build service that it builds the project's source and not only a commit that somebody named (FR-RL-02, NFR-SE-09).

The control plane hands over signed words of others, and none of its own:

* the owner's signed trust record of the project (asmh.release.trust). Its `source_baseline` is the start of the release branch that the owner authorised;
* the verification controller's signed statements of the merges back to the baseline (CR-0131; version 4 of the trust policy: before that nothing but the
  baseline can be shown);
* its signed answer which merge into that branch it signed last. The service asks for it when the file is built and nothing is signed yet, under a one-time
  number of its own (`SourceProof.asks`), so an answer that was given for anything else, or earlier, says nothing here. It is asked for a release of the baseline too.

What was built last is this service's own state, so an older trust record is refused although its signature is good. Where that history is missing, for a first
release or after a loss, nothing is signed until the owner signed the number that this service made at that moment (SOURCE_HISTORY / begin).

Trusted, and who can write it: the owners, and what they withdrew on this computer, are in root's file of the zones, the project's repository and branch too; the
signer's published keys. A backup of the history that is put back is an older history: whoever restores the folder leaves this file out, and the owner signs anew.
The person who approves a release is not asked here: this says where the source is from, and not that it may be released."""
from __future__ import annotations

import base64
import json
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, documents, record_digest
from asmh.policy.api import SOURCE_HISTORY, operation_claims, owner_operation_authorizer
from asmh.release.targets import replace_file
from asmh.release.trust import verified_trust
from asmh.security.api import latest_statement, merge_chain, source_statements_required

PROOF = {"trust", "merges", "history"}
ENTRY = {"trust", "baseline", "sequence", "commit"}
ANSWER_S = 600                                 # how long the question about the newest merge stays open
NOTHING_OLDER = "the build service built a later source of this project already"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _asked_about(envelope: Mapping[str, Any]) -> str:
    """The repository in an answer that :func:`latest_statement` accepted."""
    return json.loads(base64.b64decode(envelope["payload"]))["predicate"]["record"]["repository"]


class SourceProof:
    """`state`: a file of this service alone. `owner()`: the register of the owners' keys as it is now. `policy`: the approved trust policy. `records`: BuildRecords.
    `revoked()`: the ids of evidence that the owner withdrew on this computer."""

    def __init__(self, state: Path, *, owner: Callable[[], Any], policy: Mapping[str, Any], records: Any, revoked: Callable[[], Iterable[str]] = tuple,
                 now: Callable[[], datetime] = _now):
        self.state, self.owner, self.policy, self.records, self.revoked, self.now, self._turn = Path(state), owner, policy, records, revoked, now, threading.Lock()
        self._open: dict[str, tuple[float, dict[str, Any]]] = {}

    # ------------------------------------------------------------------------------------------------ before the build
    def asks(self, project_id: str, *, repository: str, branch: str, commit: str, tree: str, proof: Any) -> dict[str, Any] | None:
        """What is known before a build: PolicyDenied when this can be no source of a release. Otherwise the question whose signed answer `shown` needs before
        anything is signed; None: the trust policy in force knows no such answer, and only the owner's baseline is built."""
        about = {"project_id": project_id, "repository": repository, "branch": branch, "commit": commit, "tree": tree, "proof": proof}
        with self._turn:
            baseline = self._checked(about)[1]["source_baseline"]
            if not source_statements_required(self.policy):
                if commit != baseline:
                    raise PolicyDenied(f"{commit} is not the baseline that the owner authorised, and the trust policy in force knows no signed record of a merge")
                return None
            if commit != baseline:
                self._merged(about, baseline)
            operation, at = "bld_" + secrets.token_hex(16), time.monotonic()
            self._open = {k: v for k, v in self._open.items() if at - v[0] < ANSWER_S * 6} | {operation: (at, about)}
            return {"operation": operation, "repository": repository, "branch": branch}

    def renewed(self, operation: str) -> None:
        """The build ended: from now on the question is open for ANSWER_S."""
        with self._turn:
            self._open[operation] = (time.monotonic(), self._open[operation][1])

    # ------------------------------------------------------------------------------------------------ before the signature
    def shown(self, operation: str | None, latest: Any, *, contains: Callable[[str], bool], about: Mapping[str, Any] | None = None) -> None:
        """Returns when the commit that was asked about is the owner's baseline or the newest settled merge at this moment; PolicyDenied otherwise. Then an older
        source is not built again. `contains(commit)`: whether the built commit stands on that one. `about`: where nothing was to be asked."""
        with self._turn:
            if operation is not None:
                at, about = self._open.pop(operation, (0.0, None))     # an answer is taken once, and none after a new start of the service
                if about is None or time.monotonic() - at > ANSWER_S:
                    raise PolicyDenied("the build service has no open question of this number about the newest merge: the release is built again")
            elif about is None or source_statements_required(self.policy):
                raise PolicyDenied("nothing is signed without the verification controller's answer about the newest merge")
            kept, trust, where, last = self._checked(about)
            commit, baseline, head = about["commit"], trust["source_baseline"], None
            if operation is not None:
                if not isinstance(latest, Mapping):
                    raise PolicyDenied("no signed answer about the newest merge was handed over")
                head = latest_statement(latest, self.records, project_id=about["project_id"], branch=about["branch"], repository=about["repository"],
                                        operation=operation, now=self.now())
                if _asked_about(latest) != about["repository"]:          # under a part of the name it could say that nothing was merged there
                    raise PolicyDenied("the answer about the newest merge names the repository in other words than the question")
            if commit == baseline:
                if head is not None and head["commit"] != commit and not contains(head["commit"]):
                    raise PolicyDenied(f"the owner's baseline {commit} is not the newest source: {head['commit']} was merged after it")
                sequence = last["sequence"]
            else:
                if head is None or head["commit"] != commit:
                    raise PolicyDenied(f"{commit} is not the newest settled merge into {about['branch']}: that is {head and head['commit']}")
                if record_digest(self._merged(about, baseline)[-1]) != head["digest"]:
                    raise PolicyDenied("the signed record of the merge is another one than the verification controller's newest")
                sequence = int(head["sequence"])
            # a baseline that the owner did not set anew is the past as soon as a merge on it was built
            if commit != last["commit"] and (sequence < last["sequence"] or commit == baseline == last["baseline"]):
                raise PolicyDenied(f"{NOTHING_OLDER}: {last['commit']}, merge {last['sequence']}")
            kept["projects"][where] = {"trust": trust["version"], "baseline": baseline, "sequence": sequence, "commit": commit}
            kept["open"].pop(where, None)
            replace_file(self.state, kept)

    # ------------------------------------------------------------------------------------------------ the parts
    def _checked(self, about: Mapping[str, Any]) -> tuple[dict[str, Any], Mapping[str, Any], str, dict[str, Any]]:
        project_id, commit, proof = about["project_id"], about["commit"], about["proof"]
        if not isinstance(commit, str) or not isinstance(proof, Mapping) or set(proof) != PROOF or not isinstance(proof["trust"], Mapping) or not isinstance(proof["merges"], (list, tuple)):
            raise PolicyDenied(f"{commit} was only named: without the owner's trust record and the signed record of its merge it is built for no release")
        record = proof["trust"].get("record")
        version = record.get("version") if isinstance(record, Mapping) else None
        if type(version) is not int:
            raise PolicyDenied("the owner's trust record that was handed over has no version")
        trust = verified_trust(proof["trust"], project_id, version, owner=self.owner(), policy=self.policy)
        if (trust["source_repository"], trust["release_branch"]) != (about["repository"], about["branch"]):
            raise PolicyDenied("the owner's trust record is about another repository or branch than this service builds for the project")
        kept, where = self._kept(), f"{project_id} {about['branch']} {about['repository']}"
        last = kept["projects"].get(where)
        if last is None:
            self._begun(kept, where, project_id, trust, proof["history"])
            last = {"trust": version, "baseline": None, "sequence": 0, "commit": None}
        if version < last["trust"]:
            raise PolicyDenied(f"{NOTHING_OLDER} under version {last['trust']} of the owner's trust record, and version {version} was handed over")
        if version == last["trust"] and last["commit"] is not None and trust["source_baseline"] != last["baseline"]:
            raise PolicyDenied(f"version {version} of the owner's trust record named another baseline before")
        return kept, trust, where, last

    def _begun(self, kept: dict[str, Any], where: str, project_id: str, trust: Mapping[str, Any], envelope: Any) -> None:
        """This service knows of no release of the project. Only the owner says that this trust record is the one in force, by signing the number that was
        made here when the history was missed: a word that was signed before cannot name it."""
        if where not in kept["open"]:
            kept["open"][where] = "hst_" + secrets.token_hex(16)
            replace_file(self.state, kept)
        want = {"history": kept["open"][where], "trust": record_digest(trust)}
        try:
            target = operation_claims(envelope)["target"]
            if {k: target[k] for k in want} != want or set(target) != {*want, "reason"}:
                raise PolicyDenied("it names another history or another trust record")
            owner_operation_authorizer(self.owner(), clock=self.now)(envelope, {"capability": SOURCE_HISTORY, "operation": "begin", "project": project_id, "target": target})
        except (AsmhError, KeyError, TypeError) as e:
            raise PolicyDenied(f"OWNER: the build service knows no earlier release of {project_id}: it is the first one, or the history was lost. Nothing is signed until "
                               f"you sign: reviewer_cli.py owner-operation --capability {SOURCE_HISTORY} --operation begin --project {project_id} --target "
                               f"history={want['history']} --target trust={want['trust']} --target reason=TEXT --ref REF --credential-file PATH --out FILE "
                               f"({getattr(e, 'detail', 'nothing signed was handed over')})"[:1500]) from None

    def _merged(self, about: Mapping[str, Any], baseline: str | None) -> list[dict[str, Any]]:
        return merge_chain(about["proof"]["merges"], self.records, commit=about["commit"], tree=about["tree"], baseline=baseline, project_id=about["project_id"],
                           branch=about["branch"], repository=about["repository"], revoked=self.revoked())

    def _kept(self) -> dict[str, Any]:
        if not self.state.exists():
            return {"projects": {}, "open": {}}
        kept = documents.read(self.state, "what the build service built last", refuse=Unavailable)
        if set(kept) != {"projects", "open"} or not all(isinstance(v, dict) for v in kept.values()) or not all(
                isinstance(v, dict) and set(v) == ENTRY for v in kept["projects"].values()):
            raise Unavailable("OWNER: what the build service built last cannot be read, so nothing is built for a release. Move the file away: then your signature "
                              f"begins a new history ({self.state})")
        return kept


__all__ = ["PROOF", "SourceProof"]
