"""What the evaluation service reads of one project, from the control plane's own hash-chained log (FR-EV-14, NFR-SE-02; CR-0180 points 5, 8).

The service believes no caller about a candidate, the harness in force or who owns the project. It holds one of these per project, given to it when it
is composed, and everything it does is about that project. Nothing is written here."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import NotFound, PolicyDenied, ReadView, record_digest, thaw

CANDIDATE, INSTALLED = "harness_candidate", "harness_installed"
OPTIMISER = {"id": "asmh-optimiser", "kind": "service"}
ENDED = ("REJECTED", "ROLLED_BACK", "ARCHIVED", "INSTALLED")


def registration(project_id: str, record: Mapping[str, Any]) -> str:
    """The digest of what a candidate fixed when it was registered: project, candidate, time, diagnosis, plan, and the manifest with its version. A record
    keeps it for its whole life, and no later state changes it."""
    return record_digest([project_id, record["candidate_id"], record["created_at"], record_digest(record["diagnosis"]), record["plan"], record["registered"]])


class ProjectRecords:
    def __init__(self, store: Any, project_id: str):
        self.store, self.project_id = store, project_id

    def _record(self, kind: str, rid: str) -> tuple[dict[str, Any], int]:
        with self.store.read() as u:
            p = ReadView(u).projection(f"record:{kind}", rid)
        if p is None or p.data.get("project_id") != self.project_id:
            raise NotFound(f"this project has no {kind} {rid}")
        return thaw(p.data)["record"], p.version

    def installed(self) -> str | None:
        try:
            return str(self._record(INSTALLED, self.project_id)[0]["digest"])
        except NotFound:
            return None

    def candidate(self, candidate_id: str) -> dict[str, Any]:
        return self._record(CANDIDATE, candidate_id)[0]

    def registered(self, candidate_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """(the record, {"candidate_id", "version", "event", "digest"}) of a candidate that the optimiser registered and that nobody changed since. What
        counts is the committed event of the log, whose hash and place in the chain are checked."""
        rec, version = self._record(CANDIDATE, candidate_id)
        with self.store.read() as u:
            events = ReadView(u).record_provenance(f"record:{CANDIDATE}", candidate_id)
        if rec["state"] != "PROPOSED" or version != 1 or len(events) != 1:
            raise PolicyDenied(f"candidate {candidate_id} is {rec['state']} in version {version}; only one that is registered and waits for its evaluation is evaluated")
        env = events[0].envelope
        if (env["actor"].get("id"), env["actor"].get("kind")) != (OPTIMISER["id"], OPTIMISER["kind"]) or env["project_id"] != self.project_id:
            raise PolicyDenied(f"candidate {candidate_id} was not registered by the optimiser of this project")
        if not rec.get("manifest") or rec["registered"] != {"manifest_digest": record_digest(rec["manifest"]), "version": rec["manifest"]["version"]}:
            raise PolicyDenied(f"candidate {candidate_id} has no manifest as it was registered")
        return rec, {"candidate_id": candidate_id, "version": rec["registered"]["version"], "event": env["id"], "digest": registration(self.project_id, rec)}

    def owners(self) -> set[str]:
        """The human owners in the project's own record."""
        with self.store.read() as u:
            p = ReadView(u).projection("project", self.project_id)
        rows = () if p is None else p.data.get("owners") or ()
        return {o["id"] for o in rows if isinstance(o, Mapping) and o.get("kind") == "human" and isinstance(o.get("id"), str)}
