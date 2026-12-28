"""The project's repository host and issue tracker on the control plane (S3.1.1, S3.1.2, FR-IN-01, FR-IN-02), from phase 3: who carries out the MERGE
and TICKET intents of a project, what decides the other writes (CR-0120), and the tracker's turn. A project without a host is merged in the
controller's own repository as before; a project without a tracker has no TICKET intent that anybody would carry out."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.api.api import PULL_REQUEST, pull_request_id
from asmh.core.api import PolicyDenied, ReadView, Unavailable, record_digest

INTEGRATION = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}


class HostedMerge:
    """The MERGE target: the project's repository host where one is composed, else the controller's own repository."""

    def __init__(self, local: Any, hosts: Mapping[str, Any], store: Any):
        self.local, self.hosts, self.store = local, hosts, store

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        return (self.hosts.get(intent.get("project_id")) or self.local).perform(intent, idempotency_key=idempotency_key)

    def observe(self, intent: Mapping[str, Any]) -> Any:
        """A merge from before the host was composed was made without a pull request: it is looked for where it was made."""
        pid, host = intent.get("project_id"), self.hosts.get(intent.get("project_id"))
        if host is not None:
            with self.store.read() as u:
                if u.projections.get(f"record:{PULL_REQUEST}", pull_request_id(pid, str((intent.get("params") or {}).get("task")))) is None:
                    host = None
        return (host or self.local).observe(intent)


class Tickets:
    """The TICKET target: the issue tracker composed for the intent's own project."""

    def __init__(self, trackers: Mapping[str, Any]):
        self.trackers = trackers

    def _of(self, intent: Mapping[str, Any]) -> Any:
        got = self.trackers.get(intent.get("project_id"))
        if got is None:
            raise Unavailable("the project has no issue tracker (fail closed)")
        return got

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        return self._of(intent).perform(intent, idempotency_key=idempotency_key)

    def observe(self, intent: Mapping[str, Any]) -> Any:
        return self._of(intent).observe(intent)


def authorisation(cp: Any, project_id: str) -> Callable[[str, str, Mapping[str, Any]], None]:
    """CR-0120: a push of a task branch and its pull request are decided by the policy in force before the first write, as the integration
    controller of the project as it is now. An ALLOW with a duty that this caller cannot meet is no permission: the bundles before CR-0120 say
    ALLOW to every api.call and oblige the API layer to check it, and no API layer stands here."""
    def decide(action: str, target: str, params: Mapping[str, Any]) -> None:
        if cp.policy_engine is None:
            raise PolicyDenied("no policy engine is composed, so nothing is written to the repository host (fail closed)")
        with cp.store.read() as u:
            part = cp._project_decision_part(ReadView(u), project_id)
        if part is None:
            raise PolicyDenied(f"project {project_id} is unknown (fail closed)")
        d = cp.policy_engine.decide({"subject": dict(INTEGRATION), **part, "data_classes": [], "history": {"prior_denials_same_params": 0},
                                     "action": {"type": action, "target": target, "params": dict(params), "params_digest": record_digest(dict(params))}})
        if d["decision"] != "ALLOW" or d.get("obligations"):
            raise PolicyDenied(f"policy {d['decision']} {d['reasons']} on {action} {target}"
                               + (f": nobody here meets {d['obligations']}" if d["decision"] == "ALLOW" else ""))
    return decide


__all__ = ["HostedMerge", "INTEGRATION", "Tickets", "authorisation"]
