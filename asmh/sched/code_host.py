"""The project's repository host and issue tracker on the control plane (S3.1.1, S3.1.2, FR-IN-01, FR-IN-02), from phase 3: who carries out the MERGE
and TICKET intents of a project, what decides each of these writes before it is made (CR-0120), and the tracker's turn. A project without a host is merged in the
controller's own repository as before; a project without a tracker has no TICKET intent that anybody would carry out."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.api.api import PULL_REQUEST, WRITES, pull_request_id
from asmh.core.api import PolicyDenied, ReadView, Unavailable, record_digest, thaw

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


def _on_the_host(data: Mapping[str, Any]) -> bool:
    return (data.get("params") or {}).get("operation") in WRITES


class Tickets:
    """The TICKET target: what is composed for the intent's own project, the repository host for a push and a pull request, the issue tracker for
    a comment."""

    def __init__(self, trackers: Mapping[str, Any], hosts: Mapping[str, Any]):
        self.trackers, self.hosts = trackers, hosts

    def _of(self, intent: Mapping[str, Any]) -> Any:
        if _on_the_host(intent):
            if (host := self.hosts.get(intent.get("project_id"))) is None:
                raise Unavailable("the project has no repository host (fail closed)")
            return host
        got = self.trackers.get(intent.get("project_id"))
        if got is None:
            raise Unavailable("the project has no issue tracker (fail closed)")
        return got

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        return self._of(intent).perform(intent, idempotency_key=idempotency_key)

    def observe(self, intent: Mapping[str, Any]) -> Any:
        return self._of(intent).observe(intent)


def host_write_refusal(view: Any, host: Any, data: Mapping[str, Any]) -> str | None:
    """I01 for a push, an opening or an update of a pull request (CR-0120): why the control plane's own records do not carry this write, or None.
    The parameters are the request's word. What they are held against: the project's composed repository with its record and its pull request record
    (`write_refusal` of the adapter), the task, and the merge request that the integration controller wrote for the task's verified candidate."""
    if why := host.write_refusal(view, data):
        return why
    pid, b = data["project_id"], thaw(data["params"])
    task = view.projection("task", b["task"])
    if task is None or task.data.get("project_id") != pid:
        return f"{b['task']} is no task of project {pid}"
    if task.state != "SUCCEEDED":
        return f"task {b['task']} is {task.state}: only a verified candidate is delivered"
    now = (task.data.get("verification_job") or {}).get("candidate")
    if now != b["candidate"]:
        return f"the verified candidate of task {b['task']} is {str(now)[:12]}, not {b['candidate'][:12]}"
    asked = [m.data for m in view.projections("record:merge_request") if m.data.get("project_id") == pid and m.data.get("task") == b["task"]
             and m.data.get("status") == "AWAITING_VERIFICATION"]
    mine = [m for m in asked if m.get("requested_commit") == b["candidate"] and m.get("target_branch") == host.config.release_branch]
    if not mine:
        return f"no open merge request of task {b['task']} asks for {b['candidate'][:12]} on {host.config.release_branch}"
    if not any(b["commit"] in (b["candidate"], (m.get("integration") or {}).get("commit")) for m in mine):
        return f"{b['commit'][:12]} is neither the candidate nor the commit its integration verification ran on"
    return None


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


__all__ = ["HostedMerge", "INTEGRATION", "Tickets", "authorisation", "host_write_refusal"]
