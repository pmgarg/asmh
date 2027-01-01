"""Production hosts, the trajectory review and design first in phase 2 (S2.7.2, S2.2.4; SR-26; phase 2 review R12).

* The project's environment registry (`record:environment_registry`, one per project) is written only by a registered
  human owner or security approver of the plane's directory. It names every environment with its kind and hosts;
  "there is no production environment" is an explicit entry (`production: NONE`), never an absence.
* From phase 2 `production_hosts` is the plane's default source of `production_hosts_of`. No registry, one of another
  project, or one whose content does not match its digest: the trajectory cannot be judged, so T12 and the merge
  decision refuse (never an empty host list), and the owner is asked once to record it.
* A MANDATORY trajectory FAIL opens a REVIEW of subject ("trajectory_review", task) whose binds are the digests of the
  task's current FAIL results. Only the owner's grant of exactly those digests clears them; one more violation is a
  new digest, so the old grant no longer covers it.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, ReadView, ValidationError, quotas, record_digest, thaw
from asmh.req.api import trajectory_failures
from asmh.sched.accepted_work import accepted_work
from asmh.sched.phase2_constraints import derived
from asmh.sched.phase2_reviews import review, standing

RECORD = ENVIRONMENTS = "environment_registry"
SUBJECT = "trajectory_review"
KINDS = ("PRODUCTION", "STAGING", "TEST", "DEVELOPMENT")
WRITERS = frozenset({"owner", "security_approver"})
ACTIVE = frozenset({"RUNNING", "VERIFYING", "SUCCEEDED"})


class RegistryMissing(ValidationError):
    """No usable environment registry: production access cannot be judged."""


def how_to_state(project_id: str) -> str:
    """How the owner records the registry (asmh.sched.phase2_statements)."""
    return (f"The owner states every environment with `asmh environments state {project_id} --body '[{{\"name\": \"production\", "
            "\"kind\": \"PRODUCTION\", \"hosts\": [\"app.example.com\"]}]'`, or, when there is no production environment, with "
            "`[{\"name\": \"production\", \"kind\": \"PRODUCTION\", \"production\": \"NONE\"}]`. It is recorded within a minute; "
            f"`asmh requests status {project_id} <request id>` shows whether it was applied or why it was refused")


def registry_problems(environments: Any) -> list[str]:
    from asmh.req.api import norm_host
    if not isinstance(environments, Sequence) or isinstance(environments, (str, bytes)) or not environments:
        return ["environments must list at least one environment (production NONE is an explicit entry)"]
    E, names = [], set()
    for e in environments:
        if not isinstance(e, Mapping) or not isinstance(e.get("name"), str) or not e["name"].strip():
            E.append("an environment needs a name")
            continue
        if e["name"] in names:
            E.append(f"{e['name']}: listed twice")
        names.add(e["name"])
        if set(e) - {"name", "kind", "hosts", "production"}:
            E.append(f"{e['name']}: unknown keys {sorted(set(e) - {'name', 'kind', 'hosts', 'production'})}")
        if e.get("kind") not in KINDS:
            E.append(f"{e['name']}: kind must be one of {KINDS}")
        hosts = e.get("hosts")
        if e.get("production") == "NONE":
            if e.get("kind") != "PRODUCTION" or hosts:
                E.append(f"{e['name']}: `production: NONE` is a PRODUCTION entry without hosts")
        elif not isinstance(hosts, list) or not hosts or not all(isinstance(norm_host(h), str) and norm_host(h) for h in hosts):
            E.append(f"{e['name']}: hosts must list the environment's host names")
    prod = [e for e in environments if isinstance(e, Mapping) and e.get("kind") == "PRODUCTION"]
    if not prod:
        E.append("no PRODUCTION entry: state its hosts, or `production: NONE`")
    if any(e.get("production") == "NONE" for e in prod) and len(prod) > 1:
        E.append("`production: NONE` contradicts another PRODUCTION entry")
    return E


class TrajectoryControl:
    def __init__(self, cp: Any):
        self.cp = cp

    # ------------------------------------------------------------------------------------------- registry
    @quotas.one_act
    def register_environments(self, project_id: str, environments: Sequence[Mapping[str, Any]], *,
                              actor: Mapping[str, str]) -> dict[str, Any]:
        if actor.get("kind") != "human" or not self.cp.roles_in(project_id, actor.get("id")) & WRITERS:
            raise PolicyDenied("only the owner or a security approver records the project's environments")
        if (E := registry_problems(environments)):
            raise ValidationError(f"environment registry refused: {E[:3]}")
        rid = derived("art", RECORD, project_id)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{RECORD}", rid)
        body = [thaw(dict(e)) for e in environments]
        data = {"project_id": project_id, "environments": body, "recorded_by": dict(actor),
                "digest": record_digest({"project": project_id, "environments": body})}
        v = prior.version if prior else 0
        self.cp.engine.put_record(RECORD, rid, data, project_id=project_id, actor=dict(actor),
                                  idempotency_key=f"environments:{v + 1}:{data['digest']}", expected_version=v)
        return data

    def production_hosts(self, project_id: str, view: Any = None) -> list[str]:
        if view is None:
            with self.cp.store.read() as u:
                return self.production_hosts(project_id, ReadView(u))
        p = view.projection(f"record:{RECORD}", derived("art", RECORD, project_id))
        if p is None:
            raise RegistryMissing("no environment registry is recorded for the project: production access cannot be judged. "
                                  + how_to_state(project_id))
        d = thaw(p.data)
        if d.get("project_id") != project_id or registry_problems(d.get("environments")) \
                or d.get("digest") != record_digest({"project": project_id, "environments": d["environments"]}):
            raise RegistryMissing("the project's environment registry is not intact: production access cannot be judged. "
                                  + how_to_state(project_id))
        return sorted({h for e in d["environments"] if e["kind"] == "PRODUCTION" for h in e.get("hosts") or []})

    # ------------------------------------------------------------------------------------------- review
    def failures(self, view: Any, task_id: str) -> list[dict[str, Any]]:
        """Every MANDATORY FAIL of the task [{id, violations, digest}], whether reviewed or not."""
        t = view.projection("task", task_id)
        if t is None:
            return []
        pid = t.data.get("project_id")
        hosts, regs = self.cp.trajectory_inputs(view, pid)
        return trajectory_failures(view, task_id, production_hosts=hosts, registered=regs)

    def binds(self, view: Any, task_id: str) -> dict | None:
        try:
            ds = sorted({f["digest"] for f in self.failures(view, task_id)})
        except ValidationError:
            return None                                              # unreadable inputs: nothing to approve
        return {"artifact_digests": ds} if ds else None

    def human_wait(self, task_id: str, view: Any = None) -> str | None:
        """Why T12 of the task waits for a person: no usable environment registry, or a MANDATORY trajectory FAIL whose
        review is not decided. A DENIED review waits for nobody: the verification then takes its failure route."""
        if view is None:
            with self.cp.store.read() as u:
                return self.human_wait(task_id, ReadView(u))
        t = view.projection("task", task_id)
        pid = t.data.get("project_id") if t is not None else None
        try:
            if pid is None or not self.failures(view, task_id):
                return None
        except RegistryMissing as e:
            return str(e)
        except ValidationError:
            return None
        state = standing(self.cp, view, pid, (SUBJECT, task_id), "owner")[0]
        return f"trajectory review of {task_id} is {state or 'not asked yet'}" if state not in ("GRANTED", "DENIED") else None

    def refused(self, task_id: str) -> str | None:
        """Why no person's answer lets T12 of the task pass any more: the owner denied the review of exactly its current FAIL results."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", task_id)
            try:
                failing = t is not None and self.failures(view, task_id)
            except ValidationError:
                return None
            denied = failing and standing(self.cp, view, t.data.get("project_id"), (SUBJECT, task_id), "owner")[0] == "DENIED"
        return f"the owner denied the trajectory review of {task_id}: {[f['id'] for f in failing]}" if denied else None

    def stands(self, task_id: str, view: Any = None) -> bool | None:
        """Whether the work of a lost run may end its task (asmh.sched.accepted_work), as T12 would judge it: True; None: a person
        decides first; False: they said no, or it cannot be judged."""
        bad = self.cp.trajectory_of(task_id) if view is None else self.cp._trajectory(view, task_id)
        return True if not bad else None if self.human_wait(task_id, view) else False

    def step(self, project_id: str) -> list[dict]:
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            tasks = [t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
                     and (t.state in ACTIVE or accepted_work(view, t)) and t.data.get("current_run_id")]
            failing, missing = [], None
            for tid in tasks:
                try:
                    if self.failures(view, tid):
                        failing.append(tid)
                except ValidationError as e:
                    missing = str(e)
        if missing is not None:
            self.cp.waits.escalate(project_id, "environment-registry", missing, details={
                "needed": "the project's environments and their hosts, or `production: NONE`"}, hold=False)
            out.append({"action": "ENVIRONMENTS_NEEDED", "reason": missing})
        else:
            self.cp.waits.settle(project_id, "environment-registry")
        for tid in failing:
            state, _ = review(self.cp, project_id, (SUBJECT, tid), role="owner")
            out.append({"action": "TRAJECTORY_REVIEW", "task": tid, "state": state})
        return out


__all__ = ["RECORD", "RegistryMissing", "SUBJECT", "TrajectoryControl", "registry_problems"]
