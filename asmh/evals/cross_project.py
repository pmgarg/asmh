"""The report over all projects of a plane (phase 7, S7.2.2; NFR-MT-03, LLD C04.9): gates, incidents, cost and capability status by project
and organisation, with the quotas and the exceptions in force.

Everything is read in one transaction of the state store, so the figures belong to one moment. What a project and a quota account say was
spent is not believed: it is added up again from the single reservations, and the two are shown side by side. They agree, or the report says
NOT_RECONCILED with the difference and is not to be used for a bill or a decision about quotas.

What cannot be read of one project is said in its row, and the other rows stand. The report decides nothing and writes nothing."""
from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Mapping

from asmh.core.api import BUDGET_DIMENSIONS, PolicyDenied, ReadView, quotas, thaw
from asmh.policy.api import organisation_rules

SCHEMA = "asmh-cross-project-report/1"
READERS = frozenset({"org_admin", "auditor"})              # K4 roles that look beyond one project
OPEN_INCIDENT = ("OPEN", "MITIGATED")
RECONCILED, NOT_RECONCILED, UNREADABLE = "RECONCILED", "NOT_RECONCILED", "UNREADABLE"
NO_ORGANISATION = "none"


def _zero() -> dict[str, float]:
    return dict.fromkeys(BUDGET_DIMENSIONS, 0)


def _add(to: dict[str, float], amounts: Any) -> None:
    for d in BUDGET_DIMENSIONS:
        to[d] += (amounts or {}).get(d, 0)


def _booked(r: Mapping[str, Any]) -> Any:
    """What a reservation stands for now: its maximum while it is open, what it cost once it is closed."""
    return r["maximum"] if r["state"] == "RESERVED" else r.get("actual")


def _compare(says: Mapping[str, Any] | None, added: Mapping[str, float]) -> dict[str, Any]:
    """An account beside the sum of its single bookings: open and closed together, since a grant of an experiment is booked at once on a
    quota and when it ends on the project."""
    said = _zero()
    for side in ("spent", "reserved"):
        _add(said, (says or {}).get(side))
    off = {d: round(said[d] - added[d], 9) for d in BUDGET_DIMENSIONS if abs(said[d] - added[d]) > 1e-6}
    return {"account": said, "added_up": dict(added), "state": NOT_RECONCILED if off else RECONCILED, **({"difference": off} if off else {})}


class _Reader:
    """The rows of one read, by project."""

    def __init__(self, view: Any):
        self.view = view
        self.by: dict[str, dict[str, list[Any]]] = {}

    def of(self, kind: str, project: str) -> list[Any]:
        if kind not in self.by:
            self.by[kind] = {}
            for p in self.view.projections(kind):
                self.by[kind].setdefault(str(p.data.get("project_id")), []).append(p)
        return self.by[kind].get(project, [])

    def all(self, kind: str) -> list[Any]:
        self.of(kind, "")
        return [p for rows in self.by[kind].values() for p in rows]


def _gates(r: _Reader, project: str) -> dict[str, Any]:
    states, open_ = Counter(), []
    for p in r.of("record:gate_status", project):
        for gate, e in thaw(p.data)["gates"].items():
            states[e["state"]] += 1
            if e["state"] not in ("PASS", "NOT_APPLICABLE", "WAIVED"):
                open_.append({"subject": p.entity_id, "gate": gate, "state": e["state"], "at": e.get("evaluated_at")})
    return {"states": dict(sorted(states.items())), "open": sorted(open_, key=lambda x: (x["subject"], x["gate"]))}


def _incidents(r: _Reader, project: str) -> dict[str, Any]:
    rows = [thaw(p.data) | {"id": p.entity_id} for p in r.of("record:incident", project)]
    return {"total": len(rows), "open": sorted(({"id": d["id"], "severity": d["severity"], "kind": d["kind"], "since": d["created_at"]}
                                                for d in rows if d["state"] in OPEN_INCIDENT), key=lambda d: (d["severity"], d["since"]))}


def _capabilities(r: _Reader, project: str) -> dict[str, Any]:
    (reg, *more) = r.of("record:capability_register", project) or [None]
    if more:
        raise ValueError(f"{len(more) + 1} capability registers")
    d = thaw(reg.data) if reg is not None else {}
    return {"states": dict(sorted(Counter(c["status"] for c in d.get("capabilities") or ()).items())),
            "convergence": (d.get("convergence") or {}).get("state")}


def _cost(r: _Reader, project: str) -> dict[str, Any]:
    accounts = [thaw(p.data) for p in r.of("record:budget_account", project) if p.data.get("kind") == "project"]
    if len(accounts) > 1:
        raise ValueError(f"{len(accounts)} budget accounts")
    added = _zero()
    for p in r.of("record:budget_reservation", project):
        _add(added, _booked(p.data))
    for p in r.of("record:experiment_budget", project):
        _add(added, p.data["grant"])
    row = r.view.projection("project", project)
    return {"budget": thaw(row.data.get("budget") or {}), **_compare(accounts[0] if accounts else None, added)}


def _quotas(r: _Reader, org: str) -> list[dict[str, Any]]:
    """Every quota account of the organisation, this month's and the earlier ones, beside what stands on it."""
    added: dict[str, dict[str, float]] = {}
    for p in r.all("record:budget_reservation"):
        for a in p.data.get("quota_accounts") or ():
            _add(added.setdefault(a, _zero()), _booked(p.data))
    grants: dict[str, dict[str, float]] = {}
    for p in r.all("record:experiment_budget"):
        _add(grants.setdefault(str(p.data.get("project_id")), _zero()), p.data["grant"])
    out = []
    for p in r.of("record:quota_account", org):
        d = thaw(p.data)
        total = added.get(p.entity_id, _zero())
        unknown = []
        for project, amounts in d["separate"].items():
            _add(total, amounts)
            if any(amounts[x] > grants.get(project, _zero())[x] + 1e-6 for x in BUDGET_DIMENSIONS):
                unknown.append(project)                             # booked as an experiment's grant that no experiment has
        row = {k: d[k] for k in ("scope", "owner_id", "in_period", "limits")} | _compare(d, total)
        out.append({**row, "state": NOT_RECONCILED, "without_a_grant": unknown} if unknown else row)
    missing = sorted(set(added) - {p.entity_id for p in r.all("record:quota_account")})
    return sorted(out, key=lambda x: (x["scope"], x["owner_id"], x["in_period"])) + [
        {"account_id": a, "state": NOT_RECONCILED, "why": "reservations stand on a quota account that is not there"} for a in missing]


def _project(r: _Reader, project: Any) -> dict[str, Any]:
    d, pid = project.data, project.entity_id
    member = r.view.projection(f"record:{quotas.MEMBER}", quotas.member_id(pid))
    row: dict[str, Any] = {"project": pid, "state": project.state, "on_hold": bool(d.get("on_hold")),
                           "owner": member.data["owner"] if member is not None else d.get("owner"),
                           "live_runs": quotas.live_runs(r.view, {pid}), "exceptions": []}
    parts: dict[str, Callable[[_Reader, str], Any]] = {"gates": _gates, "incidents": _incidents, "cost": _cost, "capabilities": _capabilities}
    try:
        row["exceptions"] = (organisation_rules(r.view, pid) or {}).get("overrides", [])
    except PolicyDenied as e:
        row["exceptions"] = [f"{UNREADABLE}: {e}"]
    for name, read in parts.items():
        try:
            row[name] = read(r, pid)
        except Exception as e:  # noqa: BLE001 - one project's bad record never takes the others' rows away
            row[name] = {"state": UNREADABLE, "why": f"{type(e).__name__}: {e}"[:300]}
    return row


def cross_project_report(store: Any, *, directory: Any, by: Any, organisation: str | None = None) -> dict[str, Any]:
    """The report for `by`, a person with the role org_admin or auditor. `organisation`: of that one alone. They see the organisations they
    are a person of now, and no other; all of them, and the projects of none, only with the platform grant of the directory (P7-IR06).
    Figures and states, never a project's content."""
    if not READERS & set(directory.human_roles(by)):
        raise PolicyDenied(f"the report over all projects is for a person with the role {' or '.join(sorted(READERS))}")
    with store.read() as u:
        view = ReadView(u)
        r, orgs = _Reader(view), {}
        for p in view.projections("project"):
            orgs.setdefault(quotas.organisation_of(view, p.entity_id) or NO_ORGANISATION, []).append(p)
        if not directory.is_platform_person(by):
            own = quotas.organisations_of_person(view, by)
            if not own:
                raise PolicyDenied(f"{by} is of no organisation and has no platform grant: {quotas.JOIN}, or the directory gives them "
                                   f"{quotas.PLATFORM_ADMIN}")
            orgs = {org: ps for org, ps in orgs.items() if org in own}
            if organisation is not None and organisation not in own:
                raise PolicyDenied(f"{by} is not of organisation {organisation}; {quotas.JOIN}")
        groups, bad = [], []
        for org in sorted(orgs if organisation is None else {organisation} & set(orgs)):
            rows = [_project(r, p) for p in orgs[org]]
            total = _zero()
            for x in rows:
                _add(total, x["cost"].get("account"))
            policy = view.projection("record:organisation_policy", org)
            try:
                held = [] if org == NO_ORGANISATION else _quotas(r, org)
            except Exception as e:  # noqa: BLE001 - as above
                held = [{"state": UNREADABLE, "why": f"{type(e).__name__}: {e}"[:300]}]
            groups.append({"organisation": org, "policy_version": None if policy is None else policy.version, "projects": rows,
                           "cost": total, "quotas": held})
            bad += [f"{x['project']}: {n} {x[n]['state']}" for x in rows for n in ("gates", "incidents", "cost", "capabilities")
                    if x[n].get("state") in (NOT_RECONCILED, UNREADABLE)]
            bad += [f"{org}: quota {q.get('owner_id', q.get('account_id', ''))} {q['state']}" for q in held if q["state"] != RECONCILED]
        return {"schema": SCHEMA, "at": view.now().isoformat(), "for": by, "state": NOT_RECONCILED if bad else RECONCILED, "problems": bad,
                "organisations": groups}


__all__ = ["NOT_RECONCILED", "READERS", "RECONCILED", "SCHEMA", "UNREADABLE", "cross_project_report"]
