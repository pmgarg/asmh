"""Quotas of an organisation and of its projects, kept by the budget ledger (phase 7, S7.2.2; NFR-MT-03, LLD C04.9).

An organisation is known by its administration project: that project's event chain holds its policy, its members, its quotas and the
quota accounts. `asmh.policy.organisation` writes the first three, each after an approval; only the budget ledger writes the accounts.

A quota limits what a project, or all projects of the organisation together, may spend (the ledger's dimensions) in a calendar month
(UTC) or altogether, and how many agent runs may live at once. The ledger asks it in the same transaction that leases a task or reserves
a call: over quota there is no new run and no new call, and nothing else changes. What was reserved in one month is settled in that month,
and a project that changes its organisation takes no old reservation along: each reservation names the accounts it stands on.

A project of no organisation has no quota, and nothing here does anything."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.frozen import thaw

QUOTA, MEMBER, QUOTA_ACCOUNT = "organisation_quota", "organisation_member", "quota_account"
MONTH, ALWAYS = "MONTH", "ALWAYS"
LIVE = ("LEASED", "RUNNING")
SCOPES = ("organisation", "project")
CURE = "the organisation approves another quota, or a monthly one begins anew"


def record_id(*parts: str) -> str:
    from asmh.core.budget import _stable_id
    return _stable_id("art", *parts)


def member_id(project_id: str) -> str:
    return record_id("organisation", "member", project_id)


def quota_id(organisation: str, scope: str, owner_id: str) -> str:
    return record_id("organisation", "quota", organisation, scope, owner_id)


def organisation_of(view: Any, project_id: Any) -> str | None:
    """The organisation the project belongs to; None: to none."""
    p = view.projection(f"record:{MEMBER}", member_id(project_id)) if isinstance(project_id, str) else None
    return None if p is None else p.data.get("organisation")


def period_of(view: Any, period: str) -> str:
    """The month of the store's clock, the clock of every event; ALWAYS is one period."""
    return ALWAYS if period == ALWAYS else view.now().strftime("%Y-%m")


def quotas_of(view: Any, project_id: Any) -> list[dict[str, Any]]:
    """The quotas in force for the project, the organisation's own first, each with its account id of the present period."""
    org = organisation_of(view, project_id)
    out = []
    for scope, owner in (("organisation", org), ("project", project_id)) if org else ():
        q = view.projection(f"record:{QUOTA}", quota_id(org, scope, owner))
        if q is not None:
            d = thaw(q.data)
            period = period_of(view, d["period"])
            out.append({**d, "in_period": period, "account": record_id("quota", "account", org, scope, owner, period)})
    return out


def _account(view: Any, q: Mapping[str, Any]) -> dict[str, Any]:
    from asmh.core.budget import DIMENSIONS
    p = view.projection(f"record:{QUOTA_ACCOUNT}", q["account"])
    if p is not None:
        return {**thaw(p.data), "limits": q["limits"]}            # the quota as it stands now decides
    zero = dict.fromkeys(DIMENSIONS, 0)
    return {"organisation": q["organisation"], "scope": q["scope"], "owner_id": q["owner_id"], "in_period": q["in_period"],
            "limits": q["limits"], "spent": dict(zero), "reserved": dict(zero), "separate": {}}


def _name(q: Mapping[str, Any]) -> str:
    """Begins with `project`, as every reason of the project's side: a plan is not refused for it, only a run or a call."""
    return ("project quota" if q["scope"] == "project" else "project's organisation quota") + f" ({q['in_period']})"


def live_runs(view: Any, projects: Any) -> int:
    return sum(1 for t in view.projections("task") if t.state in LIVE and t.data.get("project_id") in projects)


def members(view: Any, organisation: str) -> set[str]:
    return {m.data["project"] for m in view.projections(f"record:{MEMBER}") if m.data.get("organisation") == organisation}


def refusals(view: Any, project_id: Any, need: Mapping[str, float], *, new_run: bool = False) -> list[str]:
    """Why the quotas allow no such spending now (empty: they do). `new_run`: a run is to start, so the live ones count too."""
    from asmh.core.budget import over
    why: list[str] = []
    for q in quotas_of(view, project_id):
        acc = _account(view, q)
        why += [f"{_name(q)}: {x} ({CURE})" for x in over(acc, need)]
        cap = q.get("max_live_runs")
        if new_run and cap is not None:
            n = live_runs(view, {project_id} if q["scope"] == "project" else members(view, q["organisation"]))
            if n >= cap:
                why.append(f"{_name(q)}: {n} runs live, {cap} allowed (one of them ends, or {CURE})")
    return why


def _put(ctx: Any, account: str, data: Mapping[str, Any]) -> None:
    cur = ctx.view.projection(f"record:{QUOTA_ACCOUNT}", account)
    ctx.put_entity(f"record:{QUOTA_ACCOUNT}", account, "RECORDED", {**data, "project_id": data["organisation"]},
                   0 if cur is None else cur.version, project_id=data["organisation"])


def hold(ctx: Any, project_id: str, need: Mapping[str, float], *, spend: bool = False) -> list[str]:
    """Reserve `need` on every quota in force (`refusals` was asked in this transaction); the account ids it stands on. `spend`: it counts as
    spent at once (a grant that is settled in full, whatever happens), and `separate` says of which project, since no reservation names it."""
    side, out = "spent" if spend else "reserved", []
    for q in quotas_of(ctx.view, project_id):
        acc = _account(ctx.view, q)
        acc[side] = {d: acc[side][d] + need[d] for d in acc[side]}
        if spend:
            had = acc["separate"].get(project_id) or {}
            acc["separate"] = {**acc["separate"], project_id: {d: had.get(d, 0) + need[d] for d in acc["spent"]}}
        _put(ctx, q["account"], acc)
        out.append(q["account"])
    return out


def settle(ctx: Any, accounts: Any, held: Mapping[str, float], spent: Mapping[str, float]) -> None:
    for account in accounts or ():
        acc = thaw(ctx.view.projection(f"record:{QUOTA_ACCOUNT}", account).data)
        acc["reserved"] = {d: max(0, acc["reserved"][d] - held[d]) for d in acc["reserved"]}
        acc["spent"] = {d: acc["spent"][d] + spent[d] for d in acc["spent"]}
        _put(ctx, account, acc)


__all__ = ["ALWAYS", "MEMBER", "MONTH", "QUOTA", "QUOTA_ACCOUNT", "SCOPES", "hold", "live_runs", "member_id", "members", "organisation_of",
           "period_of", "quota_id", "quotas_of", "record_id", "refusals", "settle"]
