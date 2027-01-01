"""Quotas of an organisation and of its projects, kept by the budget ledger (phase 7, S7.2.2; NFR-MT-03, LLD C04.9).

An organisation is known by its administration project: that project's event chain holds its policy, its members, its people, its quotas and
the quota accounts. `asmh.policy.organisation` writes the first four, each after an approval; only the budget ledger writes the accounts.

A quota limits what a project, or all projects of the organisation together, may spend (the ledger's dimensions) in a calendar month
(UTC) or altogether, and how many agent runs may live at once. The ledger asks it in the same transaction that leases a task or reserves
a call: over quota there is no new run and no new call, and nothing else changes. What was reserved in one month is settled in that month,
and a project that changes its organisation takes no old reservation along: each reservation names the accounts it stands on.

Who works on a project: on a project of an organisation only the organisation's recorded people (`stranger`). The engine asks it at every
write a person makes, the API at every request, reads included. A role in the plane's directory says what a person may do, never where,
and the role `owner` counts there only for the owner the organisation recorded (`acting`).

A project of no organisation has no quota and no such list, and nothing here does anything."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from types import FunctionType
from typing import Any, Callable, Iterable, Iterator, Mapping

from asmh.core.frozen import thaw
from asmh.core.signer_keys import one_person

QUOTA, MEMBER, PERSON, QUOTA_ACCOUNT = "organisation_quota", "organisation_member", "organisation_person", "quota_account"
MONTH, ALWAYS = "MONTH", "ALWAYS"
ADMINISTRATION = "organisation_administration"
OWNER, PLATFORM_ADMIN = "owner", "platform_admin"
LIVE = ("LEASED", "RUNNING")
SCOPES = ("organisation", "project")
JOIN = "a security approver of the organisation records them as its person first (organisation change PERSON)"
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


def person_id(organisation: str, person: str) -> str:
    return record_id("organisation", "person", organisation, person)


def is_person(view: Any, organisation: str, person: Any) -> bool:
    p = view.projection(f"record:{PERSON}", person_id(organisation, person)) if isinstance(person, str) else None
    return p is not None and p.data.get("member") is True


def organisations_of_person(view: Any, person: Any) -> set[str]:
    return {p.data["organisation"] for p in view.projections(f"record:{PERSON}") if p.data.get("person") == person and p.data.get("member") is True}


def administration_id(project_id: str) -> str:
    return record_id("organisation", "administration", project_id)


def is_administration(view: Any, project_id: Any) -> bool:
    """Whether the project administers an organisation: the record its first proposed change wrote says so."""
    return isinstance(project_id, str) and view.projection(f"record:{ADMINISTRATION}", administration_id(project_id)) is not None


def stranger(view: Any, project_id: Any, person: Any, *, platform: bool | Callable[[], bool]) -> str | None:
    """Why the person has no business in the project; None: as far as organisations go, they have.

    Only a record that is there now says yes (planning review P7-IR06): a project of an organisation is for the people recorded for that
    organisation, and no role of the plane stands in for it, org_admin and the platform grant included. An administration project is for its
    people and for a holder of the platform grant (`platform`: the directory names them `platform_admin`; a call is asked only where it counts), who begins an organisation.
    Being of no organisation, or of none any more, gives nothing. A project of no organisation is no organisation's business: there the
    plane's own rules decide, the same before and after somebody joins or leaves an organisation."""
    org = organisation_of(view, project_id)
    if org is None:
        if not is_administration(view, project_id) or is_person(view, project_id, person) or (platform() if callable(platform) else platform) is True:
            return None
    elif is_person(view, org, person):
        return None
    return f"{person} is not of the organisation that project {project_id} belongs to; {JOIN}"


def withheld_roles(view: Any, project_id: Any, person: Any) -> frozenset[str]:
    """The roles of the directory that the person does not have in this project: `owner`, in a project of an organisation whose membership
    record names another (planning review P7-IR07). The directory says who can own a project, the record alone who owns this one."""
    m = view.projection(f"record:{MEMBER}", member_id(project_id)) if isinstance(project_id, str) else None
    return frozenset() if m is None or m.data["owner"] == person else frozenset({OWNER})


_ACTING: ContextVar[tuple[str, frozenset[str]] | None] = ContextVar("asmh_acting_person", default=None)


@contextmanager
def acting(person: Any, without: frozenset[str]) -> Iterator[None]:
    """`without`: `withheld_roles` of the project. While the person acts in the project, the directory answers for them without the roles they do not have there (`withheld`). Set at
    every door a person's act comes in by: the engine, the API, and where a signed file is taken in. What others decided, and what this
    person decided before, is asked outside it, so it stays as it was."""
    mark = _ACTING.set((one_person(person), without) if isinstance(person, str) else None)
    try:
        yield
    finally:
        _ACTING.reset(mark)


def withheld(person: Any) -> frozenset[str]:
    now = _ACTING.get()
    return now[1] if now is not None and now[1] and isinstance(person, str) and one_person(person) == now[0] else frozenset()


# ------------------------------------------------------------------------------------- one act of a person, from the question to the commit
_ACT: ContextVar[dict[tuple[str, str], tuple[frozenset[str], bool]] | None] = ContextVar("asmh_one_act", default=None)


def _standing(view: Any, project_id: str, person: str) -> tuple[frozenset[str], bool]:
    org = organisation_of(view, project_id)
    return withheld_roles(view, project_id, person), org is None or is_person(view, org, person)


def rely(view: Any, project_id: Any, person: Any) -> None:
    """Keep what the records say about the person in the project, when they are asked for the present act (`one_act`); the first answer counts."""
    act = _ACT.get()
    if act is not None and isinstance(project_id, str) and isinstance(person, str) and (project_id, person) not in act:
        act[project_id, person] = _standing(view, project_id, person)


def lost(view: Any) -> str | None:
    """Asked by the engine in the transaction that writes (P7-IR07, fourth review): who the present act relies on and has lost since what it
    relied on, because the project was transferred, got another owner or joined an organisation, or the person left theirs."""
    for (project_id, person), (without, inside) in (_ACT.get() or {}).items():
        now, still = _standing(view, project_id, person)
        if now - without or (inside and not still):
            return (f"{person} lost a right in project {project_id} while this was being done: {'its owner' if still else 'the people of its organisation'} "
                    "changed. Nothing was written; who has the right now does it again")
    return None


def one_act(of: Any) -> Any:
    """For a function, or for every public method of a class: from its first line to its last write it is one act. Whose roles are asked in it must
    still have them in each transaction that it commits (`lost`). Inside another act it is part of that one."""
    if isinstance(of, type):
        for name, member in list(vars(of).items()):
            if isinstance(member, FunctionType) and not name.startswith("_"):
                setattr(of, name, one_act(member))
        return of

    @wraps(of)
    def act(*a: Any, **k: Any) -> Any:
        if _ACT.get() is not None:
            return of(*a, **k)
        mark = _ACT.set({})
        try:
            return of(*a, **k)
        finally:
            _ACT.reset(mark)
    act.one_act = True
    return act


@contextmanager
def decided() -> Iterator[None]:
    """What follows a step that cannot be undone and was checked (`lost`) in its own transaction: it only records that step."""
    mark = _ACT.set(None)
    try:
        yield
    finally:
        _ACT.reset(mark)


PENDING_ORDERS = "pending_orders"


def orders_id(project_id: str) -> str:
    return record_id("project", "pending-orders", project_id)


def open_orders(view: Any, project_id: Any, now: float = 0.0) -> list[Mapping[str, Any]]:
    """The owner's orders about the project that were sent, or are about to be, to a service with a database of its own, and are not recorded as done
    here yet (`ControlPlane.sent`). While there is one the project keeps its owner: the order rests on who that is, and the service cannot ask."""
    p = view.projection(f"record:{PENDING_ORDERS}", orders_id(project_id)) if isinstance(project_id, str) else None
    return [] if p is None else [o for o in p.data["open"] if now <= o.get("until", now)]


def owned_before(view: Any, project_id: Any, person: Any) -> bool:
    """Whether the organisation records the person as an owner of the project who is none any more."""
    m = view.projection(f"record:{MEMBER}", member_id(project_id)) if isinstance(project_id, str) else None
    return m is not None and m.data["owner"] != person and person in (m.data.get("former_owners") or ())


def roles_there(view: Any, project_id: Any, person: Any, held: Iterable[str]) -> frozenset[str]:
    """Of the roles the person holds in the directory (`held`), those that count in this project: of a project of an organisation none for
    who is not its person, and the owner's only for the recorded owner."""
    rely(view, project_id, person)
    org = organisation_of(view, project_id)
    if org is not None and not is_person(view, org, person):
        return frozenset()
    return frozenset(held) - withheld_roles(view, project_id, person)


class ProjectRoles:
    """The port `human_roles` of every part that serves projects: the directory's roles, counted in the project the act is about.

    `of(project_id)` answers for that project. Asked without a project it answers from the directory alone and, as soon as this plane has a
    project in an organisation, never with the owner's role: a part that forgets to say which project it means refuses an owner, it never
    lets a former one act."""

    def __init__(self, held: Callable[[Any], Any], read: Callable[[], Any]):
        self.held, self._read = held, read

    def of(self, project_id: Any, view: Any = None) -> Callable[[Any], frozenset[str]]:
        """`view`: of the transaction the question is asked in; None: what is committed now."""
        def roles(person: Any) -> frozenset[str]:
            held = frozenset(self.held(person) or ())
            if not held:
                return held
            if view is not None:
                return roles_there(view, project_id, person, held)
            from asmh.core.transitions import ReadView
            with self._read() as u:
                return roles_there(ReadView(u), project_id, person, held)
        return roles

    def __call__(self, person: Any) -> frozenset[str]:
        held = frozenset(self.held(person) or ())
        if OWNER not in held:
            return held
        with self._read() as u:
            return held - {OWNER} if any(True for _ in u.projections.list(f"record:{MEMBER}")) else held


def roles_for(port: Callable[[Any], Any], project_id: Any, view: Any = None) -> Callable[[Any], Any]:
    """The port `human_roles` for one project. A part that was composed with a plain list of people (a trial) has no organisations."""
    return port.of(project_id, view) if callable(getattr(port, "of", None)) else port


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


__all__ = ["ADMINISTRATION", "ALWAYS", "MEMBER", "MONTH", "PERSON", "PLATFORM_ADMIN", "QUOTA", "QUOTA_ACCOUNT", "SCOPES", "acting", "administration_id", "decided", "open_orders", "orders_id", "PENDING_ORDERS",
           "hold", "is_administration", "is_person", "live_runs", "lost", "member_id", "members", "one_act", "organisation_of",
           "organisations_of_person", "period_of", "person_id", "quota_id", "quotas_of", "record_id", "refusals", "rely", "settle", "stranger",
           "withheld", "withheld_roles"]
