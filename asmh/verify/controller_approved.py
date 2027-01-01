"""What the owner approved, as the verification controller's service established it itself (external review of 2026-12-28, DEC28-02; CR-0093): the
requirements in force and their criteria, the design, and which protected tests are mandatory. The control plane shows the signed records; it decides nothing.

* :func:`approve_requirements`: the packet of a requirement review with the person's signed decision (asmh/req/signed_review.py). The signature covers
  the content of every requirement of the set, so versions, criteria, withdrawals and what was superseded all come from it. It must be one of an
  ACTIVE key of the deployment's reviewers, for this project, with a PASS on every item, and no older than the one that the project's ledger names.
  A decision that withdraws requirements needs the owner's key and no PASS. A requirement that the design derives from an approved one is taken
  when the four checks of its scope (asmh/req/derivation_scope.py) hold here; it adds tests and takes none away.
* :func:`approve_design`: no person signs a design of an evaluation project. The owner signed the evaluation protocol with the operator's rule, and this
  service applies that rule itself (asmh.evals.api.design_checks), against the criteria above. Without a signed scope there is no rule and no design.
* :func:`approve_methods`: a person's signed yes that the named routes can observe every criterion (asmh/verify/observation.py; reviewer, 1 January 2027).
  The table is computed here, from the requirements and the design above and this verifier's own register; the signature counts for exactly that table.
  Without it no test is taken and no run or session gives evidence, whatever the control plane says. It counts until its approval runs out (this service's
  own clock), its key is revoked, or :func:`end_methods` names its approval as ended; then a person signs a new one.
* :func:`retire_test`: the owner's signed operation PROTECTED_TEST ``retire``, the only way by which a test leaves the suite while its criterion stands.
  A test that failed on several candidates, or that a later design cannot start, does not run any more, but it stays mandatory until then.
* :func:`mandatory`: what a run must show. For the whole product every obligation of the design; for a build task those of its criteria, by the same rule
  as the control plane (asmh.verify.obligations.expected_of). An obligation may be left to a later task only when such a task verifies it.

How the build is cut into tasks is signed by nobody. It cannot make anything smaller: every obligation of the design must belong to a task, or no task gets
evidence, and the whole product gets none while one is missing."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ValidationError, named_in, record_digest, thaw
from asmh.verify import observation
from asmh.verify.capabilities import criterion_text_entry
from asmh.verify.controller_contexts import remember
from asmh.verify.obligations import BUILDER_KINDS, cli_only_criteria, cli_only_obligation, expected_obligations, expected_of
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.quality_route import measures

APPROVED, WITHDRAWN, DESIGN, RETIRED = "APPROVED", "WITHDRAWN", "DESIGN", "RETIRED"
METHODS, METHODS_ENDED = "METHODS", "METHODS_ENDED"
SYSTEM = "SYSTEM"
# The service reads a design by the newest phase that its own code knows, never by the phase that a caller names. It makes a difference only for a
# pure C or C++ command: from phase 2 protected tests must show it, and a plane that is deployed at phase 1 refuses such a design (owner decision 3).
PHASE = RUNTIME_PHASE
NOTHING = ("no signed requirement review of this project was shown to the verification controller's service in this session: the owner's or independent "
           "verifier's signed decision (tools/reviewer_cli.py requirement-review) says what is approved")
NO_DESIGN = "no design of this project that keeps the owner-approved rule was shown to the verification controller's service in this session"

NO_METHODS = ("no person's signed yes to how each criterion of this design is verified was shown to the verification controller's service for these requirement "
              "versions, this design and this verifier (tools/reviewer_cli.py approval-review)")


@dataclass
class Approved:
    """What is approved in this project. `requirements`: id -> the content that was signed (asmh.req.records.spec_content); `design`: the compilation."""
    requirements: dict[str, dict[str, Any]]
    decision: str                                                    # digest of the signed decision, without its key
    security: dict[str, Any] = field(default_factory=dict)          # the person's answers, by requirement
    design: dict[str, Any] | None = None
    derived: tuple[str, ...] = ()                                    # those of `requirements` that are derived from a signed one
    key: str = ""                                                    # that signed it: revoked, it approves nothing any more
    authors: tuple[str, ...] = ()                                    # who wrote the requirements, by the signed packet
    methods: dict[str, Any] | None = None                            # the signed yes to how it is verified: {table, criteria, key, approval, until}
    timing: Any = None                                               # the routers' port over the signed time calibrations that came with that yes

    @property
    def versions(self) -> dict[str, int]:
        return {r: int(d["version"]) for r, d in self.requirements.items()}

    @property
    def texts(self) -> dict[str, dict[str, Any]]:
        """As asmh.verify.product_loop.criteria_texts gives them. A target that this service measures itself on the merge tree
        (asmh/verify/controller_gates.py QUALITY) says so: without it no test of its criterion could be accepted."""
        return {c["id"]: criterion_text_entry(c, r, d["version"], d, measures(d)) for r, d in self.requirements.items() for c in d.get("acceptance_criteria") or ()}

    @property
    def criteria(self) -> list[str]:
        return sorted({c for d in self.requirements.values() for c in d.get("criteria") or ()})

    @property
    def mandatory(self) -> list[str]:
        return sorted(r for r, d in self.requirements.items() if d.get("priority") == "MANDATORY")

    @property
    def mandatory_criteria(self) -> list[str]:
        return sorted({c for r in self.mandatory for c in self.requirements[r].get("criteria") or ()})

    @property
    def digest(self) -> str:
        """As asmh.verify.threat_model.requirements_digest computes it for the set in force."""
        from asmh.req.api import spec_binding
        return record_digest(sorted(({"id": r, "version": d["version"], "binding": spec_binding(d)} for r, d in self.requirements.items()), key=lambda x: x["id"]))

    def obligation(self, oid: Any) -> dict[str, Any]:
        found = next((o for o in (self.design or {}).get("test_obligations") or () if o["id"] == oid), None)
        if found is None:
            raise PolicyDenied(NO_DESIGN if self.design is None else f"{str(oid)[:80]} is no obligation of the approved design")
        return found


def approved(session: Any, *, design: bool = False) -> Approved:
    """What is approved now, read anew at each call; refused while nothing was shown. `design`: a design too."""
    got = session.approved
    if got is not None and not any(e.get("key_id") == got.key and e.get("status") == "ACTIVE" for e in session.service.reviewers):
        got = session.approved = None                                # signed again with another key, it is shown again
    if got is None:
        raise PolicyDenied(NOTHING)
    if design and got.design is None:
        raise PolicyDenied(NO_DESIGN)
    return got


def methods_in_force(session: Any, what: Approved) -> dict[str, Any] | None:
    """The signed yes that this session has taken, as long as it counts: its key is ACTIVE, its time has not run out by this service's own clock, and
    nobody has said that its approval ended (:func:`end_methods`). One that ended is dropped, whatever the design and the requirements are now."""
    yes = what.methods
    if yes is not None and (_run_out(session, yes["until"]) or _ended(session, yes["approval"]) or not any(
            e.get("key_id") == yes["key"] and e.get("status") == "ACTIVE" for e in session.service.reviewers)):
        yes = what.methods = None
    return yes


def _run_out(session: Any, until: str) -> bool:
    from asmh.verify.controller_reviews import time_of
    return time_of(until).timestamp() <= session.service.clock()


def _ended(session: Any, approval: str) -> bool:
    return any(e["kind"] == METHODS_ENDED and e["approval"] == approval for e in session.service.entries(session.project))


def methods_problems(session: Any, what: Approved) -> list[str]:
    """Why nothing may rest on the routes of the approved design: the register first, then the person, both as they are now."""
    yes = methods_in_force(session, what)
    try:
        now = _table(what)
    except ValidationError as e:
        return [str(e)]
    if gaps := observation.without_way(now):
        return gaps
    return [NO_METHODS] if yes is None or observation.problems(now, [{"digest": yes["table"], "criteria": yes["criteria"]}]) else []


def _table(what: Approved) -> dict[str, Any]:
    if what.design is None:
        raise ValidationError(NO_DESIGN)
    return observation.table(what.design, record_digest(what.design), what.versions, what.texts, phase=PHASE, timing=what.timing)


def verifiable(session: Any) -> Approved:
    """What is approved now, with a design and a person's yes to how each criterion is verified; refused otherwise."""
    what = approved(session, design=True)
    if why := methods_problems(session, what):
        raise PolicyDenied("; ".join(why[:5]))
    return what


def may_run(session: Any) -> None:
    """Under an approved design nothing is run while no person's yes to its verification methods is in force, although only :func:`verifiable` decides what is
    signed: an approval that ended lets no further verification begin. Without a design a run is a trial that gives no evidence."""
    what = session.approved
    if what is not None and what.design is not None and (why := methods_problems(session, what)):
        raise PolicyDenied("; ".join(why[:5]))


def approved_now(session: Any) -> dict[str, Any]:
    """What this session has been shown, by digest, so that the control plane shows only what is missing."""
    try:
        got: Approved | None = approved(session)
    except PolicyDenied:
        got = None
    lines, yes = session.service.entries(session.project), None if got is None else methods_in_force(session, got)
    return {"requirements": got and got.decision, "derived": [] if got is None else list(got.derived), "design": got and got.design and
            record_digest(got.design), "methods": yes["decision"] if yes and got.design and not methods_problems(session, got) else None,
            "methods_approval": yes and yes["approval"], "withdrawals": [e["decision"] for e in lines if e["kind"] == WITHDRAWN],
            "retired": [e["test"] for e in lines if e["kind"] == RETIRED]}


# ------------------------------------------------------------------------------------------------------ requirements
def decision_digest(body: Mapping[str, Any]) -> str:
    """The decision without its key and time: a decision that the same person signed again (a revoked key) is the same one."""
    return record_digest({**{k: v for k, v in body.items() if k not in ("reviewed_at", "ask")}, "reviewer": body["reviewer"]["identity"]})


def approve_requirements(session: Any, *, packet: Mapping[str, Any], signed: Mapping[str, Any], derived: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """Take the signed decision about a set of requirements as what is approved now; what it changed for the tests."""
    from asmh.req import api as RQ
    from asmh.verify.controller_reviews import trust
    if not isinstance(packet, Mapping) or packet.get("format") != RQ.REVIEW_PACKET_FORMAT:
        raise ValidationError("a set of requirements comes as the packet that its reviewer was shown")
    p = thaw(dict(packet))
    if bad := RQ.review_packet_problems(p):
        raise PolicyDenied(f"the packet does not show what was signed: {'; '.join(bad[:3])}")
    shown = {str(r["id"]): r for r in p["requirements"]}
    items = RQ.quality_items(sorted(shown))
    body = RQ.verify_review_decision(
        signed, trust(session.service), project_id=session.project, review_id=p["review_id"], set_digest=p["set_digest"], items=items,
        binding=RQ.review_binding({"project_id": session.project, "set_digest": p["set_digest"], "items": p["items"]}),
        ask=(signed.get("body") or {}).get("ask"), proposals=p.get("withdrawal_proposals"))
    if sorted(p["items"]) != sorted(items) or len(shown) != len(p["requirements"]) or not shown:
        raise PolicyDenied("the signed review does not list every item of its set")
    session.scope_lock.acquire()
    try:
        return _taken(session, body, shown, derived)
    finally:
        session.scope_lock.release()


def _taken(session: Any, body: Mapping[str, Any], shown: dict[str, dict], derived: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    from asmh.req import api as RQ
    from asmh.verify.controller_reviews import time_of as _time
    service, decision, who = session.service, decision_digest(body), body["reviewer"]["identity"]
    lines = service.entries(session.project)
    gone = set(body.get("withdraw") or ())
    if gone and not any(e["kind"] == WITHDRAWN and e["decision"] == decision for e in lines):
        service.ledger(session.project, {"kind": WITHDRAWN, "session": session.id, "decision": decision, "requirements": sorted(gone), "person": who,
                                         "reviewed_at": body["reviewed_at"]})
    withdrawn = gone | {r for e in lines if e["kind"] == WITHDRAWN for r in e["requirements"]}
    defects = RQ.verdict_problems(body["items"], body["verdicts"]) or RQ.verdict_defects(body["items"], body["verdicts"])
    if defects:                                                      # it approves nothing; what it withdraws is withdrawn
        if not gone:
            raise PolicyDenied("the signed requirement review found defects, so it approves nothing")
        if session.approved is not None:
            session.approved.requirements = {r: d for r, d in session.approved.requirements.items() if r not in withdrawn}
        return {"decision": decision, "retired": _follow(session, withdrawn, {})}
    before = [e for e in lines if e["kind"] == APPROVED]
    known = before[-1] if before else None
    if known is not None and known["decision"] != decision and _time(body["reviewed_at"]) <= _time(known["reviewed_at"]):
        raise PolicyDenied(f"this requirement review of {body['reviewed_at']} is older than the one in force, of {known['reviewed_at']}: it was superseded")
    bound = {r: b for e in before for r, (_v, b) in e["requirements"].items()}                    # what was approved before by somebody
    wrote = sorted(r for r, d in shown.items() if named_in(who, d.get("authors") or ()) and bound.get(r) != d["spec_binding"])
    if wrote:
        raise PolicyDenied(f"{who} wrote {wrote[:5]}, so the review is not an independent one")
    superseded = {str(d["supersedes"]) for d in shown.values() if d.get("supersedes")} | {r for e in before for r in e["superseded"]}
    lost = sorted(set(bound) - set(shown) - superseded - withdrawn)
    if lost:
        raise PolicyDenied(f"the requirements {lost[:5]} were approved before, and nobody signed that they are superseded or withdrawn")
    force = {r: {k: v for k, v in RQ.spec_content(d).items()} for r, d in shown.items() if r not in withdrawn | superseded}
    for r, d in force.items():
        was = next((e["requirements"][r] for e in reversed(before) if r in e["requirements"]), None)
        if was is not None and (int(d["version"]) < was[0] or int(d["version"]) == was[0] and shown[r]["spec_binding"] != was[1]):
            raise PolicyDenied(f"requirement {r} was approved at version {was[0]} with another content")
    kids = _derived(force, derived, before)
    mine = Approved({**force, **kids}, decision, thaw(dict(body.get("security") or {})), derived=tuple(sorted(kids)),
                    key=str(body["reviewer"]["key_id"]), authors=tuple(sorted({str(x) for r in force for x in shown[r].get("authors") or ()})))
    if session.approved is not None:
        mine.methods, mine.timing = session.approved.methods, session.approved.timing    # it counts for the table that was signed and for no other
    if session.approved is not None and session.approved.decision == decision:
        mine.design = session.approved.design
    elif session.approved is not None and session.approved.design is not None and not _design_problems(session, session.approved.design, mine):
        mine.design = session.approved.design
    ended = {k for e in before for k in e["derived"]} - set(kids)                               # their parent is no longer in force
    retired = _follow(session, withdrawn | superseded | ended, mine.versions)
    derived_now = {r: [int(d["version"]), RQ.spec_binding(d), d["derived_from"]["parent"]] for r, d in kids.items()}
    if known is None or known["decision"] != decision or known["derived"] != derived_now:
        remember(session, [shown[r] for r in force], kids)
        service.ledger(session.project, {"kind": APPROVED, "session": session.id, "decision": decision, "person": who, "reviewed_at": body["reviewed_at"],
                                         "requirements": {r: [int(d["version"]), shown[r]["spec_binding"]] for r, d in force.items()},
                                         "derived": derived_now, "superseded": sorted(superseded), "retired": retired})
    session.approved = mine
    return {"decision": decision, "retired": retired}


def _derived(force: Mapping[str, Mapping], derived: Sequence[Mapping[str, Any]], before: Sequence[Mapping[str, Any]]) -> dict[str, dict]:
    """The derived requirements that stay within the approved one they come from, by this service's own check. One that adds something is in the
    signed set or nowhere. One that was taken before stays as it was for as long as its parent does: nobody signs for another one."""
    from asmh.req import api as RQ
    out: dict[str, dict] = {}
    for d in derived:
        d = RQ.spec_content(d)
        ref = (d.get("derived_from") or {}).get("parent") or {}
        parent = force.get(str(ref.get("id")))
        if parent is None or ref.get("version") != parent["version"] or d.get("id") in force:
            continue
        if RQ.derivation_scope.check_record(d, parent)["passed"] and all(str(c).startswith(f"{d['id']}.") for c in d.get("criteria") or ()):
            out[str(d["id"])] = d
    for r, (_version, binding, parent) in {r: x for e in before for r, x in e["derived"].items()}.items():
        stands = r not in force and parent["id"] in force and force[parent["id"]]["version"] == parent["version"]
        if stands and (r not in out or RQ.spec_binding(out[r]) != binding):
            raise PolicyDenied(f"the derived requirement {r} was approved with another content, and nobody signed a change of it")
    return out


def _follow(session: Any, gone: set[str], versions: Mapping[str, int]) -> list[str]:
    """The tests that the signed decision takes out of the suite, or makes wait for their review again."""
    out = []
    for r in sorted(gone):
        out += session.store.requirement_superseded(CONTROLLER, r)
    for r, v in sorted(versions.items()):
        if session.store.current_requirement_version(r, 0) != v:
            out += session.store.requirement_changed(CONTROLLER, r, v)
    return sorted(set(out))


# ------------------------------------------------------------------------------------------------------ the design
def _design_problems(session: Any, compilation: Mapping[str, Any], what: Approved) -> list[str]:
    from asmh.evals.api import design_checks
    out = [] if compilation.get("project_id") == session.project else ["it is the design of another project"]
    of = {str(r.get("id")): r.get("version") for r in compilation.get("requirement_versions") or () if isinstance(r, Mapping)}
    if other := sorted(r for r, v in of.items() if what.versions.get(r) != v):
        out.append(f"it was compiled against another version of {other[:5]} than the approved one")
    return out + [f"{k}: {v}" for k, v in design_checks(
        SimpleNamespace(data={"content": thaw(dict(compilation))}), what.criteria, alternatives_approved=True, phase=PHASE).items() if v]


def approve_design(session: Any, *, compilation: Mapping[str, Any]) -> dict[str, Any]:
    """Take a design that keeps the operator's rule against the approved criteria; the tests that it cannot start."""
    with session.scope_lock:
        mine = approved(session)
        if session.scope is None:
            raise PolicyDenied("a design is accepted by the evaluation operator's rule, under an owner's signed protocol only")
        if problems := _design_problems(session, compilation, mine):
            raise PolicyDenied("the design does not keep the operator's rule: " + "; ".join(problems)[:1500], issues=problems)
        design = thaw(dict(compilation))
        digest = record_digest(design)
        aside = session.store.design_replaced(CONTROLLER, design["test_obligations"], design.get("configuration"))
        last = next((e for e in reversed(session.service.entries(session.project)) if e["kind"] == DESIGN), None)
        if last is None or last["design"] != digest:
            session.service.ledger(session.project, {"kind": DESIGN, "session": session.id, "design": digest, "rule": session.scope["protocol_digest"],
                                                     "requirements": mine.decision, "set_aside": aside,
                                                     "obligations": {o["id"]: sorted(o.get("criteria") or ()) for o in design["test_obligations"]}})
        mine.design = design
        return {"design": digest, "set_aside": aside}


def approve_methods(session: Any, *, packet: Mapping[str, Any], signed: Mapping[str, Any], timing: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Take a person's signed yes to how each criterion is verified. The packet must hold the very table that this service computes. `timing`: the
    signed time calibrations that the control plane holds; they count under this service's own register only, as for a test's analysis."""
    from asmh.verify.controller_phase2 import timed
    from asmh.evals.api import METHODS_SIGNERS, methods_of, verify_approval_review
    from asmh.verify.controller_reviews import trust
    p = thaw(dict(packet)) if isinstance(packet, Mapping) else {}
    shown = methods_of(p)
    if shown is None or p.get("project_id") != session.project:
        raise PolicyDenied("it is no signed answer to how the criteria of this project are verified")
    body = verify_approval_review(signed, p, trust(session.service))
    if body["verdict"] != "APPROVE" or body["reviewer"]["role"] not in METHODS_SIGNERS:
        raise PolicyDenied("only the yes of an owner or of an independent verifier says how the criteria are verified")
    with session.scope_lock:
        what = approved(session, design=True)
        port = None if timing is None else getattr(timed(session, timing)[0], "port", None)
        try:
            table = observation.table_digest(now := _table(replace(what, timing=port)))
        except ValidationError as e:
            raise PolicyDenied(str(e)) from None
        yes = {"table": table, "criteria": sorted(body["acknowledged_assumptions"]), "key": str(body["reviewer"]["key_id"]), "decision": record_digest(dict(signed)),
               "approval": str(p["approval_id"]), "until": str((p.get("approval") or {}).get("expires_at"))}
        try:
            over = _run_out(session, yes["until"])
        except ValueError:
            raise PolicyDenied("the packet that was signed does not say until when its approval counts") from None
        if over or _ended(session, yes["approval"]):
            raise PolicyDenied(f"the approval {yes['approval'][:80]} of the verification methods has ended or run out: a person signs a new one")
        if observation.table_digest(shown) != table:
            raise PolicyDenied("the signature is for other requirement versions, another design or another verifier than those in force here")
        if why := observation.problems(now, [{"digest": table, "criteria": yes["criteria"]}]):
            raise PolicyDenied("; ".join(why[:5]))
        if not any(e["kind"] == METHODS and e["decision"] == yes["decision"] for e in session.service.entries(session.project)):
            session.service.ledger(session.project, {"kind": METHODS, "session": session.id, "person": body["reviewer"]["identity"], **yes})
        what.methods, what.timing = yes, port
        return {"table": table}


def end_methods(session: Any, *, approval: str) -> dict[str, Any]:
    """The control plane says that the approval behind a signed yes is no longer in force (revoked, stale, run out). This only takes away, so its word is
    enough. The ledger keeps it: the same approval counts never again, also after a restart or signed a second time."""
    if not isinstance(approval, str) or not approval:
        raise ValidationError("the approval that ended is named by its id")
    with session.scope_lock:
        if not any(e["kind"] == METHODS and e.get("approval") == approval for e in session.service.entries(session.project)):
            raise PolicyDenied(f"no signed verification methods of approval {approval[:80]} were taken in this project")
        if not _ended(session, approval):
            session.service.ledger(session.project, {"kind": METHODS_ENDED, "session": session.id, "approval": approval})
        if session.approved is not None:
            methods_in_force(session, session.approved)
        return {"ended": approval}


def retire_test(session: Any, *, signed: Mapping[str, Any]) -> str:
    """The owner takes one protected test out of the suite."""
    from asmh.verify.controller_reviews import retirement
    with session.scope_lock:
        yes = retirement(session, signed)
        if not any(e["kind"] == RETIRED and e["signature"] == yes["signature"] for e in session.service.entries(session.project)):
            session.store.owner_retired(CONTROLLER, yes["test"], yes["person"])
            session.service.ledger(session.project, {"kind": RETIRED, "session": session.id, **yes})
        return yes["test"]


def tests_set_aside(session: Any) -> list[dict[str, Any]]:
    """The tests that only the owner takes out of the suite, with what they sign: set aside after failures or by a design, or of an obligation that
    the design in force has no more although their criterion stands."""
    from asmh.verify.controller_reviews import review_digest
    what, out = session.approved, []
    if what is None or what.design is None:
        return []
    known = {o["id"] for o in what.design["test_obligations"]}
    for o, tests in session.store.suite_parts(CONTROLLER, purpose="tests that wait for the owner").items():
        for h, t in tests.items():
            if t["criterion"] in what.criteria and (t["state"] == "DISPUTED" or t["state"] == "USABLE" and o not in known):
                facts = session.store.review_facts(CONTROLLER, h, purpose="tests that wait for the owner")
                out.append({"test": h, "obligation": o, "criterion": t["criterion"], "digest": review_digest(facts),
                            "why": "it failed on several candidates, or the design in force cannot start it" if t["state"] == "DISPUTED" else
                            "the design in force has its obligation no more"})
    return out


# ------------------------------------------------------------------------------------------------------ what a run must show
@dataclass(frozen=True)
class Mandatory:
    obligations: Mapping[str, tuple[str, ...]]                       # obligation -> its approved criteria that a protected test shows
    left: Mapping[str, tuple[str, ...]]                              # obligation of the task's criteria -> the tasks that verify it
    known: frozenset[str]                                            # every obligation of the design


def served(what: Approved, oid: str) -> tuple[str, ...]:
    cli, known = cli_only_criteria(what.design.get("interfaces"), phase=PHASE), set(what.criteria)
    return tuple(c for c in what.obligation(oid).get("criteria") or () if c in known and c not in cli)


def mandatory(session: Any, plan: Any, tasks: Mapping[str, Mapping[str, Any]] | None) -> Mandatory:
    """The obligations that a run under `plan` must show. `tasks`: id -> {kind, acceptance_criteria_refs, depends_on} of the build tasks in force."""
    what = approved(session, design=True)
    cli = cli_only_criteria(what.design.get("interfaces"), phase=PHASE)
    whole = [e["id"] for e in expected_obligations(what.design, [c for c in what.criteria if c not in cli])
             if not cli_only_obligation(what.obligation(e["id"]), cli)]
    known = frozenset(o["id"] for o in what.design["test_obligations"])
    if plan.task_kind == SYSTEM:
        return Mandatory({o: served(what, o) for o in whole}, {}, known)
    if not isinstance(tasks, Mapping) or plan.task_id not in tasks:
        raise PolicyDenied(f"task {str(plan.task_id)[:80]} is none of the build tasks that were shown")
    by: dict[str, list[str]] = {}
    for t in sorted(t for t, d in tasks.items() if d.get("kind") in BUILDER_KINDS):
        for e in expected_of(tasks, what.design, t, phase=PHASE):
            by.setdefault(e["id"], []).append(t)
    nobody = sorted(set(whole) - set(by))
    if nobody:
        raise PolicyDenied(f"no build task verifies the mandatory obligations {nobody[:10]}")
    for e in session.service.entries(session.project):                # a scope that evidence was signed for does not change afterwards
        t, refs = e.get("task"), e.get("criteria")
        if e["kind"] == "PUBLISHED" and t in tasks and refs != sorted(tasks[t].get("acceptance_criteria_refs") or ()):
            raise PolicyDenied(f"evidence of task {t} was signed for the criteria {refs}, and it is shown with others now")
    mine = [o for o in by if plan.task_id in by[o]]
    refs = set(tasks[plan.task_id].get("acceptance_criteria_refs") or ())
    left = {o: tuple(by[o]) for o in whole if o not in mine and refs & set(what.obligation(o).get("criteria") or ())}
    return Mandatory({o: served(what, o) for o in mine}, left, known)


def security_reason(what: Approved, plan: Any, tasks: Mapping[str, Mapping[str, Any]] | None) -> str | None:
    """Why a run under `plan` needs the checks for security, by the requirements and the person's answers that were signed (LLD C13.4; the rule is
    asmh/verify/security_relevance.py, as for the control plane, which has the threat model besides and may ask for more). None: nothing signed does."""
    from asmh.verify.security_relevance import relevance
    from asmh.verify.signed_evidence import criterion_requirement
    mine = (tasks or {}).get(plan.task_id, {}).get("acceptance_criteria_refs") or ()
    criteria = {*plan.criteria, *(served_all(what) if plan.task_kind == SYSTEM else mine)} & set(what.criteria)
    about = {r: what.requirements[r] for r in sorted({criterion_requirement(c) for c in criteria}) if r in what.requirements}
    parents = {r: what.requirements[p] for r, d in about.items() if (p := str(((d.get("derived_from") or {}).get("parent") or {}).get("id"))) in what.requirements}
    answers = {r: {**what.security[r], "by": "PERSON", "who": "the signed requirement review"} if r in what.security else None for r in about}
    yes, why = relevance(about, criteria, comp=what.design, models=(), answers=answers, parents=parents)
    return why if yes else None


def served_all(what: Approved) -> set[str]:
    cli = cli_only_criteria(what.design.get("interfaces"), phase=PHASE)
    return {c for c in what.criteria if c not in cli}


def omissions(what: Mandatory, ran: Mapping[str, Mapping[str, str]], parts: Mapping[str, Mapping[str, Mapping]], in_force: Sequence[str]) -> list[str]:
    """Why no PASS of this run is signed: each mandatory obligation, each of its criteria and each test that no owner took away must be in it.
    Another obligation's test of the same criterion shows nothing about this one (DEC28B-01).
    `ran`: obligation -> {test: criterion} that ran; `parts`: the store's own suite_parts; `in_force`: the approved criteria."""
    out = []
    for o, criteria in sorted(what.obligations.items()):
        have = set(ran.get(o, {}).values())
        if not have:
            out.append(f"obligation {o} was left out")
        else:
            out += [f"no test of obligation {o} ran for criterion {c}" for c in criteria if c not in have]
    asked = {c for cs in what.obligations.values() for c in cs}
    for o, tests in sorted(parts.items()):
        for h, t in sorted(tests.items()):
            if t["criterion"] not in in_force or o not in what.obligations and (o in what.known or t["criterion"] not in asked):
                continue                                             # of a criterion that ended, or another task's
            if t["state"] == "USABLE" and h not in ran.get(o, {}):
                out.append(f"test {h} of obligation {o} did not run")
            elif t["state"] == "DISPUTED":
                out.append(f"OWNER: test {h} of obligation {o} was set aside, and no owner signed that it leaves the suite (\"tests\" in questions.json "
                           "has the command)")
    return out


CALLS: dict[str, Callable[..., Any]] = {f.__name__: f for f in (approved_now, approve_requirements, approve_design, approve_methods, end_methods, retire_test, tests_set_aside)}

__all__ = ["Approved", "CALLS", "Mandatory", "approved", "approved_now", "approve_design", "approve_methods", "approve_requirements", "decision_digest", "end_methods", "mandatory", "may_run", "omissions", "retire_test", "tests_set_aside", "verifiable"]
