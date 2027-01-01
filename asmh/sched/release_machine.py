"""The release machine on the running control plane (K2 section 9, L01 to L17; LLD C13.28 to C13.31, C15): the guards and in-transaction
effects that need the project's whole state. What only the release path knows (provenance, signatures, health, level 5 and product
evidence) comes from asmh.release, what operations knows (incidents) from asmh.ops; a part that is not composed refuses.

What a release entity carries beside its K5 fields (controller bookkeeping):
* `authorisation`: counted up each time L03 authorises the release, with `frozen_digest`, the manifest it was authorised for. Both are part of
  every intent, so an intent of an earlier authorisation neither blocks (INV-13) nor confirms a later one;
* `rollback_to`: what the ROLLBACK restores (None: nothing), decided in the transaction that starts the rollback;
* `serves` / `restored`: the number of the step at which it became the serving release, or at which its rollback gave production back;
* `verify_refused`: the deployment verifier's refusal, recorded by the release controller (the rule branch of L16).

R31: RB-a, a release that ever failed in production is never restored; CAN-a, `exposed` names the canary beside the serving release.
"""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, EffectContext, GuardContext, PreconditionFailed, create_intent, quotas, record_digest, thaw
from asmh.gates.api import NOT_APPLICABLE
from asmh.release.api import CONTROLLER, PRODUCTION, STAGING, Unsigned, confirmed_intent, end_refusal, intent_params, manifest_digest
from asmh.sched.release_tree import (IN_PRODUCTION, ReleaseTree, manifest_of, order_problem, releases, serving_release, serving_steps)

STAGE_OF = {"DEPLOY_STAGING": STAGING, "DEPLOY_CANARY": PRODUCTION, "DEPLOY_FULL": PRODUCTION}
ABANDON_ROLES = frozenset({"owner", "release_manager"})
BEFORE_STAGING = ("DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "DEPLOYING_STAGING")
FROM_RELEASE = ("build_provenance_present", "deploy_verify", "staging_evidence_current", "health_ok", "product_validation_pass",
                "product_evidence_current")          # asmh.release.api.release_guards


def target_of(stage: str, project_id: Any) -> str:
    """Where an intent acts: one staging and one production environment per project, so that two projects never wait for each other."""
    return f"{stage.lower()}/{project_id}"


def _all(problems: list[str]) -> tuple[bool, str]:
    return not problems, "; ".join(problems)


class ReleaseMachine:
    """`path`: the guards of the release path by name; `verifier`: its deployment verifier; both may be missing (refused)."""

    def __init__(self, cp: Any):
        self.cp, self.tree = cp, ReleaseTree(cp)
        self.path: Mapping[str, Callable[[GuardContext], Any]] = {}
        self.verifier: Any = None
        self.level5: Callable[[Any, str], list[str]] | None = None      # the staging evidence of a release, set by its path
        self.deciding: Callable[[Any, str, Any], list[str]] | None = None    # of the evidence of its gates: what they rest on, set by its path
        self.unsigned: Callable[[Any, str, str], str | None] | None = None    # why an approval lacks the person's signature that the deployer asks for (CR-0137), set by its path

    # --------------------------------------------------------------------------------------------------- guards
    def guards(self) -> dict[str, Callable[[GuardContext], Any]]:
        return {**{n: self._of_the_path(n) for n in FROM_RELEASE},
                "gates_pass": lambda ctx: _all(self.gate_problems(ctx.entity, str(ctx.arg))),
                "staging_authorization_current": self.staging_authorised,
                "release_admissible": lambda ctx: _all(self.tree.problems(ctx.view, ctx.entity.entity_id, str(ctx.arg))),
                "release_authorization_stale": self.authorisation_stale,
                "release_requirements_current": lambda ctx: _all(self.requirement_problems(ctx.view, ctx.entity.entity_id)),
                "release_digests_unchanged": self.digests_unchanged, "intent_confirmed": self.intent_confirmed,
                "abandon_authorised_or_refused": self.abandon, "incident_requires_rollback": self.rollback_required}

    def _of_the_path(self, name: str) -> Callable[[GuardContext], Any]:
        def guard(ctx: GuardContext) -> Any:
            if name == "build_provenance_present" and (why := order_problem(ctx.view, str(ctx.entity.data.get("project_id")), ctx.entity.entity_id)):
                return False, why
            fn = self.path.get(name)
            return fn(ctx) if fn is not None else (False, f"{name}: no release path is composed (fail closed)")
        guard.__name__ = name
        return guard

    def gate_problems(self, rel: Any, which: str) -> list[str]:
        """Every gate of the stage (ALL: of both), evaluated now from the signed evidence: PASS, WAIVED or not applicable."""
        svc = self.cp._gates.get(rel.data.get("project_id"))
        if svc is None:
            return ["no gate service is composed for the project"]
        need = [g for g, spec in sorted(svc.catalogue.gates.items()) if which == "ALL" or spec["stage"] == which]
        path = getattr(self.cp, "release_paths", {}).get(rel.data.get("project_id"))
        with path.gates.one_look() if path is not None else nullcontext():
            states = {g: svc.evaluate(rel.entity_id, g).state for g in need}
        return [f"gate {g} is {s}" for g, s in states.items() if s not in ("PASS", "WAIVED", NOT_APPLICABLE)] or (
            [] if need else [f"no gate of stage {which}"])

    def _approved(self, ctx: GuardContext, rel: Any, kind: str) -> tuple[bool, str]:
        got = self.cp._approval_ok(replace(ctx, machine="release", entity=rel), kind)
        ok, why = (got, "") if isinstance(got, bool) else (got[0] is True, str(got[1]))
        unsigned = self.unsigned(ctx.view, rel.entity_id, kind) if ok and self.unsigned is not None else None
        return (ok, why) if unsigned is None else (False, unsigned)

    def _staging(self, ctx: GuardContext, rel: Any) -> tuple[bool, str]:
        """K6 allows this very deploy to staging, or a person granted STAGING_DEPLOY for these artifacts and this evidence."""
        granted, why = self._approved(ctx, rel, "STAGING_DEPLOY")
        if granted:
            return True, ""
        allowed, said = self.policy_allows_staging(ctx.view, rel)
        return (True, "") if allowed else (False, f"{said}; {why}")

    def policy_allows_staging(self, view: Any, rel: Any) -> tuple[bool, str]:
        engine, part = self.cp.policy_engine, self.cp._project_decision_part(view, str(rel.data.get("project_id")))
        if engine is None or part is None:
            return False, "no policy engine or no decision facts of the project"
        params = self.params(view, rel, "DEPLOY_STAGING")
        d = engine.recheck({"subject": self.subject(), **part, "data_classes": [], "history": {"prior_denials_same_params": 0},
                            "action": {"type": "deploy", "target": target_of(STAGING, rel.data.get("project_id")), "params": params, "params_digest": record_digest(params)}})
        return d["decision"] == "ALLOW", f"policy {d['decision']} {d['reasons']}"

    @staticmethod
    def subject() -> dict[str, str]:
        return {"principal": CONTROLLER["id"], "kind": "service", "role": "release_controller"}

    def staging_authorised(self, ctx: GuardContext) -> tuple[bool, str]:
        return self._staging(ctx, ctx.entity)

    def digests_unchanged(self, ctx: GuardContext) -> tuple[bool, str]:
        """A6: the manifest frozen at L03 is the manifest now, and the entity names exactly its artifacts."""
        frozen, man = ctx.entity.data.get("frozen_digest"), manifest_of(ctx.view, ctx.entity.entity_id)
        if not frozen or man is None:
            return False, "no manifest was authorised"
        same = manifest_digest(ctx.view, ctx.entity.entity_id) == frozen and _artifacts(ctx.entity.data) == _artifacts(man)
        return same, "the release's artifacts are not the authorised ones"

    def requirement_problems(self, view: Any, release_id: str) -> list[str]:
        scope = (manifest_of(view, release_id) or {}).get("requirement_versions") or []
        if not scope:
            return ["the release names no approved requirement"]
        now = {r["id"]: view.projection("requirement", r["id"]) for r in scope}
        return [f"requirement {r['id']} version {r['version']} is no longer the approved one" for r in scope
                if (p := now[r["id"]]) is None or p.state != "APPROVED" or int(p.data.get("version", 1)) != r["version"]]

    def authorisation_stale(self, ctx: GuardContext) -> tuple[bool, str]:
        """L04: something the release was let this far on does not hold any more. Every condition of the way forward is one of these, so that
        none of them can hold a release for ever."""
        rel, state = ctx.entity, ctx.entity.state
        late = state in ("STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED")
        why = self.requirement_problems(ctx.view, rel.entity_id)
        if state != "PRE_STAGING_CHECKS":                       # there no gate let it on yet: it waits for them, and they are asked at every step
            why += self.gate_problems(rel, "ALL" if late and state != "STAGING_VERIFIED" else "PRE_STAGING")
        if state != "PRE_STAGING_CHECKS" and not (ok := self.digests_unchanged(ctx))[0]:
            why.append(ok[1])
        why += self.tree.problems(ctx.view, rel.entity_id, STAGING, tree_only=True)
        if state == "STAGING_AUTHORIZED" and not (ok := self._staging(ctx, rel))[0]:
            why.append(ok[1])
        if state == "PRODUCTION_APPROVED" and not (ok := self._approved(ctx, rel, "RELEASE"))[0]:
            why.append(ok[1])
        if late:
            for name in ("staging_evidence_current", "product_evidence_current"):
                got = self._of_the_path(name)(ctx)
                ok = (got, "") if isinstance(got, bool) else got
                if ok[0] is not True:
                    why.append(f"{name}: {ok[1]}")
        return bool(why), "; ".join(why) or "every authorisation of the release is current"

    @quotas.one_act
    def abandon(self, ctx: GuardContext) -> tuple[bool, str]:
        """L16: a person who may (owner, release manager), or the rule: the deployment verifier refused this manifest, or a newer release
        serves, so that this one can never go to production."""
        rel, actor = ctx.entity, ctx.command.actor or {}
        if (ctx.command.guard_inputs or {}).get("session"):
            who = actor.get("id")
            ok = actor.get("kind") == "human" and self.cp.directory.is_human(who) and ABANDON_ROLES & quotas.roles_there(
                ctx.view, rel.data.get("project_id"), who, self.cp.directory.human_roles(who))
            return bool(ok), f"{who} may not abandon a release"
        if dict(actor) != CONTROLLER:
            return False, "only the release controller applies the rule"
        said, writer = ctx.view.field_writer("release", rel.entity_id, "verify_refused")
        if said and writer == CONTROLLER and said.get("manifest_digest") == manifest_digest(ctx.view, rel.entity_id):
            return True, ""
        project_id = str(rel.data.get("project_id"))
        serving = serving_release(ctx.view, project_id)
        mine, now = (thaw(manifest_of(ctx.view, r) or {}).get("sequence") if r else None for r in (rel.entity_id, serving))
        return type(mine) is int and type(now) is int and now > mine, "no recorded verification refusal of this manifest, and no newer release serves"

    # --------------------------------------------------------------------------------------------------- intents
    def params(self, view: Any, rel: Any, kind: str) -> dict[str, Any]:
        """The parameters of an intent of this release, from what is recorded now. The executor's fence compares them again (I01)."""
        man = manifest_of(view, rel.entity_id)
        if man is None:
            raise PreconditionFailed(f"release {rel.entity_id} has no manifest")
        d = thaw(rel.data)
        return {**intent_params(man), "authorisation": int(d.get("authorisation") or 0),
                **({"restores": d.get("rollback_to"), **({"remains": d["rollback_remains"]} if d.get("rollback_remains") else {})} if kind == "ROLLBACK" else {})}

    def params_digest(self, view: Any, release_id: str, kind: str) -> str | None:
        rel = view.projection("release", release_id)
        return None if rel is None or manifest_of(view, release_id) is None else record_digest(self.params(view, rel, kind))

    def intents(self, view: Any, rel: Any, *kinds: str) -> list[Any]:
        """The intents of this release's current authorisation."""
        return [i for i in view.projections("side_effect_intent") if i.data.get("origin") == f"release:{rel.entity_id}" and i.data.get("kind") in kinds
                and (i.data.get("params") or {}).get("authorisation") == int(rel.data.get("authorisation") or 0)]

    def intent_confirmed(self, ctx: GuardContext) -> tuple[bool, str]:
        """CONFIRMED by the executor or by the reconciler's observation, or RECONCILED by a person who saw it PRESENT (A2), of exactly what
        the release is now."""
        want = self.params_digest(ctx.view, ctx.entity.entity_id, str(ctx.arg))
        ok = any(i.data.get("params_digest") == want and (i.state == "CONFIRMED" or i.state == "RECONCILED" and
                                                          (i.data.get("resolution") or {}).get("observed") == "PRESENT")
                 for i in self.intents(ctx.view, ctx.entity, str(ctx.arg)))
        return ok, f"no confirmed {ctx.arg} intent of this authorisation"

    def covered(self, ctx: GuardContext) -> tuple[bool, str]:
        """What answers the policy's ASK about a deploy intent (CR-0112): the approval bound to this release as it is now. A rollback needs none."""
        d = thaw(ctx.entity.data)
        if str(d.get("origin") or "").startswith("project:"):              # CR-0134: what serves of a retiring project is taken down
            why = end_refusal(ctx.view, d)
            return why is None, why or ""
        kind, rid = d["kind"], str(d.get("origin") or "").partition("release:")[2]
        rel = ctx.view.projection("release", rid) if rid else None
        if rel is None or kind not in (*STAGE_OF, "ROLLBACK"):
            return False, f"{kind} was not asked for by a release"
        return self._rollback_current(ctx.view, rel, d) if kind == "ROLLBACK" else self._approved(ctx, rel, "STAGING_DEPLOY" if STAGE_OF[kind] == STAGING else "RELEASE")

    def claim(self, ctx: GuardContext) -> tuple[bool, str]:
        """C13.30: the executor asks again before it deploys (I01, `intent_authorization_current`). A rollback needs no person, but its target is
        judged again."""
        d = thaw(ctx.entity.data)
        if str(d.get("origin") or "").startswith("project:"):              # CR-0134: what serves of a retiring project is taken down
            why = end_refusal(ctx.view, d)
            return why is None, why or ""
        kind, rid = d["kind"], str(d.get("origin") or "").partition("release:")[2]
        rel = ctx.view.projection("release", rid) if rid else None
        if rel is None:
            return False, f"{kind} was not asked for by a release"
        if kind == "ROLLBACK":
            return self._rollback_current(ctx.view, rel, d)
        if kind not in STAGE_OF:
            return False, f"{kind}: nothing decides it"
        on_release = replace(ctx, machine="release", entity=rel)
        ok, why = self._staging(ctx, rel) if STAGE_OF[kind] == STAGING else self._approved(ctx, rel, "RELEASE")
        out = [] if ok else [why]
        ok, why = self.digests_unchanged(on_release)
        out += [] if ok else [why]
        out += self.requirement_problems(ctx.view, rid) + self.tree.problems(ctx.view, rid, STAGE_OF[kind])
        said = "no deployment verifier is composed" if self.verifier is None else self.verifier.claim_refusal(ctx.view, d)
        return _all(out + ([said] if said else []))

    def _rollback_current(self, view: Any, rel: Any, intent: Mapping[str, Any]) -> tuple[bool, str]:
        """CR-0112 point 5: the automatic rollback, and nothing wider. A release that never served everybody is only taken away: the intent names what
        has to be running beside it already (`remains`, its exact file). Whether the target may start that release when it is not running is written with
        the permission (`_may_start`). A release that serves is replaced by an earlier one, and that one must pass the release decision at this moment
        too. A refusal aborts the intent, and the release fails with an incident of the highest severity (L15)."""
        to, remains = ((intent.get("params") or {}).get(k) for k in ("restores", "remains"))
        serving = serving_release(view, str(rel.data.get("project_id")))
        if serving != rel.entity_id:
            stays = None if str(intent.get("target")).partition("/")[0] == STAGING.lower() else serving
            return (to, remains) == (stays, self._file_of(view, stays)), f"the rollback names {to} with the file {remains}, and {stays} stays"
        if remains is not None:
            return False, "a release that serves is replaced, and this rollback names one that is running already: nothing is restored, the incident is escalated"
        now = self.rollback_target(view, rel.entity_id)
        return to is not None and to == now, f"{to} does not pass the release decision any more: nothing is restored, the incident is escalated"

    def _may_start(self, view: Any, params: Mapping[str, Any]) -> bool:
        """Whether the release that a rollback names passes the release decision now (FR-OP-01): only then may it be started, restarted or deployed again."""
        to = params.get("restores")
        return to is not None and self._sound(view, to)

    @staticmethod
    def _file_of(view: Any, release_id: str | None) -> str | None:
        """The digest of the one file of this release."""
        files = [a["digest"] for a in (manifest_of(view, release_id) or {}).get("artifacts") or ()] if release_id else []
        return files[0] if len(files) == 1 else None

    def permission(self, view: Any, _cmd: Any, cur: Any, _data: Any) -> dict[str, Any]:
        """CR-0112 point 4, in the write of I01 itself, so before the executor calls anybody: what permits exactly these parameters. A policy ASK
        is no permission. Without one of the four grounds the claim is refused."""
        d = thaw(cur.data)
        kind = d.get("kind")
        if kind not in (*STAGE_OF, "ROLLBACK"):
            return {}
        engine = self.cp.policy_engine
        active = None if engine is None else engine.registry.active()
        if active is None or record_digest(d["params"]) != d["params_digest"]:
            raise PreconditionFailed(f"{kind}: no policy is in force, or the parameters are not the recorded ones")
        out = {"params_digest": d["params_digest"], "policy_bundle_digest": active[0].ref()["digest"]}
        rid = str(d.get("origin") or "").partition("release:")[2]
        if kind == "ROLLBACK":
            return {"permission": {**out, "ground": "AUTOMATIC_ROLLBACK" if rid else "PROJECT_END", "restores": d["params"].get("restores"),
                                   "may_start": bool(rid) and self._may_start(view, d["params"])}}
        rel = view.projection("release", rid) if rid else None
        if rel is None:
            raise PreconditionFailed(f"{kind} was not asked for by a release")
        ap = self.cp.approval_guards.grant_of(view, "STAGING_DEPLOY" if STAGE_OF[kind] == STAGING else "RELEASE", ("release", rid))
        if ap is not None:
            return {"permission": {**out, "ground": "APPROVAL", "approval_id": ap.entity_id, "binds_digest": ap.data["binds_digest"]}}
        if STAGE_OF[kind] == STAGING and self.policy_allows_staging(view, rel)[0]:
            return {"permission": {**out, "ground": "POLICY_ALLOW"}}
        raise PreconditionFailed(f"{kind}: the policy asks, and no approval of exactly this release answers")

    # --------------------------------------------------------------------------------------------------- effects
    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"release.freeze_digest": self.freeze, "intent.create": self.create_intent}

    def freeze(self, ctx: EffectContext) -> None:
        rel = ctx.view.projection("release", ctx.entity_id)
        ctx.patch(frozen_digest=manifest_digest(ctx.view, ctx.entity_id), authorisation=int(rel.data.get("authorisation") or 0) + 1)

    def create_intent(self, ctx: EffectContext) -> None:
        rel, kind = ctx.view.projection(ctx.machine, ctx.entity_id), str(ctx.arg)
        if ctx.machine != "release" or rel is None:
            raise PreconditionFailed(f"intent.create({kind}) belongs to the release machine")
        if kind == "ROLLBACK":
            deploys = [i for i in self.intents(ctx.view, rel, "DEPLOY_CANARY", "DEPLOY_FULL") if i.state != "ABORTED"]
            target = target_of(PRODUCTION if deploys else STAGING, rel.data.get("project_id"))
            if busy := sorted(i.entity_id for i in ctx.view.projections("side_effect_intent") if i.data.get("target") == target
                              and i.state in ("EXECUTING", "UNKNOWN")):
                raise Conflict(f"{busy} may still change {target}: reconcile it, then roll back")
            # CR-0112 point 5: on staging nothing is kept; in production what serves stays, and the intent says which file has to be running already
            to = None if target == target_of(STAGING, rel.data.get("project_id")) else self.restore_target(ctx.view, rel)
            remains = self._file_of(ctx.view, to) if serving_release(ctx.view, str(rel.data.get("project_id"))) != rel.entity_id else None
            ctx.patch(rollback_to=to, rollback_remains=remains)
            rel = replace(rel, data={**thaw(rel.data), "rollback_to": to, "rollback_remains": remains})
        else:
            target = target_of(STAGE_OF[kind], rel.data.get("project_id"))
            asked = "STAGING_DEPLOY" if STAGE_OF[kind] == STAGING else "RELEASE"
            if self.unsigned is not None and (why := self.unsigned(ctx.view, rel.entity_id, asked)):
                raise Unsigned(why)                                        # the release waits here: an order that the deployer refuses would end it
        create_intent(ctx, kind, target, self.params(ctx.view, rel, kind), origin=f"release:{ctx.entity_id}")

    def recorders(self) -> dict[str, Callable[..., Mapping[str, Any]]]:
        """What a transition leaves in its own write: L13 and L14 on the release who serves from now on, I01 on the intent what permits it."""
        def step(view: Any, cur: Any) -> int:
            return max((n for n, _ in serving_steps(view, str(cur.data.get("project_id")))), default=0) + 1

        def deployed(view: Any, _cmd: Any, cur: Any, _data: Any) -> dict[str, Any]:
            return {"serves": step(view, cur)}

        def rolled_back(view: Any, _cmd: Any, cur: Any, data: Any) -> dict[str, Any]:
            if serving_release(view, str(cur.data.get("project_id"))) != cur.entity_id:
                return {}                                        # it never served: whoever served still does
            return {"restored": {"step": step(view, cur), "release_id": data.get("rollback_to")}}
        return {"L13": rolled_back, "L14": deployed, "I01": self.permission}

    # --------------------------------------------------------------------------------------------------- rollback
    def rollback_target(self, view: Any, release_id: str) -> str | None:
        """The release a rollback of the serving release would restore now: the latest that served before it, never failed in production
        (R31 RB-a) and passes the release decision today. None: there is none."""
        rel = view.projection("release", release_id)
        if rel is None or self.cp.operations is None:
            return None
        before: list[str] = []
        for _, rid in serving_steps(view, str(rel.data.get("project_id"))):
            if rid == release_id:
                break
            before = [r for r in before if r != rid] + ([rid] if rid else [])
        return next((r for r in reversed(before) if self._sound(view, r)), None)

    def _sound(self, view: Any, release_id: str) -> bool:
        """It is deployed, never failed in production and passes the release decision today."""
        rel = view.projection("release", release_id)
        return (rel is not None and rel.state == "DEPLOYED" and self.cp.operations is not None and not self.cp.operations.had_health_incident(view, release_id)
                and not self.tree.problems(view, release_id, PRODUCTION, tree_only=True))

    def restore_target(self, view: Any, rel: Any) -> str | None:
        """Before it was deployed to everybody, the release that serves goes on serving (none: nothing does)."""
        serving = serving_release(view, str(rel.data.get("project_id")))
        return self.rollback_target(view, rel.entity_id) if serving == rel.entity_id else serving

    def rollback_required(self, ctx: GuardContext) -> tuple[bool, str]:
        """L17: an open incident of this release asks for it, and there is a release to go back to (without one operations escalates)."""
        ops, rid = self.cp.operations, ctx.entity.entity_id
        if ops is None:
            return False, "no operations component is composed"
        project_id = str(ctx.entity.data.get("project_id"))
        if serving_release(ctx.view, project_id) != rid:
            return False, "the release does not serve"
        if not any(i.release_id == rid and i.required_action == "ROLLBACK" for i in ops.open_incidents(ctx.view, project_id)):
            return False, "no open incident requires a rollback of this release"
        return self.rollback_target(ctx.view, rid) is not None, "no earlier release may be restored: the incident is escalated"

    # --------------------------------------------------------------------------------------------------- binds and facts
    def binds(self, view: Any, release_id: str) -> dict[str, Any] | None:
        """What an approval of the release approves: its artifacts, its manifest, the requirements, and the evidence its gates rest on (until
        staging is verified: the gates before staging)."""
        rel, man = view.projection("release", release_id), manifest_of(view, release_id)
        if rel is None or man is None:
            return None
        svc = self.cp._gates.get(rel.data.get("project_id"))
        rec = view.projection("record:gate_status", release_id)
        gates = thaw(rec.data).get("gates", {}) if rec is not None else {}
        early = rel.state in BEFORE_STAGING
        rests = (lambda ids: ids) if self.deciding is None else (lambda ids: self.deciding(view, release_id, ids))
        evidence = sorted({e for g, row in gates.items() if svc is not None and g in svc.catalogue.gates and
                           (not early or svc.catalogue.gates[g]["stage"] == "PRE_STAGING") for e in rests(row.get("evidence_ids", ()))}
                          | set(self.level5(view, release_id) if self.level5 is not None and not early and rel.state != "STAGING_VERIFYING" else ()))
        return {"artifact_digests": sorted({a["digest"] for a in man["artifacts"]} | {manifest_digest(view, release_id)}),
                "requirement_versions": [dict(r) for r in man["requirement_versions"]], "evidence_ids": evidence}


class ServingFacts:
    """asmh.ops.interface.ReleaseFacts: the records' part here; the artifact, the look and the rollback are the release path's (`path`)."""

    def __init__(self, machine: ReleaseMachine, path: Any):
        self.machine, self.path = machine, path

    def serving(self, view: Any, project_id: str) -> str | None:
        return serving_release(view, project_id)

    def exposed(self, view: Any, project_id: str) -> tuple[str, ...]:
        """The one that serves, until a promotion has taken all of its traffic, and every other one in production."""
        serving = serving_release(view, project_id)
        others = [r for r in releases(view, project_id) if r.state in IN_PRODUCTION and r.entity_id != serving]
        replaced = any(r.state == "PROMOTING" and confirmed_intent(view, r.entity_id, "DEPLOY_FULL") for r in others)
        return ((serving,) if serving and not replaced else ()) + tuple(sorted(r.entity_id for r in others))

    def rollback_target(self, view: Any, release_id: str) -> str | None:
        rel = view.projection("release", release_id)
        return None if rel is None else self.machine.restore_target(view, rel)

    def merged_tasks(self, view: Any, release_id: str) -> dict[str, str]:
        mine, out = set((manifest_of(view, release_id) or {}).get("merges") or ()), {}
        for p in view.projections("record:merge_request"):
            if p.data.get("intent") in mine:
                out[str(p.data["task"])] = str(p.data["intent"])
        return out

    def decision(self, view: Any, release_id: str) -> list[str]:
        return self.machine.tree.problems(view, release_id, PRODUCTION, tree_only=True) + self.machine.requirement_problems(view, release_id)

    def sbom(self, release_id: str) -> Any:
        return self.path.sbom(release_id)

    def scan(self, release_id: str) -> Any:
        return self.path.scan(release_id)

    def look(self, release_id: str) -> Any:
        return self.path.look(release_id)

    def rollback(self, release_id: str, *, incident_id: str, reason: str) -> None:
        self.path.rollback(release_id, incident_id=incident_id, reason=reason)


def _artifacts(d: Mapping[str, Any]) -> list[tuple[str, str]]:
    return sorted((a["name"], a["digest"]) for a in d.get("artifacts") or ())


__all__ = ["FROM_RELEASE", "ReleaseMachine", "ServingFacts", "STAGE_OF", "target_of"]
