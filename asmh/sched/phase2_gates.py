"""Architecture, quality and trace evidence into the gates (S2.2.2, S2.2.3, S2.5.2; FR-AC-01 to FR-AC-03; C10.8, C13.19).

For the exact merge tree of a merge request the controller runs the compiled ADR checks and measures the quality
targets, and signs one GATE_ITEM record per item (ARC-1, ARC-3, QLT-1; the trace step adds REQ-2 and ARC-2). A record
binds the candidate commit, the digest of the tree and the digest of the rules it applied (its suite), so evidence of
another tree is not gate evidence, and a changed ADR, rule spec, target or design makes it STALE. The project's
GateService evaluates them with the merge request as the subject.

* ADRs: accepted ones only (an acceptance record of exactly the ADR's current content). A check's `ref` is either the
  rule itself (`json:{...}`: it was accepted with the ADR) or the name of a rule spec recorded by the owner or a
  reviewer (`register_rule_spec`). A check without a usable spec is a suite gap, which fails ARC-1.
* With the verification controller's service nothing on this plane is evaluated or signed: the service does both itself, from what it holds
  (asmh/verify/controller_gates.py), and a request whose items it did not sign waits (:meth:`GateControl.unmet`).
* Commands run in the verifier's isolated executor on the exported tree; only the exit code and the duration the
  controller measured are used, never a number the candidate printed.
* Quality targets (S2.2.3): the APPROVED NON_FUNCTIONAL requirements (asmh.verify.test_plan.nfrs_of). The checks of phase 2
  (asmh.verify.quality_route): what the controller counts in the tree, and what the verifier observed while the protected tests of the
  target's own criteria ran against the exact merge tree: response time, memory of the product's sandbox, throughput. A value is over ALL the target covers or there is none: every
  obligation of its criteria that the controller observes has a PASS run on this exact tree (:meth:`GateControl.measure`), and a count of the
  tree speaks for every source file (:func:`tree_counts`). While a criterion of the target belongs to a task that is not merged yet, no tree
  can show the target: it is listed UNVERIFIABLE (never PASS, the QUALITY gate of that merge request does not pass) and does not hold that
  merge, as the missing task may depend on it. The merge that brings the last criterion, and every later one, runs all the target's tests
  on its merge tree (:meth:`with_targets`) and needs it PASS; the system verification of the release scope measures every target again
  and is never PASS with an unmeasured or missed one (:meth:`system_targets`). A target nothing can measure in phase 2 is listed as UNVERIFIABLE with that reason: it is no pass, and
  as QLT-1 is mandatory it holds the QUALITY gate until the target changes or the owner waives the item. A target set after
  coding of this change started FAILS (FR-AC-03 "before coding"). The merge decision reads the same rows (`unmet`): a tree
  whose measured target is missed does not merge, unless a waiver of QLT-1 is in force for exactly that merge request. Every target is a row of the signed evidence's evaluation
  record (record:quality_evaluation, never shortened), which the evidence names by digest.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.arch.api import ARC1_KINDS, current_design_record, quality_gate, rule_spec_problems, set_before_coding
from asmh.core.api import PolicyDenied, ReadView, ValidationError, bytes_digest, quotas, record_digest, thaw, workdirs
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.sched import phase2_adaptation as AD
from asmh.sched.design_stage import ADR, ADR_ACCEPTANCE, MAX_REWORK, acceptance_id, adr_refusal, compilation_of, content_digest
from asmh.sched.integration.githost import GitHost
from asmh.sched.phase2_constraints import VERIFIER, derived, outside, tree_entries
from asmh.sched.project import open_planning_task
from asmh.verify.api import CONTROLLER, MEASURED, Reason, attempt_tests, criteria_texts, expected_obligations, measured_by, measures, tree_subject
from asmh.verify.api import gate_checks as G
from asmh.verify.api import trace_facts as T

ARCH_SUITE, QUALITY_SUITE, TRACE_SUITE = G.ARCH_SUITE, G.QUALITY_SUITE, G.TRACE_SUITE
NOTHING_MEASURES, static_metrics, tree_counts, tree_digest = G.NOTHING_MEASURES, G.static_metrics, G.tree_counts, G.tree_digest
ATTEMPT = "verification_attempt"
RULE_SPEC, EVALUATION, BROKEN = "architecture_rule_spec", "quality_evaluation", "architecture_evaluation"
ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL")
RULE_REASON = "ARCHITECTURE_RULE"                          # why a repair of what the target branch already broke is planned (CR-0078)
_EXIT = re.compile(r" -> exit -?\d+$")                       # a command that failed before and after is one violation
MERGE_REQUEST = "merge_request"                             # the gates' subject, and what a waiver of one of their items is for
_LINE = re.compile(r"\bline \d+")
GATES = ("REQUIREMENTS", "ARCHITECTURE", "QUALITY")
ITEMS = {"ARC-1": "ARCHITECTURE", "ARC-3": "ARCHITECTURE", "QLT-1": "QUALITY"}      # what is evaluated of a merge tree -> its gate
WORSE = {"UNVERIFIABLE": 0, "PASS": 1, "FAIL": 2}          # an evaluation that measured replaces one that could not


def _nobody_signs(**_what: Any) -> None:
    raise PolicyDenied("no verification controller's service is composed that could evaluate and sign it")


def _hidden_by(now: Mapping[str, Any], base: Mapping[str, Any] | None) -> list[str]:
    """What this change itself keeps the check of a rule from seeing (CR-0078 clause 5): each place it cannot read that the target branch does not
    have, and, where the target branch could be decided and the change cannot, the reason."""
    left, new = Counter(_LINE.sub("", b) for b in (base or {}).get("blind") or ()), []
    for b in now.get("blind") or ():
        if left[k := _LINE.sub("", b)] > 0:
            left[k] -= 1
        else:
            new.append(b)
    return new or (list(now["evidence"]) if now["verdict"] == "UNVERIFIABLE" and (base or {}).get("verdict") in ("PASS", "FAIL") else [])


class GateControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.refused: dict[tuple[str, str, str], str] = {}         # (project, tree, gate) -> why the service did not sign when it was last asked
        self.composed: dict[str, dict[str, Any]] = {}              # project -> {host, executor, publisher, environment}
        self._mine: set[str] = set()

    def attach(self, project_id: str, **ports: Any) -> None:
        self.composed[project_id] = ports

    # ------------------------------------------------------------------------------------------- rules in force
    @quotas.one_act
    def register_rule_spec(self, project_id: str, ref: str, kind: str, spec: Mapping[str, Any], *,
                           actor: Mapping[str, str]) -> dict[str, Any]:
        if actor.get("kind") != "human" or not self.cp.roles_in(project_id, actor.get("id")) & {"owner", "reviewer"}:
            raise PolicyDenied("only the owner or a reviewer records an architecture rule spec")
        if not isinstance(ref, str) or not ref or ref.startswith("json:"):
            raise ValidationError("a rule spec needs a name")
        if (E := rule_spec_problems(kind, spec)):
            raise ValidationError(f"rule spec refused: {E[:3]}")
        rid = derived("art", RULE_SPEC, project_id, ref)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{RULE_SPEC}", rid)
        v = prior.version if prior else 0
        data = {"project_id": project_id, "ref": ref, "kind": kind, "spec": thaw(dict(spec)), "recorded_by": dict(actor)}
        self.cp.engine.put_record(RULE_SPEC, rid, data, project_id=project_id, actor=dict(actor),
                                  idempotency_key=f"rule-spec:{v + 1}:{record_digest(data)}", expected_version=v)
        return data

    def rules(self, view: Any, project_id: str) -> tuple[list[dict], dict[str, dict], list[str]]:
        """(accepted ADRs, {ref: spec}, problems) in force for the project."""
        adrs = []
        for p in view.projections(f"record:{ADR}"):
            if p.data.get("project_id") == project_id and self._accepted(view, p) and adr_refusal(view, p) is None:
                a = {**thaw(p.data), "id": p.entity_id, "status": "ACCEPTED"}
                a.setdefault("version", p.version)
                adrs.append(a)
        adrs.sort(key=lambda a: a["id"])
        return adrs, *G.rule_specs(adrs, lambda ref, kind: (r["spec"] if (r := self._named(view, project_id, ref)) is not None and r["kind"] == kind else None))

    @staticmethod
    def _accepted(view: Any, adr: Any) -> bool:
        acc = view.projection(f"record:{ADR_ACCEPTANCE}", acceptance_id(adr.entity_id))
        return acc is not None and acc.data.get("adr_digest") == content_digest(adr.data)

    @staticmethod
    def _named(view: Any, project_id: str, ref: str) -> dict[str, Any] | None:
        """The rule that a person recorded under this name."""
        r = view.projection(f"record:{RULE_SPEC}", derived("art", RULE_SPEC, project_id, ref))
        return thaw(r.data) if r is not None and (r.data.get("project_id"), r.data.get("ref")) == (project_id, ref) else None

    def shown_rules(self, view: Any, project_id: str) -> dict[str, Any]:
        """What the verification controller's service is told of the decisions (asmh/verify/controller_gates.py): those in force, the rules that they
        name, and every decision that was accepted and is none any more, with the reason."""
        adrs = self.rules(view, project_id)[0]
        names = {str(c.get("ref")) for a in adrs for c in a.get("checks") or [] if not str(c.get("ref")).startswith("json:")}
        ended = {p.entity_id: f"refused: {no['why']}" if (no := adr_refusal(view, p)) is not None else "its text changed after it was accepted"
                 for p in view.projections(f"record:{ADR}") if p.data.get("project_id") == project_id and p.entity_id not in {a["id"] for a in adrs}
                 and view.projection(f"record:{ADR_ACCEPTANCE}", acceptance_id(p.entity_id)) is not None}
        return {"decisions": adrs, "ended": ended,
                "rules": {n: {"kind": r["kind"], "spec": r["spec"]} for n in sorted(names) if (r := self._named(view, project_id, n)) is not None}}

    def targets(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        from asmh.verify.api import test_plan
        out = []
        for n in test_plan.nfrs_of(view, project_id):
            p = view.projection("requirement", n["id"])
            out.append({"id": n["id"], "version": p.data.get("version", 1), "characteristic": n.get("characteristic"),
                        "metric": n.get("metric"), "operator": n.get("comparator"), "value": n.get("target"),
                        "unit": n.get("unit"), "check": {"kind": "METRIC", "ref": str(n.get("metric") or "")}})
        return out

    def suites(self, view: Any, project_id: str, mr_id: str | None) -> dict[str, str]:
        """The suite of each gate for a merge request; without one there is no suite of the quality targets, as they are measured for a request."""
        adrs, specs, _ = self.rules(view, project_id)
        out = {ARCH_SUITE: G.architecture_suite(adrs, specs, self._design(view, project_id)), TRACE_SUITE: self.cp.phase2.trace.baseline_digest(view, project_id)}
        mr = view.projection("record:merge_request", mr_id) if mr_id else None
        if mr is not None and mr.data.get("integration"):
            measured = {c for t in self._in_runs(view, project_id) for c in self._criteria(view, t)}
            out[QUALITY_SUITE] = G.quality_suite(
                self.quality_rules(view, project_id), merge_request=mr_id, commit=mr.data["requested_commit"],
                target=mr.data["integration"]["record"]["target_revision"], attempt=self._verifying(view, project_id, mr),
                tests=G.measuring_tests(self._design(view, project_id), measured, self._in_force(project_id)) if measured else {})
        return out

    def approved_inputs(self, view: Any, project_id: str) -> str:
        """What is approved now, as the verification controller's service computes it too (asmh.verify.trace_facts.approved_inputs)."""
        return T.approved_inputs({p.entity_id: thaw(p.data) for p in view.projections("requirement") if p.data.get("project_id") == project_id
                                  and p.state == "APPROVED" and not p.data.get("stale")}, self._design(view, project_id))

    def quality_rules(self, view: Any, project_id: str) -> str:
        return G.quality_rules(self.targets(view, project_id), self.approved_inputs(view, project_id), self.cp.deployed_phase)

    def _in_runs(self, view: Any, project_id: str) -> dict[str, dict[str, Any]]:
        """{target that is measured in a run: its scope}."""
        return {t["id"]: self._scope(view, project_id, t["id"]) for t in self.targets(view, project_id)
                if measures(thaw(view.projection("requirement", t["id"]).data)) not in (None, "TREE")}

    @staticmethod
    def _attempt(view: Any, mr: Any) -> Mapping[str, Any] | None:
        """The verification attempt of the request's tested tree."""
        aid = (mr.data.get("integration") or {}).get("attempt_id")
        p = view.projection(f"record:{ATTEMPT}", aid) if aid else None
        return None if p is None else thaw(p.data)

    def _verifying(self, view: Any, project_id: str, mr: Any) -> str:
        """The run that verified the request's tree, where a target is measured in one; else ""."""
        return str((self._attempt(view, mr) or {}).get("run_id") or "") if self._in_runs(view, project_id) else ""

    def _in_force(self, project_id: str) -> Callable[[str], list[tuple[str, str]]]:
        store = self.cp.protected_store_of(project_id)
        return lambda o: [(t["handle"], t["body_digest"]) for t in store.usable_tests(CONTROLLER, o, purpose="the tests that measure a quality target")]

    def outdated(self, project_id: str, mr_id: str) -> str | None:
        """Why the request's verification measures its targets no more, though its tree is the same: it ran in another environment, before the design or a
        requirement changed, or with protected tests that were replaced since (P2-IR03). The integration worker verifies the tree again then."""
        ports = self.composed.get(project_id) or {}
        with self.cp.store.read() as u:
            view = ReadView(u)
            mr = view.projection("record:merge_request", mr_id)
            a = None if mr is None else self._attempt(view, mr)
            scopes, now = self._in_runs(view, project_id), self.approved_inputs(view, project_id)
        if a is None or not scopes or a.get("status") != "EXECUTED" or ports.get("publisher") is None:
            return None
        obligations, why = sorted({o for s in scopes.values() for o in s["obligations"]}), []
        if record_digest(a.get("executor") or {}) != ports["environment"].current_digest():
            why.append("in another environment than the one in force")
        if a.get("approved_inputs") != now:
            why.append("before the approved design or requirements changed")
        if other := G.other_tests({"tests": a.get("tests") or {}}, obligations, self._in_force(project_id)):
            why.append(f"with other protected tests of {other[:5]} than those in force")
        return f"the last one ran {' and '.join(why)}" if why else None

    # ------------------------------------------------------------------------------------------- evidence
    def publish(self, project_id: str, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str],
                details: str, gate_item: Mapping[str, str] | None = None, extra: Mapping[str, Any] | None = None
                ) -> str | None:
        """Sign and store one controller record; the same facts already held (and not revoked) are not signed again. None: nothing on this plane
        signs, as with the verification controller's service, or no verification environment is pinned yet."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None or not (env := ports["environment"].current_digest()):
            return None                                              # no verification environment pinned yet
        if (held := self.recorded(project_id, scope=scope, commit=commit, tree=tree, outcome=outcome, suite=suite, details=details,
                                  gate_item=gate_item)) is not None:
            return held
        if not self.signs(project_id):
            return None
        logs = bytes_digest(details.encode())
        return pub.store.append_evidence(pub.producer.produce(pub.tree_record(
            scope=scope, commit=commit, tree=tree, outcome=outcome, suite=suite, environment_digest=env, details=details, logs_digest=logs, gate_item=gate_item,
            extra=extra)))

    def signs(self, project_id: str) -> bool:
        """Whether this plane has a signer of evidence of its own; not with the verification controller's service."""
        return getattr((self.composed.get(project_id) or {}).get("publisher"), "producer", None) is not None

    def constraint_signer(self, project_id: str) -> Callable[..., Any] | None:
        """What has the verification controller's service evaluate a merge tree's constraints and sign (asmh/verify/controller_constraints.py), and
        stores its evidence here; None: this plane signs itself, or no such service is composed."""
        ports = self.composed.get(project_id) or {}
        ask = None if self.signs(project_id) else getattr(ports.get("publisher"), "publish_constraints", None)
        if ask is None:
            return None
        env = ports["environment"]
        return lambda **what: ask(environment_digest=env.current_digest(), native=env.executor.native_of(), **what)

    def gate_signer(self, project_id: str) -> Callable[..., Any] | None:
        """What has the verification controller's service evaluate the items of a gate and sign them (asmh/verify/controller_gates.py), and stores its
        evidence here: (gate, commit, tree, other commit, task, about) -> {outcomes, value}; None: this plane signs itself, or stores no evidence.
        Where neither can sign, the question is refused, so that nothing unsigned stands for an evaluation."""
        ports = self.composed.get(project_id) or {}
        if ports.get("publisher") is None or self.signs(project_id):
            return None
        if (ask := getattr(ports["publisher"], "publish_gate", None)) is None:
            return _nobody_signs
        env = ports["environment"]
        return lambda **what: ask(repo=ports["host"].repo, environment_digest=env.current_digest(), native=env.executor.native_of(), **what)

    def ask_service(self, project_id: str, sign: Callable[..., Any], gate: str, **what: Any) -> dict[str, Any] | None:
        """The service's own findings, or None with its reason in `refused`."""
        key = (project_id, what["tree"], gate)
        try:
            got = sign(gate=gate, **what)
        except (PolicyDenied, ValidationError) as e:
            self.refused[key] = e.detail[:1500]
            return None
        self.refused.pop(key, None)
        return got

    @staticmethod
    def _signed(pub: Any, scope: str, subject: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        revoked = pub.store.revoked_ids()
        return [r for r in pub.store.by_subject({"scope": scope, "subject": subject}) if r["id"] not in revoked]

    def recorded(self, project_id: str, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str], details: str,
                 gate_item: Mapping[str, str] | None = None) -> str | None:
        """The id of the signed record that says exactly this under the environment and policy bundle in force, unless it was revoked, whoever signed it: this
        plane's own signer or the verification controller's service."""
        ports = self.composed.get(project_id) or {}
        if (pub := ports.get("publisher")) is None:
            return None
        subject, logs, env = tree_subject(commit, tree, gate_item), bytes_digest(details.encode()), ports["environment"].current_digest()
        for r in self._signed(pub, scope, subject):
            if (r["subject"] == subject and r["result"]["outcome"] == outcome
                    and r["result"]["logs_digest"] == logs and r["test_suite"]["digest"] == suite["digest"]
                    and r["environment_digest"] == env and r["policy_bundle"] == pub.bundle_in_force()):
                return r["id"]
        return None

    # ------------------------------------------------------------------------------------------- checks of one tree
    def check(self, project_id: str, mr: Any, files: Mapping[str, str], root: Any) -> list[dict]:
        self._service(project_id)                                     # also after a restart: the effects and expiry of a waiver need it
        tree, commit, target = mr.integration.record["tree"], mr.requested_commit, mr.integration.record.get("target_revision")
        with self.cp.store.read() as u:
            view = ReadView(u)
            adrs, specs, problems = self.rules(view, project_id)
            targets, suites, shown = self.targets(view, project_id), self.suites(view, project_id, mr.id), self.shown_rules(view, project_id)
        have, sign = {i["item"] for i in self.held(project_id, commit, tree, suites)}, self.gate_signer(project_id)
        ask = None if sign is None else partial(self.ask_service, project_id, sign, commit=commit, tree=tree, other=target, task=mr.task)
        found: dict[str, str] = {}
        checks, gaps = G.compile_adr_checks(adrs, specs)
        unjudged = bool(checks) and self._broken_record(project_id, mr, suites[ARCH_SUITE]) is None
        if unjudged or not {"ARC-1", "ARC-3"} <= have:
            if ask is not None:
                got = ask("ARCHITECTURE", about={"target": target, **shown})
                found |= (got or {"outcomes": {}})["outcomes"]
                results = got and got["value"]["results"]
            else:
                results = self._results(project_id, checks, tree, files, root)
                for item, r in G.architecture_items(adrs, checks, results, [*problems, *gaps]).items():
                    self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "ARCHITECTURE", "item": item}, commit=commit, tree=tree,
                                 suite={"suite_id": ARCH_SUITE, "digest": suites[ARCH_SUITE]}, **r)
                    found[item] = r["outcome"]
            if unjudged and results is not None:
                self._record_broken(project_id, mr, suites[ARCH_SUITE], checks, results)
        if "QLT-1" not in have or not self._judged(project_id, mr, suites[QUALITY_SUITE]):
            targets, host = self.dated(targets, mr.task), self.composed[project_id]["host"]
            with self.cp.store.read() as u:
                view = ReadView(u)
                rules, approved = self.quality_rules(view, project_id), self.approved_inputs(view, project_id)
                attempt = self._verifying(view, project_id, view.projection("record:merge_request", mr.id))
            if ask is not None:
                got = ask("QUALITY", about={"target": target, "merge_request": mr.id, "attempt": attempt, "dated": {t["id"]: {k: t[k] for k in ("set_at", "late") if k in t} for t in targets}})
                if got is not None:
                    self._listing(project_id, mr, commit, tree, suites[QUALITY_SUITE], rules, got["value"]["verdict"], got["value"]["rows"])
                    found |= got["outcomes"]
            else:
                runs = G.of_these_inputs(self.cp.phase2.trace.runs_of(project_id, {"tree": tree, "merge_request": mr.id}, host), latest=attempt, target=target,
                                         commit=commit, environment=self.composed[project_id]["environment"].current_digest(), approved=approved)
                verdict, rows, text = G.quality_result(targets, self.measure(project_id, targets, files, tree, host, runs))
                listing = self._listing(project_id, mr, commit, tree, suites[QUALITY_SUITE], rules, verdict, rows)
                self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "QUALITY", "item": "QLT-1"}, commit=commit,
                             tree=tree, outcome=verdict, suite={"suite_id": QUALITY_SUITE, "digest": suites[QUALITY_SUITE]},
                             details=f"{len(rows)} targets in {EVALUATION} {listing}: {text}")
                found["QLT-1"] = verdict
        out = [{"action": "GATE_EVIDENCE", "merge_request": mr.id, "item": item, "result": outcome} for item, outcome in found.items()]
        return out and out + self.evaluate(project_id, mr.id)

    def _results(self, project_id: str, checks: Sequence[Any], tree: str, files: Mapping[str, str], root: Any) -> list[dict[str, Any]]:
        return G.architecture_results(checks, files, outside(self.composed[project_id]["host"].repo, tree, files), self.cp._compilation(project_id),
                                      G.sandbox_commands((self.composed.get(project_id) or {}).get("executor"), root))

    # ------------------------------------------------------------------------------------------- broken rules (CR-0078)
    @staticmethod
    def _broken_id(project_id: str, mr: Any, suite: str) -> str:
        """Of one build task too: what a change is not charged with depends on the tasks that are merged once its own is."""
        r = mr.integration.record
        return derived("art", BROKEN, project_id, mr.task, mr.requested_commit, r["tree"], str(r.get("target_revision")), suite)

    def _broken_record(self, project_id: str, mr: Any, suite: str) -> Any:
        with self.cp.store.read() as u:
            return u.projections.get(f"record:{BROKEN}", self._broken_id(project_id, mr, suite))

    def _record_broken(self, project_id: str, mr: Any, suite: str, checks: Sequence[Any], results: Sequence[Mapping[str, Any]]) -> None:
        """What of the accepted architecture rules this change breaks: the evidence of every FAIL that the target branch does not show without the
        change, and what this change keeps the rule from seeing. The checks concerned run once more on the target's own tree; one that cannot be
        decided there hides nothing (a FAIL's evidence stays the change's). An operation the contract lacks is left out while a task that is not
        merged yet still builds it."""
        failed = {r["check_id"]: r for r in results if r["verdict"] == "FAIL"}
        unsure = {r["check_id"]: r for r in results if r["verdict"] == "UNVERIFIABLE" or r.get("blind")}
        host, target, base = self.composed[project_id]["host"], str(mr.integration.record.get("target_revision") or ""), {}
        if (failed or unsure) and target:
            tree = host.tree_of(target)
            with workdirs.held("p2") as d:
                base = {r["check_id"]: r for r in self._results(project_id, [c for c in checks if c.check_id in failed or c.check_id in unsure], tree,
                                                                self.cp.phase2.files(host, tree), host.export_tree(tree, Path(d) / "tree"))}
        before = {k: {_EXIT.sub("", e) for e in (failed[k] if r["kind"] == "FITNESS_FUNCTION" else r)["evidence"]} if r["verdict"] == "FAIL" else set()
                  for k, r in base.items() if k in failed}                 # a limit that was missed already is one violation, whatever is measured now
        with self.cp.store.read() as u:
            view = ReadView(u)
            have, later = self._delivered(view, project_id, mr.task), set()
            for i in (comp := self._design(view, project_id)).get("interfaces") or ():
                served = {c for o in comp.get("test_obligations") or () if i["id"] in (o.get("interfaces") or ()) for c in o.get("criteria") or ()}
                later |= {i["id"]} if served - have else set()
        broken = [{"check_id": k, "adr": dict(r["adr"]), "kind": r["kind"], "evidence": new} for k, r in sorted(failed.items()) if (
            new := [e for e in r["evidence"] if _EXIT.sub("", e) not in before.get(k, ())
                    and not (r["kind"] == "CONTRACT_TEST" and e.partition(": ")[0] in later)])]
        rid, already = self._broken_id(project_id, mr, suite), sorted(set(failed) - {b["check_id"] for b in broken})
        broken += [{"check_id": k, "adr": dict(r["adr"]), "kind": r["kind"], "evidence": new[:50], "undecided": True}
                   for k, r in sorted(unsure.items()) if (new := _hidden_by(r, base.get(k)))]
        old = [r for r in failed.values() if r["check_id"] in {k for k, e in before.items() if e}]
        self.cp.engine.put_record(BROKEN, rid, {
            "project_id": project_id, "commit": mr.requested_commit, "tree": mr.integration.record["tree"], "target_revision": target, "suite": suite,
            "broken": broken, "already": already}, project_id=project_id, actor=VERIFIER,
            idempotency_key=f"architecture:{rid}", expected_version=0, then=(lambda ctx: self._plan_repair(ctx, project_id, old, mr.task)) if old else None)
        for r in old:
            busy, planned = self._repairs(project_id, r["check_id"], mr.task)
            if not busy and planned >= MAX_REWORK:
                self.cp.waits.escalate(project_id, f"architecture-rule:{r['check_id']}", (
                    f"the code has broken the accepted architecture rule {r['adr'].get('id')} ({r['check_id']}) since before the current changes, and "
                    f"{MAX_REWORK} planned repairs did not end it: {'; '.join(r['evidence'][:3])}. The owner changes the decision or the plan; GRANT "
                    "and DENY both leave the rule in force and the gate item FAIL")[:1500], details={"check_id": r["check_id"]}, hold=False)

    def _repairs(self, project_id: str, check_id: str, merging: str | None, view: Any = None) -> tuple[bool, int]:
        """(whether a planned repair of this rule may still be under way, how many were planned); ``merging``: the task whose change is judged now."""
        def of(v: Any) -> tuple[bool, int]:
            mine = [t for t in v.projections("task") if t.data.get("project_id") == project_id and any(
                isinstance(x, Mapping) and x.get("type") == RULE_REASON and x.get("id") == check_id for x in t.data.get("reason") or ())]
            building = any(t.data.get("project_id") == project_id and t.data.get("kind") in AD.BUILDS and t.state not in ENDED
                           and t.entity_id != merging for t in v.projections("task"))
            return bool(mine) and (building or any(t.state not in ENDED for t in mine)), len(mine)
        if view is not None:
            return of(view)
        with self.cp.store.read() as u:
            return of(ReadView(u))

    def _plan_repair(self, ctx: Any, project_id: str, old: Sequence[Mapping[str, Any]], merging: str | None) -> None:
        """A rule the target branch already breaks is not this change's to repair, and not only reported either: its repair is planned, once at a
        time and at most ``MAX_REWORK`` times (then the owner is told)."""
        due = [r for r in old if not (now := self._repairs(project_id, r["check_id"], merging, ctx.view))[0] and now[1] < MAX_REWORK]
        if due:
            open_planning_task(ctx, project_id, "PLANNING", reason=[
                {"type": RULE_REASON, "id": r["check_id"], "adr": dict(r["adr"]), "evidence": list(r["evidence"])[:20]} for r in due])

    def broken_rules(self, project_id: str, mr_id: str | None) -> list[Reason]:
        """CR-0078: a merge request that breaks an accepted architecture rule, or keeps its check from deciding, is the builder's to repair. A rule
        without a usable check, one the target branch leaves undecided and what it already broke refuse nothing here (the signed gate items show them)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            mr = view.projection("record:merge_request", mr_id) if mr_id else None
            if mr is None or not mr.data.get("integration"):
                return []
            adrs, specs, _ = self.rules(view, project_id)
            if not G.compile_adr_checks(adrs, specs)[0]:
                return []
            r, suite = mr.data["integration"]["record"], self.suites(view, project_id, None)[ARCH_SUITE]
            p = view.projection(f"record:{BROKEN}", derived("art", BROKEN, project_id, mr.data["task"], mr.data["requested_commit"], r["tree"],
                                                            str(r.get("target_revision")), suite))
        if p is None:
            return [Reason("ARCHITECTURE_NOT_CHECKED", "ARC-1, ARC-3: the accepted architecture rules are not checked on this tree yet")]
        return [Reason("ARCHITECTURE_RULE_BROKEN", (
            f"{'ARC-1' if b['kind'] in ARC1_KINDS else 'ARC-3'}: this change {'keeps the check of' if b.get('undecided') else 'breaks'} {b['adr'].get('id')} "
            f"({b['check_id']}){' from deciding' if b.get('undecided') else ''}: {'; '.join(b['evidence'])}")[:1500]) for b in thaw(p.data)["broken"]]

    def refusals(self, project_id: str, tree: str, task_id: str | None = None, merge_request: str | None = None) -> list[Reason]:
        """The merge decision's port: broken architecture rules and unmet quality targets of the merge tree."""
        return [*self.broken_rules(project_id, merge_request), *self.unmet(project_id, tree, task_id, merge_request)]

    # ------------------------------------------------------------------------------------------- quality targets
    def dated(self, targets: Sequence[Mapping[str, Any]], task_id: str) -> list[dict]:
        """Each target with ``set_at`` (the time its requirement version was first APPROVED) and, when coding of this
        change had started before that, ``late``. Both times are the event log's; a target without one is late."""
        ids = {t["id"]: int(t["version"] or 1) for t in targets}
        set_at: dict[str, str] = {}
        start = None
        for e in self.cp.store.iter_events() if targets else ():
            sub, proj = e.envelope["subject"], (e.payload or {}).get("projection") or {}
            if sub["id"] == task_id and sub["type"] == "task" and start is None and proj.get("state") in ("LEASED", "RUNNING"):
                start = str(e.envelope["ts"])
            elif sub["id"] in ids and sub["type"] == "requirement" and proj.get("state") == "APPROVED" and sub["id"] not in set_at \
                    and int((proj.get("data") or {}).get("version") or 1) == ids[sub["id"]]:
                set_at[sub["id"]] = str(e.envelope["ts"])
        out = [{**t, "set_at": set_at.get(t["id"])} for t in targets]
        for t in out:
            if why := set_before_coding([t], start):
                t["late"] = why[0]
        return out

    @staticmethod
    def _design(view: Any, project_id: str) -> dict[str, Any]:
        return compilation_of(current_design_record(view, project_id))[0] or {}

    @staticmethod
    def _criteria(view: Any, requirement: str) -> set[str]:
        return {str(c if isinstance(c, str) else c.get("id")) for c in thaw(view.projection("requirement", requirement).data).get("criteria") or []}

    def _scope(self, view: Any, project_id: str, target: str) -> dict[str, Any]:
        """:func:`asmh.verify.gate_checks.target_scope` of a target under the CURRENT design."""
        return G.target_scope(self._design(view, project_id), self._criteria(view, target), criteria_texts(view, project_id), self.cp.deployed_phase)

    @staticmethod
    def _delivered(view: Any, project_id: str, task_id: str | None) -> set[str]:
        """The criteria of the tasks the product holds once ``task_id`` merges: those of the MERGED merge requests and its own."""
        tasks = {str(p.data["task"]) for p in view.projections("record:merge_request")
                 if p.data.get("project_id") == project_id and p.data.get("status") == "MERGED"} | ({task_id} if task_id else set())
        return {c for i in tasks if (t := view.projection("task", i)) is not None for c in t.data.get("acceptance_criteria_refs") or ()}

    def measure(self, project_id: str, targets: Sequence[Mapping[str, Any]], files: Mapping[str, str], tree: str, host: Any,
                runs: Sequence[Mapping[str, Any]]) -> dict[str, dict]:
        """:func:`asmh.verify.gate_checks.measure_targets` of the project's targets on this tree and these runs of it."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            reqs = {t["id"]: thaw(view.projection("requirement", t["id"]).data) for t in targets}
            scopes = {t: self._scope(view, project_id, t) for t, d in reqs.items() if measures(d) not in (None, "TREE")}
        return G.measure_targets(targets, reqs, scopes, G.tree_measures(files, tree_entries(host.repo, tree), outside(host.repo, tree, files)), tree, runs, self._in_force(project_id))

    def with_targets(self, project_id: str, task_id: str, job: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
        """The merge-tree verification job of a task, with the obligations of every target whose criteria are all in the product once
        this task merges: their tests run on the merge tree too and are expected there like the task's own (a FAIL refuses the merge,
        an undecided one is verified again)."""
        if not job:
            return job
        with self.cp.store.read() as u:
            view = ReadView(u)
            job = {**job, "approved_inputs": self.approved_inputs(view, project_id)}
            have, extra = self._delivered(view, project_id, task_id), {}
            comp = self._design(view, project_id)
            by_id = {o["id"]: o for o in comp.get("test_obligations") or []}
            for t in self.targets(view, project_id):
                if measured_by(view, project_id, thaw(view.projection("requirement", t["id"]).data)) in (None, "TREE"):
                    continue
                s = self._scope(view, project_id, t["id"])
                if not s["bare"] and s["criteria"] <= have:
                    extra.update({o: tuple(by_id[o]["criteria"]) for o in s["obligations"]})
            for o in {e["id"] for e in job.get("expected") or ()} & set(extra):
                del extra[o]
            versions = {p.entity_id: int(p.data.get("version", 1)) for p in view.projections("requirement")
                        if set(p.data.get("criteria") or ()) & {c for cs in extra.values() for c in cs} and p.state == "APPROVED"}
        if not extra:
            return job
        more = [e for e in expected_obligations(comp, {c for cs in extra.values() for c in cs}) if e["id"] in extra]
        return {**job, "plan": replace(job["plan"], target_obligations=tuple(sorted(extra.items()))),
                "expected": [*(job.get("expected") or ()), *more],
                "requirement_versions": {**versions, **job["requirement_versions"]},
                "obligation_criteria": {**(job.get("obligation_criteria") or {}), **{o: list(cs) for o, cs in extra.items()}}}

    def system_targets(self, project_id: str, repo: Any, commit: str, attempt: str, run: Any) -> tuple[str, list[str], list[dict], list[dict]]:
        """QLT-1 over the release scope: (worst outcome, problems, failures, rows) of every approved target on the integrated candidate,
        from the system run that verified it. (When a target was set is judged at the merges, on the change that was coded then.)"""
        host = GitHost(Path(repo))
        with self.cp.store.read() as u:
            targets = self.targets(ReadView(u), project_id)
        if not targets:
            return "PASS", [], [], []
        tree = host._git("rev-parse", f"{commit}^{{tree}}").stdout.strip()
        rows = quality_gate(targets, self.measure(project_id, targets, self.cp.phase2.files(host, tree), tree, host, [
            {"attempt": attempt, "outcome": run.outcome, "tests": attempt_tests(run)}]))["rows"]
        missed = [r for r in rows if r["verdict"] == "FAIL"]
        return ("FAIL" if missed else "PASS" if all(r["verdict"] == "PASS" for r in rows) else "UNVERIFIABLE",
                [f"QLT-1: target {r['target']} is {r['verdict']}: {r['why']}"[:600] for r in rows if r["verdict"] != "PASS"],
                [{"obligation_id": f"QLT-1-{r['target']}", "failure_class": "TEST_FAILED"} for r in missed], rows)

    def binds(self, view: Any, mr_id: str) -> dict | None:
        """What a waiver of a gate item of this merge request accepts (C04.3; FR-AD-06: the exact scope): its commit on its tested tree, the
        targets in force and the rules of both gates. A new tree, target or rule makes the waiver STALE; None (no waiver) without a tested tree."""
        p = view.projection("record:merge_request", mr_id)
        rec = ((p.data.get("integration") or {}).get("record") or {}) if p is not None else {}
        if rec.get("outcome") != "PASS" or not rec.get("tree"):
            return None
        pid = p.data["project_id"]
        arch, rules = self.suites(view, pid, None)[ARCH_SUITE], self.quality_rules(view, pid)
        return {"requirement_versions": [{"id": t["id"], "version": t["version"]} for t in self.targets(view, pid)],
                "artifact_digests": [tree_digest(rec["tree"]), arch, rules, record_digest(
                    {"merge_request": mr_id, "project_id": pid, "task": p.data["task"], "commit": p.data["requested_commit"], "tree": rec["tree"]})]}

    def unmet(self, project_id: str, tree: str, task_id: str | None = None, merge_request: str | None = None) -> list[Reason]:
        """The merge decision's port: why the targets this gate measures do not let the tree merge. A target counts once
        a protected test of its criteria is in force for the current design (that test's PASS would otherwise stand for
        the target); a target nothing measures is the capability register's gap and the QUALITY gate's. A target listed UNVERIFIABLE
        on this tree does not hold the merge of ``task_id`` while a criterion of its tests is of a task that is neither merged nor this
        one: no tree before that task's can show it, and that task may wait for this merge. The merge of that task has no such excuse.

        ``merge_request`` is judged only on its own evaluation, over its latest verification and with the protected tests in force (P2-IR03): what the
        tree of another request showed is written in that request's evaluation and blocks nothing here. A tree
        that has no value for a target is the builder's to change (planning, like a miss); a run that showed too little is run again (wait). A
        waiver of QLT-1 in force for exactly this merge request (GateService.waived) lifts what an evaluation listed, never a missing evaluation."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            comp, mine = self._design(view, project_id), {}
            for t in self.targets(view, project_id):
                if how := measures(thaw(view.projection("requirement", t["id"]).data)):
                    mine[t["id"]] = how
            rules = self.quality_rules(view, project_id) if mine else None
            lacking = self._unsigned(view, project_id, tree, merge_request)
            covered = {c for o in comp.get("test_obligations") or [] for c in o.get("criteria") or ()}
            mine = {t: how for t, how in mine.items() if self._criteria(view, t) & covered}
            have = self._delivered(view, project_id, task_id)
            later = {t for t, how in mine.items() if how != "TREE" and self._scope(view, project_id, t)["criteria"] - have}
            own = view.projection("record:merge_request", merge_request) if merge_request else None
            latest = (merge_request, ((own.data.get("integration") or {}) if own is not None else {}).get("attempt_id"),
                      self.suites(view, project_id, merge_request).get(QUALITY_SUITE) if own is not None and mine else None)
            rows: dict[str, dict] = {}
            for p in view.projections(f"record:{EVALUATION}"):
                if (p.data.get("project_id"), p.data["tree"], p.data.get("rules")) == (project_id, tree, rules):
                    if merge_request is not None and (p.data["merge_request"], p.data.get("attempt"), p.data.get("suite")) != latest:
                        continue
                    for r in thaw(p.data)["targets"]:                  # several evaluations of it: a miss is never outvoted
                        if r["target"] not in rows or WORSE[r["verdict"]] > WORSE[rows[r["target"]]["verdict"]]:
                            rows[r["target"]] = r
        out = [Reason("GATE_NOT_SIGNED", f"{item}: the verification controller's service signed no evaluation of this tree" + (
            f": {why}" if (why := self.refused.get((project_id, tree, ITEMS[item]))) else " yet")) for item in lacking]
        svc = self._service(project_id) if merge_request and rows else None
        waived = svc is not None and "QLT-1" in svc.waived(merge_request, "QUALITY")
        for t in sorted(mine):
            r = rows.get(t)
            if r is None:
                out.append(Reason("QUALITY_NOT_MEASURED", f"QLT-1: target {t} is not measured on this tree yet"))
            elif waived:
                continue
            elif r["verdict"] == "UNVERIFIABLE" and mine[t] == "TREE":
                out.append(Reason("QUALITY_TREE_NOT_MEASURABLE", f"QLT-1: target {t} cannot be measured on this tree: {r['why']}. Change the tree so "
                                                                 "that it can, or let the owner decide on the target"))
            elif r["verdict"] == "FAIL" or r["verdict"] != "PASS" and t not in later:
                out.append(Reason("QUALITY_TARGET_MISSED" if r["verdict"] == "FAIL" else "QUALITY_NOT_MEASURED",
                                  f"QLT-1: target {t} is {r['verdict']}: {r['why']}"))
        return out

    def _unsigned(self, view: Any, project_id: str, tree: str, merge_request: str | None) -> list[str]:
        """The items of the merge tree of which the verification controller's service signed no evaluation; none are asked for on a plane that signs itself."""
        if self.gate_signer(project_id) is None:
            return []
        mr = view.projection("record:merge_request", merge_request) if merge_request else None
        have = set() if mr is None else {i["item"] for i in self.held(project_id, mr.data["requested_commit"], tree, self.suites(view, project_id, merge_request))}
        return [i for i in ITEMS if i not in have]

    def _judged(self, project_id: str, mr: Any, suite: str) -> bool:
        """Whether the targets were evaluated on this tree for this merge request over its latest verification. An evaluation for another
        request of the same commit and tree does not count: a target is shown by the run of a request (C13.19: verified by an
        obligation with a metric), and each has its own. (An ADR check has no run: its evidence of the commit, tree and rules is every request's.)"""
        with self.cp.store.read() as u:
            seen = {p.data.get("attempt") for p in ReadView(u).projections(f"record:{EVALUATION}") if (p.data.get("project_id"), p.data.get(
                "merge_request"), p.data.get("tree"), p.data.get("suite")) == (project_id, mr.id, mr.integration.record["tree"], suite)}
        return mr.integration.attempt_id in seen

    def _listing(self, project_id: str, mr: Any, commit: str, tree: str, suite: str, rules: str, verdict: str, rows: list) -> str:
        """The evaluation as a record (every target, whole); returns "<record id> <digest>"."""
        body = {"project_id": project_id, "merge_request": mr.id, "attempt": mr.integration.attempt_id, "commit": commit, "tree": tree,
                "suite": suite, "rules": rules, "verdict": verdict, "targets": rows}
        dg = record_digest(body)
        rid = derived("art", EVALUATION, project_id, dg)
        with self.cp.store.read() as u:
            known = u.projections.get(f"record:{EVALUATION}", rid) is not None
        if not known:
            self.cp.engine.put_record(EVALUATION, rid, {**body, "digest": dg}, project_id=project_id, actor=VERIFIER,
                                      idempotency_key=f"quality:{rid}", expected_version=0)
        return f"{rid} {dg}"

    def held(self, project_id: str, commit: str, tree: str, suites: Mapping[str, str]) -> list[dict]:
        """Gate items of exactly this commit, tree and rule set that are already decided here."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None:
            return []
        out = []
        env, bundle = ports["environment"].current_digest(), pub.bundle_in_force()
        for item, gate in ITEMS.items():
            for r in self._signed(pub, "GATE_ITEM", {"gate_item": {"gate": gate, "item": item}}):
                if (r["subject"]["source_commit"] == commit
                        and r["subject"]["artifact_digests"] == [tree_digest(tree)] and r["environment_digest"] == env
                        and r["policy_bundle"] == bundle
                        and suites.get(r["test_suite"]["suite_id"]) == r["test_suite"]["digest"]):
                    out.append({"gate": gate, "item": item})
                    break
        return out

    # ------------------------------------------------------------------------------------------- gate evaluation
    def inputs(self, project_id: str, mr_id: str) -> GateInputs:
        from asmh.thread.api import CurrentVersions
        with self.cp.store.read() as u:
            view = ReadView(u)
            release = view.projection("release", mr_id)
        if release is not None:                                  # phase 4: the ten gates of a release have facts of their own
            path = getattr(self.cp, "release_paths", {}).get(project_id)
            if path is None or release.data.get("project_id") != project_id:
                raise ValidationError(f"release {mr_id} has no release path in project {project_id}")
            return path.gates.inputs(project_id, mr_id)
        with self.cp.store.read() as u:
            view = ReadView(u)
            p = view.projection("record:merge_request", mr_id)
            if p is None or p.data.get("project_id") != project_id or not p.data.get("integration"):
                raise ValidationError(f"{mr_id} is not a merge request of the project with a tested tree")
            risk = view.projection("project", project_id).data.get("risk_class") or "HIGH"
            tree, commit, suites = p.data["integration"]["record"]["tree"], p.data["requested_commit"], self.suites(view, project_id, mr_id)
        ports = self.composed[project_id]
        cur = CurrentVersions(source_commit=commit, artifact_digests=frozenset({tree_digest(tree)}), suites=suites,
                              environment_digest=ports["environment"].current_digest(),
                              policy_bundle_digest=ports["publisher"].bundle_in_force()["digest"])
        return GateInputs("CANDIDATE", ApplicabilityContext(risk, frozenset({"CODE"})), cur,
                          required_artifacts=(tree_digest(tree),))

    def _service(self, project_id: str) -> Any:
        """The project's one gate service, composed here when nobody did (None: this plane signs no evidence)."""
        ports = self.composed.get(project_id)
        if ports is None or ports.get("publisher") is None:
            return None
        if project_id not in self.cp._gates:
            self.cp.gates(project_id, inputs=lambda sid: self.inputs(project_id, sid), evidence_store=ports["publisher"].store)
            self._mine.add(project_id)
        return self.cp._gates[project_id]

    def evaluate(self, project_id: str, mr_id: str) -> list[dict]:
        """Record the three gates for the merge request through the project's one gate service. A gate service somebody
        else composed keeps its own subjects: the signed evidence is there for it, nothing is recorded here."""
        svc, out = self._service(project_id), []
        if svc is None or project_id not in self._mine:
            return []
        for g in GATES:
            ev, _ = svc.record(mr_id, g)
            out.append({"action": "GATE", "merge_request": mr_id, "gate": g, "result": ev.state})
        return out


__all__ = ["ARCH_SUITE", "GATES", "GateControl", "MEASURED", "MERGE_REQUEST", "QUALITY_SUITE", "RULE_SPEC", "TRACE_SUITE", "outside",
           "static_metrics", "tree_digest"]
