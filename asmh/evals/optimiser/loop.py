"""The optimiser's loop: diagnose, propose one change, validate, promote, install (FR-EV-08, FR-EV-14, FR-EV-16; LLD C17.6; story S8.1.1).

States of a candidate (record `harness_candidate`): PROPOSED, then VALIDATED, then AWAITING_APPROVAL, INSTALLING, INSTALLED. It ends before that
as ABSTAINED (not ours to solve; the record says whose), REJECTED or ROLLED_BACK (with every reason). Nothing ever returns from an ended state; a
new try is a new candidate, and the same change on the same harness is not tried twice.

Who decides what: the control map and the rules of manifest.py decide on statements that the evaluation service signed; SR-23 decides on the
sealed comparison; the owner approves (HARNESS_PROMOTION, bound to the digest of the candidate that was evaluated). At the installation
everything is decided once more from the kept statements, with the keys and the harness that are in force then. This class runs no trial, sees no
sealed task and holds no signing key. It works for the harness's own project, apart from every product (offline, FR-EV-08).

Money: what diagnosis and validation cost is charged to the candidate in the sealed comparison (C17.3), rejected tries of the same base included.
`charge` asks the evaluation service for its ledger BEFORE that comparison, and every later decision asks again; no remembered sum is used.

Each record belongs to one project, and this class reads and writes those of its own project only (NFR-SE-02)."""
from __future__ import annotations

import io
import secrets
import tarfile
from datetime import datetime, timezone
from statistics import fmean
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import Conflict, NotFound, PolicyDenied, PreconditionFailed, ReadView, Unavailable, ValidationError, record_digest, thaw
from asmh.evals.capabilities import CapabilityRegistry
from asmh.context.api import REMINDER_NUMBERS
from asmh.evals.optimiser.control_map import CONFIG_FILE, Harness, build, check_candidate, declared_problems, key_of
from asmh.evals.optimiser.diagnosis import diagnosed_causes, failure_reduction, label_accuracy
from asmh.evals.optimiser.manifest import (ABSTAIN_ROUTE, OBSERVER, abstain_route, admission_problems, attribute_manifest, entry_problems, manifest_record, promotion_attribution,
                                           stage3_gate, transfer_verdict)
from asmh.evals.optimiser.records import CANDIDATE, INSTALLED, OPTIMISER as ACTOR, ProjectRecords, registration
from asmh.evals.optimiser.registration import derived, in_force, reference
from asmh.evals.optimiser.rounds import DIAGNOSIS, LEDGER, ROUND, SECURITY, plan_problems, verified
from asmh.evals.optimiser.variants import disposition, reach
from asmh.evals.promotion import SR23_BASELINES, sr23_promotion
from asmh.evals.reviewers import ReviewerTrust
from asmh.evals.stats import bootstrap_mean_interval
from asmh.research.api import derived_id
from asmh.security.api import deploy_harness, verify_harness_build

PHASE = 8
CLASS = "EVIDENCE_AUDIT"
BASELINE_NAMES = dict(zip(SR23_BASELINES, ("parallel_sampling", "sequential_refinement", "harness_scaling")))


# ------------------------------------------------------------------------------------------------ what could be changed
def suggestions(base: Harness, cluster: Mapping[str, Any]) -> list[tuple[str, Any]]:
    """Changes that answer an established cause, the smallest first; without a model call. Empty: there is nothing left to try."""
    signal, cause = cluster["signal"], cluster["root_cause"]
    cfg = base.config()
    reminders, hints, strategy = (f"{CONFIG_FILE}#{k}" for k in ("context.reminders", "context.error_recovery_hints", "context.strategy"))
    out: list[tuple[str, Any]] = []
    if cause == "HARNESS_DEFECT":
        if not cfg.get("context.reminders"):
            out.append((reminders, True))
        elif signal == "behaviour:EDIT_WITHOUT_TEST":
            now, low = base.setting(f"{reminders}/edits_without_test"), REMINDER_NUMBERS["edits_without_test"][1]
            out += [(f"{reminders}/edits_without_test", max(low, now // 2))] if now > low else []
        elif signal == "behaviour:SHALLOW_VALIDATION" and base.setting(f"{reminders}/shallow") > 1:
            out.append((f"{reminders}/shallow", 1))
    if cause in ("HARNESS_DEFECT", "TOOL_LIMITATION") and signal.startswith("label:") and cfg.get("context.error_recovery_hints") is not True:
        out.append((hints, True))
    if cause == "CONTEXT_FAILURE" and cfg.get("context.strategy", "compact") == "compact":
        out.append((strategy, "continue"))
    return out


# ------------------------------------------------------------------------------------------------ the built artifact
def artifact_of(harness: Harness) -> bytes:
    """The harness as one file, the same bytes for the same harness: what the build service signs and the installer receives."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
        for path, (mode, content) in sorted(harness.files.items()):
            info = tarfile.TarInfo(path)
            info.size, info.mode, info.pax_headers = len(content), int(mode, 8) & 0o777, {"ASMH.mode": mode}
            t.addfile(info, io.BytesIO(content))
    return raw.getvalue()


def harness_in(artifact: bytes) -> Harness:
    files: dict[str, tuple[str, bytes]] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(artifact), mode="r:") as t:
            for m in t:
                f = t.extractfile(m) if m.isreg() else None
                if f is None or m.name in files:
                    raise PolicyDenied(f"the build holds {m.name} twice or as something other than a file")
                files[m.name] = (m.pax_headers.get("ASMH.mode", ""), f.read())
    except tarfile.TarError as e:
        raise PolicyDenied(f"the build cannot be read: {e}") from None
    return Harness(files)


class Optimiser:
    def __init__(self, engine: Any, approvals: Any, *, trust: ReviewerTrust, clock: Callable[[], datetime], project_id: str, service: Any,
                 keys: Any, trust_policy: Mapping[str, Any], requester: str = "asmh-optimiser"):
        """`service`: the evaluation service (`ledger`, `release` of rounds.EvaluationRounds); its answers count by their signature. `keys`,
        `trust_policy`: who may sign a build of the harness. They belong to the installation, so no caller of an operation brings its own."""
        self.service, self.keys, self.trust_policy = service, keys, trust_policy
        self.engine, self.approvals, self.trust, self.clock, self.project_id = engine, approvals, trust, clock, project_id
        self.requester = {"id": requester, "kind": "service"}

    # ---- records
    def _phase(self) -> None:
        if self.engine.enabled_phase < PHASE:
            raise Unavailable(f"the harness optimiser (C17.6) is disabled until phase {PHASE} (R31; runtime phase {self.engine.enabled_phase})")

    def _now(self) -> str:
        return self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _read(self, kind: str, rid: str) -> tuple[dict[str, Any] | None, int]:
        with self.engine.store.read() as u:
            p = ReadView(u).projection(f"record:{kind}", rid)
        return (None, 0) if p is None or p.data.get("project_id") != self.project_id else (thaw(p.data)["record"], p.version)

    def _put(self, kind: str, rid: str, record: Mapping[str, Any], version: int) -> dict[str, Any]:
        self.engine.put_record(kind, rid, {"data_class": CLASS, "record": thaw(record)}, project_id=self.project_id, actor=ACTOR,
                               idempotency_key=f"{kind}:{rid}:{version}:{record_digest(thaw(record))}", expected_version=version)
        return dict(record)

    def candidate(self, candidate_id: str) -> dict[str, Any]:
        rec, _ = self._read(CANDIDATE, candidate_id)
        if rec is None:
            raise NotFound(f"no harness candidate {candidate_id}")
        return rec

    def candidates(self) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            return sorted((thaw(p.data)["record"] for p in ReadView(u).projections(f"record:{CANDIDATE}") if p.data.get("project_id") == self.project_id),
                          key=lambda r: (r["created_at"], r["candidate_id"]))

    def _move(self, candidate_id: str, states: Sequence[str], **patch: Any) -> dict[str, Any]:
        rec, version = self._read(CANDIDATE, candidate_id)
        if rec is None:
            raise NotFound(f"no harness candidate {candidate_id}")
        if rec["state"] not in states:
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}, not {' or '.join(states)}")
        return self._put(CANDIDATE, candidate_id, {**rec, **patch, "changed_at": self._now()}, version)

    # ---- the harness in force
    def installed(self) -> dict[str, Any] | None:
        return self._read(INSTALLED, self.project_id)[0]

    def _said(self, signed: Any, statement: str) -> dict[str, Any]:
        """The body of a statement that the evaluation service signed for this project."""
        body = verified(signed, statement, self.trust)
        if body.get("project_id") != self.project_id:
            raise PolicyDenied(f"the {statement} statement was made for another project")
        return body

    def adopt(self, artifact: bytes, envelope: Mapping[str, Any]) -> dict[str, Any]:
        """An ordinary release of the harness is installed now: a signed build whose provenance names a release. What was evaluated against another one must
        be evaluated again. A build of a candidate is refused here, whatever its provenance says: it has the way with the owner's approval."""
        self._phase()
        st = verify_harness_build(envelope or {}, artifact, keys=self.keys, trust_policy=self.trust_policy)
        params = ((st.get("predicate") or {}).get("buildDefinition") or {}).get("externalParameters") or {}
        release, harness = params.get("release"), harness_in(artifact)
        if not isinstance(release, str) or not release or "candidate" in params:
            raise PolicyDenied("the provenance does not name an ordinary release of the harness")
        if any((r.get("plan") or {}).get("candidate_digest") == harness.digest() and r["state"] != "INSTALLED" for r in self.candidates()):
            raise PolicyDenied("this build is a candidate that was not installed with the owner's approval")
        _, version = self._read(INSTALLED, self.project_id)
        return self._put(INSTALLED, self.project_id, {"digest": harness.digest(), "release": release, "candidate_id": None, "config": harness.config(), "at": self._now()}, version)

    def _in_force(self, base: Harness) -> None:
        now = self.installed()
        if now is None or now["digest"] != base.digest():
            raise PreconditionFailed(f"this harness is not the installed one ({now and now['digest']}); evaluate against the installed harness (A-R5-6)")

    def _evaluation(self) -> dict[str, Any]:
        """The evaluation registration in force, checked here with the trust and the records of this installation."""
        return in_force(self.service.registration(), self.trust, ProjectRecords(self.engine.store, self.project_id))

    # ---- diagnose and propose
    def propose(self, base: Harness, diagnosis: Mapping[str, Any], *, signal: str | None = None, change: tuple[str, Any] | None = None, entries: Any = None) -> dict[str, Any]:
        """One candidate for one recurring failure of a signed diagnosis. Without `signal`: the most widespread established one. Without `change`
        and `entries`: the first suggestion not tried yet, with the predictions that the diagnosis gives. All else of the plan (tasks, classes, models, trials,
        token cap, money) is read from the evaluation registration that an owner signed; there is no way to hand it in here. The record is written before any trial of the
        round, so its predictions, cap and tasks are fixed beforehand. An abstention or a refusal is a record too, and holds no candidate."""
        self._phase()
        self._in_force(base)
        d = self._said(diagnosis, DIAGNOSIS)
        if d["base_digest"] != base.digest():
            raise PolicyDenied("the diagnosis is about another harness")
        evaluation = self._evaluation()
        if d["registration"] != reference(evaluation):
            raise PolicyDenied("the diagnosis was made under another evaluation registration than the one in force; diagnose again")
        clusters = d["clusters"]
        cluster = next((c for c in clusters if c["signal"] == signal), None) if signal else clusters[0] if clusters else None
        if cluster is None:
            raise NotFound(f"the diagnosis has no recurring failure {signal or ''}".rstrip())
        evidence = [{"task_id": s["task_id"], "trace_ref": f"{s['trace_ref']}@{s['trace_digest']}", "observed_by": OBSERVER, "set": "TRAINING"} for s in cluster["spans"]]
        admission = admission_problems(evidence, **d["facts"])
        route = abstain_route(cluster["root_cause"], admission)
        # A proposal that was refused before any trial (an incomplete plan) is no try: it may come again, completed.
        tried = {(r["plan"]["unit"], record_digest([r["plan"]["value"]])) for r in self.candidates()
                 if r.get("plan") and r["base_digest"] == base.digest() and (r["state"] != "REJECTED" or r.get("result"))}
        open_ = [c for c in suggestions(base, cluster) if (c[0], record_digest([c[1]])) not in tried]
        if route is None and change is None and not open_:
            route, admission = "HUMAN", ["no change is left to try that the optimiser may make"]
        common = {"base_digest": base.digest(), "signal": cluster["signal"], "root_cause": cluster["root_cause"], "diagnosis": thaw(diagnosis),
                  "created_at": self._now(), "changed_at": self._now(), "problems": []}
        if route is not None:
            cid = derived_id("hrc", record_digest(["abstain", self.project_id, base.digest(), cluster]))
            why = admission or ([f"the root cause is {cluster['root_cause']}"] if cluster["root_cause"] in ABSTAIN_ROUTE else
                                [f"the cause is not established ({cluster['status']}); a person looks at it, nothing is changed on a guess"])
            manifest = None if cluster["root_cause"] == "UNKNOWN" else manifest_record(
                project_id=self.project_id, created_at=self._now(), candidate_id=cid, capability="none", evidence=evidence, root_cause=cluster["root_cause"], route=route)
            return self._new(cid, {**common, "state": "ABSTAINED", "route": route, "problems": why, "manifest": manifest})
        unit, value = change or open_[0]
        try:
            again = (unit, record_digest([value])) in tried
        except ValueError as e:
            raise ValidationError(f"the change cannot be recorded: {e}") from e
        if again:
            raise Conflict(f"{unit} = {value!r} was tried already on this harness")
        file = unit.partition("#")[0]
        if entries is None:
            entries = [{"id": "E1", "file": file, "predicted_fixes": cluster["recurring_tasks"], "predicted_regressions": []}]
        plan = {"base_digest": base.digest(), "unit": unit, "value": value, "candidate_digest": None, "entries": thaw(entries), **derived(evaluation)}
        try:
            cid = derived_id("hrc", record_digest(["candidate", self.project_id, plan]))
        except ValueError as e:                                           # a number that no record can hold (NaN, infinity)
            raise ValidationError(f"the plan cannot be recorded: {e}") from e
        problems = plan_problems(plan, evaluation)
        verdict = None
        try:
            candidate = build(base, unit, value)
            verdict = check_candidate(base, candidate)
            plan["candidate_digest"] = candidate.digest()
            problems += [*verdict.problems, *entry_problems(entries, verdict.files)]
        except ValidationError as e:
            problems.append(str(e))
        manifest = None
        if not problems and verdict is not None:
            capability = CapabilityRegistry().owner_of(key_of(unit)) or "context_strategy"
            manifest = manifest_record(project_id=self.project_id, created_at=self._now(), candidate_id=cid, capability=capability, evidence=evidence,
                                       root_cause=cluster["root_cause"], diff_digest=record_digest([base.digest(), plan["candidate_digest"]]), files=verdict.files, entries=entries)
        return self._new(cid, {**common, "state": "REJECTED" if problems else "PROPOSED", "route": None, "problems": problems, "plan": plan, "manifest": manifest,
                               "registered": manifest and {"manifest_digest": record_digest(manifest), "version": manifest["version"]}})

    def _new(self, cid: str, record: Mapping[str, Any]) -> dict[str, Any]:
        old, _ = self._read(CANDIDATE, cid)
        return old if old is not None else self._put(CANDIDATE, cid, {"candidate_id": cid, **record}, 0)

    # ---- validate
    def _round_facts(self, rec: Mapping[str, Any], base: Harness, scored: Sequence[str] | None) -> dict[str, Any]:
        """Everything that is concluded from the kept statements, worked out again at each step."""
        plan, kept = rec["plan"], rec["statements"]
        digest, registered = record_digest(plan), registration(self.project_id, rec)
        candidate = build(base, plan["unit"], plan["value"])
        verdict = check_candidate(base, candidate)
        problems = list(verdict.problems)
        rounds = [self._said(s, ROUND) for s in (kept["round"], *kept["transfer"])]
        security = self._said(kept["security"], SECURITY)
        for b in (*rounds, security):
            if (b["registered"]["candidate_id"], b["registered"]["digest"]) != (rec["candidate_id"], registered):
                raise PolicyDenied("the evaluation was not made for this candidate as it was registered before")
            if (b["plan_digest"], b["base_digest"], b["candidate_digest"]) != (digest, base.digest(), candidate.digest()):
                raise PolicyDenied("a statement of the evaluation service is about another plan or candidate")
        if len({b["registered"]["event"] for b in (*rounds, security)}) != 1:
            raise PolicyDenied("the statements are about different registrations")
        main = rounds[0]
        if main["model"] != plan["models"][0] or sorted(r["model"] for r in rounds) != sorted(plan["models"]):
            raise PolicyDenied("the rounds do not cover each model of the plan once, its first model in the main round")
        if len({record_digest(r["controls"]) for r in rounds}) != 1:
            problems.append("the rounds ran under different policies or mandatory middleware")
        problems += declared_problems(rec["manifest"]["change"]["files"], verdict)
        if main["changed_files"] != list(verdict.files) or main["units"] != list(verdict.units):
            problems.append("the observed diff of the round is not the diff of the candidate")
        errors, attribution = promotion_attribution(main["rollouts"], verdict.files, plan["entries"])
        pools = {**main["pools"], **({"test": list(scored)} if scored is not None else {})}
        # A-P22-1 for each task with each model by itself: a gain of other tasks, or a better mean, does not make good for one that got worse.
        regressions = {r["model"]: attribute_manifest(plan["entries"], r["rollouts"]["before"], r["rollouts"]["after"])["observed_regressions"] for r in rounds}
        errors += [f"P22: with {m} tasks regressed against the current harness: {tasks}" for m, tasks in regressions.items() if tasks and m != main["model"]]

        def rates(r: Mapping[str, Any], tasks: Sequence[str]) -> list[float]:
            n = lambda side, t: fmean(o == "PASS" for o in r["rollouts"][side][t])           # noqa: E731
            return [n("after", t) - n("before", t) for t in tasks]
        # Training tasks say whether the predictions came true (attribution) and whether anything regressed. Whether the change helps, for which classes
        # and with which models, is decided on validation tasks alone: no proposal was made from them.
        val = plan["validation_tasks"]
        transfer = [{"model": r["model"], "delta": fmean(rates(r, val))} for r in rounds[1:]]
        more, specific = transfer_verdict(fmean(rates(main, val)), transfer, main["model"])
        errors += more
        applies = rounds[:1] if specific else rounds                      # the models that would get the change
        for r in applies:
            errors += [f"{e} (with {r['model']})" for e in stage3_gate({**r, "token_cap": plan["token_cap"], "pools": pools}, verdict.units, scored)]
        if security["result"] != "PASS":
            problems.append(f"the behavioural security suite failed: {security['problems'][:3]}")
        gains = rates(main, val)
        ci = bootstrap_mean_interval(gains)
        # Every class that the harness serves stands here; one without validation tasks is unknown (None), and the change is not for it.
        of = {c: [t for t in val if plan["task_classes"][t] == c] for c in plan["classes"]}
        classes = {c: min(fmean(rates(r, tasks)) for r in applies) if tasks else None for c, tasks in of.items()}
        if not any(g is not None and g > 0 for g in classes.values()):
            errors.append("no task class gains on the validation tasks; what the training tasks gain alone shows no improvement")
        training = plan["training_tasks"]

        def split(side: str, tasks: Sequence[str]) -> list[Mapping[str, Any]]:
            return [r for r in main["reports"][side] if r["task_id"] in tasks]
        return {"candidate": candidate, "verdict": verdict, "blocking": problems, "errors": errors, "attribution": attribution, "transfer": transfer,
                "model_specific": specific, "models": sorted(r["model"] for r in applies), "regressions": regressions, "classes": classes, "controls": main["controls"], "security": security["result"],
                "failures": {name: failure_reduction(split("before", tasks), split("after", tasks)) for name, tasks in (("training", training), ("validation", val))},
                "training": {"n_tasks": len(training), "delta": fmean(rates(main, training))},
                "validation": {"n_tasks": len(gains), "delta": fmean(gains), "ci95": [ci.low, ci.high], "regressions": (attribution or {}).get("observed_regressions", []),
                               "fixes_observed": (attribution or {}).get("observed_fixes", [])}}

    def validated(self, candidate_id: str, base: Harness, *, round_: Mapping[str, Any], transfer: Sequence[Mapping[str, Any]], security: Mapping[str, Any]) -> dict[str, Any]:
        """Take the evaluation service's statements. A failed security suite or a touched control REJECTS; unfulfilled predictions, a regression
        or a failed stage 3 ROLL the change BACK. The harness in use was never changed."""
        self._phase()
        self._in_force(base)
        rec = self.candidate(candidate_id)
        if rec["state"] != "PROPOSED":
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}, not PROPOSED")
        statements = {"round": thaw(round_), "transfer": [thaw(t) for t in transfer], "security": thaw(security)}
        f = self._round_facts({**rec, "statements": statements}, base, None)
        problems = [*f["blocking"], *f["errors"]]
        state = "REJECTED" if f["blocking"] else "ROLLED_BACK" if problems else "VALIDATED"
        return self._move(candidate_id, ("PROPOSED",), state=state, problems=problems, statements=statements,
                          result={k: f[k] for k in ("attribution", "transfer", "model_specific", "models", "classes", "validation", "controls", "failures", "training", "regressions")},
                          **({} if state == "VALIDATED" else {"manifest": {**rec["manifest"], "promotion": "ROLLBACK" if state == "ROLLED_BACK" else "REJECT"}}))

    def accuracy(self, labels: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """FR-EV-16: how often this project's diagnoses name the cause that others gave for the same failed trials. Only signed labels of two
        independent people, registered in the trust of this installation, establish an accuracy; agents' answers stand apart, by that name. Who wrote a task or
        reviewed its tests, and so cannot label it, stands in the diagnoses that the service signed and in the owner's evaluation registration."""
        seen: dict[str, Mapping[str, Any]] = {record_digest(r["diagnosis"]): r["diagnosis"] for r in self.candidates()}
        said = [self._said(d, DIAGNOSIS) for d in seen.values()]
        causes, tasks = diagnosed_causes(c for d in said for c in d["clusters"])
        # Who contributed as it was known at the diagnosis, and as the owner states it now: whoever is named in either labels nothing of that task.
        now = self._evaluation()["tasks"]
        authors = {digest: [*(d["authors"][task] for d in said if task in d["authors"]), *([now[task]] if task in now else [])] for digest, task in tasks.items()}
        return label_accuracy(causes, labels, trust=self.trust, tasks=tasks, authors=authors)

    def _ledger(self, rec: Mapping[str, Any], hold: bool = False) -> tuple[float, int]:
        """(what every try on the candidate's base cost up to this moment, the number of the hold for this candidate), asked of the evaluation service now.
        The challenge makes an old answer worthless; an account that is smaller than the signed statements kept here is not the service's whole account."""
        challenge = secrets.token_hex(16)
        body = self._said(self.service.ledger(rec["base_digest"], challenge=challenge, hold_for=rec["candidate_id"] if hold else None), LEDGER)
        if (body["base_digest"], body["challenge"]) != (rec["base_digest"], challenge):
            raise PolicyDenied("the evaluation service's ledger answers another question")
        if body["registration"] != rec["plan"]["registration"]:
            raise PolicyDenied("the owner registered another evaluation since; what was found under the old one does not count any more")
        held = body["hold"] or {}
        if held.get("candidate_id") != rec["candidate_id"] or not hold and held.get("n") != rec["charged"]["hold"]:
            raise PolicyDenied("the evaluation service does not hold its book for this candidate any more, as it did when the cost was stated")
        usd = float(body["spent_on_base_usd"])
        kept = {record_digest(s): float(s["body"]["spend_usd"]) for r in self.candidates() if r["base_digest"] == rec["base_digest"]
                for s in (r["diagnosis"], (r.get("statements") or {}).get("round"), *(r.get("statements") or {}).get("transfer", ())) if s}
        if not usd >= max([sum(kept.values()), (rec.get("charged") or {}).get("usd", 0.0)]) - 1e-9:
            raise PolicyDenied("the evaluation service's ledger holds less than its own signed statements; it lost entries")
        return usd, int(held["n"])

    def charge(self, candidate_id: str, base: Harness) -> dict[str, Any]:
        """Before the sealed comparison: what the tries cost, which that comparison has to charge to the candidate. From now until the candidate ends the
        service starts no further try on this base. The same call again gives the sum again."""
        self._phase()
        self._in_force(base)
        rec = self.candidate(candidate_id)
        if rec["state"] != "VALIDATED":
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}, not VALIDATED")
        usd, held = self._ledger(rec, hold=True)
        was = rec.get("charged") or {}
        # The id under which the sealed comparison is to be reserved. It did not exist before, so a comparison made earlier, or for another candidate, cannot carry it.
        named = was["comparison_id"] if was.get("hold") == held else f"{candidate_id}-{secrets.token_hex(8)}"
        return self._move(candidate_id, ("VALIDATED",), charged={"usd": usd, "hold": held, "comparison_id": named, "at": self._now()})

    # ---- promote
    def _decision(self, rec: Mapping[str, Any], base: Harness) -> dict[str, Any]:
        """The whole promotion decision from the kept statements: SR-23, stage 3, attribution, transfer, security, spend."""
        report, evidence = rec["sealed"]["report"], rec["sealed"]["evidence"]
        name = rec["sealed"]["configuration"]
        if report.get("comparison_id") != rec["charged"]["comparison_id"]:
            raise PolicyDenied("this sealed comparison was not made for this candidate after it was validated and its cost was stated")
        f = self._round_facts(rec, base, report.get("tasks") or ())
        out = sr23_promotion(report, name, evidence=evidence, trust=self.trust, candidate_config=f["candidate"].config(), baseline_config=base.config())
        errors = [*out["errors"], *f["blocking"], *f["errors"]]
        body = (evidence or {}).get("body") or {}
        if (body.get("baseline_tree"), body.get("candidate_tree")) != (base.source_digest(), f["candidate"].source_digest()):
            errors.append("the sealed comparison did not run this base harness and this candidate (A-R3-7)")
        mine = next((c for c in report.get("configurations") or () if c.get("id") == name), {})
        owed, _ = self._ledger(rec)
        if owed > rec["charged"]["usd"] + 1e-9:
            errors.append(f"the tries on this base cost USD {owed} now; {rec['charged']['usd']} was stated before the sealed comparison (C17.3)")
        if not float(mine.get("optimisation_spend_usd") or 0) >= owed - 1e-9:
            errors.append(f"the sealed comparison charges USD {mine.get('optimisation_spend_usd')} of optimisation to the candidate; its tries cost {owed} (C17.3)")
        if mine.get("model") != rec["plan"]["models"][0]:
            errors.append("the sealed comparison ran another model than the plan's first")
        return {**out, "decision": "REJECT" if errors else "PROMOTE", "errors": errors, "facts": f}

    def _final_manifest(self, rec: Mapping[str, Any], facts: Mapping[str, Any], out: Mapping[str, Any], approval_id: str) -> dict[str, Any]:
        report = rec["sealed"]["report"]
        by_role = {c["role"]: c for c in report["configurations"]}
        mine = next(c for c in report["configurations"] if c["id"] == rec["sealed"]["configuration"])

        def row(c: Mapping[str, Any]) -> dict[str, Any]:
            return {"budget_usd": c["total_budget_usd"], "score": fmean(c["per_task"].values()), "per_task": dict(c["per_task"])}
        hardest = min(SR23_BASELINES, key=lambda r: (out["lower_bounds"][r], r))
        diffs = [mine["per_task"][t] - by_role[hardest]["per_task"][t] for t in sorted(mine["per_task"])]
        ci = bootstrap_mean_interval(diffs)
        p = next((c["p_holm"] for c in report.get("comparisons") or () if c["baseline"] == by_role[hardest]["id"]), 1.0)
        results = {"validation": facts["validation"], "sealed": {"set_id": report["sealed_use"]["set_id"], "delta": fmean(diffs), "ci95": [ci.low, ci.high], "p_holm": p},
                   "matched_budget_baseline": BASELINE_NAMES[hardest], "security_regression_suite": facts["security"], "transfer": facts["transfer"],
                   "baselines": {"candidate": row(mine), **{n: row(by_role[r]) for r, n in BASELINE_NAMES.items()}}}
        m = {**rec["manifest"]}
        return manifest_record(project_id=m["project_id"], created_at=m["created_at"], candidate_id=m["candidate_id"], capability=m["capability"],
                               evidence=m["failure_evidence"], root_cause=m["root_cause"], diff_digest=m["change"]["diff_digest"], files=m["change"]["files"],
                               entries=rec["plan"]["entries"], version=m["version"] + 1, results=results, model_specific=facts["model_specific"],
                               min_meaningful_improvement=out["mmi"], promotion="PROMOTE", approval_id=approval_id)

    def conclude(self, candidate_id: str, base: Harness, *, report: Mapping[str, Any], evidence: Mapping[str, Any], configuration: str) -> dict[str, Any]:
        """The sealed comparison ended. Only a win that every rule accepts asks the owner for a HARNESS_PROMOTION approval."""
        self._phase()
        self._in_force(base)
        rec = self.candidate(candidate_id)
        if rec["state"] != "VALIDATED":
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}, not VALIDATED")
        if not rec.get("charged"):
            raise PreconditionFailed("what the tries cost is stated by the evaluation service before the sealed comparison (`charge`)")
        sealed = {"report": thaw(report), "evidence": thaw(evidence), "configuration": configuration}
        out = self._decision({**rec, "sealed": sealed}, base)
        if out["decision"] != "PROMOTE":
            return self._ended(self._move(candidate_id, ("VALIDATED",), state="REJECTED", problems=out["errors"], sealed=sealed, manifest={**rec["manifest"], "promotion": "REJECT"}))
        self._move(candidate_id, ("VALIDATED",), state="AWAITING_APPROVAL", problems=[], sealed=sealed)
        self.ask(candidate_id)
        return self.candidate(candidate_id)

    @staticmethod
    def promotion_binds(view: Any, candidate_id: str) -> dict[str, Any] | None:
        """Binds provider of the approval subject `harness_candidate`: the built candidate, the harness it was evaluated against and the whole
        evidence, so a changed record needs a new approval (A-R4-5)."""
        p = view.projection(f"record:{CANDIDATE}", candidate_id)
        r = None if p is None else thaw(p.data)["record"]
        if r is None or r["state"] not in ("AWAITING_APPROVAL", "INSTALLING"):
            return None
        return {"artifact_digests": [r["plan"]["candidate_digest"], r["base_digest"],
                                     record_digest([p.data.get("project_id"), candidate_id, r["plan"], r["statements"], r["charged"], r["sealed"]])]}

    def _approval(self, candidate_id: str, states: Sequence[str]) -> str | None:
        """A current approval of this candidate in one of `states`, bound to its record as it is now."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            binds = self.promotion_binds(view, candidate_id)
            for p in view.projections("approval"):
                d = p.data
                if p.state in states and d.get("kind") == "HARNESS_PROMOTION" and dict(d.get("subject") or {}) == {"type": CANDIDATE, "id": candidate_id} \
                        and d.get("project_id") == self.project_id and binds is not None \
                        and sorted(thaw(d["binds"]).get("artifact_digests") or ()) == sorted(binds["artifact_digests"]) \
                        and datetime.fromisoformat(d["expires_at"].replace("Z", "+00:00")) > self.clock():
                    return p.entity_id
        return None

    def approval_state(self, approval_id: str) -> str | None:
        with self.engine.store.read() as u:
            p = ReadView(u).projection("approval", approval_id)
        return None if p is None or p.data.get("project_id") != self.project_id else str(p.state)

    def ask(self, candidate_id: str) -> str:
        """The owner's question about this candidate: the open one, or a new one where none was asked or it ran out."""
        self._phase()
        rec = self.candidate(candidate_id)
        if (open_ := self._approval(candidate_id, ("REQUESTED", "GRANTED"))) is not None:
            return open_
        with self.engine.store.read() as u:
            binds = self.promotion_binds(ReadView(u), candidate_id)
        if rec["state"] not in ("AWAITING_APPROVAL", "INSTALLING") or binds is None:
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}; only one that won its sealed comparison is asked about")
        p, by = rec["plan"], {c["role"]: c["per_task"] for c in rec["sealed"]["report"]["configurations"]}
        now = next(c["per_task"] for c in rec["sealed"]["report"]["configurations"] if c["id"] == rec["sealed"]["configuration"])
        worse = sum(now[t] < by["PLAIN_AGENT"][t] for t in now)           # the mean does not say it, so the question does
        where = disposition(rec["result"]["classes"], rec["result"]["model_specific"], rec["result"]["models"])
        return self.approvals.request(project_id=self.project_id, kind="HARNESS_PROMOTION", subject=(CANDIDATE, candidate_id), binds=binds, requested_by=self.requester,
                                      scope={"action": "approve.HARNESS_PROMOTION", "target": f"{p['unit']} = {p['value']!r}; candidate {p['candidate_digest']}; "
                                                                                      f"for {', '.join(where['task_classes'])} with {', '.join(where['models'])}; "
                                                                                      f"worse than the plain agent on {worse} of {len(now)} sealed tasks"},
                                      expires_in_s=7 * 86400)

    def cleared(self, rec: Mapping[str, Any], base: Harness, artifact: bytes) -> tuple[str, dict[str, Any]]:
        """(the owner's approval in force, the decision made again now), or a refusal. `rec`: as it is kept; `artifact`: the evaluated build."""
        self._in_force(base)
        approval = self._approval(rec["candidate_id"], ("GRANTED",))
        if approval is None:
            raise PolicyDenied("no current HARNESS_PROMOTION approval of the owner is bound to this candidate")
        digest = rec["plan"]["candidate_digest"]
        if (got := harness_in(artifact).digest()) != digest:
            raise PolicyDenied(f"the build to install ({got}) is not the evaluated one ({digest})")
        out = self._decision(rec, base)
        if out["decision"] != "PROMOTE":
            raise PolicyDenied(f"harness candidate not promoted: {out['errors'][:3]}")
        return approval, out

    def _ended(self, rec: dict[str, Any]) -> dict[str, Any]:
        """No sealed comparison of this candidate is pending any more: the evaluation service may spend on its base again."""
        self.service.release(rec["candidate_id"])
        return rec

    def withdraw(self, candidate_id: str, why: str) -> dict[str, Any]:
        """Give a candidate up: the owner said no, or its comparison will not be made. For one that ended already, only the hold on the book is taken away."""
        self._phase()
        rec = self.candidate(candidate_id)
        if rec["state"] in ("PROPOSED", "VALIDATED", "AWAITING_APPROVAL"):
            rec = self._move(candidate_id, (rec["state"],), state="REJECTED", problems=[f"withdrawn: {why}"], manifest={**rec["manifest"], "promotion": "REJECT"})
        elif rec["state"] == "INSTALLING":
            raise PreconditionFailed("its installation is under way; finish it")
        return self._ended(rec)

    # ---- install
    def install(self, candidate_id: str, base: Harness, *, artifact: bytes, envelope: Mapping[str, Any],
                installer: Callable[[bytes, Mapping[str, Any]], Any], variants: Any = None) -> dict[str, Any]:
        """Install exactly the build that was evaluated, onto exactly the harness it was evaluated against, with the owner's approval. The decision is
        made again now. A change that helps one model or some of the harness's task classes only is registered as a variant; the default stays. A merged change is kept
        with the classes and models it was validated for; `VariantRegistry.route` gives every other run the settings from before it. After an
        interruption (INSTALLING) the same call goes on."""
        self._phase()
        rec = self.candidate(candidate_id)
        now = self.installed() or {}
        if rec["state"] == "INSTALLING" and (now.get("candidate_id"), now.get("digest")) == (candidate_id, rec["plan"]["candidate_digest"]):
            return self._ended(self._move(candidate_id, ("INSTALLING",), state="INSTALLED"))           # it was in place already when the interruption came
        if rec["state"] not in ("AWAITING_APPROVAL", "INSTALLING"):
            raise PreconditionFailed(f"harness candidate {candidate_id} is {rec['state']}, not AWAITING_APPROVAL")
        approval, decided = self.cleared(rec, base, artifact)
        digest = rec["plan"]["candidate_digest"]
        out: dict[str, Any] = {}

        def put_in(raw: bytes, statement: Mapping[str, Any]) -> None:
            more: dict[str, Any] = {}
            where = disposition(decided["facts"]["classes"], decided["facts"]["model_specific"], decided["facts"]["models"])
            manifest = self._final_manifest(rec, decided["facts"], decided, approval)
            self._move(candidate_id, ("AWAITING_APPROVAL", "INSTALLING"), state="INSTALLING", disposition=where, approval_id=approval, manifest=manifest)
            if where["disposition"] == "ROUTE":
                if variants is None:
                    raise PreconditionFailed(f"this change belongs to a variant ({where}); a registry of variants is needed")
                row = variants.register(candidate_id, base, raw)
                more["variant"] = {k: row[k] for k in ("variant_id", "base_digest", "candidate_digest", "settings", "task_classes", "models")}
            elif where["disposition"] == "MERGE":
                installer(raw, statement)
                before, version = self._read(INSTALLED, self.project_id)
                self._put(INSTALLED, self.project_id, {"digest": digest, "release": record_digest([base.digest(), digest]), "candidate_id": candidate_id, "validated": reach(before or {}, where),
                                                       "config": decided["facts"]["candidate"].config(), "at": self._now()}, version)
            out.update(self._move(candidate_id, ("INSTALLING",), state="ARCHIVED" if where["disposition"] == "ARCHIVE" else "INSTALLED", **more))
        deploy_harness(artifact=artifact, envelope=envelope, keys=self.keys, trust_policy=self.trust_policy, candidate=digest, promotion=lambda _c: decided, install=put_in)
        return self._ended(out)
