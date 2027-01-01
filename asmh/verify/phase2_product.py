"""Phase 2 product validation inside the build loop (S2.8.1, S2.8.3, S2.7.4; FR-VR-34, FR-VR-35, FR-VR-38; LLD C13.23, C13.24).

:class:`Phase2Product` is what :class:`asmh.verify.product_loop.ProductValidation` composes when the deployed phase is 2 or later
(``phase=``); with phase 1 nothing here is reached. It adds to every session of :class:`ProductValidationService`:

* **the runtime of the product's category** (:func:`native_runner`): a CLI_TOOL whose manifest starts it by command name runs in the
  CLI sandbox, a LIBRARY behind the TEST_HOST adapter in the test-host sandbox; every other product keeps the web sandbox;
* **the exploratory validation job** (:meth:`Phase2Session.extend`): after the session's own journeys, checks and phase 1 exploration, the
  ``product_explorer`` job runs through the same recorded ``act()`` (browser and API adapters), or the native exploration for a
  CLI or library product. Deterministic policy only: no model is called. The action budget is bounded; an exhausted one is
  INCOMPLETE, so the session is UNVERIFIABLE. Its confirmed findings join the session's findings, so each becomes a defect ticket
  with the recorded reproduction steps. The job's input is derived from the manifest's declared surfaces only;
* **regression replay** (same method): the scenario of every OPEN ticket and every ADMITTED scenario is replayed on the new build.
  A recurrence is a finding (the ticket stays open, the session FAILS). An ADMITTED scenario that could not be replayed, or whose
  protected body is not the scenario the suite holds, makes the session UNVERIFIABLE; for a ticket whose scenario no human admitted
  yet, a replay that could not run leaves the phase 1 class-and-place re-check to decide (LLD C13.23, RV14-APV-b).

A session without this record (an injected runner that did not run the job) is UNVERIFIABLE, never PASS: :func:`session_verdict`.
Trusted: the controller's recordings and the committed scenario records (:class:`RegressionSuite` refuses altered, older or foreign
copies); the manifest is untrusted data."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, NotFound, ValidationError, canonical_json, quotas
from asmh.verify.cli_runtime import CXX_IMAGE, cli_runner
from asmh.verify.explorer_job import (ADAPTIVE_ACTIONS_PER_SURFACE, ADAPTIVE_MAX_ACTIONS, PROFILE, ExplorationJob, every_observation,
                                      job_inputs)
from asmh.verify.native_explorer import (DEFAULT_BUDGET, PROFILE as NATIVE_PROFILE, REPEATS, NativeExploration,
                                         native_inputs, with_design)
from asmh.verify.product_timing import none_in_force, timed_checks, undecided
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.regression_scenarios import (DECIDABLE_FINDINGS, RegressionSuite, observations, replay, replay_native, seen,
                                             with_observations)
from asmh.verify.testhost_runtime import testhost_runner

PHASE = 2                       # the phase whose deployment activates this module
MAX_REPLAYS = 200               # replayed scenarios of one session; more is INCOMPLETE, never silently dropped
EXPLORATION_FORMAT = "asmh-phase2-exploration/1"
# what journeys.derive_product_verdict says of an exploration that did not finish, without its cause
UNFINISHED = ("exploration: MISSING", "exploration: NOT_RUN to completion (action budget exhausted)")


def native_adapter(manifest: Mapping) -> str | None:
    """``CLI`` or ``TEST_HOST`` when the manifest describes a native product of that category, else None (web sandbox). The CLI
    sandbox needs a startup that names a declared command; a CLI product with a startup command line is a web-sandbox product."""
    prof = manifest.get("profile") if isinstance(manifest.get("profile"), Mapping) else {}
    itf = manifest.get("interfaces") if isinstance(manifest.get("interfaces"), Mapping) else {}
    start = manifest.get("startup") if isinstance(manifest.get("startup"), Mapping) else {}
    adapters = set(prof.get("adapters") or [])
    if prof.get("category") == "LIBRARY" and "TEST_HOST" in adapters and isinstance(itf.get("library"), Mapping):
        return "TEST_HOST"
    if prof.get("category") == "CLI_TOOL" and adapters == {"CLI"} and start.get("command_name"):
        return "CLI"
    return None


@dataclass
class Phase2Product:
    engine: Any
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    protected_store_of: Callable[[str], Any] = lambda _pid: None
    explore_budget: int | None = None           # total actions of the web job (None: the job's own per-surface allowance and cap)
    native_budget: int = DEFAULT_BUDGET
    versions_of: Callable[[str], Mapping | None] = lambda _pid: None       # the design and requirement versions in force (CR-0077)
    design_review_of: Callable[[str], Mapping | None] = lambda _pid: None  # the signed approval of the design in force, with its packet

    timings_of: Callable[[str], Any] = lambda _pid: None       # the project's asmh.verify.performance_calibration.PerformanceCalibrations (CR-0105)

    # ------------------------------------------------------------------ composition
    def _timings(self, project_id: str) -> Any:
        return getattr(self.timings_of(project_id), "product", None)

    def timing_problems(self, project_id: str) -> Callable[[Mapping], list[str]]:
        """``timing`` port of the manifest register: why the PERFORMANCE checks of a manifest cannot be judged here."""
        def problems(manifest: Mapping) -> list[str]:
            own = self._timings(project_id)
            return own.problems(manifest) if own is not None else [
                "FR-VR-36 (CR-0022): the PERFORMANCE oracle is refused: this deployment has no register of signed calibrations"]
        return problems

    def timings_in_force(self, project_id: str, manifest: Mapping) -> dict[str, str | None]:
        """The calibration that covers each PERFORMANCE check of the manifest now."""
        if not timed_checks(manifest):
            return {}
        own = self._timings(project_id)
        return none_in_force(manifest) if own is None else own.in_force(manifest)

    def timing_plan(self, project_id: str, manifest: Mapping) -> dict:
        """What a session of this manifest is handed for its PERFORMANCE checks: the signed records, and which of them are in force."""
        if not timed_checks(manifest):
            return {}
        own = self.timings_of(project_id)
        return {"timings": self.timings_in_force(project_id, manifest), **({"timing": own.handed()} if own is not None else {})}

    def withdrawn(self, project_id: str) -> list[str]:
        """The regression scenarios a person withdrew (CR-0068)."""
        return sorted(i for i, e in self.suite(project_id).entries.items() if e.status == "WITHDRAWN")

    def no_defects(self, project_id: str) -> dict[str, list[str]]:
        """CR-0077: the findings a person called no defect for the design and requirement versions in force."""
        return self.suite(project_id).no_defects(self.versions_of(project_id))

    def withdrawal_hint(self, project_id: str, tests: Iterable[str]) -> str:
        """What a person can do about the REJECTED ones of ``tests``, whose check a build no longer offers (CR-0068)."""
        suite = self.suite(project_id).entries
        sid = next((t for t in tests if t in suite and suite[t].status == "REJECTED"), None)
        return "" if sid is None else (
            ". The review of such a test was a rejection; when what it acts on is gone for good, a person ends it: "
            f"`asmh regressions withdraw {project_id} {sid} --body '{{\"reason\": \"...\"}}'` (QA, reviewer or owner)")

    def identity(self, manifest: Mapping | None, withdrawn: Iterable[str] = (), no_defects: Iterable[str] = (),
                 timings: Mapping[str, str | None] | None = None) -> dict:
        """What this phase adds to the product-validation environment identity: a session made without the job, with another
        budget, in another native toolchain image, before a regression test was withdrawn, under another set of findings a person
        called no defect or under other time calibrations is not current."""
        return session_identity(manifest, {"explore_budget": self.explore_budget, "native_budget": self.native_budget, "withdrawn": withdrawn,
                                           "no_defects": {"all": list(no_defects)}, "timings": timings})

    def suite(self, project_id: str) -> RegressionSuite:
        return RegressionSuite(project_id, self.clock, human_roles=quotas.roles_for(self.human_roles, project_id), engine=self.engine)

    def plan(self, project_id: str, open_tests: Iterable[str]) -> dict:
        """What one session explores and replays, as data: the verification controller's service runs it from this alone."""
        wanted, suite, said = set(open_tests), self.suite(project_id).entries, self.no_defects(project_id)
        return {"explore_budget": self.explore_budget, "native_budget": self.native_budget, "design_review": self.design_review_of(project_id),
                "withdrawn": sorted(i for i, e in suite.items() if e.status == "WITHDRAWN"), "no_defects": said,
                "decisions": {sid: p for sid in deciders(said) if (p := suite[sid].review.get("proof"))},
                "replays": [{"id": sid, "scenario": e.scenario, "handle": e.handle, "admitted": e.status == "ADMITTED"}
                            for sid, e in sorted(suite.items()) if e.scenario.get("form") != "SESSION_CHECK"
                            and (e.status == "ADMITTED" or e.status not in ("REJECTED", "WITHDRAWN") and sid in wanted)]}

    def session(self, project_id: str, plan: Mapping) -> "Phase2Session":
        return Phase2Session(project_id, plan, self.protected_store_of(project_id), self._timings(project_id))

    def extend(self, project_id: str, open_tests: Iterable[str], obs: dict, act: Callable[[dict], dict], manifest: Mapping) -> None:
        self.session(project_id, self.plan(project_id, open_tests)).extend(obs, act, manifest)

    def _replays(self, project_id: str, open_tests: Iterable[str], act: Callable[[dict], dict], manifest: Mapping) -> dict:
        return self.session(project_id, self.plan(project_id, open_tests)).replays(act, manifest)

    def regressions(self, regs: Mapping[str, str], obs: Mapping) -> dict:
        """The session's per-ticket regression answers with the replay's: a recurrence always counts, a replay that ran is
        stronger than the class-and-place re-check, and one that did not run never turns an answer into 'fixed'."""
        out = dict(regs)
        for sid, r in (obs.get("replays") or {}).items():
            if sid in out and (r["outcome"] == "RECURRED" or (r["outcome"] == "NOT_RECURRED" and out[sid] != "RECURRED")):
                out[sid] = r["outcome"]
        return out

    def propose(self, project_id: str, tickets: Iterable[Mapping]) -> list[str]:
        """Derive and persist the regression scenario of each defect that has none (idempotent). A remark is no defect: it stays on its ticket, and
        no person has to answer for it before the project is done (V-ZE-06)."""
        suite, out = self.suite(project_id), []
        for t in tickets:
            if t.get("mandatory", True) and t.get("regression_test") not in suite.entries:
                out.append(suite.propose(t)["id"])
        return out


def session_identity(manifest: Mapping | None, plan: Mapping) -> dict:
    """:meth:`Phase2Product.identity` of a session with this ``plan``."""
    native = native_adapter(manifest) if manifest is not None else None
    return {"exploration": EXPLORATION_FORMAT, "explore_budget": plan.get("explore_budget"), "native_budget": plan.get("native_budget"),
            "adapter": native, "native_image": CXX_IMAGE if native else None,
            **({"withdrawn": sorted(gone)} if (gone := plan.get("withdrawn")) else {}),
            **({"no_defects": said} if (said := deciders(plan.get("no_defects"))) else {}),
            **({"timings": dict(timings)} if (timings := plan.get("timings")) else {})}


def deciders(no_defects: Mapping[str, Iterable[str]] | None) -> list[str]:
    """The scenarios whose decision covers something in ``no_defects`` ({what was observed: scenarios})."""
    return sorted({sid for sids in (no_defects or {}).values() for sid in sids})


def native_runner(manifest: Mapping, *, judge: Any = None, extend: Any = None, engine: Any = None, names: Any = None, timing: Any = None) -> Callable | None:
    a = native_adapter(manifest)
    return {"CLI": cli_runner, "TEST_HOST": testhost_runner}[a](judge=judge, extend=extend, engine=engine, names=names, timing=timing) if a else None


@dataclass(frozen=True)
class Phase2Session:
    """The phase 2 part of one product session. ``plan``: :meth:`Phase2Product.plan`, with ``design`` the approved interfaces the exploration
    reads its rules from, or {"refused": why}; ``store``: the protected store that holds the admitted scenarios; ``timings``: the time
    calibrations of the project's product sessions (asmh.verify.product_timing.ProductTimings)."""
    project_id: str
    plan: Mapping
    store: Any
    timings: Any = None

    def timing(self, candidate: Any, manifest: Mapping) -> Callable:
        """What judges the PERFORMANCE checks of this session; without calibrations they are UNVERIFIABLE."""
        return undecided() if self.timings is None else self.timings.judge(candidate.digest, manifest)

    def extend(self, obs: dict, act: Callable[[dict], dict], manifest: Mapping) -> None:
        """Run the exploratory job and the regression replays on the started product; ``obs`` is updated in place."""
        if (obs.get("phases") or {}).get("START") != "PASS" or not isinstance(obs.get("exploration"), dict):
            return                               # the lifecycle already failed: there is no running product to explore
        try:
            if why := self.plan.get("refused"):
                raise ValidationError(why)
            self._extend(obs, act, with_design(manifest, self.plan.get("design")))
        except ValidationError as e:          # its input was refused: a session that says why, never an exception of the caller's turn
            obs["phase2_refused"] = str(e)[:500]

    def _extend(self, obs: dict, act: Callable[[dict], dict], manifest: Mapping) -> None:
        native, budget = native_adapter(manifest), self.plan["explore_budget"]
        _fresh(act)
        if native:
            budget = self.plan["native_budget"]
            job = NativeExploration(act, native_inputs(manifest), budget=budget)
        else:
            job = ExplorationJob(act, job_inputs(manifest), budget=budget)
        rec = job.run()
        ex = obs["exploration"]
        known = {(f.get("class"), _base(f.get("where"))) for f in ex.get("findings") or []}
        new = [dict(f) for f in rec["findings"] if (f["class"], _base(f.get("where"))) not in known]
        ex["findings"] = list(ex.get("findings") or []) + new
        ex["trajectory"] = list(ex.get("trajectory") or []) + [{"action": e["action"], "observation": e["observation"]}
                                                               for e in job.recorder.entries]
        ex["incomplete"] = bool(ex.get("incomplete")) or bool(rec["incomplete"])
        ex["completed"] = not ex["incomplete"] or bool(ex["findings"])
        ex["budget"] = int(ex.get("budget") or 0) + (budget or rec["sweep_actions"] + rec["adaptive_budget"])
        ex["job"] = {k: rec.get(k) for k in ("profile", "inputs_digest", "complete", "incomplete", "actions", "refused_actions",
                                             "trajectory_digest", "unconfirmed", "model_usage")}
        ex["job"]["format"] = EXPLORATION_FORMAT
        if self.plan["withdrawn"]:
            ex["job"]["withdrawn_regressions"] = list(self.plan["withdrawn"])           # each session names what it no longer replays (CR-0068)
        obs["replays"] = self.replays(act, manifest)
        known |= {(f["class"], _base(f.get("where"))) for f in new}
        for r in obs["replays"].values():
            if r["outcome"] == "RECURRED" and (r["class"], _base(r["where"])) not in known:
                known.add((r["class"], _base(r["where"])))
                ex["findings"].append({"class": r["class"], "where": r["where"], "mandatory": True, "source": "regression",
                                       "scenario": r["scenario"], "reproduction": [{"action": dict(s)} for s in r["reproduction"]]})
                ex["completed"] = True
        if self.plan.get("not_counted"):
            ex["job"]["decisions_not_counted"] = dict(self.plan["not_counted"])
        decided = self.plan.get("no_defects") or {}
        for f in ex["findings"]:                                # CR-0077
            if f["class"] not in DECIDABLE_FINDINGS or f.get("source") == "regression" or not f.get("reproduction"):
                continue
            with_observations(f, () if native else every_observation(f["class"], f.get("where"), job.recorder.entries, job.surfaces, job.recorder.times))
            by = [decided.get(seen(f["class"], f.get("where"), o)) for o in observations(f["reproduction"])]
            if all(by):                                         # it stays in the record with who decided what, and decides nothing
                f.update(mandatory=False, no_defect=by[0][0])

    def replays(self, act: Callable[[dict], dict], manifest: Mapping) -> dict:
        out: dict[str, dict] = {}
        for n, e in enumerate(self.plan["replays"]):
            sid, sc, admitted, problem = e["id"], e["scenario"], e["admitted"], None
            if admitted:
                problem, admitted = _admission(self.store, e["handle"], sc)
            if n >= MAX_REPLAYS:
                r, problem = {"outcome": "NOT_CHECKED"}, "the session's replay budget is spent"
            else:
                _fresh(act)
                r = replay_native(sc, act) if sc.get("form") == "NATIVE_REPLAY" else replay(sc, act, job_inputs(manifest))
            if admitted and r["outcome"] == "NOT_CHECKED" and problem is None:
                problem = (f"the admitted regression test of {sc['class']} at {str(sc.get('where'))[:80]!r} could not be exercised on this "
                           "build: its page, control, operation or field is missing or did not answer. A person must act: have the build "
                           "offer it again under the recorded name, or withdraw the test when it no longer applies: "
                           f"`asmh regressions withdraw {self.project_id} {sid} --body '{{\"reason\": \"...\"}}'` (QA, reviewer or owner)")
            out[sid] = {**r, "scenario": sid, "class": sc["class"], "where": sc.get("where"), "reproduction": sc["steps"],
                        "admitted": admitted, "problem": problem}
        return out


def session_verdict(obs: Mapping, v: Mapping) -> dict:
    """The session verdict with this phase's own fail-closed reasons (a definite FAIL stays FAIL): the job or a replay that did not run, which
    budget an unfinished exploration spent, a refused input."""
    why = []
    if (obs.get("phases") or {}).get("START") == "PASS":
        if ((obs.get("exploration") or {}).get("job") or {}).get("format") != EXPLORATION_FORMAT:
            why.append("exploratory validation job: NOT_RUN (phase 2, FR-VR-34)")
        ex = obs.get("exploration") or {}
        if ex.get("incomplete") and ex.get("findings") and not any(f.get("mandatory", True) for f in ex["findings"]):
            why.append(UNFINISHED[1])                                                        # no finding left that decides instead
        bad = sorted(f"{sid}: {r['problem']}" for sid, r in (obs.get("replays") or {}).items() if r.get("problem"))
        if bad:
            why.append(f"regression replay: NOT_RUN for {bad[:5]}")
    if why:
        v = {**v, "verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"], "reasons": list(v["reasons"]) + why,
             "only_replays_missing": v["verdict"] == "PASS" and len(why) == 1 and why[0].startswith("regression replay")}
    if spent := ((obs.get("exploration") or {}).get("job") or {}).get("incomplete"):
        v = {**v, "reasons": [f"exploration: NOT_RUN to completion ({spent})" if r in UNFINISHED else r for r in v["reasons"]]}
    if refused := obs.get("phase2_refused"):
        v = {**v, "verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"], "only_replays_missing": False,
             "reasons": [*v["reasons"], f"phase 2 validation: NOT_RUN ({refused})"]}
    if v["verdict"] == "FAIL" and (gone := ((obs.get("exploration") or {}).get("job") or {}).get("decisions_not_counted")):
        v = {**v, "reasons": [*v["reasons"], *(f"the decision that {sid} is no defect did not count at the verification service ({why}): the finding "
                                               "is asked again, and a decision signed then counts" for sid, why in sorted(gone.items()))]}
    return dict(v)


def _base(where) -> str:
    return str(where or "").replace(" (invalid input)", "")


def _fresh(act: Callable[[dict], dict]) -> None:
    """A running product before the next independent run: restart, and start again when it does not come back."""
    act({"op": "restart"})
    if act({"op": "probe", "what": "health"}).get("status") != "PASS":
        act({"op": "start"})


def _admission(store: Any, handle: str, scenario: Mapping) -> tuple[str | None, bool]:
    """(problem, still admitted) of an ADMITTED scenario from the protected store itself: STALE or disputed there means it needs
    a new review (it then counts like an unadmitted one); a missing or different body is a problem."""
    if store is None:
        return "no protected test store is composed", True
    try:
        if not store.usable_for_pass(handle):
            return None, False
        body = store.read_body(CONTROLLER, handle, purpose="regression replay (FR-VR-38)")
    except (NotFound, AsmhError) as x:
        return f"the protected test store does not serve it: {type(x).__name__}", True
    return (None if body == canonical_json(scenario) else "the protected body is not this scenario"), True


__all__ = ["ADAPTIVE_ACTIONS_PER_SURFACE", "ADAPTIVE_MAX_ACTIONS", "EXPLORATION_FORMAT", "NATIVE_PROFILE", "PHASE", "PROFILE",
           "Phase2Product", "Phase2Session", "REPEATS", "native_adapter", "native_runner", "session_identity", "session_verdict"]
