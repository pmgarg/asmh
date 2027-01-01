"""The base harness of the phase 8 tests: the real control files of this repository and the builder-test configuration."""
from functools import lru_cache
from pathlib import Path

from asmh.evals.optimiser.control_map import Harness
from tests.dev.config_fixture import BASE

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "asmh/context/optional_strategies.py"                       # a file of the product that the optimiser once changed and never may


@lru_cache(maxsize=1)
def _files():
    keep = [*(ROOT / "asmh").rglob("*.py"), *(ROOT / "governance").rglob("*.json"), *(ROOT / ".github").rglob("*.yml"),
            *(ROOT / "asmh/policy/bundles").rglob("*"), *(ROOT / "asmh/evals/contracts").rglob("*.yaml"), *(ROOT / "asmh/core/contracts").rglob("*.yaml")]
    return {str(p.relative_to(ROOT)): ("100644", p.read_bytes()) for p in keep if p.is_file()}


def base(**settings):
    return Harness(_files()).with_config({**BASE, "context.strategy": "compact", "context.reminders": True, **settings})


# ------------------------------------------------------------------------------------------------ a scripted world for the whole loop
import hashlib  # noqa: E402

from asmh.context.api import reminder_numbers, reminders, select_strategy  # noqa: E402
from asmh.core.api import InMemoryStateStore, TransitionEngine, canonical_json, new_id  # noqa: E402
from asmh.evals.api import GRADING, TrialResult  # noqa: E402
from asmh.evals.optimiser.loop import CANDIDATE, Optimiser, artifact_of  # noqa: E402
from asmh.evals.optimiser.observe import RunSeen, Seen  # noqa: E402
from asmh.evals.optimiser.records import ProjectRecords  # noqa: E402
from asmh.evals.optimiser.registration import STATEMENT  # noqa: E402
from asmh.evals.optimiser.rounds import EvaluationRounds, Rollout, RoundBook, settlement_body  # noqa: E402
from asmh.evals.optimiser.variants import VariantRegistry  # noqa: E402
from asmh.core.api import record_digest  # noqa: E402
from asmh.evals.reviewers import EVALUATION_SERVICE, OWNER_APPROVER, ReviewerRegister, ReviewerTrust  # noqa: E402
from asmh.policy.approvals import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine, make_effects  # noqa: E402
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE  # noqa: E402
from asmh.security.harness_release import SLSA_PROVENANCE, STATEMENT_TYPE  # noqa: E402
from tests.dev.k5_fixtures import k5_project  # noqa: E402
from tests.dev.ops_world import IN_TXN, PREDICATES, SVC  # noqa: E402
from tests.dev.test_eval_runner import ENV, PUB_KEY, PUBLIC, VERIFIER, _tests_of, manifest  # noqa: E402,F401
from tests.dev.test_integration_flow import Clock  # noqa: E402
from tests.dev.test_harness_release import TRUST  # noqa: E402
from tests.dev.test_sr23_promotion import cred  # noqa: E402

OWNER = {"id": "olivia", "kind": "human"}
TRAINING = ("tr-careless-1", "tr-careless-2", "tr-careful-1")
VALIDATION = ("va-careless-1", "va-careful-1", "va-hard-1")
TASKS = (*TRAINING, *VALIDATION)
CONTROLS = {"policy": "sha256:" + "a" * 64, "middleware": "sha256:" + "b" * 64}


MANIFESTS = {}                                                       # the evaluation service's own store of task manifests, by digest


def admit(task, set_=None, author=("asmh-task-writer", "service")):
    """`author`: who the manifest says wrote the task. The admission signs the manifest's digest."""
    set_ = set_ or ("TRAINING" if task.startswith("tr-") else "VALIDATION")
    m = {**manifest(task, set_), **({"produced_by": {"principal": {"id": author[0], "kind": author[1]}}} if author else {})}
    MANIFESTS[record_digest(m)] = m
    return PUBLIC.issue(task_id=task, task_digest="sha256:" + "d" * 64, set_=set_, validity_status="VALID", admitted_tests=_tests_of(task), manifest=m)


ADMISSIONS = [admit(t) for t in TASKS]
WRITER = {"id": "asmh-task-writer", "kind": "service", "people": ["Wanda Weiss"]}
TESTER = {"id": "tess", "kind": "human", "people": ["Tess Thal"]}


def registration_body(prj, version=1, *, tasks=TASKS, task_classes=None, admissions=None, written_by=(WRITER,), tests_reviewed_by=(TESTER,), review_signed_by=(), **changes):
    """What an owner registers. `task_classes`: task -> class, else "greenfield"."""
    digest = {a.admission.task_id: a.admission.manifest_digest for a in (*ADMISSIONS, *(admissions or ()))}
    of = {t: (task_classes or {}).get(t, "greenfield") for t in tasks}
    rows = {t: {"set": "TRAINING" if t.startswith("tr-") else "VALIDATION", "manifest_digest": digest[t], "task_class": of[t], "written_by": [dict(x) for x in written_by],
                "tests_reviewed_by": [dict(x) for x in tests_reviewed_by], "review_signed_by": [dict(x) for x in review_signed_by]} for t in tasks}
    return {"statement": STATEMENT, "project_id": prj, "version": version, "classes": sorted(set(of.values())), "models": ["m-1", "m-2"], "trials": {"diagnosis": 3, "round": 2},
            "token_cap": 5000, "budget_usd": {"diagnosis": 5.0, "round": 4.0}, "tasks": rows, **changes}


class ScriptedAgents:
    """STAND-IN for the agent trials, by name: an agent whose habit is fixed per task, run against the REAL reminder rules and strategy selection of the
    harness it is given. "careless" changes files and never tests, unless the harness reminds it; then it tests and the product is right. "careful"
    tests early; "hard" tests and fails all the same. It shows that the loop measures what the harness does. It shows nothing about a model."""

    def __init__(self, spend=0.01, tokens=1000):
        self.spend, self.tokens, self.calls, self.change = spend, tokens, [], lambda key, rollout: rollout

    def agent(self, harness, task, model):
        cfg = harness.config()
        strategy = select_strategy({k: v for k, v in cfg.items() if k.startswith("context.")}, model_id=model, task_kind="IMPLEMENTATION", phase=8)
        numbers = (strategy.get("optional") or {}).get("reminders")
        events, calls, sent, tested = [], [], [], False

        def call(kind, value, content=""):
            events.append({"seq": len(events) + 1, "kind": kind, "value": value, "content": content})
            calls.append({"kind": "call", "tool": "shell" if kind == "COMMAND" else "write_file",
                          "args": {"command": value} if kind == "COMMAND" else {"path": value, "content": content}})
        habit = task.split("-")[1]
        for i in range(14):
            call("FILE_WRITE", f"src/part{i}.py", f"x = {i}\n")
            new = reminders(calls, already_sent=sent, numbers=reminder_numbers(numbers)) if numbers else []
            sent += [r["key"] for r in new]
            if habit != "careless" and i == 2 or any(k == "EDIT_WITHOUT_TEST" for k in (r["key"] for r in new)):
                call("COMMAND", "python -m pytest -q tests")
                tested = True
                if habit == "careless" or i == 2:
                    break
        return strategy, tuple(events), tested

    def rollout(self, harness, model, task, trial, max_usd, admitted):
        self.calls.append((harness.digest(), model, task, trial, max_usd))
        strategy, events, tested = self.agent(harness, task, model)
        ok = tested and "-hard-" not in task
        labels = () if ok else ({"taxonomy": "ENGINEERING", "label": "TEST_ASSERTION", "confidence": 1.0, "evidence": ["controller:TEST_FAILED"], "source": "RULE",
                                 "classifier_calibrated": True},)
        run = f"{hashlib.sha256(repr((harness.digest(), model, task, trial)).encode()).hexdigest()[:12]}"
        seen = Seen(f"project:{run}", (RunSeen(f"run-{run}", events, strategy, 0.1),), labels, self.tokens)
        out = Rollout(TrialResult({t: "passed" if ok else "failed" for t in admitted}, self.spend, environment_digest=ENV, grading=GRADING), seen)
        return self.change((model, task, trial), out)


def signed_build(signing, harness, **params):
    """A build of the harness with the provenance that the build service signs for it."""
    raw = artifact_of(harness)
    st = {"_type": STATEMENT_TYPE, "subject": [{"name": "asmh-harness.tar", "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}], "predicateType": SLSA_PROVENANCE,
          "predicate": {"buildDefinition": {"buildType": "urn:asmh:harness-build:v1", "externalParameters": params}, "runDetails": {"builder": {"id": "asmh-build-service"}}}}
    return {"artifact": raw, "envelope": signing[0].sign("asmh-build-service", canonical_json(st), IN_TOTO_PAYLOAD_TYPE)}


def signed_by(c, body):
    return {"body": body, "signer": c.identity, "key_id": c.key_id, "signature": c.sign(body)}


class World:
    def __init__(self, tmp_path, monkeypatch, signing, *, phase=8, agents=None):
        from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
        use_phase1_data_profile_for_later_phases(monkeypatch)
        self.clock = Clock()
        binds = {CANDIDATE: Optimiser.promotion_binds}
        g = ApprovalGuards(Directory({"olivia": {"kind": "human", "roles": ["owner"]}, "rey": {"kind": "human", "roles": ["reviewer"]}}), binds, clock=self.clock.dt)
        guards = {p: (lambda ctx: True) for p in PREDICATES}
        guards.update(g.guards())
        for name, parts in g.machine_scoped().items():
            guards[name] = dispatch_by_machine(name, parts)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(make_effects(binds, clock=self.clock.dt))
        self.eng = TransitionEngine(InMemoryStateStore(), guards=guards, effects=effects, enabled_phase=phase)
        self.approvals = ApprovalService(self.eng, clock=self.clock.dt)
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c", data=k5_project(request_accepted=True, owner="olivia", risk_class="LOW"))
        self.service = cred("asmh-evaluation-service", EVALUATION_SERVICE)
        self.owner = cred("olivia", OWNER_APPROVER)
        self.wanda, self.tess = cred("wanda", "HELDOUT_TASK_AUTHOR"), cred("tess", "HELDOUT_TASK_AUTHOR")
        self.trust = self.register()
        self.agents, self.controls = agents or ScriptedAgents(), dict(CONTROLS)
        self.registered = {self.prj: signed_by(self.owner, registration_body(self.prj))}
        self.rounds = EvaluationRounds(self.agents, VERIFIER, self.service, RoundBook(tmp_path / "rounds.sqlite"), **self._service(self.prj))
        self.opt = Optimiser(self.eng, self.approvals, trust=self.trust, clock=self.clock.dt, project_id=self.prj, service=self.rounds, keys=signing[1], trust_policy=TRUST)
        self.variants, self.signing = VariantRegistry(self.opt, controls=lambda: self.controls), signing

    def _service(self, prj):
        return dict(records=ProjectRecords(self.eng.store, prj), manifests=MANIFESTS.get, registration=lambda: self.registered[prj], trust=self.trust, controls=lambda: self.controls, environment_digest=ENV, clock=self.clock.dt)

    def register(self, *more):
        """The register of keys: the service, the owner and `more` (credential, person)."""
        rows = [(self.service, ""), (self.owner, "Olivia Ott"), (self.wanda, "Wanda Weiss"), (self.tess, "Tess Thal"), *more]
        reg = ReviewerRegister([{"identity": c.identity, "role": c.role, "key_id": c.key_id, "algorithm": c.algorithm, "status": "ACTIVE", **({"person": p} if p else {})} for c, p in rows])
        return ReviewerTrust(reg, [c for c, _ in rows])

    def evaluation(self, *, by=None, prj=None, **changes):
        """The owner registers the next version of what an evaluation is made of."""
        prj = prj or self.prj
        version = changes.pop("version", self.registered[prj]["body"]["version"] + 1 if prj in self.registered else 1)
        self.registered[prj] = signed_by(by or self.owner, registration_body(prj, version, **changes))
        return self.registered[prj]

    def transfer(self, owner, prj=None, former=("olivia",)):
        """The organisation records another owner of the project: the record of phase 7, which its approved change MEMBER writes (policy/organisation.py)."""
        from asmh.core.budget import _stable_id
        prj = prj or self.prj
        rid = _stable_id("art", "organisation", "member", prj)
        with self.eng.store.read() as u:
            p = u.projections.get("record:organisation_member", rid)
        self.eng.put_record("organisation_member", rid, {"project": prj, "organisation": "prj_org", "owner": owner, "former_owners": list(former)}, project_id=prj, actor=SVC,
                            idempotency_key=f"{rid}:{owner}", expected_version=0 if p is None else p.version)

    def settle(self, base, why="the machine was lost", by=None, rounds=None):
        """The owner settles the one interrupted attempt on this base."""
        rounds, by = rounds or self.rounds, by or self.owner
        (a,) = [a for a in rounds.account(base.digest())["attempts"] if a["state"] in ("OPEN", "BROKEN")]
        rounds.settle(signed_by(by, settlement_body(rounds.project_id, a, why)))

    def other_project(self, owner="olivia", by=None):
        """(rounds, optimiser, variants) of another project on the same engine, with the same evaluation service and the same book."""
        prj = new_id("prj")
        self.eng.create("project", prj, project_id=prj, actor=SVC, idempotency_key="c2", data=k5_project(request_accepted=True, owner=owner, risk_class="LOW"))
        self.evaluation(prj=prj, by=by)
        rounds = EvaluationRounds(self.agents, VERIFIER, self.service, self.rounds.book, **self._service(prj))
        opt = Optimiser(self.eng, self.approvals, trust=self.trust, clock=self.clock.dt, project_id=prj, service=rounds, keys=self.signing[1], trust_policy=TRUST)
        return rounds, opt, VariantRegistry(opt, controls=lambda: self.controls)

    def adopt(self, harness, release="release-1", opt=None):
        return (opt or self.opt).adopt(**signed_build(self.signing, harness, release=release))

    def diagnosis(self, base, admissions=None):
        if self.opt.installed() is None:
            self.adopt(base)
        return self.rounds.observe_training(base, admissions or ADMISSIONS)

    def propose(self, base, diagnosis=None, *, signal=None, change=None, entries=None, **registered):
        """`registered`: what the owner registers otherwise before the diagnosis."""
        if registered:
            self.evaluation(**registered)
        return self.opt.propose(base, self.diagnosis(base) if diagnosis is None else diagnosis, signal=signal, change=change, entries=entries)

    def statements(self, base, rec):
        return {"round_": self.rounds.validate(base, rec["candidate_id"], ADMISSIONS), "transfer": [self.rounds.validate(base, rec["candidate_id"], ADMISSIONS, model="m-2")],
                "security": self.rounds.security(base, rec["candidate_id"])}


__all__ = ["ADMISSIONS", "World", "ScriptedAgents", "artifact_of", "base"]
