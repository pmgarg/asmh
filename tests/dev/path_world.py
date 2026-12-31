"""The product of the path test (tests/dev/test_p36_path.py): one project that the scripted agents take from its request to a merged product on the
composed control plane, and then the real release path of that same project.

Real here: the control plane with its guards and machines, the signer zone and the build service (processes of their own), the pinned scanners, the
builds and the running environments (containers), the evidence store, the deployment verifier, the integration controller with its git host, the
approval service. STAND-INS, each named and none counted for an acceptance: the agents and the people are scripts (no model is called), the
data-admission profile of the later phases is phase 1's (the fixture `phase6_data`).

`PathWorld(pi=True)`: every agent task runs in its own Pi container (PiTrial: sandbox, shim, run endpoints, budgeted model gateway) and works in the
checkout the runtime makes. The same scripts then answer as the model behind the gateway, which is the only stand-in left on the agents' side."""
from __future__ import annotations

import copy
import json
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.adapters.scripted_agent import TASK_RE, TRANSIENT_RE, _system, _tool_results
from asmh.core.api import AsmhError, InMemoryStateStore, new_id, record_digest, thaw
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, ssh_sign
from asmh.release import scanners
from asmh.release.build import BuildService
from asmh.release.build_service import BuildZone, workflow
from asmh.release.health import HealthRule
from asmh.release.statements import BUILD_IDENTITY, BuildRecords
from asmh.release.model import PRODUCTION
from asmh.release.targets import ContainerTarget
from asmh.release.trust import signed_body
from asmh.sched.api import OwnerOperations
from asmh.sched.release_path import compose
from asmh.security.api import CallClient, LiveKeyRegister
from asmh.security.signer_deploy import LocalZone
from asmh.thread.api import ArtifactStore, EvidenceProducer, EvidenceStore
from tests.dev.k5_fixtures import synthetic_owner_credential_file, synthetic_owner_key
from tests.dev import release_world as W
from tests.dev.path_host import ISSUE_TEXT, CodeHost
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as TPC
from tests.dev.release_run import DEPENDENCIES

VERIFIER = "asmh-verification-controller"
RULE = HealthRule(window_s=0.5, gap_s=60)
OWNER = IF.OWNER


class WallClock(IF.Clock):
    """The wall clock, plus what a test moves it forward by."""

    def __init__(self) -> None:
        self.ahead = timedelta()

    def dt(self) -> datetime:
        return datetime.now(timezone.utc) + self.ahead

    def ts(self) -> float:
        return self.dt().timestamp()

    def iso(self) -> str:
        return self.dt().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    @property
    def at(self) -> datetime:                     # type: ignore[override]
        return self.dt()

    def advance(self, **kw: Any) -> None:
        self.ahead += timedelta(**kw)


def discovery(p: Any, _t: Any) -> list:
    """The scripted agent's discovery report with what phase 3 asks of one: scope, first version, feasibility."""
    r = IF._trial_discovery_report(p.prj)["report"]
    r |= {"scope": {"in": ["add two numbers over HTTP"], "out": ["user accounts"], "mvp": ["add two numbers over HTTP"]}, "assumptions": [],
          "open_questions": [], "feasibility": {"technical": "FEASIBLE", "research_needed": [], "notes": "one small service"}}
    return [("discovery_report.submit", "artifact", {"report": r})]


def elicitation(p: Any, t: Any) -> list:
    """The phase 2 trial's requirements, and one quality target (without a target the QUALITY gate of a release has nothing to decide)."""
    out = TPC._elicitation(p, t)
    small = {"title": "Small source files", "statement": "The service stays small: no source file grows beyond 400 lines.", "kind": "NON_FUNCTIONAL",
             "priority": "MANDATORY", "quality_characteristic": "maintainability", "target": "max module lines <= 400 count",
             "acceptance_criteria": [IF._gwt("the packaged service is ready", "a client sends GET /health", 'the response is HTTP 200 with JSON body {"status": "UP"}')],
             "source_refs": IF._cite(p, "S1"), "assumption_ids": []}
    return [out[0], ("requirement.draft", "artifact", small), *out[1:]]


LAYERS = {"layers": [{"name": "service", "modules": ["server"]}, {"name": "core", "modules": ["calc"]}]}


def design(p: Any, t: Any) -> list:
    """The phase 2 trial's design. STAND-IN for the architecture round of the project: one decision with two executable checks (the layers, and
    the size of a module), submitted and accepted through the design controller."""
    decide(p, [{"kind": "LAYERING", "ref": "json:" + json.dumps(LAYERS)},
               {"kind": "FITNESS_FUNCTION", "ref": "json:" + json.dumps({"metric": "max module lines", "max": 400})}])
    out = IF._trial_design(p, t)
    for i in out[0][2]["compilation"]["interfaces"]:             # what the interfaces state about errors is what the criteria name (CR-0111)
        if i["id"] == "IF-ADD":
            i["semantics"]["errors"] = [{"code": "400", "condition": "a or b is no number"}]
        if i["kind"] == "CLI_COMMAND":
            i["signature"]["exit_codes"] = [0]
    return out


def decide(p: Any, checks: list[dict]) -> str:
    """An architecture decision over a reviewed claim ledger, accepted by the design controller (SR-04)."""
    from asmh.sched import design_stage as DS
    from tests.dev.test_design_stage import example
    who = {"id": "eve", "kind": "human"}
    ledger = copy.deepcopy(example("artifacts", "claim-ledger", "valid-full"))
    ledger.update(project_id=p.prj, claims=[dict(ledger["claims"][0], id="CLM-1", status="SUPPORTED")])
    rec = DS.put_artifact(p.eng, DS.CLAIM_LEDGER, ledger, project_id=p.prj, actor=who, idempotency_key="path-ledger")
    asked = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"artifact/{rec.entity_id}"},
                                binds={"artifact_digests": [DS.content_digest(rec.data)]}, subject=("artifact", rec.entity_id),
                                requested_by=IF.SVC, required_role="reviewer")
    p.grant(asked, IF.REVIEWER)
    adr = copy.deepcopy(example("entities", "architecture-decision", "valid-full"))
    adr.pop("risk_acceptance_approval", None)
    adr.update(id=new_id("adr"), project_id=p.prj, status="PROPOSED", unresolved_limitations=[], checks=checks,
               evidence_refs=[{"id": rec.entity_id, "version": rec.version}], choice="one module",
               options=[dict(adr["options"][0], name="one module", evidence_claims=["CLM-1"]), dict(adr["options"][1], name="a framework", evidence_claims=[])])
    out = DS.submit_adr(p.eng, adr, project_id=p.prj, actor=who, idempotency_key="path-adr")
    DS.accept_adr(p.eng, out.entity_id, now=p.clock.dt(), idempotency_key="path-adr-accepted")
    return out.entity_id


CONTACT = "security@example.test"


SECURITY = {"SECURITY.md": f"# Security\n\nReport a vulnerability to {CONTACT}. You get an answer within three working days.\n"}


def starting_point(p: Any) -> None:
    """STAND-IN: the owner takes the repository's first commit, which holds only the code host's rules, as the product's start (CR-0151)."""
    from asmh.core.api import ReadView
    from asmh.sched.waits import wait_question
    for a in p.listing("approval"):
        if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION":
            with p.store.read() as u:
                asked = wait_question(ReadView(u), a.data)
            if "GRANTED starts the product from this commit" in asked:
                p.grant(a.entity_id, OWNER)


class Agents(TPC.BuildsOnMergedWork):
    """The scripted agents. A builder clones the product's main branch, writes its files, commits and asks for the merge. `building`: for every
    build task, who else was at work when it began."""
    building: list[tuple[str, str, list[str]]] = []

    def __init__(self, p: Any, *a: Any, **kw: Any):
        super().__init__(p, *a, **kw)
        # what a clone of its own per task isolates; the runtime's own answer (container_isolation) needs Pi containers
        p.cp.worker_isolation = lambda _view, t: {"worktree": str(p.work / t.entity_id), "network": "none", "database": t.entity_id}

    def launch_all(self, pid: str) -> Any:
        starting_point(self.p)
        for a in self.p.listing("approval"):             # STAND-IN: the owner's answer to the open question of the example research plan
            if a.state == "REQUESTED" and a.data["kind"] == "RISK_ACCEPTANCE":
                self.p.grant(a.entity_id, OWNER)
        return super().launch_all(pid)


def write(p: Any, t: Any, files: Mapping[str, str], says: str) -> list:
    """STAND-IN for a building agent: these files on the task's branch, pushed, with the request to merge them. In a container the agent's own
    tool calls write and commit them, and nothing is pushed: the controller fetches the commit."""
    if getattr(p, "in_containers", False):
        return [*(("write", k, v) for k, v in files.items()), ("commit", says),
                ("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main", "commit": "{{commit}}"}),
                ("claim", thaw(t.data["acceptance_criteria_refs"])[0], "built"), ("text", says)]
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    W.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    W.git(ws, "checkout", "-q", "-B", branch, "origin/main")
    for name, text in files.items():
        (ws / name).parent.mkdir(parents=True, exist_ok=True)
        (ws / name).write_text(text)
    W.git(ws, "add", "-A")
    W.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", says)
    W.git(ws, "push", "-q", "origin", branch)
    sha = W.git(ws, "rev-parse", "HEAD")
    p.repos[t.data["current_run_id"]] = ws
    return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
            ("result", None, {"commit": sha, "claims": [f"{c}: built" for c in thaw(t.data["acceptance_criteria_refs"])[:1]]})]


def part_of(p: Any, t: Any) -> str:
    return next(k for k, v in TPC._parts(p).items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))


def planning(p: Any, t: Any) -> list:
    done = TPC._planning(p, t)
    for item in done[0][2]["add_tasks"] if done else ():
        item["budget"] = dict(p.task_budget)                      # a real container's model calls are reserved against it
    return done


# builds by hand and in GitHub's own check too, as the harness tells its agents (asmh/context/task_context.py): there nobody names the folder
BY_HAND = {"build.sh": TPC.FIRST["build.sh"].replace("${ASMH_BUILD_OUT:?}", "${ASMH_BUILD_OUT:-.}")}


FIRST_BUILD = {**TPC.FIRST, **BY_HAND, **SECURITY}


def build(p: Any, t: Any) -> list:
    """The whole installable product first, then its port setting and its health answer by two builders beside each other (S5.1.1)."""
    part = part_of(p, t)
    if not getattr(p, "in_containers", False):                    # there a run is at work from its first question to the model (Containers)
        Agents.building.append((part, t.entity_id, sorted(x.entity_id for x in p.tasks("IMPLEMENTATION") if x.state in ("LEASED", "RUNNING"))))
    return write(p, t, FIRST_BUILD if part == "first" else TPC.GOOD[part], f"build {part}")


def operations(p: Any, t: Any) -> list:
    """The OPERATIONS task of an incident plans one repair of the product, which names the incident (CR-0110)."""
    refs = thaw(p.tasks("DESIGN")[0].data["requirement_refs"])
    item = dict(IF.build_item(refs[0]["id"], p.task_budget), kind="REPAIR", client_ref="repair", objective="o1", requirement_refs=refs,
                acceptance_criteria_refs=sorted(p.criteria()), completion_check="the product answers its health question",
                repairs_incident=thaw(t.data["authorization_basis"])["incident_id"])
    signals = {"importance": 0.9, "severity": 0.9, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.0, "budget_fit": 1,
               "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    return [("task_graph.update", "task", {
        "objectives": ["o1"], "add_tasks": [item], "remove_task_ids": [],
        "planning_cycle": {"candidates": [{"objective": "o1", "class": "REPAIR", "capability": "CAP-1", "signals": signals}]}})]


def repair(p: Any, t: Any) -> list:
    return write(p, t, {"NOTES.md": f"{t.entity_id}: the service answers its health question again.\n"}, "repair")


LARGE = 1_000_000
BAD_SERVER = TPC.SERVER.replace('n = add(int(q["a"][0]), int(q["b"][0]))', f"""n = add(int(q["a"][0]), int(q["b"][0]))
                if n > {LARGE}:
                    return self._send(500, {{"error": "too large for the new table"}})""")


def bad_repair(p: Any, t: Any) -> list:
    """A change that no check in staging sees: the service now fails for sums over a million, which only customers ask for."""
    return write(p, t, {"server.py": BAD_SERVER}, "a new table of sums")


class Containers(IF.PiRuntime):
    """The agents' side in containers: every task's run is a Pi container that the plane starts. The two later builders get their first answer when
    both have asked, so that they are at work together whatever the host's load; who was at work then is read from the plane's records. The
    containers' side stays open after the merged product, because the agents of phase 6 come later; PathWorld.close ends it."""
    PROJECT_BUDGET = {"tokens": 16_000_000, "cost_usd": 40.0, "wall_seconds": 72000}          # synthetic: no model is billed
    LATER = ("health", "port")
    # a permission check that finds the plane busy is refused after a quarter second, and the script asks again once. A real model needs seconds
    # for its next answer; the script's own comes at once and finds the plane as busy as before, and the action is lost
    BEFORE_IT_ASKS_AGAIN_S = 3.0
    finished = False

    def bind(self, p: Any, *a: Any, **kw: Any) -> None:
        p.in_containers = True
        super().bind(p, *a, **kw)
        answer, self.asked, together = self.agent.answer, set(), threading.Barrier(2)

        def first_question(request: dict[str, Any]) -> Any:
            m = TASK_RE.search(_system(request))
            if m and m.group(1) == "IMPLEMENTATION" and m.group(2) not in self.asked:
                self.asked.add(m.group(2))
                part = part_of(p, p.proj("task", m.group(2)))
                try:
                    if part in self.LATER:
                        together.wait(timeout=20)                     # the gateway gives a model 30 seconds
                    others = sorted(x.entity_id for x in p.tasks("IMPLEMENTATION") if x.state == "RUNNING" and x.entity_id != m.group(2))
                    Agents.building.append((part, m.group(2), others))
                    if part in self.LATER:
                        together.wait(timeout=6)                      # neither goes on before both were looked at
                except threading.BrokenBarrierError:                  # not beside each other: the run goes on, the step does not hold
                    pass
            if any(TRANSIENT_RE.match(said.strip()) for said in _tool_results({"messages": request.get("messages", [])[-1:]}).values()):
                time.sleep(self.BEFORE_IT_ASKS_AGAIN_S)
            return answer(request)
        self.agent.answer = first_question

    def plan(self, t: Any) -> list:
        kind = t.data["kind"]
        return self.script[kind](self.p, t) if kind in ("IMPLEMENTATION", "REPAIR") else super().plan(t)

    def persons(self) -> None:
        """STAND-IN: the owner and the reviewer, by script."""
        starting_point(self.p)
        TPC.answer_research(self.p)

    def launch_all(self, pid: str) -> Any:
        self.persons()
        later = [t for t in self.p.tasks("IMPLEMENTATION") if t.state == "LEASED" and part_of(self.p, t) in self.LATER]
        if len(later) == 1 and not {t.entity_id for t in self.p.tasks("IMPLEMENTATION") if part_of(self.p, t) in self.LATER} & self.asked:
            return []                                                 # the scheduler leases the other one beside it, or the path ends here
        return super().launch_all(pid)

    def close(self, *, stopped: bool = False) -> None:
        if self.finished or stopped:
            super().close(stopped=stopped)


class Customers:
    """SIMULATED: customers who ask the product for a large sum, at production's own door, all the time."""

    def __init__(self, door: str):
        self.url, self.seen, self._stop = f"http://{door}/add?a={2 * LARGE}&b=3", Counter(), threading.Event()
        socket.create_connection(door.rsplit(":", 1), timeout=30).close()        # customers who never reach the product would notice nothing
        self.threads = [threading.Thread(target=self._ask, daemon=True) for _ in range(4)]
        for t in self.threads:
            t.start()

    def _ask(self) -> None:
        while not self._stop.wait(0.01):
            try:
                with urllib.request.urlopen(self.url, timeout=5) as r:
                    self.seen[r.status] += 1
            except urllib.error.HTTPError as e:
                self.seen[e.code] += 1
            except OSError as e:
                self.seen[type(e).__name__] += 1

    def gone(self) -> Counter:
        self._stop.set()
        for t in self.threads:
            t.join(10)
        return self.seen


SCRIPT = {**IF.TRIAL_SCRIPT, "DISCOVERY": discovery, "ELICITATION": elicitation, "DESIGN": design, "PLANNING": planning, "IMPLEMENTATION": build,
          "OPERATIONS": operations, "REPAIR": repair}


def bound(manifest: dict[str, Any]) -> dict[str, Any]:
    """The phase 2 trial's runtime manifest, which also says at which address its operation is: the attack and the drills ask for it."""
    manifest["interfaces"]["api"] = [{"name": "add", "kind": "calculate", "http": {"method": "GET", "path": "/add?a=2&b=3"}}]
    return manifest


# the questions to the owner that this path expects; any other one stays open and is told
ANSWERED = ("operating targets of the product", "serves, is healthy and passes the release decision. Is incident")


class PathWorld:
    """`request`, `qa`: another product than the adding service, with its own request text and what QA adds to its runtime manifest
    (tests/dev/path_storing.py); its scripted agents come as `script` of `product`."""

    def __init__(self, at: Path, *, policy_registry: Any, on_github: bool | Callable[[Path], CodeHost] = True, pi: bool = False,
                 request: str | None = None, qa: Callable[[dict[str, Any]], dict[str, Any]] | None = None):
        if request is not None and on_github:
            raise ValueError("the stand-in of GitHub brings the issue of the adding service: another request comes without it")
        if request is not None and pi:
            raise ValueError("the containers' side knows the parts of the adding service only")
        self.pi, self.world, self.request, self.qa = pi, [], request, qa
        self.at, self.pid, self.clock, self.policy_registry = at, new_id("prj"), WallClock(), policy_registry
        self.store: Any = InMemoryStateStore()
        self.host = None if not on_github else CodeHost(at) if on_github is True else on_github(at)
        self.signer = LocalZone(at / "signer", {BUILD_IDENTITY: [self.pid], VERIFIER: [self.pid]})
        self.build_zone: Any = None
        self.register = Path(self.signer.ready["key_register"])
        self.records = BuildRecords(W.TRUST, LiveKeyRegister(self.keys), require_project_keys=True)
        self.producer = EvidenceProducer(self.signer.client(VERIFIER))
        self.evidence = IF.ProjectEvidencePath(lambda pid: (self.producer, EvidenceStore(at / f"{pid}.sqlite", self.records, project_id=pid)))
        file = synthetic_owner_credential_file(OWNER["id"])                      # the owner has one key, also for the data statement: a register refuses a second one
        self.owner_key = file.with_name(file.name + ".key")
        self.owner = {**synthetic_owner_key(OWNER["id"])[0], "provisioned_at": "2026-12-01T00:00:00Z"}
        self.p: Any = None
        self.record: Any = None
        self.path: Any = None

    def keys(self) -> list[dict]:
        doc = json.loads(self.register.read_text())
        return doc["keys"] if isinstance(doc, dict) else doc

    # ------------------------------------------------------------------------------------------------ until the merged product
    def product(self, **more: Any) -> Any:
        """The request, taken by the scripted agents to the merged and verified product."""
        Agents.building = []
        more = {"script": SCRIPT, "rounds": 400, "conductor_opts": TPC.WAIT, "plane_kw": {"enabled_phase": 6},
                "extra_workers": self._workers, "world": self.world, **more}
        if self.pi:                                                   # the plane's clock is the wall clock here, so waiting is only waiting
            more |= {"pi": True, "rounds": 4000, "conductor_opts": {**more["conductor_opts"], "wait": time.sleep, "wall_limit_s": 3600.0}}
        swapped = {"ScriptedAgents": Agents, "PiRuntime": Containers, "trial_manifest": lambda criteria, plain=IF.trial_manifest: bound(plain(criteria))}
        if self.request is not None:
            swapped["TRIAL_REQUEST"] = {"text": self.request}
        if self.qa is not None:
            swapped["dev_qa_manifest"] = lambda criteria, plain=IF.dev_qa_manifest, **about: self.qa(plain(criteria, **about))
        if self.host is not None:
            swapped |= {"TRIAL_REQUEST": {"text": ISSUE_TEXT}, "_new_trial_project": self.host.new_project, "_product_repo": lambda root, plain=IF._product_repo: self.host.owned(plain(root)),
                        "project_request": lambda pid, plain=IF.project_request: self.host.requests.get(pid) or plain(pid)}
        plain = {name: getattr(IF, name) for name in swapped}
        for name, value in swapped.items():
            setattr(IF, name, value)
        try:
            self.p, self.record, self.operator, self.agents = IF.trial(
                self.store, evidence=self.evidence, work=self.at / "work", merges=True, policy_registry=self.policy_registry,
                project_id=self.pid, clock=self.clock, **more)
        finally:
            for name, value in plain.items():
                setattr(IF, name, value)
        return self.record

    def _workers(self, p: Any) -> dict[str, Any]:
        """Beside the plane's own workers, which the trial runs: the persons on GitHub."""
        if self.host is not None:
            self.host.compose(p)
        return {"github": self.host.persons} if self.host is not None else {}

    # ------------------------------------------------------------------------------------------------ the release path
    def releases(self) -> Any:
        """The release path of the project, as a deployment composes it."""
        cp, repo = self.p.cp, self.p.product_repo
        about = {"address": self.signer.ready["address"], "server_name": self.signer.ready["server_name"],
                 "client_dir": self.signer.ready["clients"][BUILD_IDENTITY]}
        self.build_zone = BuildZone({"state": str(self.at / "build"), "builder_id": W.BUILDER_ID, "database": str(scanners.database_root()), "signer": about,
                                     "projects": {self.pid: {"repository": str(repo), "source": W.SOURCE_URI, "branch": "main"}}})
        self.artifacts = ArtifactStore(self.at / "artifacts")
        service = BuildService(CallClient(self.build_zone, timeout=900), store=self.artifacts, records=self.records, repository=repo,
                               install=getattr(getattr(self.p, "dependency_controller", None), "install", None))
        self.target = ContainerTarget(self.at / "target", self.pid, file=service.file)
        self.risks_assessed()
        self.path = compose(cp, self.pid, build=service, records=self.records, envelope=self.artifacts.get, trust=W.TRUST, licences=(DEPENDENCIES, "COMMERCIAL_SAAS"),
                            owner=ReviewerTrust(ReviewerRegister([self.owner])), target=self.target, producer=self.producer, runtime=self.runtime, rule=RULE)
        self.trusted()
        return self.path

    def runtime(self, pid: str) -> tuple[int, Any]:
        pv = self.p.cp.products[pid]
        m = pv.registry(pid).active(pv.requirements(pid).digest)
        return m.version, thaw(m.manifest)

    def trusted(self) -> None:
        """The owner's signed statement of who builds the project's releases, from where and how, as a file in the owner's inbox."""
        # the head of main when the project was taken in: what people committed before that has no provenance
        intake = getattr(self.host, "intake", "") or W.git(self.p.product_repo, "rev-list", "--max-parents=0", "main")
        trust = {"format": "asmh-project-trust/1", "project_id": self.pid, "version": 1, "trust_policy_digest": record_digest(W.TRUST),
                 "source_repository": W.SOURCE_URI, "release_branch": "main", "source_baseline": intake,
                 "workflow": {"path": "asmh/release/workflows/product-build-v1.json", "digest": workflow()[1]},
                 "builders": [{"builder_id": W.BUILDER_ID, "signing_identity": BUILD_IDENTITY, "build_type": workflow()[0]["build_type"], "level": 2,
                               "qualification_digest": "sha256:" + "e" * 64}]}
        signed = {"record": trust, "signed_by": {"identity": OWNER["id"], "key_id": self.owner["key_id"]},
                  "signature": ssh_sign(self.owner_key, signed_body(trust))}
        now = self.clock.dt()
        body = {"format": "asmh-owner-operation/1", "capability": "PROJECT_TRUST", "operation": "record", "projects": [self.pid],
                "target": {"signed": json.dumps(signed, sort_keys=True), "reason": "the project's build service"}, "decision_ref": "path test",
                "nonce": new_id("evt"), "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat(),
                "decided_by": OWNER["id"], "signer": {"identity": OWNER["id"], "role": "OWNER_APPROVER", "key_id": self.owner["key_id"]}}
        inbox = self.at / "inbox"
        (inbox / self.pid).mkdir(parents=True, exist_ok=True)
        (inbox / self.pid / "trust.json").write_text(json.dumps({"body": body, "signature": ssh_sign(self.owner_key, body)}))
        said = OwnerOperations(self.p.cp, inbox, trust_of=lambda: ReviewerTrust(ReviewerRegister([self.owner]))).step(self.pid)
        assert len(said) == 1 and "applied" in said[0], said

    def risks_assessed(self) -> None:
        """STAND-IN: the owner, by script, assesses the risks of the product and finds none (FR-POL-13)."""
        from asmh.core.api import ReadView
        register = self.p.cp.risk_register(self.pid)
        with self.p.store.read() as u:
            digest = register.requirements_of(ReadView(u), self.pid)
        register.assess(scope="the product and its deployment", requirements=digest, outcome="NO_RISK_IDENTIFIED", owner=OWNER, actor=OWNER,
                        review_date=(self.clock.dt() + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def declared(self) -> str | None:
        """STAND-IN: what the owner of the product would write about its operation; the question goes to the owner like any other."""
        return self.p.cp.operations.declare(self.pid, {
            "services": [{"name": "calculator", "objective": 0.99, "window_days": 28}], "dependencies": [],
            "drills": {"interval_days": 90, "rto_s": 120, "rpo_s": 60},
            "disclosure": {"contact": CONTACT, "policy": "An answer within three working days."},
            "runbook": {"calculator": {"seen_by": "the health question fails", "steps": ["look at the incident", "roll the release back"]}}})

    def answers_for(self, items: dict[str, str]) -> None:
        """STAND-IN, by name: a PASS for gate items nobody produces yet ({item: gate}), so that the steps behind them can be run at all. The path test
        reports each as a missing part, and a run with one counts for nothing."""
        from asmh.sched.release_gates import Answer
        judge = self.path.gates.judge
        self.path.gates.judge = lambda view, rid: {**judge(view, rid), **{(g, i): Answer("PASS", "STAND-IN of the path test") for i, g in items.items()}}

    def people(self) -> list[str]:
        """STAND-IN: the persons, by script. Each question is answered through the approval service by a principal of the directory."""
        done = []
        for a in self.p.conductor.open_approvals():
            kind, subject = a["kind"], a.get("subject") or {}
            if kind == "REVIEW" and subject.get("type") == "judged_review":
                IF.TrialSourceReviewer(self.p, self.operator).decide(a)
            elif kind == "REVIEW" and subject.get("type") == "sign_in_review":       # no sign-in is needed (CR-0132): somebody else than the owner, who releases
                self.p.cp.approvals.grant(a["id"], dict(IF.TrialSourceReviewer.REVIEWER), a["binds_digest"])
            elif kind in ("STAGING_DEPLOY", "RELEASE") or (kind == "ESCALATION" and any(q in str(a.get("scope")) for q in ANSWERED)):
                self.p.cp.approvals.grant(a["id"], dict(OWNER), a["binds_digest"])
            else:
                continue
            done.append(f"{kind} {subject.get('type')}")
        return done + [f"{kind} {subject}" for kind, subject, _ in IF.validation_people(self.p)]

    def turn(self) -> list[Any]:
        """One round of the plane after the merge: the release path, the outside work, the controller's verification, the people."""
        out: list[Any] = list(self.path.work())
        self.p.cp.dispatcher.drain()
        out += self.p.plane.workers()["system"](self.pid)
        self.p.cp.dispatcher.drain()
        out.append(self.p.cp.operations.operations_look(self.pid))
        return out + self.people()

    def round(self) -> list[Any]:
        """The conductor's round (agents, verification, merges, jobs), then the turn of the release path."""
        self.p.conductor.round(self.record)
        while self.pi and self.agents.trial.live():                   # a container needs its time; a script answers within the round
            time.sleep(0.5)
            self.p.conductor.round(self.record)
        return self.turn()

    def until(self, reached: Any, *, turns: int = 40) -> list[Any]:
        said: list[Any] = []
        for _ in range(turns):
            said.append(self.round())
            if reached():
                break
        return said

    def door(self) -> str:
        """Where production's door is for customers: address and port."""
        got = subprocess.run(["docker", "port", self.target._door(PRODUCTION), "8080/tcp"], capture_output=True, text=True, check=True).stdout
        return got.split()[0]

    def break_production(self) -> str:
        """The fault: the container that serves production is stopped from outside, and nothing starts it again."""
        name = self.target._state(PRODUCTION)["active"][0]["container"]
        subprocess.run(["docker", "stop", "-t", "1", name], capture_output=True, check=True)
        return str(name)

    @staticmethod
    def started_again(name: str) -> None:
        """A person starts the stopped container again. The harness itself starts no release again that failed in production (CR-0112 point 5)."""
        subprocess.run(["docker", "start", name], capture_output=True, check=True)

    def newest(self) -> Any:
        from asmh.core.api import ReadView
        with self.p.store.read() as u:
            return self.path.newest(ReadView(u))

    def close(self) -> None:
        for _p, agents in self.world if self.pi else ():
            agents.finished = True
            agents.close()
        for part in (self.host, self.build_zone, self.signer):
            try:
                if part is not None:
                    part.close()
            except AsmhError:
                pass
