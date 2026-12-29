"""Slice 3 as its paid start runs it, once from the signed papers to the numbers, without a model and without money (S5.4.5, S5.4.6; AT-FR-EV-20):
`research_slice.main(["start", ...])` with the control plane of tests/dev/paper_slice_launch.py on the paid driver's own trial (`drive_trial`): its state,
its evidence, the signer and the verification controller as services of their own, and the owner's channel.

STAND-INS, each counted for nothing: the agents (what they write is scripted, and they run in this process), the page of the paper (our own description,
evals/slice3-rehearsal), the people (the test holds their keys, and answers for the reviewer where they would use the plane's API), and those of
tests/dev/test_paper_slice_launch.py `world`. `_drive` is not run: it reaches a provider. What it asks before it opens has its own tests."""
from __future__ import annotations

import io
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.api import cli
from asmh.api import deployment as A
from asmh.adapters.experiments import ExperimentWorkspaces
from asmh.core.api import Conflict, ReadView, Unavailable, new_id
from asmh.evals import research_slice as S
from asmh.research.deep.rounds import ROUND_OF
from asmh.sched.paper_plane import ORDER, PaperPlane
from asmh.verify.api import DockerExecutor
from asmh.verify.controller_client import VerificationService
from tests.dev import acceptance_run as AR
from tests.dev import cp21_trial_drive_drill as D
from tests.dev import kvm_real_model_trial as K
from tests.dev import owner_policy
from tests.dev import paper_slice_launch as SL
from tests.dev import path_world as W
from tests.dev import signed_approvals as SA
from tests.dev import test_integration_flow as F
from tests.dev import test_owner_protocol as TOP
from tests.dev import test_vertical_slice_protocol as V
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key, signed_operation
from tests.dev.phase2_research_world import LAB_DOC, Plane
from tests.dev.research_world import DictTransport
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_ir_protected_composition import acceptance, services  # noqa: F401 (fixture)
from tests.dev.test_owner_protocol import candidate  # noqa: F401 (autouse)
from tests.dev.test_paper_slice_launch import RUN, key_of, world  # noqa: F401 (fixture)
from tests.dev.test_paper_slice_plane import Slice
from tests.dev.test_trial_results import p  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

LAB = {"Isolation Lab": {"quality": "PRIMARY_PEER_REVIEWED", "domains": ["lab.example.org"]}}


def elicitation(p, _t):  # noqa: F811
    """The requirements of the slice's request: every part of it, each value in a criterion."""
    def draft(title, given, when, then, *parts, **more):
        return ("requirement.draft", "artifact", {
            "title": title, "statement": f"The product: {title.lower()}.", "kind": "FUNCTIONAL", "priority": "MANDATORY",
            "acceptance_criteria": [F._gwt(given, when, then)], "source_refs": F._cite(p, *parts), "assumption_ids": [], **more})
    return [
        draft("The published algorithm", "the paper in SIAM J. Matrix Anal. Appl. 31(3), 2009 (https://doi.org/10.1137/09074721X)", "reproduce.py is started alone with Python 3.12",
              "it reproduces one published numerical experiment", *(f"S{n}.a" for n in range(1, 10)), prohibitions=["no package beside the standard library is used"]),
        draft("Given matrices", "a JSON file with matrices of up to 10 rows", "reproduce.py runs with its path",
              "raw/result.json holds the results in the same order, and each relative error in the 1-norm is below 1e-10", "S10.a", "S11.a", "S12.a"),
        ("elicitation_report.submit", "artifact", {"report": F.elicitation_report(p.prj)})]


class Seat(Plane):
    """The words of tests/dev/phase2_research_world.Plane on a plane that the paid driver composed."""

    def __init__(self, agents):
        self.p, self.cp, self.ids, self.b2, self.agents = agents.p, agents.p.cp, agents.ids, agents.b2, agents
        self.research, self.vc = self.cp.phase2_research, SimpleNamespace(work=lambda _prj: None)

    def start(self, tid):
        got = super().start(tid)
        self.agents._started(got[0], self.p.proj("task", tid))
        return got

    def finish(self, tid, run, tok):
        super().finish(tid, run, tok)
        assert self.result["status"] == "ACCEPTED", self.result
        return "SUCCEEDED"                                               # the verification controller has its own turn in the trial


class Writer(Slice):
    """The agents of the paper on that plane: the research that reads it and hands in the contract, the run that writes, the judge."""

    def __init__(self, agents):
        self.f, self.outputs, self.n = Seat(agents), {}, 0
        self.paper, self.prj, self.did = self.f.research.paper, agents.p.prj, []
        self.f.research.experiments = ExperimentWorkspaces(agents.p.eng, SimpleNamespace(rt=SimpleNamespace(), image="stand-in", network="none"),
                                                           root=agents.p.work / "runtime")
        self.f.research.output_of = lambda run, digest: self.outputs.get((run, digest)) or agents.outputs.get((run, digest))

    def end(self, tid, run, tok, commit="0" * 40):
        super().end(tid, run, tok, commit)
        assert self.f.result["status"] == "ACCEPTED", self.f.result
        return "SUCCEEDED"                                               # the verification controller has its own turn in the trial

    def work(self, asked):
        return self.now

    def turn_of(self, t):
        self.now, order = t.entity_id, t.data.get(ORDER)
        if t.data.get(ROUND_OF):                                         # the plane asks whether the plan changes: it does not
            self.f.finish(self.now, *self.f.start(self.now))
        elif order is None:
            self.task = t.entity_id
            self.research()
        elif order["asked"] == "REVIEW":
            run, tok = self.f.start(self.now)
            self.say(self.now, run, tok, "rubric_score.submit", {"score": self.score(self.now, run)})
            self.end(self.now, run, tok)
        else:
            self.write(asked=order["asked"])
        self.did.append("ROUND" if t.data.get(ROUND_OF) else "RESEARCH" if order is None else order["asked"])


class Agents(F.ScriptedAgents):
    """The scripted agents of every trial; the paper's own work is the `Writer`'s."""
    writer = None

    def launch_all(self, pid):
        if self.writer is None:
            Agents.writer = Writer(self)
        for t in self.p.tasks():
            if (t.data.get("kind") == "RESEARCH" or t.data.get(ORDER)) and t.state == "LEASED" and t.entity_id not in self.done:
                self.done.add(t.entity_id)
                self.writer.turn_of(t)
        return super().launch_all(pid)


class People:
    """Those whom the run waits for: the owner and the expert with their signed files, the reviewer with their answer to the plane."""

    def __init__(self, *absent):
        self.absent, self.did, self.w, self.url = set(absent), [], None, None           # `start` gives the last two

    def turn(self, cp, prj):
        for n in cp.phase2_research.human_needs(prj):
            self.owner(cp, prj) if n["kind"] not in ("REQUIREMENT_REVIEW", "SCIENTIFIC_REPLAY") else getattr(self, n["kind"].lower())(cp, prj, n)
        return []

    def owner(self, cp, prj):
        from asmh.sched.research_decisions import CATALOG, FORMAT, decision_body
        d = Path(cp.requirement_review_dir) / prj / "research"
        packet = json.loads((d / "packet.json").read_text()) if (d / "packet.json").is_file() else {}
        if "owner" in self.absent or "catalogue" in self.did or not packet.get("requirements"):
            return
        entry, cred, _ = owner_key()
        content = {**packet["catalog"]["proposed"], "requirement_tags": {packet["requirements"][0]["id"]: ["NOVEL_ALGORITHM"]}}
        body = decision_body(prj, CATALOG, packet["catalog"]["replaces"], content, identity=cred.identity, at=datetime.now(timezone.utc).isoformat())
        (d / "catalogue.json").write_text(json.dumps({"format": FORMAT, "body": body, "signer": {"identity": cred.identity, "key_id": cred.key_id}, "signature": cred.sign(body)}))
        self.did.append("catalogue")

    def requirement_review(self, _cp, prj, need):
        job, = need["jobs"]
        said = io.StringIO()
        code = cli.main(["--url", self.url, "--token", self.w.idp.token(sub="idp|rhea"), "verification", "decide", prj, job, "--body",
                         json.dumps({"verdict": "PASS", "rationale": "read the code beside the paper"})], out=said)
        assert code == 0, said.getvalue()
        self.did.append("review")

    def scientific_replay(self, cp, prj, need):
        d = Path(cp.owner_operations.dir) / prj
        shown = json.loads((d / "questions.json").read_text()).get("replays") if (d / "questions.json").is_file() else None
        if "erin" in self.absent or "replay" in self.did or not shown:
            return
        now = datetime.now(timezone.utc)
        (d / "replay.json").write_text(json.dumps(signed_operation({
            "capability": "REPLAY_DECISION", "operation": "decide", "projects": [prj], "decision_ref": "replay", "nonce": new_id("evt"), "granted_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=8)).isoformat(), "target": {"replay": shown[0]["replay"], "digest": shown[0]["digest"], "decision": "ACCEPT",
                                                                               "tolerances_approved": "true", "scores": "{}", "reason": "I read it"}}, key=key_of("erin"))))
        self.did.append("replay")


@pytest.fixture
def start(world, monkeypatch, tmp_path, producer, verifier, policy_trust, signed_base, base_registry, request):  # noqa: F811
    monkeypatch.setattr(Z, "COMMIT", V.HARNESS["commit"])
    zone = request.getfixturevalue("services")
    register = [e for e in json.loads(world.register.read_text())["entries"]]
    Z.installed(zone.path, reviewers=register)
    branch = Z.Branch(zone.path, register)                       # STAND-IN for the governance branch (CR-0170 point 6): the service asks it each time
    request.addfinalizer(branch.close)
    zone.controller.enabled_phase = 5
    monkeypatch.setattr(TOP, "POLICY", base_registry.active()[0].ref()["digest"])
    monkeypatch.setattr("asmh.evals.operator.load_protocol", lambda: world.p)         # the same made-up protocol for the service
    monkeypatch.setattr(owner_policy, "protected_register", lambda _root=None, path=None, **_kw: world.governance[path])
    monkeypatch.setattr(AR, "acceptance_for", lambda _r: {**acceptance(tmp_path), "loaded": {**acceptance(tmp_path)["loaded"], "task": S.REQUEST}})
    monkeypatch.setattr(Agents, "writer", None)
    monkeypatch.setattr(F, "ScriptedAgents", Agents)
    monkeypatch.setitem(F.TRIAL_SCRIPT, "DISCOVERY", W.discovery)
    monkeypatch.setitem(F.TRIAL_SCRIPT, "ELICITATION", elicitation)
    world.sheet["sources"] = LAB
    (tmp_path / "ca.pem").write_text(world.ca)
    monkeypatch.setenv("ASMH_CA", str(tmp_path / "ca.pem"))

    def go(people, rounds=150, wait_s=120.0, budget=None):
        world.sheet["experiment_budget"] = budget or {"tokens": 20_000, "cost_usd": 0.5, "wall_seconds": 900}     # a scripted project has room for it
        world.signed()
        people.w, serve = world, A.serve

        def served(*a, **kw):
            srv, people.url = serve(*a, **kw)
            return srv, people.url
        monkeypatch.setattr(A, "serve", served)
        w = SimpleNamespace(people=people, report={})

        def trial(*, acceptance, program, plane_kw, finish):  # noqa: F811
            research = replace(plane_kw["research_settings"], transport=DictTransport({LAB_DOC: f"A field study.\n{Slice.text}\nEND"}), claim_check_budget=dict(F.BUDGET))
            wrapped = F.trial                                        # the launcher's own: its people, its labels
            monkeypatch.setattr(F, "trial", lambda *a, **kw: wrapped(*a, extra_workers=lambda p: {"people (stand-in)": F.sandbox_worker(lambda prj: people.turn(p.cp, prj))}, **kw))  # noqa: ARG005
            assert program == SL.PROGRAM
            w.finish = finish
            w.report = K.drive_trial(
                ledger_run=RUN, budget=5.0, state=K.run_state(RUN), report_path=tmp_path / "report.json", producer=producer, verifier=verifier,
                policy_bundle=(policy_trust, signed_base), monkeypatch=monkeypatch, environment=D.environment, plane=lambda *_a: {"plane_kw": {**plane_kw, "research_settings": research}},
                carry_of=lambda _p, _a: None, source_review=lambda _r: None, rounds=rounds, conductor_opts={**D.WAIT, "human_wait_s": wait_s, "poll_s": 0.5, "stop_states": SL.CONDUCTOR_OPTS["stop_states"]},
                requirement_review=lambda _r, state: SA.owner_signs(monkeypatch, state / "requirement-review"), acceptance=acceptance, protocol=w.given.protocol, finish=seen)
            return w.report

        def seen(p, report):                                         # while the store of the plane is open
            with p.store.read() as u:
                v = ReadView(u)
                w.begun = [t.data["kind"] for t in v.projections("task") if t.state != "LEASED"]
                w.item_sets = len(v.projections("record:calibration_item_set"))         # what both labellers signed
                w.replay = next((r.data["status"] for r in v.projections("record:scientific_replay")), None)
            w.by_the_service = isinstance(p.cp.service_of(p.prj), VerificationService)
            w.finish(p, report)
        w.given = SL.require_arguments(world.sheet)
        said = []

        def compose():
            parts = SL.compose(w.given, monkeypatch, tmp_path, trial, executor=DockerExecutor())
            ended = parts["ended"]
            return {**parts, "ended": lambda result: (said.append(result), ended(result))}
        w.compose = compose
        w.code = S.main(["start", "--reservation", RUN], compose)
        w.result = said[0] if said else None
        return w
    return go


@needs_grader
def test_at_fr_ev_20_an_honest_run_from_the_signed_papers_to_the_numbers(start, tmp_path, monkeypatch):
    """AT-FR-EV-20, AT-FR-RS-07, AT-FR-VR-20, AT-FR-VR-27: owner, reviewer and expert each say their part, the service signs its own, and the matrices drawn
    after the trial agree. The trial ends where the research ended, and the reservation is used for good."""
    monkeypatch.setenv("ASMH_KVM_REPORT", str(tmp_path / "report.json"))
    w = start(People())
    assert w.code == 0 and w.result["passed"] and w.result["verdict"] == "REPRODUCED" and w.result["label"] == "RUNTIME_VERIFIED", w.result
    assert w.people.did == ["catalogue", "review", "replay"] and Agents.writer.did == ["RESEARCH", "GENERATE", "REVIEW", "ROUND"]
    assert (w.report["outcome"], w.report["final_state"], w.report["errors"], w.report["charged_usd"], w.report["calls"]) == ("EXIT_STATE", "DESIGN", [], 0, [])
    assert json.loads((tmp_path / "report.json").read_text())["slice"]["commit"] == w.result["commit"] == w.report["paper_slice"]["commit"]
    assert set(w.begun) == {"DISCOVERY", "ELICITATION", "RESEARCH", "VERIFICATION_JOB"}, "no design was begun"
    assert (w.item_sets, w.replay, w.by_the_service) == (2, "FINAL", True)
    monkeypatch.setattr(K, "drive_trial", lambda **_kw: pytest.fail("a used reservation opened a second trial"))
    with pytest.raises(Conflict):
        S.main(["start", "--reservation", RUN], w.compose)


@needs_grader
def test_at_fr_vr_20_without_the_expert_the_run_has_no_result_and_says_who_is_waited_for(start):
    """AT-FR-VR-20, AT-FR-EV-20: neither passed nor failed, exit code 3; nobody else's word stands in for the expert's."""
    w = start(People("erin"), wait_s=0.01)                        # a scripted trial does not sleep: this is a few of its waits
    assert w.code == 3 and not w.result["passed"] and w.result["commit"] is None and w.people.did == ["catalogue", "review"], w.result
    said, = w.result["waiting"]
    assert "SCIENTIFIC_REPLAY" in said and "expert" in said and w.report["outcome"] == "AWAITING_HUMAN"


@needs_grader
def test_at_fr_ev_20_a_run_that_nobody_pays_for_says_so(start, world):  # noqa: F811
    """AT-FR-EV-20: the project has no room for the run that would write the product. The trial ends without a result and names that, not only its own end."""
    with pytest.raises(Unavailable, match="the paper is at GENERATE.*(nobody pays for it|decided without it)"):
        start(People(), budget={"tokens": 200_000, "cost_usd": 1.0, "wall_seconds": 900})
