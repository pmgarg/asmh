"""The control plane behind `python -m asmh.evals.research_slice start` (S5.4.5, S5.4.6): slice 3 as one paid protected trial. Its paid start is
tests/dev/kvm_real_paper_slice_body.py; here are what it refuses, and what it gives `research_slice.main` as `compose`.

The composition is that of E07, and there is no second one: kvm_real_model_trial._drive with an independent acceptance suite, so signer, verification
controller and broker are services of their own, their boundaries are shown, the protocol and the data admission are signed by the owner, and every model
call goes through the broker. What slice 3 adds: phase 5, the sources of the paper, the people it needs, and `finish`, which takes the ended
reproduction out of the plane. Everything in tests/dev/paper_slice_run.json is given and right, or nothing opens (`require_arguments`).

The trial ends where the research has ended: the project's DESIGN would only pay for another product. A trial that stops for its people ends without a
result and goes on under `<reservation>-resume-<N>`.

What a person has to know:
* The research reaches level 3 only with the owner's word: requirement_tags NOVEL_ALGORITHM in the signed catalogue. No research starts before that
  file, so both are one signature. Without the tag the research stays at a lower level, reproduces nothing, and the run ends without a result.
* The labels of two people are required and put into the plane. The judge's calibration on them is a paid run of its own and not part of this one, so
  here the named reviewer decides on every review through the plane's API.
* The matrices of the independent check are drawn after the trial, and the product runs on them in this account's microVM, not in the service."""
from __future__ import annotations

import copy
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from asmh.core.api import AsmhError, PolicyDenied, SqliteStateStore, TransitionEngine, Unavailable, key_counts, record_digest
from asmh.evals import research_slice as S
from tests.dev import acceptance_run as AR
from tests.dev import kvm_real_attended_trial as ATTENDED
from tests.dev import kvm_real_path_trial as L
from tests.dev import protected_composition as PC
from tests.dev import test_integration_flow as F

PROGRAM = "tests/dev/kvm_real_paper_slice_trial.py"
SHEET = Path(__file__).with_name("paper_slice_run.json")
FAMILY = "requirement_review"                             # the only judge of this slice: does the code do what the paper says
CONDUCTOR_OPTS = {**ATTENDED.CONDUCTOR_OPTS, "stop_states": ["CANCELLED", "DESIGN", "RETIRED"]}
LABELS_LEFT = timedelta(hours=1)                          # the plane takes them after the data admission, which waits for a person


# ------------------------------------------------------------------------------------------------ the arguments, given or refused by name
def outside(path: Any) -> Path:
    p = Path(str(path)).expanduser()
    if p.resolve().is_relative_to(K.ROOT) or not p.exists():
        raise ValueError(f"{path} is no path outside this checkout")
    return p


def _keys(trust: Any, who: str, roles: tuple[str, ...]) -> list[Mapping]:
    return [e for e in trust.register.entries if e["identity"] == who and e["role"] in roles and key_counts(e)]


def _persons(s: Mapping[str, Any], trust: Any, project: str) -> str:
    """Each has a key that signs what they are here for; the reviewer signs in at the plane's API, so its deployment names them."""
    from asmh.api import deployment as A
    from asmh.evals.reviewers import OWNER_APPROVER
    from asmh.policy.waiver_authority import CALIBRATION_LABELS, OPERATION_SIGNERS, REPLAY_DECISION
    from asmh.verify.api import persons_problem
    p = s["persons"]
    if not isinstance(p, dict) or set(p) != {"owner", "expert", "reviewer", "labellers"} or not isinstance(p["labellers"], list) or len(p["labellers"]) != 2:
        return "names the `owner`, the `expert`, the `reviewer` and two `labellers`"
    for what, who, roles in (("owner", p["owner"], (OWNER_APPROVER,)), ("expert", p["expert"], OPERATION_SIGNERS[REPLAY_DECISION]),
                             *(("labeller", x, OPERATION_SIGNERS[CALIBRATION_LABELS]) for x in p["labellers"])):
        if not _keys(trust, who, roles):
            return f"{who}, the {what}, has no active key for that in the protected register"
    a, b = p["labellers"]
    if why := persons_problem(a, [e for e in trust.register.entries if e["identity"] == a], b, _keys(trust, b, OPERATION_SIGNERS[CALIBRATION_LABELS])):
        return f"two different people label the examples: {why}"
    config, problems = A.config_problems(os.environ.get(A.API_CONFIG_ENV), checkout=K.ROOT)
    if problems:
        return f"{p['reviewer']}, the reviewer, decides through the plane's API, and it is not deployed: {'; '.join(problems)}"
    entry = A.principals(config["principals_file"]).get(p["reviewer"]) or {}
    if not {"reviewer", "owner"} & {*entry.get("org_roles", ()), *entry.get("project_roles", {}).get(project, ())}:      # the role qa: `people`
        return f"{p['reviewer']}, the reviewer, has neither the role reviewer nor owner for {project} at the plane's API"
    entries = [[e for e in trust.register.entries if e["identity"] == who] for who in (p["reviewer"], p["expert"])]
    if why := persons_problem(p["reviewer"], entries[0], p["expert"], entries[1]):                   # else the plane refuses the decision after the money is spent
        return f"whoever reviews the code does not decide on its replay: {why}"
    return ""


def _labels(s: Mapping[str, Any], trust: Any, project: str, *, begins: bool, now: datetime | None = None) -> str:
    """The files of two people, checked as the plane and the service will: signed for this project, about exactly these examples, complete. A trial that
    goes on has taken them already, so there they need not be in force any more; a key that was revoked since counts nowhere."""
    from asmh.policy.api import operation_claims, owner_operation_authorizer
    from asmh.policy.waiver_authority import CALIBRATION_LABELS, LABELLER_INDEPENDENCE
    from asmh.verify.api import independence_problem, load_examples, rounds, sheet_answers
    from asmh.verify.calibration import agreement
    given = s["labels"]
    if not isinstance(given, dict) or set(given) != {"family", "examples", "answers", "independence"} or given["family"] != FAMILY \
            or not isinstance(given["answers"], list) or not isinstance(given["independence"], list) or len(given["answers"]) < 2:
        return f"names the family {FAMILY}, the file of the examples, the signed answers of two people and the owner's signed statements on their independence"
    doc = json.loads(outside(given["examples"]).read_text(encoding="utf-8"))
    family, _, examples = load_examples(doc)
    if family != FAMILY:
        return f"the examples are of {family}"
    said, attested = [], set()

    def signed(f: Any, capability: str, operation: str) -> tuple[Mapping, Mapping]:
        env = json.loads(outside(f).read_text(encoding="utf-8"))
        claim = operation_claims(env)
        at = (now or datetime.now(timezone.utc)) if begins else datetime.fromisoformat(str(claim["granted_at"]).replace("Z", "+00:00"))
        for moment in (at, at + LABELS_LEFT) if begins else (at,):
            grant = owner_operation_authorizer(trust, clock=lambda moment=moment: moment)(
                env, {"capability": capability, "operation": operation, "target": claim["target"], "project": project})
        if (claim["target"].get("family"), claim["target"].get("examples")) != (FAMILY, record_digest(doc)):
            raise ValueError(f"{grant['decided_by']} signed answers about other examples" if operation == "answer" else "the owner attested a labeller's independence from other examples")
        return claim, grant
    for f in given["answers"]:
        claim, grant = signed(f, CALIBRATION_LABELS, "answer")
        said.append((grant["granted_at"], grant["decided_by"], sheet_answers(FAMILY, claim["target"]["answers"])))
    said.sort(key=lambda x: x[0])
    stands = rounds(examples, [(who, a) for _, who, a in said])
    if set(stands["answers"]) != set(s["persons"]["labellers"]):
        return f"signed by {', '.join(sorted(stands['answers']))}, not by the two labellers"
    for f in given["independence"]:
        claim, _ = signed(f, LABELLER_INDEPENDENCE, "attest")
        if why := independence_problem(claim["target"], trust.register.entries):
            return why
        attested.add(claim["target"]["labeller"])
    if open_ := sorted(set(stands["answers"]) - attested):
        return f"the owner has not attested that {' and '.join(open_)} neither wrote nor chose the examples"
    if stands["missing"] or stands["again"]:
        return f"not complete: {stands['missing']} examples are not answered by both, {len(stands['again'])} are asked once more"
    short = {k: n for k, n in agreement(examples, *stands["answers"].values())["still_needed"].items() if n}
    return f"too few agreed examples to calibrate a judge: missing {short}" if short else ""


def _sources(s: Mapping[str, Any]) -> str:
    from asmh.sched.research_decisions import catalog_content
    return "" if catalog_content({"catalog": s["sources"]})["catalog"] else "names no source, so the paper could not be read"


def _experiment_budget(s: Mapping[str, Any], budget: float) -> str:
    from asmh.sched.research_decisions import catalog_content
    b = catalog_content({"catalog": {}, "experiment_budget": s["experiment_budget"]})["experiment_budget"]
    return "" if b["cost_usd"] <= budget else f"USD {b['cost_usd']:g} is more than the whole run has (USD {budget:g})"


def _slice_qualification(s: Mapping[str, Any], trust: Any, protocol: Any) -> Any:
    """The signed qualification of the slice on exactly this candidate; ValueError says what is wrong."""
    from asmh.evals.protocol import verify_slice_qualification
    from asmh.core.api import thaw
    q = s["slice_qualification"]
    if not isinstance(q, dict) or set(q) != {"record", "evidence"}:
        raise ValueError("names the signed `record` and the folder of its `evidence`")
    folder = outside(q["evidence"])

    def evidence(ref: str) -> Any:
        f = folder / f"{ref.removeprefix('sha256:')}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else None
    got = verify_slice_qualification(json.loads(outside(q["record"]).read_text(encoding="utf-8")), trust, evidence, protocol=protocol.protocol)
    if why := got.authority_problems(trust):
        raise ValueError("; ".join(why))
    if thaw(got.candidate) != protocol.run.scope()["candidate"]:
        raise ValueError(f"was made for the candidate {thaw(got.candidate)}, not for this commit")
    return got


def refused(s: Mapping[str, Any], *, budget: float, trust: Any, project: str, begins: bool) -> list[str]:
    """Every argument that is missing or wrong, each by its name; [] when all hold. It reads files and calls nothing."""
    checks: dict[str, Callable[[], str]] = {
        "phase": lambda: L._phase(s), "phase_profile": lambda: L._phase_profile(s), "models": lambda: L._models(s), "profiles": lambda: L._profiles(s),
        "prices": lambda: L._prices(s), "qualification": lambda: L._qualification(s), "task_budget": lambda: L._task_budget(s, budget),
        "agents_told": lambda: L._agents_told(s), "sources": lambda: _sources(s), "experiment_budget": lambda: _experiment_budget(s, budget),
        "persons": lambda: _persons(s, trust, project), "labels": lambda: _labels(s, trust, project, begins=begins)}
    out = [f"{k}: is no argument of this run" for k in s if k not in {"_doc", "slice_qualification", *checks}]
    for name, check in checks.items():
        if s.get(name) is None:
            out.append(f"{name}: is not given")
        elif why := _why(check):
            out.append(f"{name}: {why}")
    return out


def _why(check: Callable[[], str | None]) -> str:
    """The reason of a check that refuses, however it says it. Anything that goes wrong in one is a refusal."""
    try:
        return check() or ""
    except AsmhError as e:
        return e.detail
    except Exception as e:  # noqa: BLE001 - it rests on another argument that is wrong too, or on a service that is not there
        return f"{type(e).__name__}: {e}"[:600]


# ------------------------------------------------------------------------------------------------ what a run is started with
@dataclass
class Given:
    """What `require_arguments` found to hold, for one dispatched run."""
    sheet: Mapping[str, Any]
    ledger_run: str
    whole: float
    allowance: float
    project: str
    trust: Any
    begins: bool
    acceptance: Any = None
    protocol: Any = None
    slice_qualification: Any = None
    experts: tuple[str, ...] = ()


def services(g: Given) -> None:
    """Signer, verification controller and broker answer, and would take this run. `_drive` asks all of it again, with the boundaries and the proof of
    the sandboxes; here it is asked before the slice's reservation is claimed for good."""
    PC.require_qualified_verifier(PC.ServiceExecutor())
    PC.require_zones(reservation=K.base_reservation(g.ledger_run), budget_usd=g.whole, allowance_usd=g.allowance, prices=K.model_prices(),
                     protocol_review=g.protocol.record)


def require_arguments(s: Mapping[str, Any]) -> Given:
    """USD 0, before the reservation is claimed or the trial opens: refused with every name that does not hold."""
    from asmh.core.enablement import RUNTIME_PHASE
    from asmh.evals.reviewers import ReviewerTrust
    from tests.dev import owner_protocol as OP
    run, allowance = os.environ["ASMH_LEDGER_RUN"], float(os.environ["ASMH_MODEL_BUDGET_USD"])
    base = K.base_reservation(run)
    g = Given(s, run, K.whole_budget(run, allowance), allowance, K.trial_project(run, None), ReviewerTrust(K._governance_register()), not K.is_resume(run))
    why = refused(s, budget=g.whole, trust=g.trust, project=g.project, begins=g.begins)
    if K.request_variant() != "full":
        why.append("request: the slice has one request")

    def suite() -> str:
        g.acceptance = AR.acceptance_for(base)
        return "" if g.acceptance["loaded"]["task"] == S.REQUEST else "the recorded suite is for another task than the slice's request"

    def signature() -> None:
        g.protocol = OP.owner_signed_protocol(OP.PaidRun(base, g.whole, PROGRAM, K.MODEL_ID, {"request": K.request_variant()}))

    def qualification() -> str:
        if s.get("slice_qualification") is None:
            return "is not given"
        g.slice_qualification = _slice_qualification(s, g.trust, g.protocol)
        return ""
    for name, check in (("suite", suite), ("signature", signature), ("slice_qualification", qualification), ("services", lambda: services(g))):
        if name in ("slice_qualification", "services") and g.protocol is None:
            why.append(f"{name}: not asked, because no signed protocol covers this run")
        elif said := _why(check):
            why.append(f"{name}: {said}")
    if not any(w.startswith("persons:") for w in why):
        g.experts = (s["persons"]["expert"],)
    why += S.missing(reservation_id=run, **_registered(g), phase=RUNTIME_PHASE, drive=True)
    if why:
        raise PolicyDenied("the paid run of slice 3 is refused; nothing was opened, claimed or spent: " + "; ".join(why), issues=why)
    return g


def _registered(g: Given) -> dict[str, Any]:
    return {"protocol": g.protocol and g.protocol.protocol, "review": g.protocol and g.protocol.review, "qualification": g.slice_qualification, "experts": g.experts}


# ------------------------------------------------------------------------------------------------ the trial of the slice
def people(s: Mapping[str, Any], principals: Mapping[str, Mapping]) -> dict[str, dict[str, Any]]:
    """Who the plane knows beside the owners: the expert, the reviewer and the labellers, each with the one role that they need here."""
    p, out = s["persons"], {k: {"kind": v["kind"], "roles": list(v.get("roles") or ())} for k, v in principals.items()}
    for who, role in ((p["expert"], "expert"), (p["reviewer"], "qa"), *((x, "qa") for x in p["labellers"])):
        have = out.setdefault(who, {"kind": "human", "roles": []})
        have["roles"] = sorted({*have["roles"], role})
    return out


def put_labels(s: Mapping[str, Any], operations: Any, project: str) -> None:
    """The examples and the signed answers, where the plane reads them: <state>/owner-operations/<project>/."""
    d, given = Path(operations.dir) / project, s["labels"]
    (d / "labelling").mkdir(mode=0o700, parents=True, exist_ok=True)
    (d / "labelling" / f"{FAMILY}.json").write_bytes(outside(given["examples"]).read_bytes())
    for name in ("independence", "answers"):                 # in the order in which the plane reads them
        for n, f in enumerate(given[name], 1):
            (d / f"labels-{'1' if name == 'independence' else '2'}-{n}.json").write_bytes(outside(f).read_bytes())


def ends_with_the_research(agents: type) -> type:
    """These agents, none of which starts in a state in which the trial ends: the round that brings the project to DESIGN goes on to its agents, and
    the first of them would be paid for a design that nobody asked for."""
    class Agents(agents):
        def launch_all(self, pid: str) -> list[str]:
            return [] if self.p.state("project", pid) in CONDUCTOR_OPTS["stop_states"] else super().launch_all(pid)
    return Agents


def install(monkeypatch: Any, g: Given, *, runtime: type = L.Runtime) -> dict[str, Any]:
    """Every trial of this process is one of the slice from here on. Returns what its plane is composed with."""
    from asmh.research.api import SourceCatalog
    from asmh.sched.phase2_research import ResearchSettings
    real, s = F.trial, g.sheet

    def trial(*a: Any, resume: Any = None, requirement_review: Any = None, extra_workers: Any = None, **kw: Any) -> Any:
        channel = copy.copy(requirement_review)
        channel.principals = people(s, requirement_review.principals)

        def workers(p: Any) -> dict[str, Any]:
            if not resume:
                put_labels(s, p.cp.owner_operations, p.prj)
            return extra_workers(p) if extra_workers else {}
        return real(*a, resume=resume, requirement_review=channel, extra_workers=workers, **kw)
    runtime.given = s
    monkeypatch.setattr(F, "PiRuntime", ends_with_the_research(runtime))
    monkeypatch.setattr(F, "ScriptedAgents", ends_with_the_research(F.ScriptedAgents))
    monkeypatch.setattr(F, "trial", trial)
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment identity and by drive_trial
    return {"deployed_phase": s["phase"]["deployed"], "enabled_phase": s["phase"]["enabled"], "research_settings": ResearchSettings(
        catalog=SourceCatalog.from_mapping(s["sources"]), experiment_budget=dict(s["experiment_budget"]), require_owner_catalog=True)}


def ended(p: Any, into: Path) -> dict[str, Any] | None:
    """The one ended reproduction of the project; None while there is none."""
    paper = getattr(p.cp.phase2_research, "paper", None)
    tasks = [t.entity_id for t in p.listing("task") if t.data.get("project_id") == p.prj and t.data.get("kind") == "RESEARCH"]
    got = [r for n, t in enumerate(sorted(tasks)) if paper is not None and (r := paper.stage.result(p.prj, t, into / str(n))) is not None]
    if len(got) > 1:
        raise PolicyDenied(f"the project has {len(got)} ended reproductions, and the slice is one")
    return got[0] if got else None


def held_by(p: Any) -> list[str]:
    """Why the reproduction has no result, in the words of the plane: where the paper stands, and what holds its open tasks."""
    from asmh.core.api import ReadView
    from asmh.sched.paper_plane import ORDER
    r = p.cp.phase2_research
    rows = [f"the paper is at {x.get('state')}" + (f": {x['why']}" if x.get("why") else "") for x in (r.paper.rows if r is not None and r.paper is not None else ())]
    if not rows:
        return ["no paper contract was handed in and frozen"]
    with p.store.read() as u:
        v = ReadView(u)
        return rows + sorted({r.stands.of_task(v, t).why for t in v.projections("task") if t.data.get("project_id") == p.prj and t.data.get(ORDER) and t.state != "SUCCEEDED"
                              and t.data.get("kind") == "RESEARCH"})


def compose(g: Given, monkeypatch: Any, work: Path, trial: Callable[..., Mapping[str, Any]], *, executor: Any = None) -> dict[str, Any]:
    """What `research_slice.main` takes. `trial(acceptance=, program=, plane_kw=, finish=)`: the protected trial, which returns its report. `executor`
    runs the independent check of the numbers; None: the microVM of this account."""
    from asmh.core.enablement import RUNTIME_PHASE
    from asmh.verify.api import verification_executor

    def drive(request: str, reservation: str) -> dict[str, Any]:
        if (request, reservation) != (S.REQUEST, g.ledger_run):
            raise PolicyDenied("the trial was admitted for another request or reservation")
        got: dict[str, Any] = {}

        def finish(p: Any, report: dict[str, Any]) -> None:
            got.update(ended(p, work / "candidate") or {})
            report["paper_slice"] = {"commit": got.get("commit"), "problems": got.get("problems"), "ended": bool(got), "held_by": [] if got else held_by(p)}
        report = trial(acceptance=g.acceptance, program=PROGRAM, plane_kw=install(monkeypatch, g), finish=finish)
        if report.get("finish_error"):
            raise Unavailable(f"the result of the reproduction could not be read: {report['finish_error']}")
        if got:
            return got
        if report.get("outcome") == "AWAITING_HUMAN":
            return {"waiting": sorted({f"{n.get('kind') or k}: {n.get('action') or n.get('packet') or 'open'}"[:600] if isinstance(n, Mapping) else f"{k}: {n}"[:600]
                                       for k, v in AR.open_needs(report).items() for n in v}) or ["a person; the report names nobody"]}
        raise Unavailable(f"the trial ended {report.get('outcome')} without a result of the paper's reproduction: "
                          + ("; ".join((report.get("paper_slice") or {}).get("held_by") or ()) or "nothing was read from its plane"))

    def tell(result: Mapping[str, Any]) -> None:
        f = Path(os.environ["ASMH_KVM_REPORT"]) if os.environ.get("ASMH_KVM_REPORT") else None
        if f is not None and f.is_file():
            f.write_text(json.dumps({**json.loads(f.read_text()), "slice": dict(result)}, indent=1, sort_keys=True, default=str))
    claims = K.run_state(g.ledger_run).parent / "slice3-claims.db"             # beside the trials, not in one: it outlasts them all
    return {**_registered(g), "drive": drive, "project_id": g.project, "phase": RUNTIME_PHASE, "ended": tell,
            "engine": TransitionEngine(SqliteStateStore(claims), guards={}, effects={}),
            "executor": executor or verification_executor(artefacts=os.environ["ASMH_BENCH_ARTEFACTS"], rootfs=os.environ["ASMH_TRIAL_ROOTFS"], require_microvm=True)}


def needed() -> dict[str, Any]:
    """The values this commit would accept, for the person who fills the file. Not in it: what only people can decide."""
    from asmh.core.data_admission import PHASE_PROFILE_DIGEST, data_profile
    s = json.loads(SHEET.read_text())
    return {"phase_profile": PHASE_PROFILE_DIGEST, "phase_profile_problem": data_profile(s["phase"]["enabled"]).problem,
            "profiles": L.profile_digests(s["models"]), "prices": {m: list(K.PRICES[m]) for m in s["models"]},
            "runtime_of_the_qualification": L.adapter_digest(), "agents_told": L.told_digest(s["phase"]["enabled"]),
            "two_dearest_calls_usd": {m: round(2 * L.worst_call_usd(m, 160_000), 2) for m in s["models"]}, "task_of_the_suite": S.REQUEST}


if __name__ == "__main__":
    json.dump(needed(), sys.stdout, indent=1)
    print()
