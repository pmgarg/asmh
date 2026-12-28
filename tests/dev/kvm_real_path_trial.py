"""The path of phases 3 to 6 with a real model (tests/dev/test_p36_path.py has the same path with scripts), on the owner's KVM computer only.

It is the paid trial of kvm_real_model_trial.py while its owner is present (kvm_real_attended_trial.py), at a later phase and with the product's
repository on the code host. Same driver, same checks before anything is spent, one budget for the whole run over all its processes, the same signed
answers of people. What a later phase needs beside that stands in tests/dev/real_path_run.json. Everything in it is given and right, or the run is
refused with the names of what is not, before the trial opens and before the first model call (`refused`).

Its first stage ends with the merged and verified product. The later stages (first release, incident and repair, bad release) are refused: they
have no paid path yet. STAND-INS of a paid run, counted for no acceptance: the QA manifest (as in every development run) and the owner's
acceptance of the issue as the project's request; the owner's signed data admission names that request, and no agent works before it.

`python -m tests.dev.kvm_real_path_trial` prints what this commit would need; `check` and `start-over` prepare a run (`main`). None calls a model. The free drill: tests/dev/test_p36_real_path.py."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from asmh.core.api import AsmhError, PolicyDenied, ReadView, key_counts, record_digest, thaw
from tests.dev import kvm_real_attended_trial as ATTENDED
from tests.dev import test_integration_flow as F
from tests.dev.path_host import ISSUE_TEXT, WAITS, RealHost
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tools.repository_host_check import API, Setup

PROGRAM = "tests/dev/kvm_real_path_trial.py"
SHEET = Path(__file__).with_name("real_path_run.json")
QUALIFICATION = Path("~/.config/asmh/runtime-qualification.json")
STAGES = {"merged": "the merged and verified product",
          "released": "", "repaired": "", "rolled-back": ""}             # "": no paid path yet
WALL_S = 4500.0 + ATTENDED.HUMAN_WAIT_S    # 75 minutes of work for three builds instead of 60 for one; with the data admission's 15 it stays inside the job's 180
CONDUCTOR_OPTS = {**ATTENDED.CONDUCTOR_OPTS, "wall_limit_s": WALL_S}
HOST_KEYS = {"repository", "app_id", "key", "check"}
ONLY_REPOSITORY = "pmgarg/asmh-demo-product"                              # the App is installed there and nowhere else


# ------------------------------------------------------------------------------------------------ the arguments, given or refused by name
def told_digest(phase: int) -> str:
    """What the agents are told to deliver at `phase`, for every kind of task."""
    from asmh.context import task_context as T
    return record_digest({"deliverables": T.deliverables(phase), "phase2": T.PHASE2_DELIVERABLES,
                          "discovery": T.DISCOVERY_PHASE3_RULE if phase >= 3 else "", "plan": T.PLAN_PHASE5_RULE if phase >= 5 else "",
                          "design": T.DESIGN_PHASE4_RULE if phase >= 4 else ""})


def profile_digests(models: Iterable[str]) -> dict[str, str]:
    from asmh.security.gateway import Price
    classes = ("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY")
    out = {}
    for m in models:
        price = Price(*K.PRICES[m], **({"cache_read_factor": K.CACHE_READ[m]} if m in K.CACHE_READ else {}))
        out[m] = record_digest(K.documented_profile(m, price, classes))
    return out


def adapter_digest() -> str:
    """The digest that the agents' runtime of this commit declares in a microVM; a qualification made in a container never fits."""
    from asmh.adapters.pi import adapter as A
    return record_digest({"image": A.IMAGE, "pi": A.PI_VERSION, "network": "none", "code": A.code_digest(), "isolation": "microvm"})


def worst_call_usd(model: str, input_tokens: int) -> float:
    price = K.PRICES[model]
    return (input_tokens * price[0] * 1.25 + K.MAX_ANSWER_TOKENS * price[1]) / 1e6


def _phase(s: Mapping[str, Any]) -> str:
    p = s["phase"]
    if not isinstance(p, dict) or set(p) != {"deployed", "enabled"} or p["deployed"] != p["enabled"] or p["enabled"] not in (5, 6):
        return f"deployed and enabled are 5 or 6, both the same, not {p}"
    return ""


def _phase_profile(s: Mapping[str, Any]) -> str:
    from asmh.core import data_admission as D
    if s["phase_profile"] != D.PHASE_PROFILE_DIGEST:
        return f"names {s['phase_profile']}, this commit pins {D.PHASE_PROFILE_DIGEST}"
    return D.data_profile(s["phase"]["enabled"]).problem or ""


def _models(s: Mapping[str, Any]) -> str:
    return "" if s["models"] == [K.MODEL_ID] else f"names {s['models']}, and this run calls {K.MODEL_ID} for every task"


def _alternatives(s: Mapping[str, Any]) -> str:
    return "" if s["alternatives"] == [] else "a paid run has one route with one model: a failed task goes to no other model, so the list is empty"


def _profiles(s: Mapping[str, Any]) -> str:
    want = profile_digests(s["models"])
    return "" if s["profiles"] == want else f"are {s['profiles']}, this commit has {want}"


def _prices(s: Mapping[str, Any]) -> str:
    want = {m: list(K.PRICES[m]) for m in s["models"]}
    return "" if s["prices"] == want else f"are {s['prices']}, the gateway charges {want}"


def _qualification(s: Mapping[str, Any]) -> str:
    try:
        q = json.loads(Path(s["qualification"]).expanduser().read_text())
        age = datetime.now(timezone.utc) - datetime.fromisoformat(q["at"].replace("Z", "+00:00"))
        found = (q["complete"], q["adapter_digest"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        return f"{s['qualification']} cannot be read ({type(e).__name__}): PiTrial.qualify writes it, on this computer and this commit"
    if found[0] is not True:
        return "is not complete"
    if found[1] != adapter_digest():
        return f"is for the runtime {found[1]}, this commit has {adapter_digest()}"
    return "" if timedelta() <= age <= timedelta(days=7) else f"was made at {q['at']}: it holds for 7 days"


def _task_budget(s: Mapping[str, Any], budget: float) -> str:
    b = s["task_budget"]
    if not isinstance(b, dict) or set(b) != {"usd", "call_input_tokens"} or not all(isinstance(x, (int, float)) and x > 0 for x in b.values()):
        return "names `usd`, for one task, and `call_input_tokens`, the longest question of one call"
    two = 2 * max(worst_call_usd(m, b["call_input_tokens"]) for m in s["models"])
    if b["usd"] < two:
        return f"USD {b['usd']:g} does not hold two of the dearest calls (USD {two:.2f})"
    return "" if b["usd"] <= budget else f"USD {b['usd']:g} is more than the whole run has (USD {budget:g})"


def _persons(s: Mapping[str, Any], owners: Iterable[str]) -> str:
    p, owners = s["persons"], set(owners)
    if not isinstance(p, dict) or set(p) != {"owner", "reviewer"}:
        return "names the `owner` and the `reviewer` who sign while the run waits"
    away = sorted({x for x in p.values() if x not in owners})
    return f"{', '.join(map(str, away))}: no active owner key in the protected register" if away else ""


def _agents_told(s: Mapping[str, Any]) -> str:
    want = told_digest(s["phase"]["enabled"])
    return "" if s["agents_told"] == want else f"is {s['agents_told']}, this commit tells them {want}"


def _code_host(s: Mapping[str, Any]) -> str:
    h = s["code_host"]
    if not isinstance(h, dict) or set(h) != HOST_KEYS or not all(isinstance(x, str) and x for x in h.values()):
        return f"names {', '.join(sorted(HOST_KEYS))}"
    if h["repository"] != ONLY_REPOSITORY:
        return f"{h['repository']} is not the test repository {ONLY_REPOSITORY}"
    key = Path(h["key"]).expanduser()
    if not key.is_file() or key.resolve().is_relative_to(K.ROOT) or key.stat().st_mode & 0o077:
        return f"{h['key']}: the App's key is a file outside this checkout that only its owner can read"
    return ""


def refused(s: Mapping[str, Any], *, budget: float, owners: Iterable[str]) -> list[str]:
    """Every argument that is missing or wrong, each by its name; [] when all hold. It reads files and calls nothing."""
    checks: dict[str, Callable[[], str]] = {
        "phase": lambda: _phase(s), "phase_profile": lambda: _phase_profile(s), "models": lambda: _models(s), "alternatives": lambda: _alternatives(s),
        "profiles": lambda: _profiles(s), "prices": lambda: _prices(s), "qualification": lambda: _qualification(s),
        "task_budget": lambda: _task_budget(s, budget), "persons": lambda: _persons(s, owners), "agents_told": lambda: _agents_told(s),
        "code_host": lambda: _code_host(s)}
    known = {"_doc", "stage", *checks}
    out = [f"{k}: is no argument of this run" for k in s if k not in known]
    if not STAGES.get(str(s.get("stage"))):
        out.append(f"stage: {s.get('stage')} has no paid path yet; the first stage is `merged`" if s.get("stage") in STAGES else f"stage: {s.get('stage')} is no stage")
    for name, check in checks.items():
        if s.get(name) is None:
            out.append(f"{name}: is not given")
            continue
        try:
            why = check()
        except (KeyError, TypeError, ValueError, AttributeError) as e:           # it rests on another argument that is wrong too
            why = f"cannot be judged ({type(e).__name__}: {e})"
        if why:
            out.append(f"{name}: {why}")
    return out


def policy_problem(bundle: Path | None = None) -> str:
    """The rules in force must name who writes a branch and a pull request (CR-0120): under older rules the builders are paid and nothing is merged."""
    from asmh.policy.api import BASE_BUNDLE
    from asmh.policy.bundle import bundle_meta, read_bundle_files
    meta = bundle_meta(read_bundle_files(Path(bundle or BASE_BUNDLE)))
    if "asmh.host" in meta["mandatory"]:
        return ""
    return f"policy: the rules in force ({meta['version']}) let nobody write to the code host; the signed rules of CR-0120 come first"


def needed() -> dict[str, Any]:
    """The values this commit would accept, for the person who fills the file. Not in it: what only people can decide."""
    from asmh.core.data_admission import PHASE_PROFILE_DIGEST, data_profile
    s = json.loads(SHEET.read_text())
    return {"phase_profile": PHASE_PROFILE_DIGEST, "phase_profile_problem": data_profile(s["phase"]["enabled"]).problem,
            "profiles": profile_digests(s["models"]), "prices": {m: list(K.PRICES[m]) for m in s["models"]},
            "policy_problem": policy_problem(), "runtime_of_the_qualification": adapter_digest(), "agents_told": told_digest(s["phase"]["enabled"]),
            "two_dearest_calls_usd": {m: round(2 * worst_call_usd(m, 160_000), 2) for m in s["models"]}}


# ------------------------------------------------------------------------------------------------ the code host of a run that people attend
class AttendedHost(RealHost):
    """The real code host of a run that stops for its people and goes on in another process: a wait holds nothing up here. What it waits for is a
    person's open work of the trial, like an unsigned decision."""

    def __init__(self, at: Path, setup: Setup, **kw: Any):
        self.open: list[dict[str, Any]] = []
        super().__init__(at, replace(setup, wait_s=0.0, pause_s=0.0), sleep=lambda _s: None, **kw)

    def persons(self, _pid: str) -> list[str]:
        self.open = []
        try:
            now = self._open_pulls()
        except AsmhError as e:
            self.open = [{"kind": "CODE_HOST", "action": f"the code host does not answer: {e.detail}"[:500]}]
            return []
        for n, why in now.values():
            codes = {r.code for r in why}
            if why and codes <= WAITS:
                what = f"wait for the check {self.check}" if codes - {"HOST_APPROVAL_MISSING"} else "approve it (Review changes, Approve), do not press Merge"
                self.open.append({"kind": "CODE_HOST", "pull_request": n, "action": f"{what}: https://github.com/{self.repository}/pull/{n}/files"})
        act = {n: sorted(r.code for r in why) for n, why in now.values() if not why or not {r.code for r in why} <= WAITS}
        news, self._acted = act != (self._acted or {}), act
        return [f"pull request {n}: {', '.join(c) or 'nothing speaks against it'}" for n, c in act.items()] if news else []

    def needs(self, _pid: str) -> list[dict[str, Any]]:
        return list(self.open)


def setup_of(s: Mapping[str, Any], state: Path) -> Setup:
    h = s["code_host"]
    return Setup(h["repository"], h["app_id"], Path(h["key"]).expanduser().resolve(), state, check=h["check"], never=("pmgarg/asmh",),
                 api=h.get("api", API), git_url=h.get("git_url", ""))                       # the last two: the drill's stand-in of GitHub


def host_problems(setup: Setup, *, begins: bool) -> list[str]:
    """What the repository lacks, read from the code host: the App's rights and the branch protection; for a run that begins also a main without
    an earlier product and the one marked issue."""
    from tests.dev.path_on_github import ready
    said: list[str] = []
    with tempfile.TemporaryDirectory(prefix="asmh-host-") as d:
        try:
            at = replace(setup, state=Path(d) / "check")
            if begins:
                if not ready(at, start_over=False, say=said.append, sleep=lambda _s: None):
                    return ["code_host: " + " ".join(said)]
                said.clear()
            host = AttendedHost(Path(d), at, say=said.append)
            return [] if not begins or host._marked() is not None else ["code_host: " + " ".join(said)]
        except AsmhError as e:
            return [f"code_host: {e.detail}"]


# ------------------------------------------------------------------------------------------------ the trial at a later phase, on the code host
class Runtime(F.PiRuntime):
    """The trial's runtime, held to the qualification and the task budget that the run was given."""
    given: Mapping[str, Any] = {}

    def __init__(self, *a: Any, **kw: Any):
        super().__init__(*a, **kw)
        self.TASK_BUDGET = {**self.TASK_BUDGET, "cost_usd": float(self.given["task_budget"]["usd"])}
        self.trial.require_qualification = True
        self.trial.qualification = json.loads(Path(self.given["qualification"]).expanduser().read_text())


def compose(monkeypatch: Any, s: Mapping[str, Any], host: AttendedHost, *, runtime: type = Runtime, after: Callable[[Any, Any], None] = lambda p, rec: None) -> dict[str, Any]:
    """Every trial of this process is one of the path from here on. Returns what its plane is composed with. `after`: told the plane and the
    trial's record when the trial ended, while its store is open."""
    from tests.dev.path_world import bound
    real = {n: getattr(F, n) for n in ("trial", "trial_manifest", "project_request", "_product_repo")}

    def trial(*a: Any, resume: Any = None, conductor_opts: Any = None, extra_workers: Any = None, **kw: Any) -> Any:
        def workers(p: Any) -> dict[str, Any]:
            if resume:
                host.again(p)
            host.compose(p)
            return {"phase2": p.plane.workers()["phase2"], "code_host": host.persons, **(extra_workers(p) if extra_workers else {})}
        opts = dict(conductor_opts or {})
        opts["human_dependencies"] = {**dict(opts.get("human_dependencies") or {}), "code host": host.needs}
        out = real["trial"](*a, resume=resume, conductor_opts=opts, extra_workers=workers, **kw)
        after(out[0], out[1])
        return out
    runtime.given = s
    for name, value in {
            "trial": trial, "PiRuntime": runtime, "TRIAL_REQUEST": {"text": ISSUE_TEXT}, "_new_trial_project": host.new_project,
            "trial_manifest": lambda criteria: bound(real["trial_manifest"](criteria)),
            "_product_repo": lambda root: host.owned(real["_product_repo"](root)),
            "project_request": lambda pid: host.requests.get(pid) or real["project_request"](pid)}.items():
        monkeypatch.setattr(F, name, value)
    return {"deployed_phase": s["phase"]["deployed"], "enabled_phase": s["phase"]["enabled"]}


# ------------------------------------------------------------------------------------------------ what of the path the run went
def _builders_at_once(p: Any) -> str:
    """From the records: the build tasks whose runs were at work at the same time."""
    kinds = {t.entity_id: t.data["kind"] for t in p.listing("task") if t.data.get("project_id") == p.prj}
    runs = {r.entity_id: r.data["task_id"] for r in p.listing("execution_run") if kinds.get(r.data.get("task_id")) == "IMPLEMENTATION"}
    working: set[str] = set()
    for e in p.store.iter_events():
        run, to = e.envelope["subject"].get("id"), thaw(e.envelope["payload"]).get("to")
        if run in runs and to:
            working = working | {run} if to == "RUNNING" else working - {run}
            if len({runs[r] for r in working}) > 1:
                return ", ".join(sorted({runs[r] for r in working}))
    raise AssertionError(f"no two of the {len(set(runs.values()))} build tasks were at work at the same time")


def steps(p: Any, record: Any, host: Any) -> list[dict[str, Any]]:
    """The path's own steps up to the merged product, looked at when the run ended. `builders at once` is read from the records: a real plan decides
    how many builders there are."""
    from types import SimpleNamespace

    from tests.dev.test_p36_path import Path36
    w: Any = SimpleNamespace(p=p, pid=p.prj, host=host, record=record, product=lambda: record)
    path, rows = Path36(w), []

    def says(x: Path36) -> Any:                                    # nothing is written any more: the comments are read as they are
        said = host.comments()
        assert any("accepted" in c for c in said) and any("was merged" in c for c in said), said
        return len(said)
    for step in (*Path36.STEPS[:5], says):
        name = (Path36.STEPS[5] if step is says else step).__name__.replace("_", " ")
        try:
            rows.append({"step": name, "works": True, "seen": _builders_at_once(p) if step is Path36.two_builders_work_at_once else step(path)})
        except Exception as e:  # noqa: BLE001 - the step's own reason is the result
            rows.append({"step": name, "works": False, "why": f"{type(e).__name__}: {e}"[:1000]})
    with p.store.read() as u:
        rows.append({"step": "state of the project", "works": record.outcome == "DONE", "seen": ReadView(u).projection("project", p.prj).state})
    return rows


def tell(report: Path, rows: list[dict[str, Any]]) -> None:
    """The steps, into the run's own report and into the job's log."""
    for r in rows:
        print(f"PATH: {'works' if r['works'] else 'NOT  '} {r['step']}" + ("" if r["works"] else f": {r.get('why', r.get('seen'))}"), flush=True)
    if report.is_file():
        report.write_text(json.dumps({**json.loads(report.read_text()), "path": rows}, indent=1, sort_keys=True, default=str))


def require_arguments(s: Mapping[str, Any], *, begins: bool) -> None:
    """USD 0, before the trial opens: refused with every name that does not hold."""
    budget, whole = float(os.environ["ASMH_MODEL_BUDGET_USD"]), os.environ["ASMH_LEDGER_RUN"]
    owners = _identities({"entries": K._governance_register().entries})
    why = refused(s, budget=K.whole_budget(whole, budget), owners=owners)
    if K.request_variant() != "full":
        why.append("request: the path has one request, its issue")
    if problem := policy_problem():
        why.append(problem)
    why = why or host_problems(setup_of(s, Path("unused")), begins=begins)
    if why:
        raise PolicyDenied("the path's paid run is refused; nothing was opened or spent: " + "; ".join(why), issues=why)


def test_the_path_with_a_real_model(producer, verifier, policy_trust, signed_base, tmp_path, pi_image, monkeypatch):  # noqa: F811
    s = json.loads(SHEET.read_text())
    ledger_run = os.environ["ASMH_LEDGER_RUN"]
    require_arguments(s, begins=not K.is_resume(ledger_run))
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment identity and by drive_trial
    state, rows = K.run_state(ledger_run), []
    host = AttendedHost(state, setup_of(s, state / "code-host"))
    phase = compose(monkeypatch, s, host, after=lambda p, rec: rows.extend(steps(p, rec, host)))
    report = Path(os.environ.setdefault("ASMH_KVM_REPORT", str(tmp_path / "real-path-trial.json")))
    try:
        K._drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image, program=PROGRAM, plane_kw=phase)
    finally:
        tell(report, rows)


def _identities(register: Mapping[str, Any]) -> list[str]:
    from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister
    return [e["identity"] for e in ReviewerRegister(register["entries"]).entries if e["role"] == OWNER_APPROVER and key_counts(e)]


def main(argv: list[str] | None = None) -> int:
    """`needed` (or nothing) prints the values of this commit. `check` says whether the filled sheet and the repository would be taken, before anything is
    dispatched. `start-over` takes an earlier product away from the test repository through a pull request that the code owner approves. No model is called."""
    import argparse
    import time
    ap = argparse.ArgumentParser(description=main.__doc__)
    ap.add_argument("what", nargs="?", default="needed", choices=["needed", "check", "start-over"])
    ap.add_argument("--sheet", type=Path, default=SHEET)
    ap.add_argument("--budget", type=float, help="check: USD of the whole run")
    ap.add_argument("--register", type=Path, help="check: the reviewer register of the protected governance branch")
    a = ap.parse_args(argv)
    if a.what == "needed":
        print(json.dumps(needed(), indent=1))
        return 0
    s = json.loads(a.sheet.read_text())
    if a.what == "check":
        if a.budget is None or a.register is None:
            ap.error("check needs --budget and --register")
        why = refused(s, budget=a.budget, owners=_identities(json.loads(a.register.read_text())))
        why += [p] if (p := policy_problem()) else []
        if not any(w.startswith("code_host:") for w in why):
            why += host_problems(setup_of(s, Path("unused")), begins=True)
        print("\n".join([*why, "NOT READY"]) if why else "READY: the sheet and the repository are taken as they are")
        return 1 if why else 0
    if why := _code_host(s) if s.get("code_host") else "is not given":
        print(f"NOT READY\ncode_host: {why}")
        return 1
    from tests.dev.path_on_github import ready
    with tempfile.TemporaryDirectory(prefix="asmh-over-") as d:
        try:
            done = ready(replace(setup_of(s, Path(d) / "check"), wait_s=3 * 3600.0, pause_s=20.0), start_over=True, say=lambda x: print(x, flush=True), sleep=time.sleep)
        except AsmhError as e:
            print(f"STOPPED: {e.detail}")
            return 2
    print("DONE: main has no product" if done else "NOT READY")
    return 0 if done else 1


if __name__ == "__main__":
    sys.exit(main())
