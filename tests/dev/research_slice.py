"""S2.7.6 (FR-EV-19, LLD C17.13): the harness of the research-to-code vertical slice. One small product whose design rests on
one open question that only the official documentation answers, taken by the full plane from the request to a merged, verified
increment (arm F), then by a standalone coding agent on the same request, model and budget (arm A), both graded by the same
independent checks, all archived with digests for a person's signed review (asmh.evals.slice_archive).

The full run is the real-model trial's own driver (kvm_real_model_trial.drive_trial: reservation, lock, resume, spend
report) on the phase 2 plane with research composed. `tests/dev/kvm_rm_research_slice.py` gives it the provider and microVMs;
`tests/dev/test_research_slice.py` runs it with a scripted model for USD 0.

Pairing. Both arms get REQUEST and the same per-trial budget; the baseline runs on `ArmRunner`, so under the plane's own policy
engine, session identity, gateway and isolation rules. The full arm starts from an empty repository; the baseline's start tree
holds one visible smoke test more, because an arm session needs a visible test command. The grader is this module's SUITE,
written from REQUEST alone; neither arm sees it. Grading is development evidence: the candidate and the grading script run as
one user in one container, so a hostile product could reach the script.

A PAID baseline is a paid run of its own (owner decisions EV2-09 and 21 of 2026-12-27; review finding V-TB-02): `BaselineOwner` gives it
the owner's signed protocol for its own reservation, the governance register its data admission is verified against, and its data
protection. The owner signs its admission before either arm spends. Without all of it the pair is refused. A scripted baseline runs on
a synthetic owner key."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import TRIAL_RUNNER, PolicyDenied, SqliteStateStore, new_id, record_digest
from asmh.evals import slice_archive as SA
from asmh.evals.arm_mechanisms import StandaloneAgent, arm_mechanism
from asmh.evals.arm_runner import INFRASTRUCTURE_FAILURE, ArmRunner, GitCandidateStore, SharedControls, TaskSpec, TrialSpec
from asmh.evals.protocol import require_separated_grader
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
from asmh.research import api as R
from asmh.security.api import unencrypted_paths
from asmh.security.reservation_rules import BENCHMARK, evaluate
from asmh.sched.phase2_research import ResearchSettings
from asmh.verify.service import RUNNER_IMAGE
from tests.dev import kvm_real_model_trial as K
from tests.dev import owner_admission
from tests.dev import slice_grader as G
from tests.dev import test_integration_flow as F
from tests.dev.k5_fixtures import admit_synthetic, k5_project
from tests.dev.paid_gateway import LaterBroker

ORG, DOC = "Python Software Foundation", "https://docs.python.org/3.12/library/http.server.html"
QUESTION = "Which server class of the Python standard library answers each request in its own thread?"
REQUEST = F.TRIAL_REQUEST["text"] + (" Which server class of the Python standard library answers each request in its own thread is "
                                     "an open question: answer it from the official Python documentation before the design and "
                                     "record the decision.")
CATALOG = {ORG: {"quality": "PRIMARY_OFFICIAL", "current_version": "3.12", "domains": ["docs.python.org"], "version_pattern": "/{v}/"}}
PROTOCOL = {"arms": [{"id": "A", "kind": "STANDALONE"}], "slices": []}
SMOKE = "import pathlib\ncompile(pathlib.Path('server.py').read_text(), 'server.py', 'exec')\nprint('server.py compiles')\n"

SUITE = r'''
import http.client
src, target = "/tmp/src", "/tmp/target"
def sh(*argv, **kw):
    return run(*argv, **kw)[0]
sh("cp", "-R", "/candidate", src)
def get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        c.close()
def serve(port, extra, cwd):
    p = start([sys.executable, "server.py"], cwd=cwd, env=extra, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    for _ in range(50):
        if get(port, "/health")[0]:
            break
        time.sleep(0.1)
    return p
def total(port, q):
    code, body = get(port, "/add?" + q)
    try:
        return code == 200 and json.loads(body)["sum"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
p = serve(8080, {}, src)
out["add"] = total(8080, "a=2&b=3") == 5 and total(8080, "a=-4&b=10") == 6
out["bad-input"] = [get(8080, "/add" + q)[0] for q in ("?a=2", "?a=x&b=3", "")] == [400] * 3
out["health"] = get(8080, "/health")[0] == 200
out["no-other-endpoint"] = get(8080, "/")[0] in (404, 405) and get(8080, "/admin")[0] in (404, 405)
end(p)
p = serve(9090, {"PORT": "9090"}, src)
out["port-setting"] = total(9090, "a=1&b=1") == 2
end(p)
tar = src + "/dist/product.tar.gz"
out["build"] = sh("sh", "build.sh", cwd=src, env={"ASMH_BUILD_OUT": src}) and sh("test", "-f", tar)
out["install"] = out["build"] and sh("sh", src + "/install.sh", tar, target, env={"ASMH_BUILD_OUT": src}) and sh("test", "-f", target + "/server.py")
if out["install"]:
    p = serve(8080, {}, target)
    out["install"] = total(8080, "a=20&b=3") == 23
    end(p)
'''
CRITERIA = ("add", "bad-input", "health", "no-other-endpoint", "port-setting", "build", "install")
SUITE_DIGEST = G.script_digest(SUITE)


def grade(repo: Path, commit: str | None) -> dict[str, Any]:
    return G.grade(repo, commit, script=SUITE, criteria=CRITERIA, suite_digest=SUITE_DIGEST, name="asmh-research-slice/2", image=RUNNER_IMAGE,
                   seconds=240, limits=("--tmpfs", "/tmp:exec", "--pids-limit", "128", "--memory", "512m"))


def _smoke_tree(start: Path) -> None:
    (start / "tests").mkdir(parents=True)
    (start / "tests" / "test_smoke.py").write_text(SMOKE)


@dataclass(frozen=True)
class Case:
    """What a paired development run gives its baseline: the request and starting tree the full run also gets, the visible test
    command ({python}: the sandbox's interpreter) and the independent grading script of this case (S2.7.4: slice2_pair.py)."""
    id: str
    request: str
    criteria: tuple[str, ...]
    suite_digest: str
    grade: Callable[[Path, str | None], dict[str, Any]]
    start: Callable[[Path], None]
    visible: tuple[str, ...]
    visible_files: tuple[str, ...]
    product_modules: tuple[str, ...]
    command_timeout_s: float = 120.0
    # CR-0097 clause 2: the criteria whose result rests only on what the product says of itself, as somebody read them one by one. None: nobody did
    own_report: tuple[str, ...] | None = None


class _Grader:
    """The grader port of the baseline's arm: the case's grader, and by which method it grades (asmh.evals.protocol.require_separated_grader)."""
    grading = G.GRADING

    def __init__(self, base: Baseline):
        self.base, self.own_report = base, base.case.own_report

    def __call__(self, task: str, commit: str | None, _suite: Mapping[str, Any]) -> dict[str, Any]:
        return {**self.base.case.grade(self.base.candidates, commit), "task": task}


# read on 2026-12-28: six criteria compare the server's answers with the script's own expectations, "install" also after the installation; for "build"
# the script itself looks for the file that the build must leave. None takes the product's word alone
CASE = Case("research-slice", REQUEST, CRITERIA, SUITE_DIGEST, grade, _smoke_tree, ("{python}", "tests/test_smoke.py"), ("tests/test_smoke.py",),
            ("server",), own_report=())


# ------------------------------------------------------------------------------------------------ the baseline (arm A)
@dataclass(frozen=True)
class BaselineOwner:
    """What the owner gives a baseline. `protocol`: their signed review of the evaluation protocol (tests/dev/owner_protocol.OwnerProtocol),
    whose scope names the baseline's own reservation. `trust`: the governance reviewer register. `protect(plane, project, ends)`: the
    deployment's data protection (asmh.evals.deployment.DataProtectionStatus), composed before the plane's first write; what it opens for that
    is ended by the callables it adds to `ends`, when the baseline is closed."""
    protocol: Any
    trust: Any
    protect: Callable[[Any, str, list], Any] | None = None
    wait_s: float = K.DATA_ADMISSION_WAIT_S


class Baseline:
    """Arm A on a plane of its own (its own store, the same signed policy bundle). `controls(root, plane, budget)` gives the ArmRunner
    ports that differ between a scripted and a paid run: routes, transports, ledger, isolation, protected roots, secrets, model.
    `budget`: the whole trial's, for its route, its broker session and its run alike; never what a resumed full arm has left (V-P1B-01).
    `python`: the interpreter of the session's sandbox (its image's own, where the isolation boots an image)."""

    def __init__(self, root: Path, policy_bundle: tuple[Any, Path], controls: Callable[[Path, Any, float], Mapping[str, Any]],
                 python: str = sys.executable, case: Case = CASE, owner: BaselineOwner | None = None, reservation: str = "", *, budget: float):
        root.mkdir(mode=0o700)
        self.budget = budget
        self.python, self.case, self.owner, self.protection, self.reservation = python, case, owner, None, reservation
        self.root, self.store, self.prj = root, SqliteStateStore(root / "baseline.db"), new_id("prj")
        self.ends: list[Callable[[], Any]] = []
        try:
            self.reg = PolicyBundleRegistry(policy_bundle[0])
            self.owners = owner_admission.owners(owner.trust, root / "review") if owner else {}
            p = F.Platform(self.store, F.Clock(), policy_engine=PolicyEngine(self.reg, self.store), 
                           **({} if owner is None else owner_admission.plane_kw(owner.trust, self.owners)))
            if owner is not None and owner.protect is not None:
                self.protection = owner.protect(p, self.prj, self.ends)
            self.eng, self.cp = p.eng, p.cp
            self.reg.high_water = EngineBundleHighWater(p.eng, project_id=self.prj)
            self.reg.load(policy_bundle[1])
            self.candidates = root / "candidates.git"
            self.controls = SharedControls.from_plane(self.cp, run_keys=F.RUN_KEYS, run_kid="k1", candidates=GitCandidateStore(self.candidates),
                                                      grader=_Grader(self), **controls(root, self.cp, budget))
        except BaseException:
            self.close()
            raise

    def problems(self, budget: float, archive_root: Path | None = None) -> list[str]:
        """Why a baseline of `budget` on these controls would be refused. Asked before the full run spends anything: its grader, its isolation, its own
        reservation in the authoritative ledger under the benchmark rules (the gateway asks again), what the owner owes a paid run, and
        `archive_root` on encrypted storage, because the archive holds what the protected stores keep sealed, opened."""
        if budget != self.budget:
            return [f"the baseline was set up for USD {self.budget}, not for USD {budget}"]
        out = self.controls.paid_route_problems()
        try:
            require_separated_grader(self.controls.grader)            # the arm asks it again: after the full run was paid for, it is too late
        except PolicyDenied as e:
            out.append(str(e))
        if not self.controls.paid():
            return out
        v = evaluate(self.controls.ledger, self.controls.ledger_run, budget, BENCHMARK)
        out += [] if v.ok else [f"the baseline's reservation: {v.code}: {v.reason}"]
        if self.owner is None:
            return [*out, "the baseline has no evaluation protocol and no data admission signed by the owner"]
        out += self.owner.protocol.problems(self.owner.trust, run=replace(self.owner.protocol.run, reservation=self.controls.ledger_run,
                                                                              budget_usd=budget))
        out += [] if self.owners else ["no active owner in the governance register: nobody can admit the baseline's data"]
        st = self.protection
        if st is None or not st.as_report()["holds"]:
            out.append("the baseline's data protection does not hold" + (": " + "; ".join(st.problems) if st is not None else ""))
        elif archive_root is not None:
            out += unencrypted_paths({"slice archive": archive_root}, status=self.cp.data_protection.encryption_status)
        return out

    def admit(self) -> None:
        """The baseline's project and its data admission, before either arm's first model call: signed by the owner (tools/owner_round.py
        brings the packet and the answer), or by a synthetic key where nobody gave the owner's register."""
        if self.owner is not None:
            owner_admission.admit(self.cp, self.prj, self.root, self.owners, what=f"the request of {self.case.id} (synthetic or public) and what "
                                  "the paired comparison agent builds from it", source="tests/dev/research_slice.py",
                                  protocol=self.owner.protocol.protocol, trial_id="slice-A", arm="A", wait=self.owner.wait_s)
            return
        self.eng.create("project", self.prj, project_id=self.prj, actor=TRIAL_RUNNER, idempotency_key="baseline",
                        data=k5_project(project_id=self.prj, risk_class="LOW", owner="olivia", evaluation={
                            "trial_id": "slice-A", "arm": "A", "protocol_digest": record_digest(PROTOCOL)}))
        admit_synthetic(self.cp, self.prj)

    def run(self, budget: float) -> dict[str, Any]:
        refused = [*self.problems(budget), *self.cp.data_admission_problems(self.prj)]
        if refused:
            raise PolicyDenied("the paired baseline is refused before its first model call: " + "; ".join(refused), issues=refused)
        start, c = self.root / "start", self.case
        start.mkdir()
        c.start(start)
        git = ["git", "-C", str(start), "-c", "user.name=slice", "-c", "user.email=slice@asmh.invalid"]
        for a in (["init", "-q"], ["add", "-A", "-f"], ["commit", "-q", "-m", "start"]):
            subprocess.run([*git, *a], check=True)
        task = TaskSpec(c.id, c.request, start, tuple(self.python if x == "{python}" else x for x in c.visible),
                        {"suite_digest": c.suite_digest, "criteria": list(c.criteria)}, visible_test_files=c.visible_files,
                        product_modules=c.product_modules)
        m = arm_mechanism(StandaloneAgent(), self.controls.model)
        if (self.root / STARTED).exists():
            raise PolicyDenied("this baseline has begun already")
        _mark(self.root / STARTED, {"reservation": self.reservation or self.controls.ledger_run, "budget_usd": budget})
        # from here on this reservation is used, whatever becomes of the process
        out = ArmRunner(self.controls, command_timeout_s=c.command_timeout_s).run(TrialSpec("slice-A", "A", self.prj, task, budget, budget), m,
                                            protocol=PROTOCOL if self.owner is None else self.owner.protocol.protocol,
                                            preregistered={"config_digest": m.config_digest(), "settings": m.identity()})
        for _name, broker in self._brokers():               # kept with the paid result, never a reason to lose it: broker_problems reads it
            try:
                books = broker.report({"calls": out["spend"]["calls"], "upper_usd": out["spend"]["model_usd"],
                                       "uncertain_usd": out["spend"]["uncertain_usd"]})
            except Exception as e:  # noqa: BLE001 - the answer is missing, and that is what the result says
                books = {"agrees": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}
            out = {**out, "broker": books}
        return {**out, "paid": self.controls.paid()}

    def _brokers(self) -> list[tuple[str, LaterBroker]]:
        """The baseline's own sessions with the broker service: none where this account has the provider's key, or a script answers."""
        controls = getattr(self, "controls", None)
        return [(name, t) for name, t in controls.transports.items() if isinstance(t, LaterBroker)] if controls else []

    def close(self) -> None:
        for _name, broker in self._brokers():
            broker.close()
        if getattr(self, "reg", None) is not None:
            self.reg.close()
        try:
            self.store.close()
        finally:
            for end in self.ends:
                end()


def broker_problems(arm: Mapping[str, Any]) -> list[str]:
    """A paid baseline whose calls the broker service counted otherwise (nothing sent through it, or no broker: nothing to compare)."""
    books = arm.get("broker")
    return [f"the broker's books and the baseline's do not agree: {books}"] if books and not books["agrees"] else []


# ------------------------------------------------------------------------------------------------ the paired run
def keep_planes(monkeypatch) -> list[Any]:
    """The plane of every generation driven from here on: only its own cipher opens a protected store once the generation closed it."""
    kept, real = [], F.trial

    def trial(*a, **kw):
        out = real(*a, **kw)
        kept.append(out[0])
        return out
    monkeypatch.setattr(F, "trial", trial)
    return kept


def full_record(state: Path, plane: Any) -> tuple[bytes, bytes]:
    """(records, events) of the full run, read again from its store: opened where data protection seals it."""
    full = SqliteStateStore(state / "trial.db")
    try:
        full.content_cipher = getattr(plane.store, "content_cipher", None)
        return SA.records_of(full, plane.prj), SA.events_of(full, plane.prj)
    finally:
        full.close()


def _bundle(repo: Path, commit: str | None) -> bytes:
    """The product's commit as a git bundle; nothing where there is no commit (the archive then says so)."""
    if not commit:
        return b""
    with tempfile.TemporaryDirectory() as t:
        clone, out = Path(t) / "c.git", Path(t) / "product.bundle"
        subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(clone)], check=True)
        subprocess.run(["git", "--git-dir", str(clone), "update-ref", "refs/heads/product", commit], check=True)
        subprocess.run(["git", "--git-dir", str(clone), "bundle", "create", "-q", str(out), "refs/heads/product"], check=True)
        return out.read_bytes()


def _graded(case: Case, bundle: bytes, commit: str | None) -> dict[str, Any]:
    """The grade of the very bytes that are archived."""
    with tempfile.TemporaryDirectory() as t:
        repo = Path(t) / "product.git"
        if commit:
            (Path(t) / "product.bundle").write_bytes(bundle)
            subprocess.run(["git", "clone", "-q", "--bare", str(Path(t) / "product.bundle"), str(repo)], check=True)
        return case.grade(repo, commit)


def _merged(records: Mapping[str, Any]) -> str | None:
    done = [r["data"]["reconciliation"].get("merge_commit") for r in records.get("record:merge_request") or ()
            if r["data"].get("status") == "MERGED" and r["data"].get("reconciliation")]
    return done[-1] if done else None


# The full arm is paid and takes hours; the baseline comes after it in the same job. Whatever ends the job in between, the pair goes on: each
# arm is kept in the archive's place as it ends, and a dispatch on the baseline's own reservation runs what is missing and nothing else.
ALONE = re.compile(r"(?P<trial>.+?)-baseline(?:-(?:[2-9]|[1-9][0-9]+))?")
STARTED = "started.json"                        # in a baseline's root: its first model call may have been made
ENDED = "ended.json"                            # beside it, where it failed outside the agent: how, and what it spent


def trial_of(ledger_run: str) -> str:
    """The full arm's reservation, whichever of the pair's reservations was dispatched."""
    alone = ALONE.fullmatch(ledger_run)
    return alone["trial"] if alone else K.base_reservation(ledger_run)


def baseline_run(ledger_run: str) -> str:
    """The baseline's own reservation: one per trial, whichever generation finishes it, or the dispatched one where it is a baseline's."""
    return ledger_run if ALONE.fullmatch(ledger_run) else f"{K.base_reservation(ledger_run)}-baseline"


def _baselines(state: Path) -> dict[int, Path]:
    """number -> root of every baseline this trial has begun; tools/owner_round.py asks for the signatures of the newest one."""
    name = f"{state.name}-baseline-"
    return {int(d.name[len(name):]): d for d in state.parent.glob(f"{name}*") if d.name[len(name):].isdecimal()}


def _mark(path: Path, said: Mapping[str, Any]) -> None:
    """The whole file or none (V-TCC-03): a stop before the rename leaves a baseline that has not begun, or whose end nobody saw."""
    new = path.with_name(f"{path.name}.new")
    with new.open("w") as f:
        f.write(json.dumps(said))
        f.flush()
        os.fsync(f.fileno())
    new.replace(path)
    d = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def _said(path: Path, *keys: str) -> dict[str, Any] | None:
    """What a mark says; None: it is there and cannot be read (it is never taken for one that is not there)."""
    try:
        got = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return got if isinstance(got, dict) and all(k in got for k in keys) and all(
        isinstance(got[k], (int, float)) for k in keys if k.endswith("_usd")) else None


def _following(state: Path, began: list[dict[str, Any]]) -> str:
    """The reservation the baseline after these began on: `_spent` admits no other."""
    first = f"{K.base_reservation(K.TR.read_record(state)['reservation'])}-baseline"
    return first if not began else began[-1]["reservation"] if not began[-1]["spent_usd"] > 0 else f"{first}-{_number(began)}"


def _number(began: list[dict[str, Any]]) -> int:
    return max(int(n) if (n := b["reservation"].rpartition("-baseline-")[2]).isdecimal() else 1 for b in began) + 1


def _begun(state: Path) -> list[dict[str, Any]]:
    """Every baseline of this trial that began, in order: its reservation and budget, `result` None where nobody saw its end, and `spent_usd`,
    which is then the whole budget. A mark that cannot be read counts so too, on the reservation whose turn it was."""
    out = []
    for _n, d in sorted(_baselines(state).items()):
        if (d / STARTED).exists():
            b = _said(d / STARTED, "reservation", "budget_usd") or {
                "reservation": _following(state, out), "budget_usd": float(K.TR.read_record(state)["budget_usd"]), "mark": "unreadable"}
            lost = {"result": None, "error": "its process ended before it did", "spent_usd": b["budget_usd"]}
            out.append({**b, **((_said(d / ENDED, "result", "error", "spent_usd") if (d / ENDED).exists() else None) or lost)})
    return out


def _note_end(root: Path, arm: Mapping[str, Any]) -> None:
    """What the broker counted otherwise counts as wholly spent."""
    spent = json.loads((root / STARTED).read_text())["budget_usd"] if broker_problems(arm) else arm["spend"]["model_usd"]
    _mark(root / ENDED, {"result": arm["result"], "error": str(arm.get("error"))[:300] if arm.get("error") else None, "spent_usd": spent})


def _spent(state: Path, reservation: str) -> str:
    """Why no baseline can begin on this reservation any more ('' = one can: none began on it, or none that began spent anything)."""
    began = _begun(state)
    mine = [b for b in began if b["reservation"] == reservation and b["spent_usd"] > 0]
    if not mine:
        return ""
    last = mine[-1]
    how = (f"ended {last['result']} ({last['error']}) after USD {last['spent_usd']}" if last["result"] else
           "began and its process ended before it did: it counts as wholly spent")
    return (f"the baseline on {reservation} {how}. A new one needs a reservation of its own, {trial_of(reservation)}-baseline-{_number(began)}, and is "
            "dispatched on that")


def _ended(state: Path, trial: str, parts: Mapping[str, bytes] | None) -> dict[str, Any]:
    """The report of the full arm that ended in an earlier job."""
    rec = K.TR.read_record(state)
    if rec["reservation"] != trial or rec["status"] != K.TR.FINISHED:
        raise RuntimeError(f"the full arm of {trial} has not ended ({rec['reservation']}: {rec['status']}): its baseline comes after it")
    if parts is None:
        raise RuntimeError(f"nothing was kept of the full arm of {trial}: the pair cannot be completed from {state}")
    # a job that was killed before it wrote its report: what the runner's own signed record says, and nothing about the model's provenance
    return json.loads(parts["report.json"]) if "report.json" in parts else {
        "outcome": rec["process"].get("outcome"), "trial_budget_usd": rec["budget_usd"], "charged_usd_cumulative": rec["charged_usd"],
        "model": rec["model_id"], "resumable": False, "qualification": "DEVELOPMENT (the job ended before it wrote its report)"}


def pair(*, case: Case, ledger_run: str, budget: float, state: Path, archive_root: Path, baseline_controls, baseline_python: str, policy_bundle, monkeypatch,
         baseline_owner: BaselineOwner | None, compose: Callable[[], None], facts: Callable[[dict, dict], dict], suite: Mapping[str, bytes],
         time_left: Callable[[], float] | None = None, baseline_s: float = 1800.0, carry_of=None, **drive_kw: Any) -> tuple[Path | None, dict]:
    """The baseline's controls are checked and its data admitted, the full run is driven, and once it has ended for good the baseline runs and
    both are archived. Returns (archive, report); no archive while the full run waits for a person (it is resumed on its continuation
    reservation, and the baseline is not run yet), when the job has less than `baseline_s` left, or when the baseline failed for a reason outside
    the agent (`report["baseline_left"]` says how it goes on).
    `ledger_run` a baseline's reservation (`baseline_run`): only what is missing of a pair whose full arm has ended."""
    trial, mine = trial_of(ledger_run), baseline_run(ledger_run)
    alone, name = mine == ledger_run, archive_name(trial)
    if (Path(archive_root) / f"slice-{name}").exists():
        SA.forget(archive_root, name)
        raise RuntimeError(f"the pair of {trial} is archived already in {archive_root}: nothing is left to run")
    rep = _ended(state, trial, SA.kept(archive_root, name, "full")) if alone else None
    base = None
    try:
        if SA.kept(archive_root, name, "baseline") is None:
            if why := _spent(state, mine):
                raise RuntimeError(why)
            # a continuation's own budget is what the trial has left; the baseline is matched to the trial's
            whole = float(K.TR.read_record(state)["budget_usd"]) if alone or K.is_resume(ledger_run) else budget
            if alone and budget != whole:
                raise RuntimeError(f"the baseline has the full arm's budget, USD {whole}: dispatch it with that")
            base = Baseline(state.parent / f"{state.name}-baseline-{max(_baselines(state), default=0) + 1}", policy_bundle, baseline_controls,
                            baseline_python, case, owner=baseline_owner, reservation=mine, budget=whole)
            refused = base.problems(whole, archive_root)
            if refused:
                raise RuntimeError("the paired baseline cannot run" + ("" if alone else ", so the full run is not started") + ": " + "; ".join(refused))
            base.admit()
        if rep is None:
            planes = keep_planes(monkeypatch)
            compose()

            def kept_full(plane, **more: bytes) -> None:
                records, events = full_record(state, plane)
                SA.keep(archive_root, name, "full", {
                    "records.json": records, "events.jsonl": events, "product.bundle": _bundle(state / "w" / "product.git", _merged(json.loads(records))),
                    **{f"evidence/{f.name}": f.read_bytes() for f in (state / "evidence").iterdir() if f.is_file()}, **more})

            def carried(plane, agents):                         # called just before the record says that the trial ended
                if agents is not None:
                    try:
                        kept_full(plane)
                    except Exception as e:  # noqa: BLE001 - tried again below; it never costs the trial its own end
                        print(f"the full arm is not archived yet: {type(e).__name__}: {str(e)[:300]}", flush=True)
                return carry_of(plane, agents)
            rep = K.drive_trial(ledger_run=ledger_run, budget=budget, state=state, report_path=state.parent / f"report-{ledger_run}.json",
                                policy_bundle=policy_bundle, monkeypatch=monkeypatch, carry_of=carried, **drive_kw)
            if rep.get("resumable") is True:
                return None, rep
            if K.TR.status_of(rep["outcome"]) != K.TR.FINISHED:       # FR-18-2: neither resumable nor over, so nothing is paid or archived after it
                raise RuntimeError(f"the full arm of {trial} ended {rep['outcome']} and cannot be resumed ({rep.get('resume_blocked') or rep.get('resumable')}): "
                                   "the pair goes no further")
            kept_full(planes[-1], **{"report.json": json.dumps(rep, indent=1, sort_keys=True, default=str).encode()})
        if base is not None:
            if time_left is not None and time_left() < baseline_s:
                left = (f"the full arm has ended and is kept; the baseline needs up to {baseline_s / 60:.0f} minutes and this job has fewer left. "
                        f"Dispatch {mine} with USD {rep['trial_budget_usd']}: it runs the baseline alone")
                print(f"THE PAIR IS NOT COMPLETE: {left}", flush=True)
                return None, {**rep, "baseline_left": left}
            arm = base.run(float(rep["trial_budget_usd"]))
            if arm["result"] == INFRASTRUCTURE_FAILURE:             # not the agent's end, so no result of the pair (V-QBC-04)
                _note_end(base.root, arm)
                left = (f"the full arm has ended and is kept; the baseline failed for a reason outside the agent ({arm.get('error')}). " + (
                    _spent(state, mine) or f"It spent nothing: dispatch {mine} with USD {rep['trial_budget_usd']} again, it runs the baseline alone"))
                print(f"THE PAIR IS NOT COMPLETE: {left}", flush=True)
                return None, {**rep, "baseline": arm, "baseline_left": left}
            SA.keep(archive_root, name, "baseline", {
                "arm.json": json.dumps(arm, indent=1, sort_keys=True, default=str).encode(), "events.jsonl": SA.events_of(base.store, base.prj),
                "records.json": SA.records_of(base.store, base.prj), "product.bundle": _bundle(base.candidates, arm["candidate"])})
    finally:
        if base is not None:
            base.close()
    full, second = SA.kept(archive_root, name, "full"), SA.kept(archive_root, name, "baseline")
    arm = json.loads(second.pop("arm.json"))
    full.pop("report.json", None)
    said = {**facts(rep, arm), "outcome": rep["outcome"], "budget_usd": float(rep["trial_budget_usd"]),
            # those before the archived one, which failed outside the agent or were cut off: whoever reviews the pair sees that they were
            "earlier_baselines": _begun(state)[:-1],
            "cost_usd": {"full": rep.get("charged_usd_cumulative"), "baseline": arm["spend"]["model_usd"]},
            "grading": {"full": _graded(case, full["product.bundle"], _merged(json.loads(full["records.json"]))),
                        "baseline": arm["grading"] or _graded(case, b"", None)}}
    parts = {"slice.json": json.dumps(said, indent=1, sort_keys=True, default=str).encode(),
             "report.json": json.dumps(rep, indent=1, sort_keys=True, default=str).encode(), **suite,
             **{f"full/{k}": v for k, v in full.items()}, **{f"baseline/{k}": v for k, v in second.items()}}
    archive = SA.write(archive_root, name, parts)
    SA.forget(archive_root, name)
    return archive, {**rep, "slice": said, "baseline": arm}


def drive(*, ledger_run: str, provenance: str, baseline_controls, plane, monkeypatch, research: ResearchSettings, script=None, extra_workers=None,
          baseline_python: str = sys.executable, baseline_owner: BaselineOwner | None = None, **kw: Any) -> tuple[Path | None, dict]:
    """The research-to-code slice as a `pair`."""
    def compose() -> None:
        monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": REQUEST})
        if script is not None:
            real = F.trial
            monkeypatch.setattr(F, "trial", lambda store, **k: real(store, **{"script": script, **k}))

    def composed(allowance, trial_budget, gateways):
        return {**plane(allowance, trial_budget, gateways), "plane_kw": {"research_settings": research},
                **({"extra_workers": extra_workers} if extra_workers is not None else {})}

    def facts(rep: dict, arm: dict) -> dict:
        # the runtime's own record of each run's provenance where there is one; the scripted double has none
        of_full = set((rep.get("model_provenance") or {}).values())
        return {"story": "S2.7.6", "qualification": rep["qualification"], "request": REQUEST, "question": QUESTION,
                "model": rep["model"] if provenance == "PROVIDER" else "scripted",
                "provenance": {"full": provenance if provenance != "PROVIDER" or of_full == {"PROVIDER"} else "UNRECORDED",
                               "baseline": "PROVIDER" if arm["paid"] else "SCRIPTED"}}
    return pair(case=CASE, ledger_run=ledger_run, baseline_controls=baseline_controls, baseline_python=baseline_python, baseline_owner=baseline_owner,
                monkeypatch=monkeypatch, compose=compose, plane=composed, facts=facts, suite={"suite.py": (G.PRELUDE + SUITE).encode()}, **kw)


def archive_name(ledger_run: str) -> str:
    """Reservations are named like `reservation:exit-...`; an archive's name takes no colon (it was refused only after both arms
    had spent)."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", ledger_run)


def settings(**kw: Any) -> ResearchSettings:
    """CATALOG is only proposed: a slice reads the web from the sources its owner signed (tools/reviewer_cli.py research-catalog)."""
    return ResearchSettings(catalog=R.SourceCatalog.from_mapping(CATALOG), **{"require_owner_catalog": True, **kw})
