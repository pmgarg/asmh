"""Independent acceptance of a protected trial (independent review CP33-IR04): where its suite, its QA signers and its private log
come from. Used by the E07 trial (kvm_real_e07_body.py) and the free protected run (kvm_real_protected_e05.py).

* **Which suite.** ``governance/acceptance-suites.json`` on the PROTECTED governance ref names, per suite, the SHA-256 of the owner's
  file and the ledger reservations it is for. The owner merges it; the dispatched checkout's copy is never read.
* **The file.** ``~/asmh-private/<file>`` on the runner, put there by the owner. It is read once its hash matches, its task becomes the
  request, and its checks reach only the plane's product validation and the QA person. Never uploaded, printed or committed.
* **Who signs.** The QA signer register of the same protected ref (governance/reviewers/qa-signers.json).
* **What leaves the runner.** The workflow prints its report into a public log. A run whose suite the builder must not see is
  executed by :func:`run_private` in a process of its own whose whole output goes to a file only the owner can read; the workflow gets
  :func:`public_summary`, built from named fields that hold ids, digests, states and numbers and from nothing else."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Unavailable
from tests.dev.owner_policy import GOVERNANCE_REF, ROOT

SUITES_PATH, SUITES_FORMAT = "governance/acceptance-suites.json", "asmh-acceptance-suites/1"
QA_SIGNERS_PATH = "governance/reviewers/qa-signers.json"
PRIVATE_ENV = "ASMH_PRIVATE_RUN"           # set by run_private for the process whose output nobody but the owner reads
SUITE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class AcceptanceRefused(RuntimeError):
    pass


class ProtectedRefUnavailable(Unavailable, AcceptanceRefused):
    """The protected ref could not be read NOW. Before a trial opens this refuses it; inside a running trial it is an outage the
    conductor waits out (EV2-01): nobody's signature is accepted meanwhile, and nothing already signed is refused."""


FETCH_TIMEOUT_S, FETCH_PAUSES_S = 20, (1, 4)              # three attempts, about a minute at most: a turn holds the plane's lock


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=FETCH_TIMEOUT_S,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(args, 255, b"", type(exc).__name__.encode())


def protected_file(path: str, root: Path = ROOT) -> bytes | None:
    """A file of the protected governance ref as it is now (fetched read-only); None when the ref does not have it. Raises
    ProtectedRefUnavailable when the ref cannot be read: an older copy is never used in its place."""
    ref = f"refs/remotes/origin/{GOVERNANCE_REF}"
    for pause in (*FETCH_PAUSES_S, None):
        if _git(root, "fetch", "--no-tags", "--depth=1", "origin", f"+refs/heads/{GOVERNANCE_REF}:{ref}").returncode == 0:
            break
        if pause is None:
            raise ProtectedRefUnavailable("the protected governance ref could not be fetched")
        time.sleep(pause)
    show = _git(root, "show", f"{ref}:{path}")
    if show.returncode == 0:
        return show.stdout if show.stdout.strip() else None
    listed = _git(root, "ls-tree", ref, "--", path)
    if listed.returncode != 0 or listed.stdout.strip():
        raise ProtectedRefUnavailable(f"{path} of the protected governance ref could not be read")
    return None


class SignerRegister:
    """The QA signer register of the protected ref while a trial runs: read again every ``REFRESH_S``, so a key revoked during the run
    stops counting. One failed read never ends a run (EV2-01): the last read counts for ``MAX_AGE_S``; after that the register is
    unavailable (the run waits, no key is accepted) until a read works again. The first read is made by the caller, before anything is
    spent; every later one in a thread of its own, because callers hold the plane's lock."""
    REFRESH_S, MAX_AGE_S = 60.0, 600.0

    def __init__(self, read: Callable[[], bytes | None] | None = None, clock: Callable[[], float] = time.monotonic):
        self.read, self.clock = read or (lambda: protected_file(QA_SIGNERS_PATH)), clock
        self._lock, self._reader = threading.Lock(), None
        self.problem = ""
        self.refresh()
        if self.problem:
            raise AcceptanceRefused(self.problem)

    def refresh(self) -> None:
        from asmh.core.api import AsmhError
        from asmh.verify.api import QaSignerRegister
        asked = self.clock()                               # the age counts from before the read, never from after it
        try:
            raw = self.read()
            register = QaSignerRegister(json.loads(raw)["entries"]) if raw else None
        except (AcceptanceRefused, AsmhError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
            self.problem = f"the QA signer register could not be read: {type(exc).__name__}: {str(exc)[:200]}"
            return
        self._last, self.problem = (asked, register), ""

    def __call__(self) -> Any:
        from asmh.core.api import Unavailable
        at, register = self._last
        age = self.clock() - at
        if age > self.REFRESH_S:
            with self._lock:
                if self._reader is None or not self._reader.is_alive():
                    self._reader = threading.Thread(target=self.refresh, name="qa-signer-register", daemon=True)
                    self._reader.start()
        if age > self.MAX_AGE_S:
            raise Unavailable(f"the QA signer register was last read {age:.0f} s ago" + (f" ({self.problem})" if self.problem else ""))
        return register


def recorded_suite(reservation: str, raw: bytes | None) -> dict | None:
    """The one suite the owner recorded for this base reservation; None when there is none. A malformed list is refused."""
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
        rows = doc["suites"] if doc["format"] == SUITES_FORMAT else None
        ok = isinstance(rows, list) and all(
            set(r) == {"name", "file", "sha256", "reservations"} and SUITE_NAME.match(r["name"]) and SUITE_NAME.match(r["file"])
            and re.fullmatch(r"[0-9a-f]{64}", r["sha256"]) and isinstance(r["reservations"], list) for r in rows)
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise AcceptanceRefused(f"{SUITES_PATH} on {GOVERNANCE_REF} is not a valid list of acceptance suites")
    mine = [r for r in rows if reservation in r["reservations"]]
    if len(mine) > 1:
        raise AcceptanceRefused("two acceptance suites are recorded for one reservation")
    return mine[0] if mine else None


def refuse_recorded_suite(reservation: str) -> None:
    """Every driver whose QA is the development stand-in asks this before anything is opened or spent (CP33-IR04, EV2-07): a
    reservation the owner recorded an independent suite for never runs without that suite and the QA person's signature."""
    if recorded_suite(reservation, protected_file(SUITES_PATH)) is not None:
        raise AcceptanceRefused("an independent acceptance suite is recorded for this reservation: dispatch tests/dev/kvm_real_e07_trial.py "
                                "(or tests/dev/kvm_real_attended_e07_trial.py while the person is present)")


def private_dir() -> Path:
    return Path(os.environ.get("ASMH_ACCEPTANCE_DIR") or Path.home() / "asmh-private")


def acceptance_for(reservation: str, *, suites: bytes | None = None, signers: Any = None, require_use: str = "QUALIFIED") -> dict:
    """What a protected trial needs, or AcceptanceRefused before anything is opened or spent. ``suites``, ``signers`` and
    ``require_use`` exist for tests and a local rehearsal; a dispatched run passes none."""
    from asmh.evals.qa_review import load_suite
    row = recorded_suite(reservation, protected_file(SUITES_PATH) if suites is None else suites)
    if row is None:
        raise AcceptanceRefused("no independent acceptance suite is recorded for this reservation on the protected governance ref")
    path = private_dir() / row["file"]
    if path.resolve().is_relative_to(ROOT):
        raise AcceptanceRefused("the acceptance suite lies inside the checkout; the owner keeps it outside")
    try:
        loaded = load_suite(path, sha256=row["sha256"])
    except OSError as exc:
        raise AcceptanceRefused(f"the acceptance suite {row['file']} is not on this runner ({type(exc).__name__})") from None
    except AsmhError as exc:
        raise AcceptanceRefused(str(exc)) from None
    if loaded["task"] is None:
        raise AcceptanceRefused("the acceptance suite holds no task")
    signers = signers or SignerRegister()
    # without such a key nobody could ever sign the manifest: the run would spend and then wait for good
    if not any(e["status"] == "ACTIVE" and e["use"] == require_use for e in getattr(signers(), "entries", ())):
        raise AcceptanceRefused(f"no ACTIVE {require_use} QA key is registered in {QA_SIGNERS_PATH}, so nobody could sign the manifest")
    return {"name": row["name"], "loaded": loaded, "signers": signers, "require_use": require_use}


HELDOUT_RESULT = "heldout-result.json"                          # the owner's signed aggregate, beside the acceptance suites


def verifier_qualification(executor: Any, *, approvals: bytes | None = None, trust: Any = None) -> dict:
    """FR-VR-19 (EV2-08): is this run's verifier qualified on the owner's held-out suite? Asked at the start of every protected
    trial and stated in its report with the reasons; never assumed. ``approvals`` and ``trust`` exist for tests: a run reads
    both from the protected governance ref."""
    from asmh.evals import heldout_approval as HA
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    if trust is None:
        try:
            raw, approvals = protected_file("governance/reviewers/register.json"), protected_file(HA.APPROVALS_GOVERNANCE_PATH)
        except AcceptanceRefused as exc:
            return {"in_force": False, "problems": [str(exc)]}
        trust = ReviewerTrust(ReviewerRegister(json.loads(raw)["entries"])) if raw else None
    return HA.qualification_report(private_dir() / HELDOUT_RESULT, approvals, executor, trust)


def channel_of(acceptance: Mapping, review_dir: Path):
    from asmh.evals.qa_review import QaManifestChannel
    return QaManifestChannel(review_dir, acceptance["signers"], acceptance["loaded"], require_use=acceptance["require_use"])


def identity_of(acceptance: Mapping) -> dict:
    """What a trial's identity record and report state about its acceptance: a resume with another suite is another trial."""
    return {"suite": acceptance["name"], "digest": acceptance["loaded"]["digest"], "file_sha256": acceptance["loaded"]["file_sha256"],
            "checks": len(acceptance["loaded"]["suite"]["checks"]), "qa": acceptance["require_use"]}


def qa_report(p: Any, acceptance: Mapping, channel: Any, isolation: Mapping[str, str]) -> dict:
    """After a generation: what the person signed, what still waits for them, and once the increment is complete the evidence packet for their verdict."""
    from asmh.core.api import record_digest
    from asmh.evals.qa_review import VERDICT_PACKET_FILE, readiness_problems, verdict_packet
    from asmh.evals.review_files import write_json_atomic
    packet = verdict_packet(p.cp, p.pv, p.prj, acceptance["loaded"], isolation=isolation)
    out = {**identity_of(acceptance), "manifest": packet["manifest"], "waiting": [n["kind"] for n in channel.needs(p.pv, p.prj)],
           "verdict": "NOT SIGNED: only the QA person decides it, after the run"}
    if not any(packet["completion"].values()):
        write_json_atomic(channel.folder(p.prj) / VERDICT_PACKET_FILE, packet)
        out |= {"verdict_packet": record_digest(packet), "verdict_packet_problems": readiness_problems(packet)}
    return out


# ---------------------------------------------------------------------------------------------- a run only the owner reads
_WORD = re.compile(r"[A-Za-z0-9_.:@/+~#-]{1,200}\Z")            # an id, a digest, a state or a number: no blank, so no sentence
_SCALARS = ("format", "commit", "model", "ledger_run", "reservation_id", "outcome", "final_state", "rounds", "runs", "model_calls",
            "dispatch_budget_usd", "budget_usd", "trial_budget_usd", "charged_usd", "charged_usd_cumulative", "charged_upper_usd",
            "inflight_reserved_usd", "budget_account_usd", "evidence_class", "request_variant", "temp_leftovers_deleted")
_TREES = ("isolation", "isolation_detail", "model_provenance", "runs_unrecorded", "statuses", "tasks", "evidence_classes",
          "verified_increment", "log_anchor", "reservation_account")
_PARTS = {"policy_activation": ("name", "version", "digest", "author", "security_approver"),
          "data_protection": ("holds", "mode"), "pre_call_checks": ("recovery", "policy", "reservation"),
          "identity": ("reservation", "project_id", "generation", "model_id"),
          "accounting": ("ok", "provider", "provider_runs", "synthetic", "earlier", "trial", "budget", "accepted_by_owner"),
          "acceptance": ("suite", "digest", "file_sha256", "checks", "qa", "manifest", "waiting", "verdict_packet"),
          "resumed_from": ("github_run", "ledger_run", "ended", "recovery", "charged_usd_before", "unaccounted_usd"),
          "protocol_probe": ("ok", "usd"), "verifier_qualification": ("in_force",), "model_inventory": ("in_force",)}


def _hidden_ids(report: Mapping) -> re.Pattern | None:
    """The ids of the suite's checks, wherever the report names them (VIR-01): an id can say what a hidden check tests."""
    signed = (((report.get("acceptance") or {}).get("manifest") or {}).get("acceptance") or {}).get("checks")
    ids = sorted((str(i) for i in signed if i), key=len, reverse=True) if isinstance(signed, (list, tuple)) else []
    return re.compile(r"(?<![A-Za-z0-9_-])(?:" + "|".join(map(re.escape, ids)) + r")(?![A-Za-z0-9_-])") if ids else None


def _plain(x: Any, hidden: re.Pattern | None = None) -> Any:
    def shown(s: str) -> bool:
        return bool(_WORD.match(s)) and not (hidden is not None and hidden.search(s))
    if x is None or isinstance(x, (bool, int, float)):
        return x
    if isinstance(x, str):
        return x if shown(x) else "(withheld)"
    if isinstance(x, Mapping):
        return {k if shown(str(k)) else f"(withheld {n})": _plain(v, hidden) for n, (k, v) in enumerate(sorted(x.items(), key=str))}
    return [_plain(v, hidden) for v in x] if isinstance(x, (list, tuple, set)) else "(withheld)"


def public_summary(report: Mapping) -> dict:
    """The only thing a private run publishes. A field nobody listed here is not published, whatever a later report adds."""
    hidden = _hidden_ids(report)
    out: dict[str, Any] = {"format": "asmh-private-trial-summary/1",
                           "report": "kept on the runner; it holds the independent reviewer's task, so only the owner reads it"}
    out.update({k: _plain(report[k], hidden) for k in _SCALARS[1:] if k in report})
    out.update({k: _plain(report[k], hidden) for k in _TREES if k in report})
    for part, names in _PARTS.items():
        if isinstance(report.get(part), Mapping):
            out[part] = {k: _plain(report[part][k], hidden) for k in names if k in report[part]}
    signed = (out.get("acceptance") or {}).get("manifest")
    if isinstance(signed, dict) and isinstance(signed.get("acceptance"), dict) and isinstance(signed["acceptance"].get("checks"), list):
        signed["acceptance"]["checks"] = len(signed["acceptance"]["checks"])                 # how many, never which
    out["calls"] = [{k: c.get(k) for k in ("s", "in", "out", "cache_read", "cache_write", "usd") if isinstance(c.get(k), (int, float))}
                    | {"status": _plain(c.get("status"), hidden), "problem": bool(c.get("problem"))} for c in report.get("calls") or ()]
    out["counts"] = {k: len(report.get(k) or ()) for k in ("errors", "blockers", "actions")} | {
        "accounting_problems": len((report.get("accounting") or {}).get("problems") or ()),
        "verdict_packet_problems": len((report.get("acceptance") or {}).get("verdict_packet_problems") or ()),
        "requirement_steps_open": len((report.get("requirement_review") or {}).get("owner_steps") or ()),
        "source_reviews_decided": len((report.get("source_review") or {}).get("decided") or ()),
        "source_reviews_refused": len((report.get("source_review") or {}).get("refused") or ()),
        "source_reviews_open": len((report.get("source_review") or {}).get("waiting") or ())}
    if report.get("exception"):                                # the type only: a message may quote the task
        out["exception_type"] = _plain(str(report["exception"]).split(":", 1)[0])
    return out


def run_private(outer: Path, body: str, *, publish_report: bool = False) -> dict:
    """Run the test file ``body`` as this process was started (the same launcher, flags and wheels, only the file changed), with its
    output and full report in a folder of the owner's, and write the summary where the workflow reads its report. Returns
    {"exit", "summary"}. ``publish_report``: a rehearsal whose suite is no secret also publishes its whole report."""
    argv = list(sys.orig_argv)
    mine = [n for n, a in enumerate(argv) if not a.startswith("-") and a.endswith(".py") and Path(a).name == outer.name]
    if len(mine) != 1:
        raise AcceptanceRefused("a private run is started with exactly its own test file")
    argv[mine[0]] = str(outer.with_name(body).relative_to(ROOT)) if outer.is_relative_to(ROOT) else str(outer.with_name(body))
    argv[0] = sys.executable
    folder = private_dir() / "runs" / f"run-{os.environ.get('GITHUB_RUN_ID') or 'local'}-{os.environ.get('GITHUB_RUN_ATTEMPT') or 1}"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)
    argv = [f"pycache_prefix={tempfile.mkdtemp(dir=folder)}" if a.startswith("pycache_prefix=") else a for a in argv]
    private, public = folder / "report.json", os.environ.get("ASMH_KVM_REPORT")
    private.unlink(missing_ok=True)
    with open(os.open(folder / "log.txt", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab") as log:
        done = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                              env={**os.environ, PRIVATE_ENV: "1", "ASMH_KVM_REPORT": str(private)})
    try:
        private.chmod(0o600)
        report = json.loads(private.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report = {"outcome": "NO_REPORT"}
    summary = {**public_summary(report), "exit": done.returncode, "folder": f"runs/{folder.name}"}
    if publish_report:
        summary["full_report"] = report
    if public:
        Path(public).write_text(json.dumps(summary, indent=1, sort_keys=True), encoding="utf-8")
    return {"exit": done.returncode, "summary": summary}


def require_private() -> None:
    """Called by a body when it is imported: dispatched by itself it would print the task into the public log."""
    if os.environ.get(PRIVATE_ENV) != "1":
        raise AcceptanceRefused("this file runs only inside its private launcher (tests/dev/acceptance_run.run_private)")
