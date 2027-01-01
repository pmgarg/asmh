"""What a PROTECTED trial (E07 and the free run that rehearses it) needs beyond a development run (owner decisions of 2026-12-27, numbers
5 and 12; HLD section 8; FR-VR-19, NFR-SE-03, NFR-SE-08, LLD C19.2, C19.3):

* **Candidates are verified and evidence is signed by the verification controller's service** (asmh/verify/controller_service.py), under a
  user of its own that alone holds the protected tests, runs them and may have the signer sign as the controller: :class:`ControllerZone`.
* **The signer service** holds the keys, under its own user (asmh/security/zones.py). The trial signs with it as the lifecycle manager only,
  for the operations project and the trial's own (proofs of deletion): :class:`SignerZone`.
* **The provider's key and the connection to the provider are the broker service's**, under a user of its own: :class:`Broker`. The trial
  sends its calls through it; both keep books, which must agree.
* **The separation is asked for on this host** (:func:`require_zones`) and **the limits of signer, broker and egress proxy are shown**
  (:func:`demonstrate_boundaries`) before the trial opens; that the role sandboxes hold was shown for exactly this commit
  (:func:`require_sandbox_proof`).
* **E07 starts only with a verifier qualified on the owner's held-out suite** (:func:`require_qualified_verifier`). A free run starts
  without it and says so.

What it trusts: root and the two service users of this host (deployment file, services' code, register, books), the trust policy of the
approved-policy register, GitHub's record of the sandbox workflow, and for the qualification the protected governance ref. What it does not
separate: the trial's process is the control plane, which says what is verified (HLD Z1). Another program of the runner's account cannot
use its sessions, but can open one of its own when none is held and have something verified there; that evidence then counts for a session
that is not the trial's, and the trial's is not accepted (:func:`evidence_problems`), unless that program also writes its session into the
trial's state. No program of that account can have a result signed that the service did not reach itself."""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, workdirs
from asmh.evals.api import write_text_atomic

ROOT = Path(__file__).resolve().parents[2]
TRUST_FILE = ROOT / "governance" / "policies" / "asmh-trust-policy-v3.json"
CONTROLLER, LIFECYCLE = "asmh-verification-controller", "asmh-lifecycle-manager"
DEPLOYED, TEST_KEYS = "DEPLOYED_SIGNER", "TEST_KEYS:labelled-development-run"
BOUNDARY_TESTS = ("tests/dev/test_signer_deploy.py", "tests/dev/test_egress_proxy.py", "tests/dev/test_zones.py")
REOPEN_S = 30.0                                  # how long a service that was started again may take until it answers
HARNESS_VERSION = "0.1.0"                        # as the trial's plane states it
SESSIONS = "zone-sessions.json"                  # in the trial's state directory
REPOSITORY, SANDBOX_WORKFLOW = "pmgarg/asmh", ".github/workflows/kvm-role-sandbox.yml"


def same_launcher(module: str, *args: str) -> list[str]:
    """The command that runs `module` as this process was started: under the paid workflow's trusted launcher with its verified wheels
    and flags, and bytecode of its own; elsewhere with this interpreter."""
    argv = list(sys.orig_argv)
    launcher = [n for n, a in enumerate(argv) if Path(a).name == "trusted_run.py"]
    if not launcher:
        return [sys.executable, "-B", "-m", module, *args]
    head = argv[:argv.index("-m", launcher[0])]
    head[0] = sys.executable
    fresh = workdirs.make("pyc")
    return [f"pycache_prefix={fresh}" if a.startswith("pycache_prefix=") else a for a in head] + ["-m", module, *args]


def launchers_environment() -> dict[str, str]:
    """This process's environment for a process that :func:`same_launcher` starts. Without this process's own private bytecode cache
    (execution_identity.isolate_bytecode): the new one makes one of its own, and its identity check refuses an inherited one, as it must
    (run 52462369724: the first private run on the paid computer ended there)."""
    return {k: v for k, v in os.environ.items() if k != "PYTHONPYCACHEPREFIX"}


def operations_project() -> str:
    """The project of the lifecycle manager's records, from the owner's data-protection file."""
    from asmh.evals import deployment as D
    doc, problems = D.data_protection_config_problems(os.environ.get(D.DATA_PROTECTION_ENV), checkout=ROOT, key_files="away")
    if problems:
        raise PolicyDenied("a protected trial's deletion proofs are signed for the operations project, which the owner's data-protection file "
                           "names; no provider call was made: " + "; ".join(problems), issues=list(problems))
    return doc[D.OPERATIONS_PROJECT]


class SessionList:
    """The sessions that were this trial's own, over all its generations: written before a session is used, so a killed generation's count
    too (V-XA-02, 03). It lies in the trial's state, which this account writes. The services count by session, so an entry left out or
    lost makes the trial refused; one added by a program of this account would hide what that program had signed (CR-0093)."""

    _one_writer = threading.Lock()                                        # one file for both services

    def __init__(self, path: Path | None, service: str):
        self.path, self.service, self.ids = path, service, []
        self.ids = self._read().get(service, [])

    def _read(self) -> dict[str, list[str]]:
        return json.loads(self.path.read_text()) if self.path is not None and self.path.exists() else {}

    def _write(self, **what: Any) -> None:
        if self.path is not None:
            write_text_atomic(self.path, json.dumps({**self._read(), **what}, sort_keys=True))

    def add(self, session: str) -> None:
        with self._one_writer:
            self.ids = [*self.ids, session]
            self._write(**{self.service: self.ids})

    def work(self, seen: int = 0) -> int:
        """V-RAA-01: the most that the verification controller ever said to have in its ledger for this trial, `seen` now included. All
        services may come back from one old backup and agree with each other; this number is not in it."""
        with self._one_writer:
            kept = self._read().get("work", 0)
            if seen > kept:
                self._write(work=seen)
            return max(kept, seen)


class _Zone:
    """A session that is opened again when the service was started again meanwhile."""
    _open: Callable[[], Any]

    def __init__(self, service: str, sessions: Path | None):
        self.mine, self._opening = SessionList(sessions, service), threading.RLock()
        self._take(self._open())

    def _take(self, session: Any) -> None:
        self.session = session
        self.mine.add(session.answer["session"])

    def renewed(self, stale: Any) -> Any:
        """The session that counts now: `stale` itself while its service still answers in it."""
        with self._opening:
            if self.session is stale:
                try:
                    stale.status()
                except (AsmhError, OSError):
                    stale.close()
                    until = time.monotonic() + REOPEN_S
                    while True:
                        try:
                            self._take(self._open())
                            break
                        except Unavailable:                               # it is still starting
                            if time.monotonic() > until:
                                raise
                            time.sleep(0.5)
            return self.session

    def status(self) -> dict[str, Any]:
        try:
            return self.session.status()
        except Unavailable:
            return self.renewed(self.session).status()

    def close(self) -> None:
        self.session.close()


class _Clients:
    """The session's client certificate as the signer the plane's parts ask by identity; every other identity is refused."""

    def __init__(self, zone: "SignerZone"):
        self._zone, self.clients = zone, {}

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        if identity not in self.clients:
            raise PolicyDenied(f"this trial holds no signer client of {identity!r}")
        session = self._zone.session
        try:
            envelope = self.clients[identity].sign(identity, payload, payload_type)
        except (Unavailable, OSError):                                    # asked again once: a signature whose answer was lost harms nothing
            self._zone.renewed(session)
            envelope = self.clients[identity].sign(identity, payload, payload_type)
        return envelope

    def public_keys(self) -> list[dict[str, Any]]:
        return self.clients[LIFECYCLE].public_keys()


class SignerZone(_Zone):
    """One trial's session with the signer service. `sessions`: the file with the trial's own sessions of all generations. The session
    ends with this process, also when this process is killed. `store`: the pseudo-project of the trial store's own first record
    (LogAnchor.genesis_project), whose key the session needs to seal and to open it."""

    def __init__(self, *, project: str, operations: str, sessions: Path | None = None, store: str | None = None):
        from asmh.security.api import LiveKeyRegister
        from asmh.security.signer import verified_trust_policy
        from asmh.thread.api import EvidenceVerifier
        policy = verified_trust_policy(json.loads(TRUST_FILE.read_text(encoding="utf-8")))
        self.project, self.operations, self.store, self.signer = project, operations, store, _Clients(self)
        super().__init__("signer", sessions)
        self._keys: Any = None
        self.verifier = EvidenceVerifier(policy, LiveKeyRegister(self.records), security_approvers=(), require_project_keys=True)

    def _open(self) -> Any:
        from asmh.security import zones
        return zones.ServiceSession("signer", {"project": self.project, "lifecycle": [p for p in (self.operations, self.project, self.store) if p]},
                                    doc=zones.deployment(zones.DEPLOYMENT), checkout=ROOT)

    @property
    def keys(self) -> Any:
        """The port to the wrapping keys of data protection, which the service holds (owner choice A); None where it holds none."""
        from asmh.security.api import session_keys
        if self._keys is None and self.session.answer.get("keys"):
            self._keys = session_keys(self.session, reopen=self.renewed)
        return self._keys

    def _take(self, session: Any) -> None:
        from asmh.thread.api import register_file
        try:
            super()._take(session)
            self.records = register_file(session.answer["register"])
            self.signer.clients = {LIFECYCLE: _signer_client(session.answer, LIFECYCLE, None, self.records)}
        except BaseException:
            session.close()
            raise


NEW_TRIAL = ("Its evidence could not be accepted at the end. When a service was put back from a backup that is older than this trial's last work, "
             "begin a new trial under a new reservation (tools/setup_zones.md, \"Later\")")


LEDGERED = frozenset({"publish", "publish_journey"})                      # calls that write what cannot be made again; "store" with a method that changes


def _writes(name: str, body: bytes) -> bool:
    from asmh.verify import wire
    return name in LEDGERED or name == "store" and wire.decode(body)["method"] in ("admit", "record_review", "dispute")


def signature_problem(count: Mapping[str, Any]) -> str | None:
    """Why the evidence signed for a trial's project cannot count (None: it can). `count`: "signatures" of :meth:`ControllerZone.report`. The
    numbers are the services' own, which this account cannot write; they only grow, so what they show at a trial's resume stays true."""
    if not count.get("in_own_sessions", 0) <= count.get("by_signer", -1):
        return f"the signer's log has fewer signatures for this project than the trial has evidence; it was lost or is an older copy ({dict(count)})"
    if count.get("not_by_this_trial") != 0 or count.get("not_by_this_service") != 0:
        return f"this project has evidence that the trial did not ask for, or signatures of another service ({dict(count)})"
    return None


class ControllerZone(_Zone):
    """One trial's session with the verification controller's service: `service` stands at the seams of the plane, `producer` where a signer
    of evidence is expected. `signer`: the trial's :class:`SignerZone`, whose lifecycle certificate signs the proofs of deletion.
    `reservation`, `protocol_review`: the owner's signed protocol that this trial runs under; the service verifies it itself, and without it
    the evaluation operator decides nothing there and no evidence is signed."""

    def __init__(self, *, project: str, signer: SignerZone, reservation: str | None = None, protocol_review: Mapping[str, Any] | None = None,
                 harness_version: str = HARNESS_VERSION, sessions: Path | None = None):
        from asmh.security.api import CallClient
        from asmh.verify.api import VerificationService
        self.project, self.zone, self.harness_version = project, signer, harness_version
        self.protocol = None if protocol_review is None else {"reservation": reservation, "review": dict(protocol_review)}
        super().__init__("controller", sessions)
        if sessions is not None:                                          # V-TBB-04: what cannot be accepted at the end is refused before it costs
            try:
                before = self.mine.work()
                problem = signature_problem(self.report()["signatures"])
                if self.mine.work() > (now := self.status()["work"]):     # first: it also explains the other
                    problem = (f"the verification controller has {now} of the {before} tests, results and signatures that it had for this trial; "
                               "it was lost or is an older copy")
                if problem:
                    raise PolicyDenied(f"OWNER: this trial does not go on; nothing was spent: {problem}. {NEW_TRIAL}")
            except BaseException:
                self.close()
                raise
        client = CallClient(self.session, reopen=self.renewed)

        def call(name: str, body: bytes) -> bytes:
            out = client(name, body)
            if sessions is not None and _writes(name, body):              # at once: a killed generation has said nothing at its end
                self.mine.work(self.status()["work"])
            return out
        self.service = VerificationService(call, project)
        self.producer = RemoteProducer(signer.signer)

    def _open(self) -> Any:
        from asmh.security import zones
        return zones.ServiceSession("controller", {"project": self.project, "harness_version": self.harness_version, "protocol": self.protocol},
                                    doc=zones.deployment(zones.DEPLOYMENT), checkout=ROOT)

    def report(self) -> dict:
        """The keys that signed for this trial's project, and whose evidence it was: by the signer's count every signature as the controller
        was made in a session of the service, and by the service's every record in one of this trial's."""
        said, signed = self.status(), self.zone.status()["signed"]
        self.mine.work(said["work"])
        own = sum(said["evidence"].get(s, 0) for s in self.mine.ids)
        by_signer = sum(n for by in signed.values() for who, n in by.items() if who.startswith(f"{CONTROLLER}@"))
        return {**signing_report(self.zone.records(), DEPLOYED), "project_id": self.project, "service_uid": self.session.uid, "signed": signed,
                "signatures": {"by_signer": by_signer, "in_own_sessions": own, "own_sessions": list(self.mine.ids),
                               "not_by_this_service": said["not_by_this_service"], "not_by_this_trial": sum(said["evidence"].values()) - own}}


class RemoteProducer:
    """Nothing here signs evidence: the service does, for runs of its own."""

    def __init__(self, signer: Any):
        self.signer = signer

    def produce(self, record: Mapping[str, Any]) -> dict[str, Any]:
        raise PolicyDenied("evidence is signed by the verification controller's service, for its own runs only")


def _signer_client(answer: Mapping[str, Any], who: str, project: str | None, records: Any) -> Any:
    from asmh.security import zones
    from asmh.security.project_signer import RemoteSigner
    c = answer["clients"][who]
    return RemoteSigner(tuple(answer["address"]), credential=zones.Credential(answer["ca_pem"], c["cert"], c["key"]),
                        server_name=answer["server_name"], identity=who, project_id=project, register=records)


class Broker(_Zone):
    """One trial's session with the broker service: `transport` takes the place of the provider's connection."""

    def __init__(self, *, reservation: str, project: str, budget_usd: float, prices: Mapping[str, Any], protocol_review: Mapping[str, Any] | None,
                 sessions: Path | None = None):
        from asmh.security.broker_zone import BrokerTransport
        self._ask = dict(reservation=reservation, project=project, budget_usd=budget_usd, prices=prices, protocol_review=protocol_review)
        super().__init__("broker", sessions)
        self.transport = BrokerTransport(self.session, reopen=self.renewed)

    def _open(self) -> Any:
        from asmh.security import zones
        from asmh.security.broker_zone import open_broker
        return open_broker(zones.deployment(zones.DEPLOYMENT), checkout=ROOT, **self._ask)

    def report(self, booked: Mapping[str, Any]) -> dict:
        """The broker's books of the whole trial beside the trial's own (`booked`: tests/dev/trial_accounting.provider_total). They agree
        when no session but the trial's own made a call, however small (V-ZC-04), and the broker's figure lies between what the trial booked and that without
        its calls of unknown end, which it books at their highest price while the broker may have seen what they really cost (V-XA-07)."""
        s = self.status()
        spent = s["spent_by_session"]
        own = sum(spent.get(i, 0.0) for i in self.mine.ids)
        foreign = {i: usd for i, usd in spent.items() if i not in self.mine.ids}
        upper, unsure, eps = booked["upper_usd"], booked["uncertain_usd"], 5e-6 * max(1, booked["calls"])
        return {"service_uid": self.session.uid, "calls": s["calls"], "own_sessions": list(self.mine.ids), "spent_usd": round(own, 6),
                "foreign_sessions": sorted(foreign), "not_by_this_trial_usd": round(sum(foreign.values()), 6), "booked_usd": round(upper, 6), "uncertain_usd": round(unsure, 6),
                "agrees": not foreign and upper - unsure - eps <= own <= upper + eps}


def require_whole_books(broker: Broker, booked: Mapping[str, Any] | None, *, lost: bool = False) -> None:
    """USD 0, before a paid trial goes on (V-TBB-04): the broker's books still hold what the trial paid in its earlier generations and nothing of
    another. `booked`: what the trial kept of them (earlier_generations), None in its first one. Books that name more than the trial does are
    no loss: a generation that was lost kept no figure. `lost`: there was one; then the books must know every earlier session, for nobody
    else can say what it spent (V-RAA-01)."""
    got = broker.report(booked or {"calls": 0, "upper_usd": 0.0, "uncertain_usd": 0.0})
    unknown = sorted({*got["own_sessions"]} - {*broker.status()["sessions"]})
    if lost and unknown:
        raise PolicyDenied(f"OWNER: this trial does not go on; nothing was spent: a generation of it was lost, and the broker's books do not know the "
                           f"sessions {unknown}, so what they spent is not known. {NEW_TRIAL}")
    least = got["booked_usd"] - got["uncertain_usd"]
    if got["foreign_sessions"] or got["spent_usd"] < least - 5e-6 * max(1, (booked or {}).get("calls", 0)):
        raise PolicyDenied(f"OWNER: this trial does not go on; nothing was spent: the broker's books name USD {got['spent_usd']} for its sessions, the trial at "
                           f"least USD {round(least, 6)}, and other sessions of the reservation are {got['foreign_sessions'] or 'none'}. {NEW_TRIAL}")


def zones_deployed() -> bool:
    from asmh.security import zones
    return zones.DEPLOYMENT.exists()


def provider_key_places() -> list[str]:
    """Where this account still holds a provider key of its own, which the broker's separation would then not protect."""
    default = Path.home() / ".config/asmh/anthropic-api-key"
    files = {str(p) for p in (default, Path(os.environ.get("ASMH_MODEL_KEY_FILE") or default)) if os.path.lexists(p)}
    return sorted(files) + [f"${n}" for n in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN") if os.environ.get(n)]


def with_deployed_keys(use: Callable[[Any], Any]) -> Any:
    """`use(port to the wrapping keys)` in a session for the operations project alone, before a trial opens; `use(None)` without a deployment."""
    from asmh.security import zones
    from asmh.security.api import session_keys
    if not zones_deployed():
        return use(None)
    session = zones.ServiceSession("signer", {"project": None, "lifecycle": [operations_project()]}, doc=zones.deployment(zones.DEPLOYMENT), checkout=ROOT)
    try:
        return use(session_keys(session))
    finally:
        session.close()


def _signer_answers(session: Any, project: str) -> None:
    """One request over the real connection, which the signer must refuse: address, certificates and service work (V-XA-01)."""
    try:
        _signer_client(session.answer, LIFECYCLE, project, None).sign(LIFECYCLE, b"{}", "application/vnd.asmh.look")
    except (PolicyDenied, ValidationError):
        return
    raise PolicyDenied("the signer service signed what is no evidence record")


def _broker_answers(session: Any) -> None:
    import http.client

    from asmh.security.zones import Credential
    a = session.answer
    conn = http.client.HTTPSConnection(*a["address"], timeout=30, context=Credential(a["ca_pem"], a["client"]["cert"], a["client"]["key"]).context)
    try:
        conn.request("GET", "/")
        if conn.getresponse().status != 501:                              # it takes POST only
            raise PolicyDenied("the broker service answers a GET")
    finally:
        conn.close()


def look_at_controller() -> Any:
    """A session with the verification controller's service that has nothing verified."""
    from asmh.security import zones
    return zones.ServiceSession("controller", {"project": None, "harness_version": HARNESS_VERSION}, doc=zones.deployment(zones.DEPLOYMENT),
                                checkout=ROOT)


def look(name: str, **what: Any) -> Any:
    """One question to the verification controller's service that needs no project."""
    from asmh.security.api import CallClient
    from asmh.verify.api import VerificationService
    session = look_at_controller()
    try:
        return VerificationService(CallClient(session), "").ask(name, **what)
    finally:
        session.close()


class ServiceExecutor:
    """Where the verification controller's service runs candidates, as the service itself says it over its real connection."""

    def __init__(self, session: Any = None):
        from asmh.security.api import CallClient
        from asmh.verify.api import VerificationService
        own = look_at_controller() if session is None else None
        try:
            self._identity = VerificationService(CallClient(session or own), "").executor.identity()
        finally:
            if own is not None:
                own.close()

    def identity(self) -> dict[str, Any]:
        return dict(self._identity)


def _controller_answers(session: Any) -> None:
    from asmh.verify.product_vm import MICROVM
    from asmh.verify.service import ExecutorUnavailable
    try:
        ran = ServiceExecutor(session).identity().get("isolation")
    except ExecutorUnavailable as e:
        raise Unavailable(str(e)) from None
    if not session.answer["qa_signers"]:
        raise PolicyDenied("it knows no register of QA signers, so it would run a product under anybody's manifest")
    if ran != MICROVM:
        raise PolicyDenied(f"it runs candidates as {ran}, not in microVMs")


def require_zones(*, reservation: str, budget_usd: float, prices: Mapping[str, Any], protocol_review: Mapping[str, Any] | None,
                  allowance_usd: float | None = None) -> dict:
    """USD 0, before a protected trial opens: signer, verification controller and broker run this checkout's code under users of their own, this account cannot
    reach their keys, has none of the known ways to root and holds no provider key itself; the broker would take these prices, this
    budget and the owner's protocol, and has the rest of the budget left; the controller runs candidates in microVMs; and all three answer
    over their real connections. `budget_usd` is the whole trial's, as the broker keeps it over all generations (V-P1B-01); `allowance_usd`
    what this one may spend, which must be left there too."""
    from asmh.evals.protocol import project_of
    from asmh.security import zones
    from asmh.security.broker_zone import open_broker
    problems = zones.separation_problems(zones.DEPLOYMENT, checkout=ROOT)
    problems += [f"this account still holds a provider key ({p}): only the broker keeps it" for p in provider_key_places()]
    uids: dict[str, int] = {}
    if not problems:
        doc, operations = zones.deployment(zones.DEPLOYMENT), operations_project()
        for name, ask, answers in (
                ("signer", lambda: zones.ServiceSession("signer", {"project": None, "lifecycle": [operations]}, doc=doc, checkout=ROOT),
                 lambda s: _signer_answers(s, operations)),
                ("controller", look_at_controller, _controller_answers),
                ("broker", lambda: open_broker(doc, reservation=reservation, project=project_of(reservation), budget_usd=budget_usd, prices=prices,
                                               protocol_review=protocol_review, look=True, checkout=ROOT), _broker_answers)):
            try:
                session = ask()
            except AsmhError as e:
                problems.append(str(e))
                continue
            uids[name] = session.uid
            if name == "broker" and not session.answer["upstream"]:
                problems.append("the broker service does not speak with the provider: a stand-in answers")
            if name == "broker" and (left := session.answer["limit_usd"] - session.answer["spent_usd"]) < (allowance_usd or 0.0) - 1e-4:
                problems.append(f"the broker's books leave USD {left:.4f} of this trial's budget, and this generation wants USD {allowance_usd}: "
                                f"start it again with a budget of at most USD {math.floor(left * 100 + 1e-6) / 100:.2f}")
            try:
                answers(session)
            except (AsmhError, OSError) as e:
                problems.append(f"the {name} service opens a session but does not serve it: {type(e).__name__}: {e}")
            session.close()
    out = {"problems": problems, "trial_uid": os.geteuid(), "service_uids": uids}
    print(f"SEPARATION OF SIGNER, CONTROLLER AND BROKER ({reservation}): {json.dumps(out, sort_keys=True)}", flush=True)
    if problems:
        raise PolicyDenied("signer, verification controller and broker are not separated from this account; nothing was opened or spent: " + "; ".join(problems),
                           issues=problems)
    return out


def require_sandbox_proof(commit: str, *, ask: Callable[[str], Any] | None = None) -> dict:
    """USD 0, before a protected trial opens: the newest finished run of the role sandbox workflow for exactly this commit passed (every
    role of the matrix in a microVM of its own; no sandbox reaches the signer). GitHub says so; no answer is no proof."""
    url = f"https://api.github.com/repos/{REPOSITORY}/actions/workflows/{Path(SANDBOX_WORKFLOW).name}/runs?head_sha={commit}&per_page=100"
    try:
        runs = (ask or _github)(url)["workflow_runs"]
    except Exception as e:  # noqa: BLE001 - whatever stops the question: the proof is not there, and the trial does not open
        raise Unavailable(f"GitHub does not say whether the role sandboxes held for {commit[:12]} ({type(e).__name__}); nothing was opened "
                          "or spent: try again") from e
    mine = [r for r in runs if r["head_sha"] == commit and r["path"].split("@")[0] == SANDBOX_WORKFLOW and
            r["head_repository"]["full_name"] == REPOSITORY and r["status"] == "completed"]
    newest = max(mine, key=lambda r: (r["run_number"], r["run_attempt"]), default=None)
    out = {"commit": commit, "workflow": SANDBOX_WORKFLOW, "run": newest and newest["id"], "conclusion": newest and newest["conclusion"]}
    print(f"ROLE SANDBOX PROOF: {json.dumps(out, sort_keys=True)}", flush=True)
    if out["conclusion"] != "success":
        raise PolicyDenied(f"the role sandboxes were not shown to hold for commit {commit[:12]} (run {out['run']}: {out['conclusion']}); nothing "
                           "was opened or spent: run the workflow kvm-role-sandbox for this commit first")
    return out


def _github(url: str) -> Any:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"accept": "application/vnd.github+json"}), timeout=30) as r:
        return json.loads(r.read(20_000_000))


def protected_prechecks(*, reservation: str, budget_usd: float, allowance_usd: float, prices: Mapping[str, Any], protocol: Any) -> dict:
    """Everything of decision 12 that is asked before a protected trial opens, cheapest first; for the trial's report. The two amounts: require_zones."""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    return {"separation": require_zones(reservation=reservation, budget_usd=budget_usd, allowance_usd=allowance_usd, prices=prices,
                                        protocol_review=getattr(protocol, "record", None)),
            "sandbox_proof": require_sandbox_proof(commit), "security_boundaries": demonstrate_boundaries()}


def signing_report(records: Sequence[Mapping[str, Any]], mode: str) -> dict:
    """Which key identities signed the evidence of this run, for its report: public facts only."""
    return {"mode": mode, "keys": sorted(({k: r.get(k) for k in ("identity", "project_id", "keyid", "status")} for r in records),
                                         key=lambda r: (str(r["project_id"]), str(r["identity"]), str(r["keyid"])))}


def evidence_problems(report: Mapping) -> list[str]:
    """Why the evidence of a finished protected trial is not accepted (empty: it may be): its signer, the shown limits, the
    owner's own data admission (decision 21) and protocol (4) and, for a paid one, the verifier's qualification (5)."""
    out = []
    signing = report.get("evidence_signing") or {}
    keys = {(k["identity"], k["project_id"]) for k in signing.get("keys") or () if k.get("status") == "ACTIVE"}
    if signing.get("mode") != DEPLOYED or (CONTROLLER, signing.get("project_id")) not in keys:
        out.append(f"the evidence was not signed by the deployed signer with a key of this project ({signing.get('mode')})")
    if signing.get("mode") == DEPLOYED and (problem := signature_problem(signing.get("signatures") or {})):
        out.append(problem)
    if (report.get("separation") or {}).get("problems") != []:
        out.append("signer, verification controller and broker were not shown to be separated from the trial's account")
    proof = report.get("sandbox_proof") or {}
    if proof.get("conclusion") != "success" or not proof.get("commit") or report.get("commit") not in (None, proof["commit"]):
        out.append(f"the role sandboxes were not shown to hold for this commit ({proof.get('commit')}: {proof.get('conclusion')})")
    if report.get("model_calls") and (report.get("broker") or {}).get("agrees") is not True:
        out.append(f"the paid calls did not go through the broker, or its books differ from the trial's ({report.get('broker')})")
    if (report.get("security_boundaries") or {}).get("verdict") != "PASS":
        out.append("the limits of signer, broker and egress proxy were not shown on this host before the run")
    admission = report.get("data_admission") or {}
    if admission.get("key") != "GOVERNANCE" or admission.get("problems") != []:
        out.append(f"the project's data were not admitted by an owner of the governance register ({admission.get('key')})")
    if (report.get("protocol_review") or {}).get("key") != "GOVERNANCE":
        out.append("a protected run without the owner's signed evaluation protocol")
    if report.get("model_calls") and not (report.get("verifier_qualification") or {}).get("in_force"):
        out.append("a paid protected run without a verifier qualification in force (FR-VR-19)")
    return out


def demonstrate_boundaries() -> dict:
    """USD 0, before a protected trial opens: the acceptance tests of the signer zone, the secret broker and the egress proxy on this
    host and checkout, in a process that knows nothing of the trial. A test that is skipped shows nothing, so it counts as a failure."""
    env = {k: v for k, v in launchers_environment().items() if not k.startswith(("ASMH_", "GITHUB_", "RUNNER_", "PYTEST_"))}
    with workdirs.held("boundaries") as d:
        xml = d / "junit.xml"
        done = subprocess.run(same_launcher("pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={d}/t", f"--junitxml={xml}",
                                            *BOUNDARY_TESTS), cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=900)
        try:
            cases = list(ET.parse(xml).getroot().iter("testcase"))
        except (OSError, ET.ParseError):
            cases = []
    bad = sorted(c.get("name", "?") for c in cases if any(c.find(k) is not None for k in ("failure", "error", "skipped")))
    files = {t for t in BOUNDARY_TESTS if any(c.get("classname", "").endswith(Path(t).stem) for c in cases)}
    ok = done.returncode == 0 and not bad and files == set(BOUNDARY_TESTS)
    out = {"verdict": "PASS" if ok else "FAIL", "tests": len(cases), "not_passed": bad, "files": sorted(files), "exit": done.returncode}
    print(f"SECURITY BOUNDARIES: {json.dumps(out, sort_keys=True)}", flush=True)
    if not ok:
        raise PolicyDenied("signer, broker and egress proxy did not hold on this host; nothing was opened or spent: "
                           + (", ".join(bad) or done.stdout.decode(errors="replace")[-300:]))
    return out


def require_qualified_verifier(executor: Any, status: Mapping | None = None) -> dict:
    """E07 (owner decision 5): refused until the owner's signed result on the held-out suite is in force for exactly this verifier and
    executor. Asked before the trial opens and again on the composed plane, just before its first call."""
    from tests.dev.acceptance_run import verifier_qualification
    status = dict(verifier_qualification(executor) if status is None else status)
    if status.get("in_force") is not True:
        raise PolicyDenied("the paid protected trial needs a verifier qualified on the owner's held-out suite (FR-VR-19); no provider "
                           "call was made: " + "; ".join(status.get("problems") or ["no qualification in force"]),
                           issues=list(status.get("problems") or []))
    return status
