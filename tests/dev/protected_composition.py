"""What a PROTECTED trial (E07 and the free run that rehearses it) needs beyond a development run (owner decisions of 2026-12-27, numbers
5 and 12; HLD section 8; FR-VR-19, NFR-SE-03, NFR-SE-08, LLD C19.2, C19.3):

* **Evidence is signed by the signer service**, which runs under its own operating system user (asmh/security/zones.py), never by the test
  fixtures' keys. The trial holds certificates for exactly two scopes (the verification controller for the trial's project, the lifecycle
  manager for the operations project and the trial's own, whose deletion proofs it signs), in memory, for as long as its session is open: :class:`SignerZone`.
* **The provider's key and the connection to the provider are the broker service's**, under a user of its own: :class:`Broker`. The trial
  sends its calls through it; both keep books, which must agree.
* **The separation is asked for on this host** (:func:`require_zones`) and **the limits of signer, broker and egress proxy are shown**
  (:func:`demonstrate_boundaries`) before the trial opens; that the role sandboxes hold was shown for exactly this commit
  (:func:`require_sandbox_proof`).
* **E07 starts only with a verifier qualified on the owner's held-out suite** (:func:`require_qualified_verifier`). A free run starts
  without it and says so.

What it trusts: root and the two service users of this host (deployment file, services' code, register, books), the trust policy of the
approved-policy register, GitHub's record of the sandbox workflow, and for the qualification the protected governance ref. What it does not
separate: the trial's process is the control plane and holds the controller's certificate while it runs. Another program of the runner's
account cannot use that session, but can open one of its own when none is held; its signatures then count for a session that is not the
trial's, and the evidence is not accepted (:func:`evidence_problems`), unless that program also writes its session into the trial's state."""
from __future__ import annotations

import json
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


def operations_project() -> str:
    """The project of the lifecycle manager's records, from the owner's data-protection file."""
    from asmh.evals import deployment as D
    doc, problems = D.data_protection_config_problems(os.environ.get(D.DATA_PROTECTION_ENV), checkout=ROOT)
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

    def add(self, session: str) -> None:
        with self._one_writer:
            self.ids = [*self.ids, session]
            if self.path is not None:
                write_text_atomic(self.path, json.dumps({**self._read(), self.service: self.ids}, sort_keys=True))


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
    """The two client certificates as the one signer the plane's parts ask by identity; every other identity is refused. Counts what the
    trial's project had signed here."""

    def __init__(self, zone: "SignerZone"):
        self._zone, self.clients, self.made, self._lock = zone, {}, 0, threading.Lock()

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        if identity not in self.clients:
            raise PolicyDenied(f"this trial holds no signer client of {identity!r}")
        session = self._zone.session
        try:
            envelope = self.clients[identity].sign(identity, payload, payload_type)
        except (Unavailable, OSError):                                    # asked again once: a signature whose answer was lost harms nothing
            self._zone.renewed(session)
            envelope = self.clients[identity].sign(identity, payload, payload_type)
        if identity == CONTROLLER:
            with self._lock:
                self.made += 1
        return envelope

    def public_keys(self) -> list[dict[str, Any]]:
        return self.clients[CONTROLLER].public_keys()


class SignerZone(_Zone):
    """One trial's session with the signer service. `sessions`: the file with the trial's own sessions of all generations. The session
    ends with this process, also when this process is killed."""

    def __init__(self, *, project: str, operations: str, sessions: Path | None = None):
        from asmh.security.api import LiveKeyRegister
        from asmh.security.signer import verified_trust_policy
        from asmh.thread.api import EvidenceProducer, EvidenceVerifier
        policy = verified_trust_policy(json.loads(TRUST_FILE.read_text(encoding="utf-8")))
        self.project, self.operations, self.signer = project, operations, _Clients(self)
        super().__init__("signer", sessions)
        self.producer = EvidenceProducer(self.signer)
        self.verifier = EvidenceVerifier(policy, LiveKeyRegister(self.records), security_approvers=(), require_project_keys=True)

    def _open(self) -> Any:
        from asmh.security import zones
        return zones.ServiceSession("signer", {"project": self.project, "lifecycle": [self.operations, self.project]},
                                    doc=zones.deployment(zones.DEPLOYMENT), checkout=ROOT)

    def _take(self, session: Any) -> None:
        from asmh.thread.api import register_file
        try:
            super()._take(session)
            self.records = register_file(session.answer["register"])
            self.signer.clients = {CONTROLLER: _signer_client(session.answer, CONTROLLER, self.project, self.records),
                                   LIFECYCLE: _signer_client(session.answer, LIFECYCLE, None, self.records)}
        except BaseException:
            session.close()
            raise

    def report(self) -> dict:
        """The keys that signed for this trial's project by the service's own count, and whether that is what the trial asked for: every
        signature of the project, whoever asked for it, was made in one of the trial's own sessions."""
        signed = self.status()["signed"]
        own = sum(n for s in self.mine.ids for who, n in signed.get(s, {}).items() if who.startswith(f"{CONTROLLER}@"))
        foreign = {s: n for s, n in signed.items() if s not in self.mine.ids}
        return {**signing_report(self.records(), DEPLOYED), "project_id": self.project, "service_uid": self.session.uid, "signed": signed,
                "signatures": {"made": self.signer.made, "in_own_sessions": own, "own_sessions": list(self.mine.ids),
                               "not_by_this_trial": sum(sum(n.values()) for n in foreign.values())}}


def _signer_client(answer: Mapping[str, Any], who: str, project: str | None, records: Any) -> Any:
    from asmh.security import zones
    from asmh.security.project_signer import RemoteSigner
    c = answer["clients"][who]
    return RemoteSigner(tuple(answer["address"]), credential=zones.Credential(answer["ca_pem"], c["cert"], c["key"]),
                        server_name=answer["server_name"], identity=who, project_id=project, register=records)


class Broker(_Zone):
    """One trial's session with the broker service: `transport` takes the place of the provider's connection."""

    def __init__(self, *, reservation: str, budget_usd: float, prices: Mapping[str, Any], protocol_review: Mapping[str, Any] | None,
                 sessions: Path | None = None):
        from asmh.security.broker_zone import BrokerTransport
        self._ask = dict(reservation=reservation, budget_usd=budget_usd, prices=prices, protocol_review=protocol_review)
        super().__init__("broker", sessions)
        self.transport = BrokerTransport(self.session, reopen=self.renewed)

    def _open(self) -> Any:
        from asmh.security import zones
        from asmh.security.broker_zone import open_broker
        return open_broker(zones.deployment(zones.DEPLOYMENT), checkout=ROOT, **self._ask)

    def report(self, booked: Mapping[str, Any]) -> dict:
        """The broker's books of the whole trial beside the trial's own (`booked`: tests/dev/trial_accounting.provider_total). They agree
        when nothing was spent outside the trial's sessions and the broker's figure lies between what the trial booked and that without
        its calls of unknown end, which it books at their highest price while the broker may have seen what they really cost (V-XA-07)."""
        s = self.status()
        spent = s["spent_by_session"]
        own = sum(spent.get(i, 0.0) for i in self.mine.ids)
        foreign = sum(spent.values()) - own
        upper, unsure, eps = booked["upper_usd"], booked["uncertain_usd"], 5e-6 * max(1, booked["calls"])
        return {"service_uid": self.session.uid, "calls": s["calls"], "own_sessions": list(self.mine.ids), "spent_usd": round(own, 6),
                "not_by_this_trial_usd": round(foreign, 6), "booked_usd": round(upper, 6), "uncertain_usd": round(unsure, 6),
                "agrees": foreign < eps and upper - unsure - eps <= own <= upper + eps}


def zones_deployed() -> bool:
    from asmh.security import zones
    return zones.DEPLOYMENT.exists()


def provider_key_places() -> list[str]:
    """Where this account still holds a provider key of its own, which the broker's separation would then not protect."""
    default = Path.home() / ".config/asmh/anthropic-api-key"
    files = {str(p) for p in (default, Path(os.environ.get("ASMH_MODEL_KEY_FILE") or default)) if os.path.lexists(p)}
    return sorted(files) + [f"${n}" for n in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN") if os.environ.get(n)]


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


def require_zones(*, reservation: str, budget_usd: float, prices: Mapping[str, Any], protocol_review: Mapping[str, Any] | None) -> dict:
    """USD 0, before a protected trial opens: signer and broker run this checkout's code under users of their own, this account cannot
    reach their keys, has none of the known ways to root and holds no provider key itself; the broker would take these prices, this
    budget and the owner's protocol, and has the rest of the budget left; and both answer over their real connections."""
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
                ("broker", lambda: open_broker(doc, reservation=reservation, budget_usd=budget_usd, prices=prices,
                                               protocol_review=protocol_review, look=True, checkout=ROOT), _broker_answers)):
            try:
                session = ask()
            except AsmhError as e:
                problems.append(str(e))
                continue
            uids[name] = session.uid
            if name == "broker" and not session.answer["upstream"]:
                problems.append("the broker service does not speak with the provider: a stand-in answers")
            try:
                answers(session)
            except (AsmhError, OSError) as e:
                problems.append(f"the {name} service opens a session but does not serve it: {type(e).__name__}: {e}")
            session.close()
    out = {"problems": problems, "trial_uid": os.geteuid(), "service_uids": uids}
    print(f"SEPARATION OF SIGNER AND BROKER ({reservation}): {json.dumps(out, sort_keys=True)}", flush=True)
    if problems:
        raise PolicyDenied("signer and broker are not separated from this account; nothing was opened or spent: " + "; ".join(problems),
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


def protected_prechecks(*, reservation: str, budget_usd: float, prices: Mapping[str, Any], protocol: Any) -> dict:
    """Everything of decision 12 that is asked before a protected trial opens, cheapest first; for the trial's report."""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    return {"separation": require_zones(reservation=reservation, budget_usd=budget_usd, prices=prices,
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
    count = signing.get("signatures") or {}
    if signing.get("mode") == DEPLOYED and (count.get("not_by_this_trial") != 0 or not count.get("made", 1) <= count.get("in_own_sessions", 0)):
        out.append(f"the signer's count for this project is not what the trial asked it to sign ({signing.get('signatures')})")
    if (report.get("separation") or {}).get("problems") != []:
        out.append("signer and broker were not shown to be separated from the trial's account")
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
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ASMH_", "GITHUB_", "RUNNER_", "PYTEST_"))}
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
