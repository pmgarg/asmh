"""What a PROTECTED trial (E07 and the free run that rehearses it) needs beyond a development run (owner decisions of 2026-12-27, numbers
5 and 12; FR-VR-19, NFR-SE-08, LLD C19.3):

* **Evidence is signed by the deployed signer zone**, never by the test fixtures' keys: `asmh.security.signer_deploy serve` as a process
  of its own, one key per project and identity, every key encrypted with a password only the zone's KMS releases. The zone's state lies
  on the runner's custody volume, apart from the trial's data. The trial holds client certificates for exactly two scopes: the
  verification controller for the trial's project, the lifecycle manager for the operations project (deletion proofs).
* **The limits of signer, broker and egress proxy are shown on this host** (:func:`demonstrate_boundaries`), with synthetic projects and
  secrets, before the trial opens. Phase 1's agent runs have no egress route and no credential grant, so broker and proxy are not part of
  the trial itself; their boots inside microVMs are the kvm-role-sandbox workflow's.
* **E07 starts only with a verifier qualified on the owner's held-out suite** (:func:`require_qualified_verifier`). A free run starts
  without it and says so.

What it trusts: the custody volume's files (written by the runner's account), the trust policy of the approved-policy register, and for the
qualification the protected governance ref. It does not separate the zone from the runner's own account: a person or process with that
account can read both. No sandbox has it."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, Unavailable, workdirs

ROOT = Path(__file__).resolve().parents[2]
TRUST_FILE = ROOT / "governance" / "policies" / "asmh-trust-policy-v3.json"
CONTROLLER, LIFECYCLE = "asmh-verification-controller", "asmh-lifecycle-manager"
DEPLOYED, TEST_KEYS = "DEPLOYED_SIGNER", "TEST_KEYS:labelled-development-run"
BOUNDARY_TESTS = ("tests/dev/test_signer_deploy.py", "tests/dev/test_egress_proxy.py")
START_WAIT_S = 120.0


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


def zone_state(name: str) -> tuple[Path, str]:
    """(the zone's directory for the trial `name`, the operations project), from the owner's data-protection file."""
    from asmh.evals import deployment as D
    doc, problems = D.data_protection_config_problems(os.environ.get(D.DATA_PROTECTION_ENV), checkout=ROOT)
    if problems:
        raise PolicyDenied("a protected trial signs its evidence with the deployed signer, whose keys lie on the owner's custody volume; "
                           "no provider call was made: " + "; ".join(problems), issues=list(problems))
    return Path(doc["kms_custody_root"]) / f"signer-{name}", doc[D.OPERATIONS_PROJECT]


class _Clients:
    """The two client certificates as the one signer the plane's parts ask by identity; every other identity is refused."""

    def __init__(self, clients: Mapping[str, Any]):
        self.clients = dict(clients)

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        if identity not in self.clients:
            raise PolicyDenied(f"this trial holds no signer client of {identity!r}")
        return self.clients[identity].sign(identity, payload, payload_type)

    def public_keys(self) -> list[dict[str, Any]]:
        return self.clients[CONTROLLER].public_keys()


class SignerZone:
    """The signer zone of one trial. It ends with this process, also when this process is killed (`--until-stdin-closes`)."""

    def __init__(self, state: Path, *, project: str, operations: str):
        from asmh.security.project_signer import RemoteSigner
        from asmh.security.signer import verified_trust_policy
        from asmh.thread.api import EvidenceProducer, EvidenceVerifier, register_file
        from asmh.security.api import LiveKeyRegister
        self.state, self.project = Path(state), project
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        ready = self.state / "ready.json"
        ready.unlink(missing_ok=True)
        policy = verified_trust_policy(json.loads(TRUST_FILE.read_text(encoding="utf-8")))
        with open(self.state / "zone.log", "ab") as log:
            self.proc = subprocess.Popen(
                same_launcher("asmh.security.signer_deploy", "serve", "--state", str(self.state), "--trust-policy", str(TRUST_FILE),
                              "--client", f"{CONTROLLER}@{project}", "--client", f"{LIFECYCLE}@{operations}", "--until-stdin-closes"),
                cwd=ROOT, stdin=subprocess.PIPE, stdout=log, stderr=log, start_new_session=True)
        try:
            until = time.monotonic() + START_WAIT_S
            while not ready.exists():
                if self.proc.poll() is not None or time.monotonic() > until:
                    raise Unavailable(f"the signer zone did not start (exit {self.proc.poll()}); its log is {self.state / 'zone.log'}")
                time.sleep(0.1)
            doc = json.loads(ready.read_text(encoding="utf-8"))
            if doc["pid"] != self.proc.pid:
                raise PolicyDenied("another process answers as this trial's signer zone")
            if doc["without_active_key"]:
                raise PolicyDenied(f"the signer zone has no active key for {doc['without_active_key']}: revoked or retired")
        except BaseException:
            self.close()
            raise
        records = register_file(doc["key_register"])
        clients = {who: RemoteSigner(tuple(doc["address"]), client_dir=Path(doc["clients"][who]), server_name=doc["server_name"],
                                     identity=who, project_id=pid, register=records)
                   for who, pid in ((CONTROLLER, project), (LIFECYCLE, operations))}
        self.producer = EvidenceProducer(_Clients(clients))
        self.verifier = EvidenceVerifier(policy, LiveKeyRegister(records), security_approvers=(), require_project_keys=True)
        self.records = records

    def close(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=30)

    def report(self) -> dict:
        return {**signing_report(self.records(), DEPLOYED), "project_id": self.project}


def signing_report(records: Sequence[Mapping[str, Any]], mode: str) -> dict:
    """Which key identities signed the evidence of this run, for its report: public facts only."""
    return {"mode": mode, "keys": sorted(({k: r.get(k) for k in ("identity", "project_id", "keyid", "status")} for r in records),
                                         key=lambda r: (str(r["project_id"]), str(r["identity"]), str(r["keyid"])))}


def evidence_problems(report: Mapping) -> list[str]:
    """Why the evidence of a finished protected trial is not accepted (empty: it may be): its signer, the shown limits, the
    owner's own data admission (decision 21) and, for a paid one, the verifier's qualification (5) and the owner's protocol (4)."""
    out = []
    signing = report.get("evidence_signing") or {}
    keys = {(k["identity"], k["project_id"]) for k in signing.get("keys") or () if k.get("status") == "ACTIVE"}
    if signing.get("mode") != DEPLOYED or (CONTROLLER, signing.get("project_id")) not in keys:
        out.append(f"the evidence was not signed by the deployed signer with a key of this project ({signing.get('mode')})")
    if (report.get("security_boundaries") or {}).get("verdict") != "PASS":
        out.append("the limits of signer, broker and egress proxy were not shown on this host before the run")
    admission = report.get("data_admission") or {}
    if admission.get("key") != "GOVERNANCE" or admission.get("problems") != []:
        out.append(f"the project's data were not admitted by an owner of the governance register ({admission.get('key')})")
    if report.get("model_calls") and (report.get("protocol_review") or {}).get("key") != "GOVERNANCE":
        out.append("a paid protected run without the owner's signed evaluation protocol")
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
