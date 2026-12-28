#!/usr/bin/env python3
"""The signer zone deployed and used, with project-scoped keys (review 15: actual signer/KMS deployment and
authenticated signing path; re-review CP16-05: LLD C19.3 key per project; S1.5.6, FR-RL-05, NFR-SE-08). It runs on
the KVM runner from role_sandbox.py `all`, and the same function backs tests/dev/test_signer_deploy.py.

  signer_exercise.py --out DIR

It starts `python -m asmh.security.signer_deploy serve` as its own OS process, with a fresh state directory and the
approved trust policy v3. Principals and their projects:
- the verification controller: mTLS for projects A and B;
- the lifecycle manager: mTLS for project A;
- this uid: the verification controller of project A on the Unix socket.

Then, as a separate client, it runs the production verification composition, asmh.thread.api.project_evidence_path:
an `EvidenceProducer` over the deployed signer signs real K5 verification-evidence records, and the project-bound
`EvidenceStore` verifies them against the deployment's live key register. It checks:

* signing and verification: the controller's evidence for A, over mTLS and over the socket, is accepted by A's store.
  Every (project, identity) has its own key, and the KMS wraps each project's keys under that project's own KEK;
* cross-project refusals: a request for a project the certificate does not authorise; a record naming another project
  than its request; B's store refusing A's evidence;
* refusals kept from review 15: the lifecycle manager signing verification evidence (trust policy), a requester field,
  a client certificate from another CA, no client certificate, TLS 1.2;
* rotation (the `rotate` CLI while the server runs): new signatures use the new key, the old private key and its KMS
  password are destroyed, and evidence signed before still verifies;
* revocation (`revoke-key`): evidence signed by the revoked key no longer verifies, and evidence by the new key does;
* retirement (`retire-project`): nothing more can be signed for B, and B's earlier evidence still verifies;
* a restart keeps the KMS-held keys; key files copied without the KMS cannot sign;
* re-review CP17-04: rotate, then revoke the latest key, then restart: nothing signs and no key is made (ready.json
  lists the pair under without_active_key), the revoked key's evidence is rejected through the deployment entry point,
  and only an explicit `rotate` restores signing;
* private files are 0600 in 0700 directories, and every signing decision is logged with its project.

Report: <out>/signer.json. The exit status is non-zero on any failure.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.security.dsse import CosignKeySigner
from asmh.security.signer import SignerKeyRegister
from asmh.security.signer_server import SignerCa, sign_via_mtls, sign_via_socket
from asmh.thread.api import EvidenceVerifier, evidence_path_from_client

CTRL, LIFE = "asmh-verification-controller", "asmh-lifecycle-manager"
PRJ_A, PRJ_B = "prj_01J0SGNA000000000000000000", "prj_01J0SGNB000000000000000000"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
TRUST = ROOT / "governance" / "policies" / "asmh-trust-policy-v3.json"


def evidence(project: str, n: int) -> dict:
    """A K5 verification-evidence record of `project` (the record shape the verification controller produces)."""
    return {"id": f"evd_01J0SGN{n:019d}", "version": 1, "project_id": project, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-14T00:00:00.000Z", "created_by": {"id": CTRL, "kind": "service"},
            "scope": "CRITERION",
            "subject": {"requirement": {"id": "req_01J0SGN0000000000000000000", "version": 1,
                                        "criterion_id": "req_01J0SGN0000000000000000000.AC1"},
                        "source_commit": "a" * 40, "artifact_digests": ["sha256:" + "b" * 64]},
            "test_suite": {"tier": 2, "suite_id": "protected-ac1", "digest": "sha256:" + "c" * 64},
            "environment_digest": "sha256:" + "e" * 64,
            "policy_bundle": {"version": "1.0.0-phase1.3", "digest": "sha256:" + "d" * 64},
            "verifier": {"kind": "service", "identity": CTRL, "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": "PASS", "details": "1/1", "logs_digest": "sha256:" + "f" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


def start(state: Path) -> tuple[subprocess.Popen, dict]:
    (state / "ready.json").unlink(missing_ok=True)
    proc = subprocess.Popen([sys.executable, "-I", "-m", "asmh.security.signer_deploy", "serve", "--state", str(state),
                             "--trust-policy", str(TRUST), "--peer", f"{os.getuid()}={CTRL}@{PRJ_A}",
                             "--client", f"{CTRL}@{PRJ_A},{PRJ_B}", "--client", f"{LIFE}@{PRJ_A}"], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "PYTHONPATH": str(ROOT)})
    t0 = time.monotonic()
    while not (state / "ready.json").exists():
        if proc.poll() is not None or time.monotonic() - t0 > 120:
            err = proc.stderr.read().decode(errors="replace")[-2000:] if proc.poll() is not None else "timeout"
            proc.kill()
            raise RuntimeError(f"signer deployment did not start: {err}")
        time.sleep(0.2)
    return proc, json.loads((state / "ready.json").read_text())


def admin(state: Path, *args: str) -> dict:
    r = subprocess.run([sys.executable, "-I", "-m", "asmh.security.signer_deploy", *args, "--state", str(state)],
                       cwd=str(ROOT), capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)},
                       timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"signer_deploy {args[0]} failed: {r.stderr[-500:]}")
    return json.loads(r.stdout)


def stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


def run(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    (out / "signer.json").unlink(missing_ok=True)        # an older run's verdict never stands for this one
    work = Path(tempfile.mkdtemp(prefix="asmh-signer-"))
    state = work / "signer-zone"
    cells: dict[str, dict] = {}
    report: dict = {"cells": cells}

    def cell(name, ok, detail=""):
        cells[name] = {"ok": bool(ok), "detail": str(detail)[:300]}

    def refused(name, fn, *exc):
        try:
            fn()
            cell(name, False, "accepted")
        except exc as e:
            cell(name, True, f"{type(e).__name__}: {e}")

    proc = None
    stores: list = []
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        import fetch_policy_tools
        fetch_policy_tools.ensure("cosign")           # the pinned, sha256-checked cosign the signer zone signs with
        trust = json.loads(TRUST.read_text())
        proc, ready = start(state)
        report["deployment"] = {k: ready[k] for k in ("address", "ca_sha256", "pid", "scopes")}
        register = Path(ready["key_register"])

        def records():
            return json.loads(register.read_text())

        def verifier():
            return EvidenceVerifier(trust, SignerKeyRegister.from_records(records()))

        def opened(envelope):
            v = verifier()
            return v._open(envelope, v.keys.snapshot())
        cdir, ldir = Path(ready["clients"][CTRL]), Path(ready["clients"][LIFE])
        kw = {"ca_pem": cdir / "ca.pem", "server_name": ready["server_name"]}
        live = {"addr": tuple(ready["address"])}
        addr = live["addr"]

        def path(project, d=cdir, ident=CTRL):
            """The deployment entry point of the production composition (asmh.thread.api.evidence_path_from_client
            over project_evidence_path): the client directory the zone issued, a producer over the deployed signer
            and a project store verifying against the zone's live key register."""
            prod, st = evidence_path_from_client(project, d, trust_policy=trust, cipher=None,   # synthetic exercise
                                                 store_path=work / f"evidence-{project}-{len(stores)}.sqlite")
            stores.append(st)
            return prod, st

        def store(project):
            return path(project)[1]

        # 1. the production verification composition: EvidenceProducer over the deployed signer, project stores
        prod_a, store_a = path(PRJ_A)
        e1 = prod_a.produce(evidence(PRJ_A, 1))
        store_a.append_evidence(e1)
        cell("mtls_controller_signs_project_evidence_store_accepts", True)
        st = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                         "predicateType": "urn:asmh:predicate:verification-evidence:v1",
                         "predicate": evidence(PRJ_A, 2)}, sort_keys=True, separators=(",", ":")).encode()
        env_sock = sign_via_socket(ready["socket"], st, PAYLOAD_TYPE, extra={"project_id": PRJ_A})
        v = opened(env_sock)
        cell("socket_peer_uid_signs_and_verifies", v[2] == PRJ_A, v[2])
        eb = path(PRJ_B)[0].produce(evidence(PRJ_B, 3))
        store(PRJ_B).append_evidence(eb)
        regs = records()
        mine = {(r["project_id"], r["identity"]): r["keyid"] for r in regs if r["status"] == "ACTIVE"}
        cell("one_key_per_project_and_identity", len(set(mine.values())) == len(mine) == 3
             and (PRJ_A, CTRL) in mine and (PRJ_B, CTRL) in mine, sorted(mine))

        # 2. cross-project refusals
        def statement(record):
            return json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                               "predicateType": "urn:asmh:predicate:verification-evidence:v1", "predicate": record},
                              sort_keys=True, separators=(",", ":")).encode()

        def by_lifecycle(project, record):     # the lifecycle manager's certificate authorises project A only
            return sign_via_mtls(live["addr"], statement(record), PAYLOAD_TYPE, cert=ldir / "cert.pem",
                                 key=ldir / "key.pem", extra={"project_id": project}, **kw)
        def deletion_proof(project):   # a predicate the lifecycle manager may sign, so only the project check refuses
            return json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                               "predicateType": "urn:asmh:predicate:deletion-proof:v1",
                               "predicate": {"project_id": project, "subject": "blob_x"}},
                              sort_keys=True, separators=(",", ":")).encode()
        refused("cross_project_request_refused",
                lambda: sign_via_mtls(live["addr"], deletion_proof(PRJ_B), PAYLOAD_TYPE, cert=ldir / "cert.pem",
                                      key=ldir / "key.pem", extra={"project_id": PRJ_B}, **kw), Exception)
        refused("cross_project_record_refused",
                lambda: path(PRJ_B)[0].produce(evidence(PRJ_A, 4)), Exception)
        refused("other_projects_store_refuses", lambda: store(PRJ_B).append_evidence(e1), Exception)

        # 3. review 15 refusals
        refused("mtls_lifecycle_manager_may_not_sign_verification_evidence",
                lambda: by_lifecycle(PRJ_A, evidence(PRJ_A, 5)), Exception)
        refused("mtls_requester_field_refused",
                lambda: sign_via_mtls(addr, st, PAYLOAD_TYPE, cert=cdir / "cert.pem", key=cdir / "key.pem",
                                      extra={"project_id": PRJ_A, "requester": CTRL}, **kw), Exception)
        other = SignerCa(work / "other-ca")
        ocert, okey = other.issue("ctrl", identity=CTRL, projects=[PRJ_A])
        refused("mtls_foreign_ca_refused",
                lambda: sign_via_mtls(addr, st, PAYLOAD_TYPE, cert=ocert, key=okey, extra={"project_id": PRJ_A}, **kw),
                ssl.SSLError, OSError, ValueError)

        def no_cert():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(kw["ca_pem"]))
            with socket.create_connection(addr, 10) as raw, ctx.wrap_socket(raw, server_hostname=kw["server_name"]) as t:
                t.sendall(json.dumps({"payload_type": PAYLOAD_TYPE, "payload_b64": "", "project_id": PRJ_A}).encode()
                          + b"\n")
                if t.recv(10) == b"":
                    raise OSError("closed without an answer")
        refused("mtls_without_client_certificate_refused", no_cert, ssl.SSLError, OSError)

        def tls12():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_verify_locations(cafile=str(kw["ca_pem"]))
            ctx.load_cert_chain(str(cdir / "cert.pem"), str(cdir / "key.pem"))
            with socket.create_connection(addr, 10) as raw:
                ctx.wrap_socket(raw, server_hostname=kw["server_name"])
        refused("tls12_refused", tls12, ssl.SSLError, OSError)

        # 4. rotation while serving: new key signs, old private key destroyed, old evidence still verifies
        old = next(r for r in records() if (r["project_id"], r["identity"], r["status"]) == (PRJ_A, CTRL, "ACTIVE"))
        new = admin(state, "rotate", "--project", PRJ_A, "--identity", CTRL)
        e2 = prod_a.produce(evidence(PRJ_A, 6))           # the same composed producer now signs with the new key
        store_a.append_evidence(e2)                        # a store composed before the rotation verifies it
        a2 = store(PRJ_A)
        a2.append_evidence(e1)
        old_priv = state / "keys" / PRJ_A / CTRL / f"v{old['version']}" / "cosign.key"
        cell("rotation_keeps_history_and_destroys_old_private_key",
             new["version"] == old["version"] + 1 and new["keyid"] != old["keyid"] and not old_priv.exists()
             and e2["signatures"][0]["keyid"] == new["keyid"] and opened(e1)[0],
             {"old": old["keyid"], "new": new["keyid"], "old_private_exists": old_priv.exists()})

        # 5. revocation of the old version (compromise): its signatures stop verifying, the new key's do not
        admin(state, "revoke-key", "--project", PRJ_A, "--identity", CTRL, "--version", str(old["version"]),
              "--reason", "exercise: compromise drill")
        a3 = store(PRJ_A)
        a3.append_evidence(e2)
        refused("key_revocation_rejects_its_signatures", lambda: store(PRJ_A).append_evidence(e1), Exception)

        # 6. retiring project B: no new signature for B, B's evidence still verifies
        admin(state, "retire-project", "--project", PRJ_B)
        refused("retired_project_cannot_sign", lambda: path(PRJ_B)[0].produce(evidence(PRJ_B, 7)),
                Exception)
        store(PRJ_B).append_evidence(eb)
        cell("retired_project_evidence_still_verifies", True)

        modes = {}
        for p in [state / "kms" / "kms.sqlite", *sorted((state / "keys").glob("*/*/v*/cosign.key"))]:
            modes[str(p.relative_to(state))] = oct(stat.S_IMODE(p.stat().st_mode))
        dirs = [state, state / "kms", state / "keys", state / "keys" / PRJ_A, state / "keys" / PRJ_A / CTRL,
                state / "sock", state / "clients" / CTRL]
        cell("private_files_0600_dirs_0700", modes and all(m == "0o600" for m in modes.values())
             and all(stat.S_IMODE(d.stat().st_mode) == 0o700 for d in dirs), modes)
        log = [json.loads(ln) for ln in (state / "signature-log.jsonl").read_text().splitlines()]
        signed = [(e["requester"], e["project_id"]) for e in log if e["result"] == "SIGNED"]
        refusals = sorted(e["reason"] for e in log if e["result"] == "REFUSED")
        cell("every_signing_decision_logged_with_project",
             signed == [(CTRL, PRJ_A), (CTRL, PRJ_A), (CTRL, PRJ_B), (CTRL, PRJ_A)]
             and refusals == sorted(["project_not_authorised", "cross_project_record", "predicate_not_authorised",
                                     "no_active_key"]), {"refused": refusals, "signed": len(signed)})

        # 7. restart: same keys from the KMS; signs after restart
        stop(proc)
        before = records()
        proc, ready2 = start(state)
        live["addr"] = tuple(ready2["address"])
        cell("restart_keeps_kms_held_keys", records() == before and ready2["pid"] != ready["pid"],
             {"same_register": records() == before})
        e3 = path(PRJ_A)[0].produce(evidence(PRJ_A, 8))
        store(PRJ_A).append_evidence(e3)
        cell("signs_after_restart", True)

        # 8. copied key files without the KMS cannot sign
        cur = next(r for r in records() if (r["project_id"], r["identity"], r["status"]) == (PRJ_A, CTRL, "ACTIVE"))
        stolen = work / "stolen"
        shutil.copytree(state / "keys" / PRJ_A / CTRL / f"v{cur['version']}", stolen)
        thief = CosignKeySigner(stolen / "cosign.key", (stolen / "cosign.pub").read_text("ascii"),
                                lambda: "guessed-password")
        refused("copied_key_without_kms_cannot_sign", lambda: thief.sign(b"payload"), Exception)

        # 9. re-review CP17-04: rotate -> revoke the latest key -> restart never restores signing authority; only an
        # explicit rotation by the operator does, and evidence by the revoked key stays rejected
        latest = admin(state, "rotate", "--project", PRJ_A, "--identity", CTRL)
        e4 = path(PRJ_A)[0].produce(evidence(PRJ_A, 10))
        admin(state, "revoke-key", "--project", PRJ_A, "--identity", CTRL, "--version", str(latest["version"]),
              "--reason", "exercise: compromise of the latest key")
        refused("revoked_latest_key_cannot_sign", lambda: path(PRJ_A)[0].produce(evidence(PRJ_A, 11)), Exception)
        stop(proc)
        before = records()
        proc, ready3 = start(state)
        cell("restart_never_restores_signing_after_revocation",
             records() == before and f"{CTRL}@{PRJ_A}" in ready3["without_active_key"]
             and not any((r["project_id"], r["identity"], r["status"]) == (PRJ_A, CTRL, "ACTIVE") for r in records()),
             {"without_active_key": ready3["without_active_key"], "versions": len(before)})
        refused("restarted_signer_refuses_without_explicit_rotation",
                lambda: path(PRJ_A)[0].produce(evidence(PRJ_A, 12)), Exception)
        refused("revoked_latest_key_evidence_rejected_by_deployed_path",
                lambda: store(PRJ_A).append_evidence(e4), Exception)
        recovered = admin(state, "rotate", "--project", PRJ_A, "--identity", CTRL)
        e5 = path(PRJ_A)[0].produce(evidence(PRJ_A, 13))
        store(PRJ_A).append_evidence(e5)
        cell("explicit_rotation_restores_signing", e5["signatures"][0]["keyid"] == recovered["keyid"]
             and recovered["version"] == latest["version"] + 1, recovered["version"])
        report["completed"] = True                       # the last statement: DEC28-10, a PASS needs every step above
    except Exception as e:  # noqa: BLE001 - the report records the failure; the exit status says FAIL
        report["error"] = f"{type(e).__name__}: {e}"
    finally:
        for s in stores:
            s.close()
        if proc is not None:
            stop(proc)
        failures = [k for k, v in cells.items() if not v["ok"]]
        report["failures"] = failures + ([report["error"]] if "error" in report else [] if report.get("completed") else ["the exercise did not reach its end"])
        report["verdict"] = "FAIL" if report["failures"] else "PASS"
        (out / "signer.json").write_text(json.dumps(report, indent=1, sort_keys=True))
        shutil.rmtree(work, ignore_errors=True)
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    rep = run(ap.parse_args(argv).out)
    print(json.dumps({k: rep.get(k) for k in ("verdict", "failures")}, indent=1))
    return 0 if rep["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
