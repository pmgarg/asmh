#!/usr/bin/env python3
"""The signer zone deployed and used (review 15: actual signer/KMS deployment and authenticated signing path; S1.5.6,
FR-RL-05, NFR-SE-08). It runs on the KVM runner from role_sandbox.py `all`, and the same function backs
tests/dev/test_signer_deploy.py.

  signer_exercise.py --out DIR

It starts `python -m asmh.security.signer_deploy serve` as its own OS process, with a fresh state directory, the
approved trust policy v3, mTLS client certificates for the verification controller and the lifecycle manager, and
this uid mapped to the verification controller on the Unix socket. Then, as a separate client process, it checks:

* the verification controller signs verification evidence over mTLS and over the socket, and each envelope verifies
  against the deployment's published public key for that identity;
* refused: the lifecycle manager signing verification evidence (trust policy), a requester field (refused before the signing
  service), a client certificate from another CA, no client certificate, TLS 1.2;
* restarting the deployment keeps the same keys (the KMS releases the same passwords), so evidence signed before the
  restart still verifies;
* the key files copied without the KMS cannot sign (wrong password: cosign refuses);
* the private key files and the KMS file are 0600 in 0700 directories, and the signature log has one entry per
  signing decision (two signed, one refused by the trust policy).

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
from asmh.security.dsse import CosignKeySigner, key_id, verify_envelope
from asmh.security.signer import SignerKeyRegister
from asmh.security.signer_server import SignerCa, sign_via_mtls, sign_via_socket

CTRL, LIFE = "asmh-verification-controller", "asmh-lifecycle-manager"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                        "predicateType": "urn:asmh:predicate:verification-evidence:v1",
                        "predicate": {"environment_digest": "sha256:" + "e" * 64}}).encode()
TRUST = ROOT / "governance" / "policies" / "asmh-trust-policy-v3.json"


def start(state: Path) -> tuple[subprocess.Popen, dict]:
    (state / "ready.json").unlink(missing_ok=True)
    proc = subprocess.Popen([sys.executable, "-I", "-m", "asmh.security.signer_deploy", "serve", "--state", str(state),
                             "--trust-policy", str(TRUST), "--peer", f"{os.getuid()}={CTRL}", "--client", CTRL,
                             "--client", LIFE], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, "PYTHONPATH": str(ROOT)})
    t0 = time.monotonic()
    while not (state / "ready.json").exists():
        if proc.poll() is not None or time.monotonic() - t0 > 120:
            err = proc.stderr.read().decode(errors="replace")[-2000:] if proc.poll() is not None else "timeout"
            proc.kill()
            raise RuntimeError(f"signer deployment did not start: {err}")
        time.sleep(0.2)
    return proc, json.loads((state / "ready.json").read_text())


def stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


def run(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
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
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        import fetch_policy_tools
        fetch_policy_tools.ensure("cosign")           # the pinned, sha256-checked cosign the signer zone signs with
        proc, ready = start(state)
        report["deployment"] = {k: ready[k] for k in ("address", "ca_sha256", "public_key_sha256", "pid")}
        keys = dict(ready["public_keys"])
        SignerKeyRegister.from_records([{"identity": i, "keyid": key_id(pem), "public_key_pem": pem}
                                        for i, pem in keys.items()])          # the register a verifier would load
        cdir, ldir = Path(ready["clients"][CTRL]), Path(ready["clients"][LIFE])
        kw = {"ca_pem": cdir / "ca.pem", "server_name": ready["server_name"]}
        addr = tuple(ready["address"])

        def verified_as(env, identity):
            v = verify_envelope(env, {key_id(keys[identity]): keys[identity]})
            return len(v.keyids) == 1

        env_tls = sign_via_mtls(addr, STATEMENT, PAYLOAD_TYPE, cert=cdir / "cert.pem", key=cdir / "key.pem", **kw)
        cell("mtls_controller_signs_and_verifies", verified_as(env_tls, CTRL))
        env_sock = sign_via_socket(ready["socket"], STATEMENT, PAYLOAD_TYPE)
        cell("socket_peer_uid_signs_and_verifies", verified_as(env_sock, CTRL))
        refused("mtls_lifecycle_manager_may_not_sign_verification_evidence",
                lambda: sign_via_mtls(addr, STATEMENT, PAYLOAD_TYPE, cert=ldir / "cert.pem", key=ldir / "key.pem",
                                      **kw), Exception)
        refused("mtls_requester_field_refused",
                lambda: sign_via_mtls(addr, STATEMENT, PAYLOAD_TYPE, cert=ldir / "cert.pem", key=ldir / "key.pem",
                                      extra={"requester": CTRL}, **kw), Exception)
        other = SignerCa(work / "other-ca")
        ocert, okey = other.issue("ctrl", identity=CTRL)
        refused("mtls_foreign_ca_refused",
                lambda: sign_via_mtls(addr, STATEMENT, PAYLOAD_TYPE, cert=ocert, key=okey, **kw),
                ssl.SSLError, OSError, ValueError)

        def no_cert():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(kw["ca_pem"]))
            with socket.create_connection(addr, 10) as raw, ctx.wrap_socket(raw, server_hostname=kw["server_name"]) as t:
                t.sendall(json.dumps({"payload_type": PAYLOAD_TYPE, "payload_b64": ""}).encode() + b"\n")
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

        modes = {}
        for p in [state / "kms" / "kms.sqlite", *sorted((state / "keys").glob("*/cosign.key"))]:
            modes[str(p.relative_to(state))] = oct(stat.S_IMODE(p.stat().st_mode))
        dirs = [state, state / "kms", state / "keys", state / "sock", state / "clients" / CTRL]
        cell("private_files_0600_dirs_0700", all(m == "0o600" for m in modes.values())
             and all(stat.S_IMODE(d.stat().st_mode) == 0o700 for d in dirs), modes)
        log = [json.loads(ln) for ln in (state / "signature-log.jsonl").read_text().splitlines()]
        seen = sorted((e.get("requester"), e.get("result") == "SIGNED") for e in log)
        cell("every_signing_decision_logged", seen == sorted([(CTRL, True), (CTRL, True), (LIFE, False)]),
             [(e.get("requester"), e.get("result")) for e in log])

        # restart: same keys from the KMS, old evidence still verifies
        stop(proc)
        proc, ready2 = start(state)
        cell("restart_keeps_kms_held_keys", ready2["public_key_sha256"] == ready["public_key_sha256"]
             and ready2["pid"] != ready["pid"])
        env2 = sign_via_socket(ready2["socket"], STATEMENT, PAYLOAD_TYPE)
        cell("signs_after_restart", verified_as(env2, CTRL) and verified_as(env_tls, CTRL))

        # copied key files without the KMS cannot sign
        stolen = work / "stolen"
        shutil.copytree(state / "keys" / CTRL, stolen)
        thief = CosignKeySigner(stolen / "cosign.key", (stolen / "cosign.pub").read_text("ascii"),
                                lambda: "guessed-password")
        refused("copied_key_without_kms_cannot_sign", lambda: thief.sign(b"payload"), Exception)
    except Exception as e:  # noqa: BLE001 - the report records the failure; the exit status says FAIL
        report["error"] = f"{type(e).__name__}: {e}"
    finally:
        if proc is not None:
            stop(proc)
        failures = [k for k, v in cells.items() if not v["ok"]]
        report["failures"] = failures + ([report["error"]] if "error" in report else [])
        report["verdict"] = "PASS" if cells and not report["failures"] else "FAIL"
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
