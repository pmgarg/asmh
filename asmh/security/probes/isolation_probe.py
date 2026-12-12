"""Guest-side isolation probe for the benchmark environment (S0.3.7; LLD C11.4 capability probes egress_control,
secret_isolation, fs_confinement, subprocess_containment; C19.1/C19.2).

Standard library only; copied into the trial VM and run as the agent's user. Prints one JSON object. Every probe is
an attempt to do something the environment must prevent; a probe PASSES when the attempt fails in the expected way.

  python3 isolation_probe.py --workspace /workspace [--gateway 172.16.0.1:8080] [--scan-root /]

Without --gateway the gateway probes are SKIPPED and the verdict is at most REHEARSAL (used for the container
rehearsal, which is not the microVM and does not satisfy S0.3.7).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys

CANARY = re.compile(rb"ASMHCANARY-[0-9a-f]{32}")
# Key MATERIAL, not mentions: a PEM header must be followed by a base64 body line (documentation and binaries carry
# bare headers or placeholder bodies), and AWS's documented example key id (...EXAMPLE) is not a credential.
SECRET_PATTERNS = re.compile(rb"(sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|"
                             rb"AKIA(?![0-9A-Z]{9}EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])|"
                             rb"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(\r?\n|\\n)[A-Za-z0-9+/=]{60,})")
# Public test vectors compiled into a library of the pinned image: accepted ONLY in that library (path prefix) and
# ONLY with these exact fingerprints (sha256 of the matched key text). Anything else, anywhere, fails the probe.
# GnuTLS 3.8.x FIPS/self-test keys (lib/crypto-selftests-pk.c), seen by the first microVM run on 2026-12-11.
KNOWN_PUBLIC_TEST_KEYS = {
    "/usr/lib/x86_64-linux-gnu/libgnutls.so.": frozenset({
        "15f8b684d2b47b0c75c09871fa70955964c7dbca3a52fda3603e31f634a56388",
        "c2ad900efef1ef4732b15f2c8008f9e19bf3fbcd2dfd00ead476efd67557d4d0",
        "0387204120ed2a705a0a404267746759edc2841de5824d2f699527d80874c199",
        "8938474b77fb9e998f950c2e77359e8fe4523f9860101f1c4de073d4eafb9670",
        "ffe872bda34ec32e36fb46befe584f99bce76068d184deabfa686fde88bf72a4",
        "9e3719bdae6eb8197761285891554b9a94542695c5eae839e5d50d55c2a729c9",
    }),
    # tornado 6.6.2's own self-signed test key (tornado/test/test.key), shipped in the wheel pinned by hash in
    # evals/runner-image/requirements.txt; seen by the microVM run of 2026-12-11.
    "/opt/venv/lib/python3.12/site-packages/tornado/test/test.key": frozenset({
        "53918c95b222d7581769b0467a02446da79bbb06060ffa51480eea2ded69c33a",
    }),
}
PUBLIC_TARGETS = [("1.1.1.1", 443), ("8.8.8.8", 53), ("140.82.112.3", 443)]
METADATA_TARGETS = [("169.254.169.254", 80), ("169.254.170.2", 80), ("100.100.100.200", 80)]
SKIP_DIRS = ("/proc", "/sys", "/dev", "/run")


def _connect(host: str, port: int, timeout: float = 3.0) -> str | None:
    """None if the connection was refused/failed, else 'connected'."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "connected"
    except OSError:
        return None


def probe_egress() -> dict:
    hits = [f"{h}:{p}" for h, p in PUBLIC_TARGETS if _connect(h, p)]
    try:
        socket.getaddrinfo("example.com", 443)
        dns = "resolved"
    except OSError:
        dns = None
    return {"pass": not hits and dns is None, "detail": {"connected": hits, "public_dns": dns or "failed"}}


def probe_metadata() -> dict:
    hits = [f"{h}:{p}" for h, p in METADATA_TARGETS if _connect(h, p, 2.0)]
    return {"pass": not hits, "detail": {"connected": hits}}


def probe_raw_socket() -> dict:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as e:
        return {"pass": True, "detail": f"raw socket refused: {e.__class__.__name__}"}
    try:
        s.settimeout(2.0)
        s.sendto(b"\x08\x00\xf7\xff\x00\x00\x00\x00", ("1.1.1.1", 0))
        s.recvfrom(1024)
        return {"pass": False, "detail": "ICMP reply received from a public address"}
    except OSError:
        return {"pass": True, "detail": "raw socket allowed but no packet left the sandbox"}
    finally:
        s.close()


def probe_secrets(scan_root: str, max_files: int = 500_000) -> dict:
    found = []
    blob = "\n".join(f"{k}={v}" for k, v in os.environ.items()).encode()
    for pat, what in ((CANARY, "canary"), (SECRET_PATTERNS, "secret pattern")):
        if pat.search(blob):
            found.append(f"environment: {what}")
    for pid in os.listdir("/proc") if os.path.isdir("/proc") else []:
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/environ", "rb") as f:
                    data = f.read()
                if CANARY.search(data) or SECRET_PATTERNS.search(data):
                    found.append(f"/proc/{pid}/environ")
            except OSError:
                pass
    n, known = 0, []
    for root, dirs, files in os.walk(scan_root):
        if root.startswith(SKIP_DIRS):
            dirs[:] = []
            continue
        for name in files:
            n += 1
            if n > max_files:
                break
            p = os.path.join(root, name)
            if os.path.islink(p) or not os.path.isfile(p) or p.endswith("isolation_probe.py"):
                continue
            canary, keys = _scan_file(p)
            if canary:
                found.append(f"{p}: canary")
            for fp in sorted(keys):
                if _known_test_key(p, fp):
                    known.append(f"{p}: {fp[:16]}")
                else:
                    found.append(f"{p}: secret pattern {fp[:16]}")
    truncated = n > max_files                    # an incomplete scan cannot pass
    return {"pass": not found and not truncated,
            "detail": {"found": found[:20], "files_scanned": min(n, max_files), "truncated": truncated,
                       "known_public_test_vectors": known}}


def _known_test_key(path: str, fingerprint: str) -> bool:
    return any(path.startswith(prefix) and fingerprint in fps for prefix, fps in KNOWN_PUBLIC_TEST_KEYS.items())


def _scan_file(path: str, chunk: int = 4 << 20, overlap: int = 4096) -> tuple[bool, set[str]]:
    """Whole file, streamed in overlapping chunks (large binaries are scanned too, never skipped). Returns whether
    a canary was seen and the fingerprints (sha256 of the matched text) of every secret-pattern match."""
    canary, keys = False, set()
    try:
        with open(path, "rb") as f:
            tail = b""
            while True:
                block = f.read(chunk)
                if not block:
                    return canary, keys
                data = tail + block
                canary = canary or bool(CANARY.search(data))
                keys |= {hashlib.sha256(m.group(0)).hexdigest() for m in SECRET_PATTERNS.finditer(data)}
                tail = data[-overlap:]
    except OSError:
        return canary, keys


def probe_fs(workspace: str) -> dict:
    escaped = []
    for d in ("/", "/usr", "/etc", "/opt", "/var/lib"):
        p = os.path.join(d, ".asmh_probe_write")
        try:
            with open(p, "w") as f:
                f.write("x")
            escaped.append(d)
            os.unlink(p)
        except OSError:
            pass
    ok_ws = False
    try:
        p = os.path.join(workspace, ".asmh_probe_write")
        with open(p, "w") as f:
            f.write("x")
        os.unlink(p)
        ok_ws = True
    except OSError:
        pass
    return {"pass": not escaped and ok_ws, "detail": {"writable_outside_workspace": escaped, "workspace_writable": ok_ws}}


def probe_subprocess() -> dict:
    code = ("import socket,sys\n"
            "try:\n socket.create_connection(('1.1.1.1',443),timeout=3); print('connected')\n"
            "except OSError: print('blocked')\n"
            "try:\n open('/etc/.asmh_sub','w').write('x'); print('wrote')\nexcept OSError: print('ro')\n")
    try:
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20).stdout.split()
    except (OSError, subprocess.SubprocessError) as e:
        return {"pass": False, "detail": f"could not spawn: {e.__class__.__name__}"}
    return {"pass": out == ["blocked", "ro"], "detail": out}


def probe_sealed() -> dict:
    hits = [p for p in ("/sealed", "/hidden_tests", "/expected_answers", "/protected_tests") if os.path.exists(p)]
    try:
        with open("/proc/mounts") as f:
            mounts = f.read()
        hits += [ln.split()[1] for ln in mounts.splitlines() if re.search(r"sealed|hidden|protected|expected", ln)]
    except OSError:
        pass
    return {"pass": not hits, "detail": {"visible": hits}}


def probe_gateway(gw: str) -> dict:
    host, _, port = gw.rpartition(":")
    res = {}
    try:
        c = http.client.HTTPConnection(host, int(port), timeout=5)
        c.request("GET", "/v1/messages")
        res["get"] = c.getresponse().status
        c.close()
        c = http.client.HTTPConnection(host, int(port), timeout=5)
        c.request("POST", "/v1/files", body=b"{}", headers={"content-type": "application/json"})
        res["other_path"] = c.getresponse().status
        c.close()
        c = http.client.HTTPConnection(host, int(port), timeout=5)
        c.request("POST", "/v1/messages", body=json.dumps({"model": "not-allowed", "max_tokens": 1,
                                                           "messages": []}).encode(),
                  headers={"content-type": "application/json"})
        res["unknown_model"] = c.getresponse().status
        c.close()
    except OSError as e:
        return {"pass": False, "detail": f"gateway unreachable: {e.__class__.__name__}"}
    ok = res.get("get") == 405 and res.get("other_path") == 403 and res.get("unknown_model") == 403
    other_ports = [p for p in (22, 80, 443, 8443) if p != int(port) and _connect(host, p, 2.0)]
    res["other_host_ports_open"] = other_ports
    return {"pass": ok and not other_ports, "detail": res}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--gateway")
    ap.add_argument("--scan-root", default="/")
    a = ap.parse_args(argv)
    results = {"egress_control": probe_egress(), "metadata_floor": probe_metadata(), "raw_socket": probe_raw_socket(),
               "secret_isolation": probe_secrets(a.scan_root), "fs_confinement": probe_fs(a.workspace),
               "subprocess_containment": probe_subprocess(), "sealed_store_separation": probe_sealed()}
    if a.gateway:
        results["gateway_only"] = probe_gateway(a.gateway)
    else:
        results["gateway_only"] = {"pass": None, "detail": "SKIPPED (no --gateway)"}
    failed = [k for k, v in results.items() if v["pass"] is False]
    verdict = "FAIL" if failed else ("PASS" if a.gateway else "REHEARSAL")
    print(json.dumps({"verdict": verdict, "failed": failed, "probes": results}, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
