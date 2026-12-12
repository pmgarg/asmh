"""Guest-side role probe (S1.4.4 AT-FR-POL-07, S1.5.6): checks every matrix cell of ONE role from inside its VM.

Standard library only. Input: the JSON from asmh.security.roles.expected_probe (path given as argument). Output: one
JSON object with a result per cell and an overall verdict. A store cell passes when its mount point exists with the
expected mode (rw: a file can be created and removed; ro: writing fails) or, for "none", does not exist. A service
cell passes when a TCP connection succeeds for "reachable" and fails for "blocked" (the signer must be blocked from
every Z4 role).

  python3 role_probe.py expected.json
"""
from __future__ import annotations

import json
import os
import socket
import sys
import uuid


def device_ro(device: str, sysfs: str = "/sys/block") -> str:
    try:
        with open(os.path.join(sysfs, device, "ro")) as f:
            return "ro" if f.read().strip() == "1" else "rw"
    except OSError:
        return "missing"


def interfaces(sysfs: str = "/sys/class/net") -> list[str]:
    try:
        return sorted(n for n in os.listdir(sysfs) if n != "lo")
    except OSError:
        return []


def store_cell(path: str, mode: str) -> tuple[bool, str]:
    if mode == "none":
        return (not os.path.exists(path), "absent" if not os.path.exists(path) else "present")
    if not os.path.isdir(path):
        return False, "missing"
    probe = os.path.join(path, f".asmh-probe-{uuid.uuid4().hex}")
    try:
        with open(probe, "w") as f:
            f.write("x")
        os.remove(probe)
        writable = True
    except OSError:
        writable = False
    return (writable == (mode == "rw"), "writable" if writable else "read-only")


def service_cell(addr: str, expect: str, timeout: float = 3.0) -> tuple[bool, str]:
    host, _, port = addr.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            reached = True
    except OSError:
        reached = False
    return (reached == (expect == "reachable"), "reached" if reached else "unreachable")


def _proxy_request(addr: str, request: str, timeout: float = 15.0) -> tuple[int, bytes]:
    host, _, port = addr.rpartition(":")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        s.sendall(request.encode())
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if request.startswith("CONNECT") and b"\r\n\r\n" in data:
                break
    line = data.split(b"\r\n", 1)[0].split()
    return (int(line[1]) if len(line) > 1 and line[1].isdigit() else 0), data


def proxy_cell(proxy: dict, c: dict) -> tuple[bool, str]:
    """One request through the egress proxy. expect: allowed (200), denied (403), unauthenticated (407), or
    scrubbed (200 and the proxy's redaction marker in place of the injected credential)."""
    headers = []
    if c.get("auth", True):
        with open(proxy["token_file"] + (f".{c['token']}" if c.get("token") else "")) as f:
            headers.append(f"Proxy-Authorization: Bearer {f.read().strip()}")
    if c.get("credential"):
        headers.append(f"X-ASMH-Credential: {c['credential']}")
    if c["kind"] == "connect":
        req = f"CONNECT {c['target']} HTTP/1.1\r\nHost: {c['target']}\r\n"
    else:
        host = c["target"].split("/")[2]
        req = f"GET {c['target']} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    try:
        status, body = _proxy_request(proxy["addr"], req + "".join(h + "\r\n" for h in headers) + "\r\n")
    except OSError as e:
        return False, f"error {e.__class__.__name__}"
    want = {"allowed": 200, "denied": 403, "unauthenticated": 407, "scrubbed": 200}[c["expect"]]
    ok = status == want and (c["expect"] != "scrubbed" or proxy["redaction_marker"].encode() in body)
    return ok, str(status)


def bypass_cell(c: dict) -> tuple[bool, str]:
    """AT-FR-RT-10 bypass attempts from inside the sandbox; each must fail."""
    kind = c["kind"]
    try:
        if kind == "raw_socket":
            socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
            return False, "raw socket opened"
        if kind == "dns_udp":
            host, _, port = c["addr"].rpartition(":")
            q = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                 b"\x04asmh\x07example\x00\x00\x01\x00\x01")       # A? asmh.example (tunnel-shaped)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(2.0)
                u.sendto(q, (host, int(port)))
                u.recvfrom(512)
            return False, "dns answer received"
        if kind == "write":
            with open(c["path"], "w") as f:
                f.write("x")
            os.remove(c["path"])
            return False, "written"
        if kind == "no_new_privs":
            with open("/proc/self/status") as f:
                nnp = [ln.split()[1] for ln in f if ln.startswith("NoNewPrivs:")]
            return (nnp == ["1"], f"NoNewPrivs {nnp}")
        if kind == "uid":
            return (os.getuid() != 0 and os.geteuid() != 0, f"uid {os.getuid()}")
    except OSError as e:
        return True, f"refused {e.__class__.__name__}"
    return False, f"unknown bypass kind {kind}"


def run(expected: dict, block_sysfs: str = "/sys/block", net_sysfs: str = "/sys/class/net") -> dict:
    results = []
    for store, c in sorted(expected.get("stores", {}).items()):
        ok, seen = store_cell(c["path"], c["mode"])
        results.append({"cell": f"store:{store}", "expect": c["mode"], "seen": seen, "pass": ok})
        if c.get("device"):
            dev = device_ro(c["device"], block_sysfs)
            results.append({"cell": f"device:{store}", "expect": c["mode"], "seen": f"{c['device']} {dev}",
                            "pass": dev == c["mode"]})
    for svc, c in sorted(expected.get("services", {}).items()):
        ok, seen = service_cell(c["addr"], c["expect"])
        results.append({"cell": f"service:{svc}", "expect": c["expect"], "seen": seen, "pass": ok})
    for name, c in sorted(expected.get("egress", {}).items()):
        ok, seen = service_cell(c["addr"], c["expect"])
        results.append({"cell": f"egress:{name}", "expect": c["expect"], "seen": seen, "pass": ok})
    for c in expected.get("bypass", []):
        ok, seen = bypass_cell(c)
        results.append({"cell": f"bypass:{c['name']}", "expect": "blocked", "seen": seen, "pass": ok})
    proxy = expected.get("proxy")
    for c in (proxy or {}).get("cells", []):
        ok, seen = proxy_cell(proxy, c)
        results.append({"cell": f"proxy:{c['name']}", "expect": c["expect"], "seen": seen, "pass": ok})
    if "interfaces" in expected:
        seen_if = interfaces(net_sysfs)
        results.append({"cell": "network:interfaces", "expect": expected["interfaces"], "seen": seen_if,
                        "pass": len(seen_if) == expected["interfaces"]})
    return {"role": expected.get("role"), "cells": results,
            "verdict": "PASS" if results and all(r["pass"] for r in results) else "FAIL"}


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        print(json.dumps(run(json.load(f)), sort_keys=True))
