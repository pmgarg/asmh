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
    if "interfaces" in expected:
        seen_if = interfaces(net_sysfs)
        results.append({"cell": "network:interfaces", "expect": expected["interfaces"], "seen": seen_if,
                        "pass": len(seen_if) == expected["interfaces"]})
    return {"role": expected.get("role"), "cells": results,
            "verdict": "PASS" if results and all(r["pass"] for r in results) else "FAIL"}


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        print(json.dumps(run(json.load(f)), sort_keys=True))
