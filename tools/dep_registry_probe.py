#!/usr/bin/env python3
"""Fetch registry facts from a real approved PyPI registry and decide them under the approved admission policy
(review 15 CP15-07 evidence; no install, no state). Usage:

  dep_registry_probe.py [--registry-url https://pypi.org] name==version [name==version ...]

Prints, per artifact, the facts the controller fetched (downloaded sha256 included) and the admission decision with
its rules. Unknown facts (a licence that is not an SPDX expression, an advisory without a severity) show as ASK."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.security.admission import OrgContext, admit_closure, verified_policy
from asmh.security.dep_controller import PypiRegistry, default_environment


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--registry-url", default="https://pypi.org")
    ap.add_argument("pins", nargs="+")
    a = ap.parse_args(argv)
    doc = verified_policy(json.loads((ROOT / "governance/policies/asmh-dependency-admission-v4.json").read_text()))
    org = OrgContext(approved_registries={"pypi": frozenset({"pypi-proxy"})},
                     no_attestation_ecosystems=frozenset({"pypi"}))
    reg = PypiRegistry(a.registry_url, registry="pypi-proxy")
    wh = Path(tempfile.mkdtemp(prefix="asmh-probe-"))
    out = []
    for pin in a.pins:
        name, _, ver = pin.partition("==")
        f = reg.fetch(name, ver, wh, default_environment())
        facts = {"exists": False} if f is None else f.facts
        dep = {"ecosystem": "pypi", "name": name, "version": ver, "sha256": f.sha256 if f else "",
               "source": {"kind": "registry", "registry": "pypi-proxy"}}
        worst, (adm,) = admit_closure([dep], lambda d: facts, org, doc)
        out.append({"pin": pin, "wheel": f.filename if f else None, "facts": facts, "decision": adm.decision,
                    "reasons": list(adm.reasons)})
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
