"""Generate asmh/security/contracts/tool-registry.json from builtin-tools.yaml (S1.5.5).

Each first-party tool is pinned on the canonical digest of its definition. `--check` fails when the committed file
differs from what would be generated (run by the tests)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "asmh/security/contracts/builtin-tools.yaml"
OUT = ROOT / "asmh/security/contracts/tool-registry.json"


def definition_digest(t: dict) -> str:
    from asmh.core.api import record_digest
    return record_digest({k: t[k] for k in ("name", "version", "description", "permissions", "input_schema")})


def render() -> str:
    src = yaml.safe_load(SRC.read_text("utf-8"))
    entries = [{"name": t["name"], "kind": "tool", "version": t["version"], "digest": definition_digest(t),
                "owner": src["owner"], "permissions": t["permissions"], "trust_tier": "first_party",
                "status": "ACTIVE"} for t in src["tools"]]
    return json.dumps({"version": src["version"], "entries": entries}, indent=1, sort_keys=True) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = render()
    if a.check:
        ok = OUT.is_file() and OUT.read_text("utf-8") == text
        print("tool registry up to date" if ok else f"{OUT} is stale: run tools/gen_tool_registry.py")
        return 0 if ok else 1
    OUT.write_text(text, "utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
