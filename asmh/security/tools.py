"""Tool, MCP and skill registry pinned by digest (S1.5.5; NFR-SE-04; LLD C19.2; P26 R14).

Entry: `{name, kind: tool|mcp|skill, version, digest, owner, permissions[], trust_tier: first_party|reviewed|third_party,
status: ACTIVE|QUARANTINED|REVOKED, review?: {scan_digest, scanner, reviewed_by}, tool_list_digest? (mcp)}`.

* `admit(name, observed_digest)` is called by whatever loads a tool (runtime shim, adapter, MCP client) with the digest
  of what it is about to load. Only an ACTIVE entry whose pinned digest equals the observed one is admitted; an
  unregistered, quarantined, revoked or changed tool is denied (`PolicyDenied`).
* `admit_mcp(name, observed_digest, tool_list)`: an MCP server is also pinned on the canonical digest of the tool list
  it advertises, so a server that changes its tools after review ("rug pull") is refused.
* Third-party entries start QUARANTINED; `promote` activates one only with a scan record and a human reviewer who is
  not the entry's owner. First-party entries are ACTIVE from the registry file.
* `policy_tool_names()` feeds `config.tools.registered` of the policy bundle (tools/gen_policy_data.py), so the K6
  `tool.call` decision and the registry name the same set.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest

KINDS = ("tool", "mcp", "skill")
TIERS = ("first_party", "reviewed", "third_party")
STATUSES = ("ACTIVE", "QUARANTINED", "REVOKED")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class ToolEntry:
    name: str
    kind: str
    version: str
    digest: str
    owner: str
    permissions: tuple[str, ...]
    trust_tier: str
    status: str
    review: Mapping[str, str] | None = None
    tool_list_digest: str | None = None

    @staticmethod
    def from_record(r: Mapping[str, Any]) -> "ToolEntry":
        allowed = {"name", "kind", "version", "digest", "owner", "permissions", "trust_tier", "status", "review",
                   "tool_list_digest"}
        if set(r) - allowed:
            raise ValidationError(f"tool entry {r.get('name')}: unknown keys {sorted(set(r) - allowed)}")
        e = ToolEntry(r["name"], r["kind"], str(r["version"]), r["digest"], r["owner"],
                      tuple(r.get("permissions", ())), r["trust_tier"], r["status"], r.get("review"),
                      r.get("tool_list_digest"))
        problems = e.problems()
        if problems:
            raise ValidationError(f"tool entry {e.name}: {problems}")
        return e

    def problems(self) -> list[str]:
        p = []
        if not re.match(r"^[a-z][a-z0-9_.-]{0,63}\Z", self.name or ""):
            p.append("bad name")
        if self.kind not in KINDS or self.trust_tier not in TIERS or self.status not in STATUSES:
            p.append("kind, trust_tier or status not in the contract values")
        if not _DIGEST.match(self.digest or ""):
            p.append("digest must be sha256:<64 hex>")
        if self.kind == "mcp" and not _DIGEST.match(self.tool_list_digest or ""):
            p.append("an MCP server must pin its tool list digest")
        if self.status == "ACTIVE" and self.trust_tier != "first_party" and not _reviewed(self):
            p.append("a non-first-party entry is ACTIVE only after a scan and a review by someone other than the owner")
        return p


def _reviewed(e: ToolEntry) -> bool:
    r = e.review or {}
    return bool(_DIGEST.match(r.get("scan_digest", "")) and r.get("scanner") and r.get("reviewed_by")
                and r.get("reviewed_by") != e.owner)


def tool_list_digest(tools: Iterable[Mapping[str, Any]]) -> str:
    """Canonical digest of an MCP server's advertised tools (name, description, input schema), order-independent."""
    canon = sorted(({"name": t["name"], "description": t.get("description", ""),
                     "input_schema": t.get("input_schema", t.get("inputSchema", {}))} for t in tools),
                   key=lambda t: t["name"])
    return record_digest(canon)


@dataclass
class ToolRegistry:
    entries: dict[str, ToolEntry] = field(default_factory=dict)
    version: int = 1

    @classmethod
    def from_records(cls, records: Iterable[Mapping[str, Any]], version: int = 1) -> "ToolRegistry":
        out: dict[str, ToolEntry] = {}
        for r in records:
            e = ToolEntry.from_record(r)
            if e.name in out:
                raise ValidationError(f"duplicate tool entry {e.name}")
            out[e.name] = e
        return cls(out, version)

    @classmethod
    def packaged(cls) -> "ToolRegistry":
        doc = json.loads(resources.files("asmh.security").joinpath("contracts", "tool-registry.json")
                         .read_text("utf-8"))
        return cls.from_records(doc["entries"], doc["version"])

    def _active(self, name: str, kind: str) -> ToolEntry:
        e = self.entries.get(name)
        if e is None or e.kind != kind:
            raise PolicyDenied(f"{kind} {name!r} is not registered", tool=name)
        if e.status != "ACTIVE":
            raise PolicyDenied(f"{kind} {name!r} is {e.status}", tool=name)
        return e

    def admit(self, name: str, observed_digest: str, *, kind: str = "tool") -> ToolEntry:
        e = self._active(name, kind)
        if observed_digest != e.digest:
            raise PolicyDenied(f"{kind} {name!r} does not match its pinned digest", tool=name)
        return e

    def admit_mcp(self, name: str, observed_digest: str, tools: Iterable[Mapping[str, Any]]) -> ToolEntry:
        e = self.admit(name, observed_digest, kind="mcp")
        if tool_list_digest(tools) != e.tool_list_digest:
            raise PolicyDenied(f"mcp {name!r} advertises tools that differ from the reviewed list", tool=name)
        return e

    def register_third_party(self, record: Mapping[str, Any]) -> ToolEntry:
        e = ToolEntry.from_record({**record, "trust_tier": "third_party", "status": "QUARANTINED"})
        if e.name in self.entries:
            raise ValidationError(f"{e.name} is already registered")
        self.entries[e.name] = e
        self.version += 1
        return e

    def promote(self, name: str, *, scan_digest: str, scanner: str, reviewer: Mapping[str, str]) -> ToolEntry:
        e = self.entries[name]
        if e.status != "QUARANTINED":
            raise ValidationError(f"{name} is {e.status}, not QUARANTINED")
        if reviewer.get("kind") != "human":
            raise PolicyDenied("only a human reviewer can release a tool from quarantine")
        new = replace(e, status="ACTIVE", trust_tier="reviewed",
                      review={"scan_digest": scan_digest, "scanner": scanner, "reviewed_by": reviewer["id"]})
        problems = new.problems()
        if problems:
            raise PolicyDenied(f"{name} cannot leave quarantine: {problems}")
        self.entries[name] = new
        self.version += 1
        return new

    def revoke(self, name: str) -> None:
        self.entries[name] = replace(self.entries[name], status="REVOKED")
        self.version += 1

    def policy_tool_names(self) -> list[str]:
        return sorted(n for n, e in self.entries.items() if e.kind == "tool" and e.status == "ACTIVE")
