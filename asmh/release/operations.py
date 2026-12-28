"""The operations and pages of a product, as its runtime manifest declares them and, for those it binds no address to, as the running product
says at its sitemap (a floor, not a limit: the manifest's own word wins, as in asmh.verify)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

READS = ("list", "get", "read", "search", "health")


@dataclass(frozen=True)
class Operation:
    name: str
    kind: str
    method: str
    path: str                                  # "{id}" stands for the id of a record
    body: Mapping[str, Any] | None             # an example from the journeys

    @property
    def reads(self) -> bool:
        return self.method == "GET"

    @property
    def request(self) -> dict[str, Any]:
        return {"method": self.method, "path": self.path, **({} if self.body is None or self.reads else {"body": dict(self.body)})}


def operations(runtime: Mapping[str, Any], served: Mapping[str, Any] | None = None) -> list[Operation]:
    bodies: dict[str, Mapping[str, Any]] = {}
    for j in runtime.get("journeys") or []:
        for s in j.get("steps") or []:
            if s.get("do") == "api" and isinstance(s.get("body"), Mapping):
                bodies.setdefault(str(s.get("op") or s.get("name")), s["body"])
    out: dict[str, Operation] = {}
    for source in (runtime.get("interfaces") or {}, served or {}):
        said = source.get("api")
        for o in said if isinstance(said, list) else []:                          # the sitemap is the product's own text: any shape
            if not isinstance(o, Mapping):
                continue
            http = o.get("http")
            h, name, kind = {**o, **(http if isinstance(http, Mapping) else {})}, str(o.get("name")), str(o.get("kind") or "")
            path = h.get("path")
            if name not in out and isinstance(path, str) and path.startswith("/"):
                out[name] = Operation(name, kind, str(h.get("method") or ("GET" if kind in READS or not kind else "POST")).upper(), path, bodies.get(name))
    return list(out.values())


def pages(runtime: Mapping[str, Any], served: Mapping[str, Any] | None = None) -> tuple[list[str], list[str]]:
    """(addresses, declared pages with none). A page is a name whose route the manifest gives (`page_routes`), or else the sitemap (`routes`);
    a name that is itself a path is its own."""
    ports, said = runtime.get("interfaces") or {}, served or {}
    routes = {**_mapping(said.get("routes")), **_mapping(ports.get("page_routes"))}
    listed = said.get("pages")
    names = {n for n in (*_mapping(ports.get("pages")), *_mapping(ports.get("page_views")), *(listed if isinstance(listed, list) else ()), *routes) if isinstance(n, str)}
    at = {n: next((p for p in (routes.get(n), n) if isinstance(p, str) and p.startswith("/")), None) for n in names}
    return sorted({"/", *(p for p in at.values() if p)}), sorted(n for n, p in at.items() if p is None)


def _mapping(said: Any) -> Mapping[str, Any]:
    return said if isinstance(said, Mapping) else {}


def sitemap_path(runtime: Mapping[str, Any]) -> str:
    return str((runtime.get("readiness") or {}).get("sitemap_path") or "/sitemap")

def asked_for(runtime: Mapping[str, Any], served: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """One request for each page and operation, with a body from the journeys; a record is asked for by the id 1."""
    out = [{"method": "GET", "path": p} for p in pages(runtime, served)[0]]
    out += [{**o.request, "path": re.sub(r"\{\w+\}", "1", o.path)} for o in operations(runtime, served)]
    return [r for n, r in enumerate(out) if r not in out[:n]]


def sitemap(answers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the running product answered at its sitemap; nothing where that is no sitemap."""
    try:
        said = json.loads(answers[0]["text"]) if answers and answers[0]["code"] == 200 else {}
    except ValueError:
        return {}
    return said if isinstance(said, dict) else {}


__all__ = ["Operation", "asked_for", "operations", "pages", "sitemap", "sitemap_path"]
