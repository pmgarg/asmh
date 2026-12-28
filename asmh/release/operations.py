"""The operations and pages of a product, as its runtime manifest declares them and, for those it binds no address to, as the running product
says at its sitemap (a floor, not a limit: the manifest's own word wins, as in asmh.verify)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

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


def pages(runtime: Mapping[str, Any], served: Mapping[str, Any] | None = None) -> list[str]:
    ports, said = runtime.get("interfaces") or {}, (served or {}).get("pages")
    found = ["/", *(ports.get("pages") or {}), *(ports.get("page_views") or {}).values(), *(said if isinstance(said, list) else [])]
    return sorted({p for p in found if isinstance(p, str) and p.startswith("/")})


def sitemap_path(runtime: Mapping[str, Any]) -> str:
    return str((runtime.get("readiness") or {}).get("sitemap_path") or "/sitemap")


__all__ = ["Operation", "operations", "pages", "sitemap_path"]
