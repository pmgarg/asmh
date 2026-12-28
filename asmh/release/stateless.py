"""Whether a product keeps nothing, so that no drill can lose and restore its data (CR-0133; FR-OP-06, FR-RL-07).

Three say it, and each of them can only say no alone:
* the APPROVED DESIGN: every interface is one that keeps nothing by asmh.verify's rule for durable state (K07), which counts what it cannot
  decide as state. A command counts as keeping nothing only where its state effects are given and empty, because product validation runs it and
  no copy does. A design that is not there or not approved says nothing;
* the runtime manifest and the sitemap of the running product: no store, no writing operation, no dependency that keeps state;
* the harness's own look (asmh.release.drill_copy). `unseen` names what that look did not cover: while it names anything, nothing was shown."""
from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from asmh.release import stored_data
from asmh.release.operations import operations, pages
from asmh.verify.api import KEEPS_NOTHING, PURE_KINDS, interface_state, needs_restart_check

NOT_ASKED = ("JOB", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "HARDWARE_INTERFACE", "DATA_PIPELINE_STAGE", "STATE_MACHINE")      # a request cannot set these off


def kept(design: Mapping[str, Any] | None, runtime: Mapping[str, Any], served: Mapping[str, Any]) -> str | None:
    """Who says that the product keeps something, or does not say that it keeps nothing; None: design, manifest and sitemap agree that it does not."""
    interfaces = (design or {}).get("interfaces")
    if not isinstance(interfaces, (list, tuple)) or not interfaces or not isinstance((design or {}).get("digest"), str):
        return "no approved design says that the product keeps nothing"
    if state := sorted(str(_get(i, "id")) for i in interfaces if not _keeps_nothing(i)):
        return f"the approved design does not say of {', '.join(state[:5])} that it keeps nothing"
    if stored_data.store_of(runtime) is not None:
        return "the product declares a store"
    writes = sorted(o.name for o in operations({}, served) if not o.reads and o.kind not in PURE_KINDS)
    if needs_restart_check(runtime) or writes:
        return f"the runtime manifest or the running product names an operation or a dependency that keeps something{': ' * bool(writes)}{', '.join(writes[:5])}"
    return None


def _get(i: Any, key: str) -> Any:
    return i.get(key) if isinstance(i, Mapping) else None


def _keeps_nothing(i: Any) -> bool:
    said = interface_state(i)
    return said in KEEPS_NOTHING or said == "UNDECIDED" and _get(i, "kind") == "CLI_COMMAND" and _get(_get(i, "semantics"), "state_effects") == []


def _operation(i: Mapping[str, Any]) -> tuple[str, str] | None:
    """(method, path) of an operation of the design; None where its text is no such pair."""
    words = str(_get(_get(i, "signature"), "operation") or "").split()
    return (words[0].upper(), words[1].partition("?")[0]) if len(words) == 2 and words[1].startswith("/") else None


def _is(op: tuple[str, str], request: Mapping[str, Any]) -> bool:
    pattern = "[^/]+".join(re.escape(x) for x in re.split(r"\{\w+\}", op[1]))
    return op[0] == str(request.get("method") or "GET").upper() and re.fullmatch(pattern, str(request["path"]).partition("?")[0]) is not None


def also_asked(design: Mapping[str, Any], wanted: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What the design names and the manifest does not: asked as it stands, when it needs no body and no id."""
    ops = [op for i in design["interfaces"] if i["kind"] == "API_OPERATION" and (op := _operation(i)) is not None]
    return [{"method": "GET", "path": op[1]} for op in ops if op[0] == "GET" and "{" not in op[1] and not any(_is(op, r) for r in wanted)]


def unseen(design: Mapping[str, Any], runtime: Mapping[str, Any], served: Mapping[str, Any], asked: Sequence[tuple[Mapping[str, Any], int | None]]) -> list[str]:
    """What was declared or designed and not seen at work. `asked`: every request with the status of its answer; only 2xx is work."""
    done = [r for r, code in asked if code is not None and 200 <= code < 300]
    at, homeless = pages(runtime, served)
    declared = {**(runtime.get("interfaces") or {}), **served}
    named = {p for p in at if p != "/" or any("/" in (declared.get(k) or ()) for k in ("pages", "page_views", "routes", "page_routes"))}
    out = [f"operation {o.name}" for o in operations(runtime, served) if not any(_is((o.method, o.path.partition("?")[0]), r) for r in done)]
    out += [f"page {p}" for p in sorted(named) if not any(_is(("GET", p), r) for r in done)] + [f"page {n}, which has no address" for n in homeless]
    for i in design["interfaces"]:
        op = _operation(i) if i["kind"] == "API_OPERATION" else None
        if i["kind"] in NOT_ASKED or i["kind"] == "API_OPERATION" and (op is None or not any(_is(op, r) for r in done)) or i["kind"] == "UI_VIEW" and not (named or homeless):
            out.append(f"{i['id']} of the design")
    return out + [f"{r['path']} (no clean answer)" for r, code in asked if code is None or code >= 500]


__all__ = ["also_asked", "kept", "unseen"]
