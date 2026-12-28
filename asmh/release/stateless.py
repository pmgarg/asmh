"""Whether a product keeps nothing, so that no drill can lose and restore its data (CR-0133; FR-OP-06, FR-RL-07).

Three say it, and each of them can only say no alone:
* the APPROVED DESIGN: every interface is one that keeps nothing by asmh.verify's rule for durable state (K07), which counts what it cannot
  decide as state. A command counts as keeping nothing only where its state effects are given and empty. A design that is not there or not
  approved says nothing;
* the runtime manifest, the sitemap and the dependencies the running product reports: no store, no writing operation, no service that keeps
  state, wherever it is. What a service keeps for the product is the product's durable state;
* the harness's own `look` at an isolated copy: every page, operation and command at work, twice, and nothing left behind. `unseen` names what
  that look did not cover: while it names anything, nothing was shown, and that is UNVERIFIABLE and never a pass."""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Mapping, Sequence

from asmh.core.api import AsmhError, ValidationError
from asmh.release import stored_data
from asmh.release.operations import asked_for, operations, pages, sitemap, sitemap_path
from asmh.verify.api import KEEPS_NOTHING, NEUTRAL_INTERFACE_KINDS, PURE_KINDS, cli_commands, interface_state, needs_restart_check

SEEN = ("API_OPERATION", "UI_VIEW", "CLI_COMMAND", *NEUTRAL_INTERFACE_KINDS)      # a request or a command sets these off; every other kind is not observed here
SHELLS = {"sh", "bash", "env", "python", "python3"}
SETTLE_S = 2                                   # what a product writes after it answered is written by then
PATIENCE_S = 12                                # SQLite itself tries for ten seconds to read a store in WAL mode it cannot lock
KEEP = 2_000_000                               # of an answer that lists what is stored
COMMAND_LIMIT_S = 300
# every file and folder the product's user made or may write to, wherever it is, by content; what of it cannot be read is named and not passed over
FILES = """
import hashlib, json, os, stat
out, unread, me = {}, [], os.getuid()
def closed(e):
    try:
        if os.lstat(e.filename).st_uid == me or os.access(e.filename, os.W_OK): unread.append(e.filename)
    except FileNotFoundError: pass
for top in sorted(os.listdir("/")):
    if top in ("proc", "sys", "src", "artifact"): continue
    for at, dirs, files in os.walk("/" + top, onerror=closed):
        for n in files + dirs:
            p = os.path.join(at, n)
            try:
                s = os.lstat(p)
                if s.st_uid != me and (stat.S_ISLNK(s.st_mode) or not os.access(p, os.W_OK)): continue
                if stat.S_ISREG(s.st_mode): out[p] = hashlib.sha256(open(p, "rb").read()).hexdigest()
                else: out[p] = os.readlink(p) if stat.S_ISLNK(s.st_mode) else str(s.st_mode)
            except FileNotFoundError: pass
            except OSError: unread.append(p)
print(json.dumps({"files": out, "unread": unread}))
"""


class NotSeen(ValidationError):
    """Nobody can say that the product keeps nothing: the design or the manifest says otherwise or nothing, or the look was not complete."""


class Keeps(ValidationError):
    """It was seen that the product keeps something it does not declare."""


def look(place: Any, environment: str, release_id: str, runtime: Mapping[str, Any], design: Mapping[str, Any] | None) -> dict[str, Any]:
    """What it rests on that this release keeps nothing; NotSeen or Keeps otherwise. `place`: an asmh.release.targets ContainerTarget of one check, in
    which the release runs. Everything is asked twice, and what it leaves behind the second time is data (the first time may also fill caches)."""
    def asked(requests: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        put = [{"timeout": PATIENCE_S, "keep": KEEP, **r} for r in requests]
        return place.ask(environment, release_id, put)["answers"] or [{"code": None}] * len(put)

    def files() -> dict[str, str]:
        got = json.loads(place.said(environment, release_id, FILES))
        if got["unread"]:
            raise NotSeen(f"the product has files that the harness cannot read, so nobody can see whether it keeps something: {', '.join(got['unread'][:5])}")
        return dict(got["files"])
    try:
        served, reported = sitemap(asked([{"path": sitemap_path(runtime)}])), _reported(asked([{"path": _dependencies(runtime)}])[0])
        if (why := kept(design, runtime, served, reported)) is not None:
            raise NotSeen(why)
        assert design is not None
        wanted = asked_for(runtime, served)
        wanted += also_asked(design, wanted)
        runs, missed = commands(design, runtime)
        codes = [a["code"] for a in asked(wanted)]
        ended = {n: place.command(environment, release_id, argv, cwd=cwd, limit_s=COMMAND_LIMIT_S) for n, (argv, cwd) in runs.items()}
        missed = unseen(design, runtime, served, list(zip(wanted, codes, strict=True))) + missed + [f"command {n} (it ended with {c})" for n, c in ended.items() if c != 0]
        if missed:
            raise NotSeen(f"that the product keeps nothing was not seen, because these did not work when they were asked: {', '.join(missed[:5])}")
        before = files()
        again = [a["code"] for a in asked(wanted)]
        codes_now = [place.command(environment, release_id, argv, cwd=cwd, limit_s=COMMAND_LIMIT_S) for argv, cwd in runs.values()]
        time.sleep(SETTLE_S)
        after = files()
    except (Keeps, NotSeen):
        raise
    except (AsmhError, OSError, ValueError, KeyError, TypeError) as e:
        raise NotSeen(f"the look at what the product keeps broke off: {type(e).__name__}: {e}"[:600]) from None
    if changed := sorted(k for k in after.keys() | before.keys() if after.get(k) != before.get(k)):
        raise Keeps(f"the product declares no store and yet it keeps something in {', '.join(changed[:5])}, so a restore would lose it unseen")
    if again != codes or any(codes_now):
        raise NotSeen("asked a second time, the product answered otherwise, so the look was not complete")
    return {"design": design["digest"], "asked": len(wanted), "commands": sorted(runs), "files_seen": len(after)}


def _dependencies(runtime: Mapping[str, Any]) -> str:
    return str((runtime.get("readiness") or {}).get("dependencies_path") or "/dependencies")


def _reported(answer: Mapping[str, Any]) -> list[str]:
    """The services that the running product itself says it uses; none where that is no such report."""
    try:
        said = json.loads(answer.get("text") or "") if answer["code"] == 200 else {}
    except ValueError:
        return []
    said = said.get("dependencies") if isinstance(said, Mapping) else None
    return [str(n) for n in said] if isinstance(said, (Mapping, list)) else []


def commands(design: Mapping[str, Any], runtime: Mapping[str, Any]) -> tuple[dict[str, tuple[list[str], str]], list[str]]:
    """({command: (what to run, in which folder)}, the commands of the design that nobody says how to run). The installer and the build of the release
    get a folder of their own for what they make: that is their product, and all else they leave would be kept."""
    named = {n: (list(c["argv"]), "{target}") for n, c in cli_commands(runtime).items()}
    script, build = str((runtime.get("install") or {}).get("script") or ""), [str(x) for x in (runtime.get("build") or {}).get("command") or []]
    known = [(n, {n, *_words(argv)}, how) for n, how in named.items() for argv in (how[0],)]
    known += [("install", {os.path.basename(script)}, (["sh", f"{{source}}/{script}", "{artifact}", "{new}"], "{target}"))] if script else []
    known += [("build", _words(build), (build, "{source}"))] if build else []
    runs, missed = dict(named), []
    for i in design["interfaces"]:
        if i["kind"] == "CLI_COMMAND":
            says = _get(i, "signature")
            words = _words(str(_get(says, "command") or _get(says, "operation") or _get(i, "name") or "").split())
            found = next(((n, how) for n, has, how in known if words and words <= has or {_get(i, "name"), _get(i, "id")} & {n}), None)
            if found is None:
                missed.append(f"{i['id']} of the design")
            else:
                runs[found[0]] = found[1]
    return runs, missed


def _words(argv: Sequence[str]) -> set[str]:
    return {os.path.basename(str(x)) for x in argv} - SHELLS


def kept(design: Mapping[str, Any] | None, runtime: Mapping[str, Any], served: Mapping[str, Any], reported: Sequence[str] = ()) -> str | None:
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
    if needs_restart_check({**runtime, "interfaces": {}}, None, reported):
        return f"the running product reports a service of which nobody says that it keeps nothing for it: {', '.join(sorted(reported)[:5])}"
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
        if i["kind"] not in SEEN or i["kind"] == "API_OPERATION" and (op is None or not any(_is(op, r) for r in done)) or i["kind"] == "UI_VIEW" and not (named or homeless):
            out.append(f"{i['id']} of the design")
    return out + [f"{r['path']} (no clean answer)" for r, code in asked if code is None or code >= 500]


__all__ = ["Keeps", "NotSeen", "also_asked", "commands", "kept", "look", "unseen"]
