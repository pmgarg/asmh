"""The storing product of the path test: the adding service of tests/dev/path_world.py that also keeps sums, in SQLite, and three changes of how it
stores them. For tests/dev/test_p36_path_data.py (S4.2.2, FR-RL-07).

The product says it stores something in every place where a product says so: its request, a requirement of its own, the design's state effects, the
runtime manifest's store with a journey over a restart, and the owner's statement of every column. STAND-IN: the agents and the persons are scripts."""
from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import thaw
from tests.dev import phase2_trial as P2
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as TPC
from tests.dev.path_world import BAD_SERVER, LARGE, LAYERS, SCRIPT, SECURITY, PathWorld, decide, elicitation, write

REQUEST = IF.TRIAL_REQUEST["text"].replace("No other endpoints, no persistence, no authentication.", "No endpoints beyond the ones named here, no authentication.") + (
    " POST /sums with the JSON body {\"a\": <integer>, \"b\": <integer>, \"note\": <text>} keeps a sum in an SQLite file, and GET /sums lists every kept sum.")
STORE = "/tmp/product/data/sums.db"

_STORE = '''"""The kept sums. The file lies beside the program, or in the temporary folder where the program's own cannot be written."""
import os, sqlite3, tempfile

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def _file():
    try:
        os.makedirs(HERE, exist_ok=True)
        return os.path.join(HERE, "sums.db")
    except OSError:
        return os.path.join(tempfile.gettempdir(), "sums.db")


def _db():
    c = sqlite3.connect(_file(), timeout=20)
    c.execute("CREATE TABLE IF NOT EXISTS kept (id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b INTEGER NOT NULL, note TEXT NOT NULL)")
    return c


def keep(a, b, note):
    c = _db()
    try:
        with c:
            return c.execute("INSERT INTO kept (a, b, note) VALUES (?, ?, ?)", (a, b, note)).lastrowid
    finally:
        c.close()


def listed():
    c = _db()
    try:
        return [{"id": i, "a": a, "b": b, "note": n} for i, a, b, n in c.execute("SELECT id, a, b, note FROM kept ORDER BY id")]
    finally:
        c.close()
'''


def changed(*steps: str) -> str:
    """The store of a later version: it keeps the total of each sum as well, and brings the rows of the version before to that form once, when it
    starts. The version before goes on reading and writing beside it, so a row it writes has no total yet."""
    return _STORE.replace('VALUES (?, ?, ?)", (a, b, note))', 'VALUES (?, ?, ?, ?)", (a, b, note, a + b))').replace("(a, b, note) VALUES", "(a, b, note, total) VALUES") + f'''

def migrate():
    c = _db()
    c.isolation_level = None
    try:
        c.execute("BEGIN IMMEDIATE")
        if "total" not in [r[1] for r in c.execute("PRAGMA table_info(kept)")]:
            for step in {steps!r}:
                c.execute(step)
        c.execute("COMMIT")
    finally:
        c.close()


migrate()
'''


ADDED = ("ALTER TABLE kept ADD COLUMN total INTEGER", "UPDATE kept SET total = a + b")
_NEW_TABLE = "CREATE TABLE new_kept (id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b INTEGER NOT NULL, note TEXT NOT NULL, total INTEGER)"
_MOVED = ("DROP TABLE kept", "ALTER TABLE new_kept RENAME TO kept")
KEEPS_ALL = changed(*ADDED)
# the copy into the new table forgets sums that were kept twice
LOSES = changed(_NEW_TABLE, "INSERT INTO new_kept SELECT min(id), a, b, note, a + b FROM kept GROUP BY a, b, note", *_MOVED)
# the copy into the new table cuts long notes
CUTS = changed(_NEW_TABLE, "INSERT INTO new_kept SELECT id, a, b, substr(note, 1, 20), a + b FROM kept", *_MOVED)


def _with_sums(server: str) -> str:
    """The adding service with the two operations on kept sums."""
    return server.replace("import health, settings", "import health, settings, store").replace('        if u.path == "/add":', '''        if u.path == "/sums":
            return self._send(200, {"items": store.listed()})
        if u.path == "/add":''').replace("    def log_message(self", '''    def do_POST(self):
        if self.path != "/sums":
            return self._send(404, {"error": "not found"})
        try:
            said = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            a, b, note = said["a"], said["b"], said["note"]
            if type(a) is not int or type(b) is not int or not isinstance(note, str) or max(abs(a), abs(b)) > 2 ** 53:
                raise ValueError(said)
            note.encode()
        except (KeyError, TypeError, ValueError):
            return self._send(400, {"error": "a sum has the integers a and b and a note"})
        return self._send(201, {"id": store.keep(a, b, note), "a": a, "b": b, "note": note})
    def log_message(self''')


FIRST = {**{k: v.replace("settings.py health.py calc", "settings.py health.py store.py calc").replace('"$1/health.py"', '"$1/health.py" "$1/store.py"')
            for k, v in TPC.FIRST.items()}, **SECURITY, "server.py": _with_sums(TPC.FIRST["server.py"]), "store.py": _STORE}
FAILS_LARGE = _with_sums(BAD_SERVER)


# ---------------------------------------------------------------------------------------------------- the scripted agents
def _elicitation(p: Any, t: Any) -> list:
    out = []
    for kind, target, body, *rest in elicitation(p, t):
        if kind == "requirement.draft" and body.get("title") == "Scope":
            body = dict(body, prohibitions=["no endpoints beyond the ones named in the request are served", "no authentication is required"])
        out.append((kind, target, body, *rest))
    kept = {"title": "Kept sums", "statement": "The service keeps the sums a client sends, with a note, in an SQLite file and lists every one of them.",
            "kind": "FUNCTIONAL", "priority": "MANDATORY", "source_refs": IF._cite(p, "S8"), "assumption_ids": [], "acceptance_criteria": [
                IF._gwt("no sum was kept", "a client sends GET /sums", 'the response is HTTP 200 with JSON body {"items": []}'),
                IF._gwt("the service is running", "a client sends POST /sums with a body that lacks a, b or note", "the response is HTTP 400")]}
    return [out[0], ("requirement.draft", "artifact", kept), *out[1:]]


def _design(p: Any, _t: Any) -> list:
    decide(p, [{"kind": "LAYERING", "ref": "json:" + json.dumps(LAYERS)},
               {"kind": "FITNESS_FUNCTION", "ref": "json:" + json.dumps({"metric": "max module lines", "max": 400})}])
    asked = {c["id"]: c["when"] for r in p.listing("requirement") for c in thaw(r.data).get("acceptance_criteria") or ()}

    def by(word: str) -> list[str]:
        return sorted(c for c, when in asked.items() if word in when)
    return [("design_compilation.submit", "artifact", {"compilation": P2.submission(p, [
        P2.api("IF-ADD", "GET /add", by("/add"), errors=[{"code": "400", "condition": "a or b is no number"}]),
        P2.api("IF-HEALTH", "GET /health", by("/health")),
        P2.api("IF-KEEP", "POST /sums", by("POST /sums"), state_effects=["a sum is kept"], idempotent=False,
               errors=[{"code": "400", "condition": "a, b or note is missing"}]),
        P2.api("IF-SUMS", "GET /sums", by("GET /sums")),
        *({**i, "signature": {**i["signature"], "exit_codes": [0]}} for i in (                      # no criterion names another end (CR-0111)
            P2.cli("IF-BUILD", "build.sh", by("build.sh is")), P2.cli("IF-INSTALL", "install.sh", by("install.sh ARTIFACT"))))])})]


def _build(p: Any, t: Any) -> list:
    part = next(k for k, v in TPC._parts(p).items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))
    return write(p, t, FIRST if part == "first" else TPC.GOOD[part], f"build {part}")


def changes(files: Mapping[str, str]) -> Any:
    """STAND-IN for the agent of the next change: it changes these files."""
    return lambda p, t: write(p, t, {**files, "NOTES.md": f"{t.entity_id}: the total is kept with each sum.\n"}, "keep the total with each sum")


AGENTS = {**SCRIPT, "ELICITATION": _elicitation, "DESIGN": _design, "IMPLEMENTATION": _build}


def qa(m: dict[str, Any]) -> dict[str, Any]:
    """What QA adds to the runtime manifest for it: its store, its two operations, and a journey over a restart."""
    m["interfaces"]["api"] += [
        {"name": "keep", "kind": "create", "entity": "kept", "required": ["a", "b", "note"], "http": {"method": "POST", "path": "/sums"}},
        {"name": "sums", "kind": "list", "entity": "kept", "required": [], "http": {"method": "GET", "path": "/sums"}}]
    m["journeys"].append({"id": "keeps", "mandatory": True, "criteria": m["checks"][0]["criteria"], "steps": [
        {"do": "api", "op": "keep", "body": {"a": 2, "b": 3, "note": "rent"}}, {"do": "restart"}, {"do": "expect_listed", "op": "sums"}]})
    m["environment"]["store"] = {"kind": "sqlite", "path": STORE, "entities": {"kept": {"table": "kept", "id": "id"}}}
    m["profile"]["oracles"] = sorted({*m["profile"]["oracles"], "STATE_MODEL"})
    return m


# ---------------------------------------------------------------------------------------------------- the world
class StoringWorld(PathWorld):
    def __init__(self, at: Path, *, policy_registry: Any):
        super().__init__(at, policy_registry=policy_registry, on_github=False, request=REQUEST, qa=qa)

    def product(self, **more: Any) -> Any:
        return super().product(**{"script": AGENTS, **more})

    def stated(self, *columns: str) -> str:
        """STAND-IN: the owner, by script, states what each column of the table holds (FR-RL-07); none holds personal data."""
        return str(self.path.datasets.declare(self.pid, name="kept sums", table="kept", fields={c: {"personal": False} for c in columns}, actor=IF.OWNER,
                                          source_commit=self.newest().data["source_commit"] if self.newest() else "0" * 40))


class Client:
    """SIMULATED: a customer who keeps sums at production's own door. `told`: what the product confirmed, which it may never lose.
    `lost`: what it confirmed under an id that it later gave to another record, which only a store that forgot the first one does."""

    def __init__(self, door: str):
        self.door, self.told, self.lost, self.codes, self._stop = door, {}, [], [], threading.Event()
        self.thread: threading.Thread | None = None

    def _ask(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        c = http.client.HTTPConnection(self.door, timeout=30)
        try:
            c.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def keep(self, a: int, b: int, note: str) -> int:
        code, said = self._ask("POST", "/sums", {"a": a, "b": b, "note": note})
        self.codes.append(code)
        if code == 201:
            self.lost += [self.told[said["id"]]] if said["id"] in self.told else []
            self.told[said["id"]] = {"id": said["id"], "a": a, "b": b, "note": note}
        return code

    def listed(self) -> dict[int, dict[str, Any]]:
        code, said = self._ask("GET", "/sums")
        if code != 200:
            raise AssertionError((code, said))
        return {r["id"]: r for r in said["items"]}

    def goes_on(self, *, large: bool = False) -> "Client":
        """Keeps one sum after another until `gone`; `large`: asks often for a sum over the million after each, which FAILS_LARGE answers with 500. Often,
        because the health rule judges a canary's real requests from the twentieth on, and only one of twenty reaches it."""
        def run() -> None:
            n = 0
            while not self._stop.wait(0.05):
                n += 1
                try:
                    self.keep(n, 1, f"while the release changes {n}")
                    for _ in range(20 if large else 0):
                        self._ask("GET", f"/add?a={2 * LARGE}&b=3")
                except (OSError, ValueError, http.client.HTTPException):
                    self.codes.append(0)
                    time.sleep(0.2)
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        return self

    def gone(self) -> None:
        self._stop.set()
        if self.thread is not None:
            self.thread.join(60)


__all__ = ["CUTS", "Client", "FAILS_LARGE", "FIRST", "KEEPS_ALL", "LOSES", "StoringWorld", "changes"]
