"""Release files as the build service packs them (asmh.release.bundle), without its scanners and signatures: for tests of what comes after."""
from __future__ import annotations

import functools
import hashlib
import io
import tarfile
from pathlib import Path

from asmh.release import bundle
from tests.dev import release_world as W

STORE = "/tmp/product/data/shop.db"
STORING = '''import http.server, json, sqlite3
def db():
    c = sqlite3.connect("data/shop.db"); c.execute("CREATE TABLE IF NOT EXISTS sale (id INTEGER PRIMARY KEY, amount INTEGER)"); return c
try:
    with db() as c: c.execute({migrate!r})
except sqlite3.OperationalError as e: print("already migrated:", e)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with db() as c:
            if self.path.startswith("/add"): c.execute("INSERT INTO sale (amount) VALUES (?)", (int(self.path[5:] or 7),))
            n = c.execute("SELECT count(*) FROM sale").fetchone()[0]
        body = json.dumps({{"version": "{version}", "text": n}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


SELLS = {**W.MANIFEST, "interfaces": {"api": [*W.MANIFEST["interfaces"]["api"], {"name": "sell", "kind": "create", "method": "POST", "path": "/add"}]},
         "environment": {"store": {"kind": "sqlite", "path": STORE, "entities": {"sale": {"table": "sale", "id": "id"}}}}}


def data_statement(project: str, *, key: tuple | None = None, **over) -> dict:
    """One and the same for the same question: a signature carries its time."""
    return _signed_statement(project, key, **over) if key else _the_owners_statement(project, **over)


def _signed_statement(project: str, key: tuple | None, *, provenance: str = "SYNTHETIC_FIXTURE", **over) -> dict:
    """The owner's signed statement that the data of the project is test data (CR-0029), as tools/reviewer_cli.py data-admission writes it."""
    from asmh.core.api import RUNTIME_PHASE, data_admission_packet, data_statement_of, sign_data_statement
    from tests.dev.k5_fixtures import SYNTHETIC_DATASET, typed_phrase
    from tests.dev.owner_signing import owner_key
    said = data_statement_of(**{"project_id": project, "request_ref": None, "repository": None, "provenance": provenance, "dataset": SYNTHETIC_DATASET, "phase": RUNTIME_PHASE, **over})
    return sign_data_statement(data_admission_packet(said), (key or owner_key())[1], typed_phrase)


@functools.cache
def _the_owners_statement(project: str, **over) -> dict:
    return _signed_statement(project, None, **over)


def release_file(at: Path, version: str, *, stores: bool = False, migrate: str = "SELECT 1", file: str = "shop.db") -> tuple[str, bytes]:
    """(digest, bytes) of a release of the small shop. `version` "broken" answers its home page with 500, "dead" does not start.
    `migrate`: the SQL a storing release runs over its data when it starts, `file`: the name of its store."""
    server = (STORING if stores else W.SERVER).format(version=version, migrate=migrate) if version != "dead" else "raise SystemExit('no such module')\n"
    server = server.replace("data/shop.db", f"data/{file}")
    manifest = {**SELLS, "environment": {"store": {**SELLS["environment"]["store"], "path": STORE.replace("shop.db", file)}}} if stores else W.MANIFEST
    tree = at / "tree"
    for name, text in {"src/shop/server.py": server, "src/install.sh": W.INSTALL, "deps/0/greeting.py": f"TEXT = 'hello {version}'\n"}.items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        t.add(tree / "src" / "shop", "shop")
    (tree / "artifact").mkdir()
    (tree / "artifact" / "shop.tar.gz").write_bytes(out.getvalue())
    bundle.described(tree, {"project_id": W.PROJECT, "source_commit": "1" * 40, "source_tree": "2" * 40, "dependencies": [],
                            "artifact": {"name": "shop.tar.gz", "digest": "sha256:" + hashlib.sha256(out.getvalue()).hexdigest()}}, manifest)
    return bundle.pack(tree, at / "release.tar"), (at / "release.tar").read_bytes()
