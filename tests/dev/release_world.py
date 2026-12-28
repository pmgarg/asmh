"""A small real product and the two real processes a release is built with (signer zone, build service), for the phase 4 tests.

Nothing of the release path is replaced: the host repository is a bare git repository, the product is built in a container, the scanners are
the pinned ones with a real database, the signatures are cosign's. Only the wheels are made here: small packages under a name the test picks."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from asmh.release import scanners
from asmh.release.build import BuildService
from asmh.release.build_service import BuildZone
from asmh.release.model import Composition
from asmh.release.statements import BUILD_IDENTITY, BuildRecords
from asmh.security.api import CallClient, LiveKeyRegister
from asmh.security.signer_deploy import TRUST_FILE, LocalZone
from asmh.thread.api import ArtifactStore
from tests.dev.test_verify_service import needs_grader

PROJECT = "prj_01J00000000000000000000001"
SOURCE_URI = "https://git.example.test/shop"
BUILDER_ID = "https://asmh.local/builders/build-service@v1"
TRUST = json.loads(TRUST_FILE.read_text())


def scanners_ready() -> bool:
    try:
        scanners.scanner(scanners.SYFT), scanners.scanner(scanners.TRIVY)
        return (scanners.database_root() / "db" / "trivy.db").is_file()
    except Exception:  # noqa: BLE001 - not installed here
        return False


def needs_build(f):
    return needs_grader(pytest.mark.skipif(not scanners_ready() and os.environ.get("ASMH_REQUIRE_SCANNERS") != "1",
                                           reason="needs the pinned scanners and a database (python -m asmh.release.scanners)")(f))


SERVER = '''import http.server, json, os, sys
import greeting
VERSION = "{version}"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = VERSION != "broken" or self.path != "/"
        body = json.dumps({{"ready": True, "status": "UP", "version": VERSION, "text": greeting.TEXT, "dependencies": {{}}}}).encode()
        self.send_response(200 if ok else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
BUILD = 'set -eu\nmkdir -p "$ASMH_BUILD_OUT/dist"\ntar -czf "$ASMH_BUILD_OUT/dist/shop.tar.gz" --mtime=@0 --owner=0 --group=0 --sort=name shop\n'
INSTALL = 'set -eu\nmkdir -p "$2"\nif [ -d "$1" ]; then cp -R "$1/shop" "$2/"; else tar -xzf "$1" -C "$2"; fi\n'
MANIFEST = {"build": {"command": ["sh", "build.sh"], "artifact": "dist/shop.tar.gz"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "shop/server.py"], "env": {}}, "dependencies": [],
            "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health", "dependencies_path": "/dependencies", "timeout_s": 30},
            "interfaces": {"api": [{"name": "home", "kind": "get", "method": "GET", "path": "/"}]}, "journeys": [], "checks": []}


MIT = """MIT License

Copyright (c) 2026 the authors of a test package

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
"""


def design(*commands):
    """The approved design of that shop, which keeps nothing: two operations, and these commands."""
    nothing = {"state_effects": []}
    return {"digest": "sha256:" + "d" * 64, "interfaces": [
        *({"id": f"IF-{n}", "kind": "API_OPERATION", "signature": {"operation": op}, "semantics": nothing} for n, op in enumerate(("GET /", "GET /health"))),
        *({"id": f"IF-C{n}", "kind": "CLI_COMMAND", "signature": {"command": c}, "semantics": nothing} for n, c in enumerate(commands))]}


def wheel(name: str, version: str, files: dict[str, str]) -> bytes:
    info = f"{name.replace('-', '_')}-{version}.dist-info"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        def put(n, text):
            z.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), text)
        for n, text in files.items():
            put(n, text)
        put(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nLicense: MIT\n")
        put(f"{info}/licenses/LICENSE", MIT)
        put(f"{info}/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        put(f"{info}/RECORD", "".join(f"{n},,\n" for n in [*files, f"{info}/METADATA", f"{info}/licenses/LICENSE", f"{info}/WHEEL", f"{info}/RECORD"]))
    return out.getvalue()


def git(at: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "b", "GIT_AUTHOR_EMAIL": "b@x",
           "GIT_COMMITTER_NAME": "b", "GIT_COMMITTER_EMAIL": "b@x"}
    return subprocess.run(["git", "-C", str(at), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


class Product:
    """The host repository of the product and the admitted wheels its commit lists."""

    def __init__(self, at: Path):
        self.work, self.host = at / "work", at / "host.git"
        self.work.mkdir(parents=True)
        self.wheels: dict[str, tuple[tuple[str, str, str], bytes]] = {}
        git(self.work, "init", "-q", "-b", "main")
        git(at, "init", "-q", "--bare", "-b", "main", str(self.host))

    def commit(self, version: str = "1", *, package: tuple[str, str] = ("greeting", "1.0.0"), files: dict[str, str] | None = None) -> str:
        name, number = package
        data = wheel(name, number, {"greeting.py": f"TEXT = 'hello {version}'\n"})
        entry = (name, number, "sha256:" + hashlib.sha256(data).hexdigest())
        admission = "adm_" + entry[2][7:27]
        self.wheels[admission] = (entry, data)
        tree = {"shop/server.py": SERVER.format(version=version), "build.sh": BUILD, "install.sh": INSTALL,
                "asmh.deps.json": json.dumps({"format": "asmh-deps/1", "dependencies": [
                    {"name": name, "version": number, "sha256": entry[2], "admission_id": admission}]}), **(files or {})}
        for n, text in tree.items():
            (self.work / n).parent.mkdir(parents=True, exist_ok=True)
            (self.work / n).write_text(text)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "--allow-empty", "-m", version)
        git(self.work, "push", "-q", str(self.host), "main")
        return git(self.work, "rev-parse", "HEAD")

    def install(self, admission_id, target, *, subject, purpose, declared, wheels):
        """As DependencyController.install(wheels=True) hands them over."""
        entry, data = self.wheels[admission_id]
        assert (purpose, wheels, tuple(declared)) == ("product", True, (entry,))
        target.mkdir()
        (target / f"{entry[0].replace('-', '_')}-{entry[1]}-py3-none-any.whl").write_bytes(data)

    def composition(self, commit: str, sequence: int = 1) -> Composition:
        listed = json.loads(git(self.work, "show", f"{commit}:asmh.deps.json"))["dependencies"]
        return Composition(PROJECT, sequence, "main", commit, git(self.work, "rev-parse", f"{commit}^{{tree}}"), ("int_1",),
                           {e["name"]: e["version"] for e in listed}, (), False)


class Zones:
    """The signer zone and the build service as processes of their own, and the plane's side of the build service."""

    def __init__(self, at: Path, product: Product):
        self.product = product
        self.signer = LocalZone(at / "signer", {BUILD_IDENTITY: [PROJECT], "asmh-verification-controller": [PROJECT]})
        self.register = Path(self.signer.ready["key_register"])
        about = {"address": self.signer.ready["address"], "server_name": self.signer.ready["server_name"],
                 "client_dir": self.signer.ready["clients"][BUILD_IDENTITY]}
        try:
            self.build = BuildZone({"state": str(at / "build"), "builder_id": BUILDER_ID, "database": str(scanners.database_root()), "signer": about,
                                    "projects": {PROJECT: {"repository": str(product.host), "source": SOURCE_URI, "branch": "main"}}})
        except BaseException:
            self.signer.close()
            raise
        self.records = BuildRecords(TRUST, LiveKeyRegister(self.keys), require_project_keys=True)
        self.store = ArtifactStore(at / "artifacts")
        self.service = BuildService(CallClient(self.build, timeout=900), store=self.store, records=self.records, repository=product.host,
                                    install=product.install)

    def keys(self) -> list[dict]:
        doc = json.loads(self.register.read_text())
        return doc["keys"] if isinstance(doc, dict) else doc

    def open(self, ref: str) -> dict:
        return json.loads(base64.b64decode(json.loads(self.store.get(ref))["payload"]))

    def close(self) -> None:
        self.build.close()
        self.signer.close()
