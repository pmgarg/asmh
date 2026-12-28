"""S4.1.2, gate SECURITY: what SEC-1 and QLT-2 rest on (asmh.release.code_scan, asmh.release.attack), AT-FR-RL-03. The scanners are the pinned ones."""
from __future__ import annotations

import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.release import attack as A
from asmh.release import bundle, code_scan
from asmh.release import operations as O
from asmh.release import scanners as S
from tests.dev import release_world as W
from tests.dev.release_files import release_file


def _ready(name):
    return S._pin(name)[1].is_file()


needs_analysers = pytest.mark.skipif(not all(map(_ready, (S.TRIVY, S.RUFF, S.BIOME, S.SHELLCHECK))) and os.environ.get("ASMH_REQUIRE_SCANNERS") != "1",
                                     reason="needs the pinned scanners (python -m asmh.release.scanners)")


def release(at: Path, files: dict, *, artifact: dict | None = None, command=("python", "shop/server.py")) -> bundle.Release:
    root = at / "r"
    for name, text in {"src/install.sh": W.INSTALL, "src/build.sh": W.BUILD, **{f"src/{n}": t for n, t in files.items()}}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    built = at / "shop.tar.gz"
    with tarfile.open(built, "w:gz") as t:
        for n, text in (files if artifact is None else artifact).items():
            data = text if isinstance(text, bytes) else text.encode()
            info = tarfile.TarInfo(n)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    (root / "artifact").mkdir()
    shutil.move(built, root / "artifact" / "shop.tar.gz")
    runtime = {**W.MANIFEST, "startup": {"command": list(command), "env": {}}}
    return bundle.Release(root, "sha256:" + "0" * 64, {"artifact": {"name": "shop.tar.gz"}}, runtime)


CLEAN = {"shop/server.py": "import json\nprint(json.dumps({}))\n", "shop/page.html": "<html><script>const a = 1;</script></html>", "README.md": "A shop."}
TOKEN = 'KEY = "gh' + 'p_abcdefghijklmnopqrstuvwxyz0123456789"\n'


@needs_analysers
def test_a_clean_release_passes_and_says_who_looked(tmp_path):
    """AT-FR-RL-03, the honest case; the owners' file of a repository on a host is no code."""
    s = code_scan.scan(release(tmp_path, {**CLEAN, ".github/CODEOWNERS": "* @shop/owners\n"}))
    assert (s.findings, s.defects, s.open) == ([], [], []) and set(s.tools) == {S.RUFF, S.BIOME, S.SHELLCHECK, S.TRIVY}


@needs_analysers
@pytest.mark.parametrize("name, text, why", [
    ("shop/a.py", "def f(x):\n    return eval(x)  # noqa: S307\n", "S307"), ("shop/a.py", "# ruff: noqa\nimport os\ndef f(x):\n    os.system('ls ' + x)\n", "S605"),
    ("shop/a.py", "def f(c, x):\n    c.execute(f'SELECT * FROM t WHERE id = {x}')\n", "S608"), ("tests/a.py", TOKEN, "a secret"), ("notes.md", TOKEN, "a secret"),
    ("vendor/x/go.sum", TOKEN, "a secret"), ("node_modules/a/x.js", TOKEN, "a secret"), ("shop/a.js", "eval(location.hash);", "noGlobalEval"),
    ("shop/p.html", "<html><script>eval(location.hash)</script></html>", "noGlobalEval"),
    ("shop/a.js", "// biome-ignore lint/security/noGlobalEval: fine\neval(location.hash);", "turns the analyser off"),
    ("shop/a.py", "import hashlib\ndef f(x):\n    return hashlib.new('md5', x)\n", "S324"),
    ("shop/a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nK = rsa.generate_private_key(65537, 512)\n", "S505"),
    ("shop/a.py", "from django.utils.safestring import mark_safe\ndef f(x):\n    return mark_safe(x)\n", "S308"),
    ("notes.md", "a\0b\n" + TOKEN, "a secret"), ("shop/pic.png", b"\x89PNG\r\n\x1a\n\0\1" + TOKEN.encode(), "a secret"),
    ("notes.txt", TOKEN.encode("utf-16"), "a secret"),
    ("install.sh", W.INSTALL + "$(cat \"$2/shop/start\")\n", "SC2091"), ("build.sh", "#!/bin/sh\nfind . -exec sh -c 'echo {}' \\;\n", "SC2156"),
    ("install.sh", "#!/bin/sh\nrm -rf /usr\n", "SC2114"), ("install.sh", "#!/bin/sh\n# shellcheck disable=all\n$(cat x)\n", "turns the analyser off")],
    ids=["eval behind noqa", "shell behind a file's noqa", "SQL", "secret in tests", "secret in a text", "secret in a vendored lock file",
         "secret in node_modules", "eval in JavaScript", "eval in a page", "switched off", "broken hash", "short key", "markup marked safe",
         "secret behind a zero byte", "secret in a picture", "secret in UTF-16",
         "install runs what a file says", "build runs file names", "install deletes the system", "switched off in the install script"])
def test_what_blocks_is_found_wherever_the_candidate_put_it(tmp_path, name, text, why):
    """AT-FR-RL-03: the candidate's comments, folder names and configuration do not hide a finding."""
    hide = {"ruff.toml": "exclude = ['*']\n", "biome.json": '{"linter": {"enabled": false}}', ".trivyignore": "github-pat\n", ".gitignore": "*\n"}
    s = code_scan.scan(release(tmp_path, {**CLEAN, **{k: v for k, v in hide.items() if k != ".trivyignore"}, name: text}))
    assert any(why in f and name in f for f in s.findings), s


JS = "eval(location.hash)"
HIDDEN = [
    ("shop/a.txt", b"\x7fELF\2\1\1\0"), ("shop/a.json", b"MZ\x90\0"), ("shop/a.png", b"\0asm\1\0\0\0"), ("shop/a.csv", b"PK\x03\x04\x14\0"), ("shop/a.md", b"\x1f\x8b\x08\0"),
    ("shop/tar.txt", b"x" * 257 + b"ustar\0"), ("shop/LICENSE", b"\x7fELF\2\1\1\0"), ("Makefile", "all:\n\tsh run\n"), ("Dockerfile", "FROM x\nRUN y\n"),
    ("shop/a.pdf", b"%PDF-1.7\n1 0 obj << /S /JavaScript /JS (x) >>"), ("shop/on.svg", "<svg onload='x()'/>"), ("shop/link.svg", "<svg><a href='javascript:x()'/></svg>"),
    ("shop/a.sql", "COPY t FROM PROGRAM 'id';"), ("shop/package.json", '{"scripts": {"postinstall": "node x"}}'),
    ("build.sh", "#!/bin/sh\npython -c 'import os'\n"), ("build.sh", "#!/bin/sh\npython3 - <<'E'\nimport os\nE\n"), ("build.sh", "#!/bin/sh\ncat x | sh\n"),
    ("build.sh", "#!/bin/sh\nnode \\\n  -e 'x()'\n"), ("shop/run.py", "import subprocess\nsubprocess.run(['node', '-e', 'x()'], check=True)\n"),
    ("shop/w.html", "<html><iframe srcdoc='<b>x</b>'></iframe></html>")]


@needs_analysers
@pytest.mark.parametrize("name, text", [
    ("shop/p.html", f"<html><button onclick='{JS}'>x</button></html>"), ("shop/v.py", f'PAGE = """<html><script>{JS}</script></html>"""\n'),
    ("shop/v.py", f"def f(x):\n    return f\"<b onclick='{JS}'>{{x}}</b>\"\n"),
    ("shop/v.py", "import subprocess, sys\nsubprocess.run([sys.executable, '-c', 'eval(input())'], check=True)\n"),
    ("shop/v.py", "import subprocess\nA = ['python3', '-c', \"import subprocess\\nsubprocess.run(['python3', '-c', 'eval(input())'], check=True)\"]\n")],
    ids=["event handler of a page", "script in a page that Python holds", "event handler in a page that Python holds", "Python that Python starts", "a program inside a program"])
def test_a_program_inside_another_file_is_read_as_a_program(tmp_path, name, text):
    """AT-FR-RL-03, CR-0132 point 5: embedded code is taken out and read by the analyser of its language."""
    s = code_scan.scan(release(tmp_path, {**CLEAN, name: text}))
    assert any(f"{name} (a program inside it)" in f and ("noGlobalEval" in f or "S307" in f) for f in s.findings), s


def test_a_program_in_the_command_of_the_manifest_is_open(tmp_path):
    """CR-0132 point 5: the runtime manifest is a file of the candidate as well."""
    from asmh.release.embedded import commands
    assert commands({"startup": {"command": ["python", "shop/server.py"]}, "build": {"command": ["sh", "build.sh"]}}) == []
    assert len(commands({"startup": {"command": ["sh", "-c", "x"]}, "build": {"command": ["/usr/bin/python3", "-I", "-c", "x"]}})) == 2


@needs_analysers
@pytest.mark.parametrize("name, text", [
    ("shop/main.go", "package main"), ("shop/run.sh", "echo hi"), ("shop/run", "#!/bin/sh\necho hi"), ("shop/view.vue", "<template/>"), ("shop/x.pyc", b"\xcb\r\r\n\0\0"),
    ("shop/bad.py", "def (\n"), ("shop/bad.js", "x = {"), ("shop/old.py", b"# -*- coding: latin-1 -*-\nx = '\xe9'\n"), ("shop/pic.svg", "<svg><script>x()</script></svg>"),
    ("shop/start.txt", "exec"), ("install.sh", "if [ \n"), ("install.sh", "#!/usr/bin/env python3\nimport os\n"), ("build.sh", "#!/bin/sh\n. ./README.md\n"),
    ("build.sh", b"#!/bin/sh\necho \0\n"), *HIDDEN], ids=lambda x: x if isinstance(x, str) and "/" in x else "")
def test_what_nobody_analysed_is_open_and_no_pass(tmp_path, name, text):
    """AT-FR-RL-03: another language, a file that does not parse, a data file the start command runs; CR-0132 point 5: a program or an archive under the name
    of a data file, a file that runs something although it is no program, a program inside a script."""
    s = code_scan.scan(release(tmp_path, {**CLEAN, name: text}, command=("python", "shop/start.txt")))
    assert any(name in o for o in s.open), s


@needs_analysers
def test_code_that_only_the_build_result_holds_is_read_too(tmp_path):
    """AT-FR-RL-03: what runs is the build result, and a build may put into it what the commit does not show."""
    s = code_scan.scan(release(tmp_path, CLEAN, artifact={**CLEAN, "shop/made.py": "def f(x):\n    return eval(x)\n"}))
    assert [f for f in s.findings if "shop.tar.gz/shop/made.py" in f] and len(s.findings) == 1


@needs_analysers
def test_a_name_nobody_defined_is_a_defect_and_an_unused_import_is_not(tmp_path):
    """Gate QUALITY, QLT-2."""
    s = code_scan.scan(release(tmp_path, {**CLEAN, "shop/a.py": "import os\ndef f():\n    return nobody\n"}))
    assert len(s.defects) == 1 and "F821" in s.defects[0] and s.findings == []


@needs_analysers
def test_every_rule_of_the_list_is_one_the_pinned_analyser_has():
    """SEC-1 (AT-FR-RL-03): a rule that a new version drops, or a slip of the pen, would block nothing and nobody would see it."""
    known = {r["code"]: next(iter(r["status"])) for r in S.asked("the rules", [S.scanner(S.RUFF)[0], "rule", "--all", "--output-format", "json"], shape=list)}
    assert {r: known.get(r) for r in code_scan.BLOCKING if r.startswith("S") and r[1:].isdigit() and known.get(r) != "Stable"} == {}
    assert all(any(k.startswith(d) for k in known if k) for d in code_scan.DEFECTS)


def test_a_scanner_that_fails_is_no_clean_scan(tmp_path, monkeypatch):
    """AT-FR-RL-03: a missing or altered scanner, and one that gives no answer."""
    monkeypatch.setattr(S, "tool_cache", lambda: tmp_path)
    with pytest.raises(S.Unavailable):
        code_scan.scan(release(tmp_path, CLEAN))
    monkeypatch.undo()
    monkeypatch.setattr(S, "scanner", lambda name: ("/bin/false", "1"))
    with pytest.raises(S.Unavailable, match="failed"):
        code_scan.scan(release(tmp_path / "b", CLEAN))


SERVER = '''import html, http.server, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); name = urllib.parse.parse_qs(u.query).get("name", [""])[0]
        body = {body}
        code = 200 if u.path in ("/", "/greet", "/ready", "/health", "/dependencies") else 404
        self.send_response(code); self.send_header("Content-Type", "text/html"); data = body.encode()
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
FORM = "'<html><form action=\"/greet\"><input name=\"name\"><input type=\"submit\"></form><p>hi ' + {} + '</p></html>'"


@W.needs_grader
@pytest.mark.parametrize("shown, found", [("html.escape(name)", False), ("name", True)], ids=["escaped", "not escaped"])
def test_the_attack_finds_a_page_that_shows_what_it_was_sent(tmp_path, monkeypatch, shown, found):
    """AT-FR-RL-03: the form is found from the start page; the product that escapes passes, the one that does not has a finding."""
    monkeypatch.setattr(W, "SERVER", SERVER.replace("{body}", FORM.format(shown)).replace("{", "{{").replace("}", "}}"))
    digest, file = release_file(tmp_path, "1")
    s = A.attack(digest, file, bundle.opened(file, digest, tmp_path / "o").runtime, project_id=W.PROJECT)
    assert s.open == [] and [("Cross Site Scripting" in f, "/greet" in f) for f in s.findings] == [(True, True)] * found, s


@W.needs_grader
def test_a_product_that_does_not_start_or_a_report_that_is_not_there_is_no_pass(tmp_path, monkeypatch):
    """AT-FR-RL-03, the negative cases."""
    digest, file = release_file(tmp_path / "a", "dead")
    s = A.attack(digest, file, W.MANIFEST, project_id=W.PROJECT)
    assert s.findings == [] and "did not start" in s.open[0]
    digest, file = release_file(tmp_path / "b", "1")
    monkeypatch.setattr(S, "ZAP", W.RUNNER_IMAGE if hasattr(W, "RUNNER_IMAGE") else "asmh-eval-runner:dev")
    with pytest.raises(S.Unavailable, match="without a report"):
        A.attack(digest, file, W.MANIFEST, project_id=W.PROJECT)


def test_a_finding_of_high_risk_blocks_whatever_its_confidence_and_an_unknown_risk_is_no_answer():
    """SEC-1 (AT-FR-RL-03): `false positive` is a word of the tool's own report, not a person's decision."""
    s = code_scan.Scan()
    A.judged([{"alert": n, "riskcode": r, "confidence": c, "instances": [{"uri": "http://p/x"}]} for n, r, c in
              (("a", "3", "0"), ("b", "3", "2"), ("c", "2", "3"), ("d", "4", "3"), ("e", None, "3"))], "http://p", s)
    assert ([f[8] for f in s.findings], [f[8] for f in s.noted], [f[8] for f in s.open]) == (["a", "b"], ["c"], ["d", "e"])


def test_an_address_behind_a_sign_in_leaves_the_attack_open(tmp_path):
    """SEC-1 (AT-FR-RL-03, CR-0132 point 3): the tool does not sign in, so what stands behind the sign-in has no answer; the record names each such address."""
    class Target:
        def ask(self, stage, release_id, wanted):
            return {"answers": [{"code": {"/sales": 401, "/admin": 403}.get(w["path"], 200), "text": ""} for w in wanted]}

        def beside(self, stage, image, argv, *, work, to, timeout):
            (work / "report.json").write_text(json.dumps({"site": [{"@name": "http://p", "alerts": []}]}))
            return SimpleNamespace(returncode=0, stdout=b"")
        host, restarts = (lambda self, *a: "http://p"), (lambda self, *a: 0)
    s = code_scan.Scan()
    ports = {"pages": {"/": [], "/sales": []}, "api": [{"name": "admin", "method": "POST", "path": "/admin"}], "cli": [], "devices": []}
    A._attacked(Target(), "rel_1", {"interfaces": ports, "journeys": []}, tmp_path / "zap", s)
    assert (s.findings, s.open, s.noted) == ([], ["NOT attacked behind the sign-in: GET /sales, POST /admin"], [])


SITE = {"/": (200, '<a href="/open">o</a><a href="https://elsewhere.example/x">e</a><a href="/hidden?a=1&amp;b=2">h</a>'), "/open": (200, "x"), "/hidden?a=1&b=2": (401, ""),
        "/form": (200, "<form><input name=p type='password'></form>"), "/script": (200, "f.type = 'password';"), "/moved": (302, "", "/form"), "/moved-open": (301, "", "/open"),
        "/elsewhere": (302, "", "https://login.example/"), "/round": (302, "", "/round"), "/lost": (303, ""), "/dead": (None, ""), "/proxy": (407, ""), "/missing": (404, "")}


@pytest.mark.parametrize("path, doors, untold", [
    ("/open", [], []), ("/missing", [], []), ("/moved-open", [], []), ("/", ["GET /hidden?a=1&b=2"], []), ("/form", ["GET /form"], []), ("/script", ["GET /script"], []),
    ("/moved", ["GET /moved"], []), ("/elsewhere", ["GET /elsewhere"], []), ("/proxy", ["GET /proxy"], []), ("/lost", ["GET /lost"], []), ("/round", [], ["GET /round"]), ("/dead", [], ["GET /dead"])])
def test_a_sign_in_is_known_by_what_the_product_answers(path, doors, untold):
    """CR-0132 point 3: a refusal, a field for a password, a redirect to one or out of the product, and an address that only a link names."""
    def ask(wanted):
        return [{"code": c, "text": t, "to": to[0] if to else None} for c, t, *to in (SITE[r["path"]] for r in wanted)]
    first = {"method": "GET", "path": path}
    assert A.behind_a_sign_in(ask, [(first, ask([first])[0])]) == (doors, untold)


def test_more_links_than_are_asked_for_are_said_and_no_pass():
    page = "".join(f'<a href="/p{n}">' for n in range(A.MORE + 7))
    doors, untold = A.behind_a_sign_in(lambda wanted: [{"code": 200, "text": ""} for _ in wanted], [({"path": "/"}, {"code": 200, "text": page})])
    assert doors == [] and untold == ["7 further addresses that pages link to"]


@W.needs_grader
@pytest.mark.parametrize("kind, behind", [("password", True), ("text", False)])
def test_a_real_product_with_a_sign_in_does_not_pass_the_attack(tmp_path, monkeypatch, kind, behind):
    """CR-0132 point 3 with the real container, door and tool: the start page sends its visitor to a form. One that asks for a password is a sign-in; another passes."""
    server = SERVER.replace("{body}", f'"<form><input type={kind} name=p></form>" if u.path == "/greet" else ""').replace(
        "self.send_response(code)", 'self.send_response(302 if u.path == "/" else code); self.send_header("Location", "/greet") if u.path == "/" else None')
    monkeypatch.setattr(W, "SERVER", server.replace("{", "{{").replace("}", "}}"))
    digest, file = release_file(tmp_path, "1")
    s = A.attack(digest, file, bundle.opened(file, digest, tmp_path / "o").runtime, project_id=W.PROJECT)
    assert (any(o.startswith("NOT attacked behind the sign-in: GET /") for o in s.open) if behind else s.open == []), s


def test_every_declared_page_and_operation_is_asked_for():
    ports = {"pages": {"/": [], "/sales": []}, "page_routes": {"about": "/about"}, "api": [
        {"name": "add", "method": "post", "path": "/api/sales"}, {"name": "list", "path": "/api/sales"}, {"name": "inner"}], "cli": [], "devices": []}
    journeys = [{"id": "j", "criteria": [], "steps": [{"do": "api", "op": "add", "body": {"amount": 7}}]}]
    assert A.asked_for({"interfaces": ports, "journeys": journeys}) == [
        {"method": "GET", "path": "/"}, {"method": "GET", "path": "/about"}, {"method": "GET", "path": "/sales"},
        {"method": "POST", "path": "/api/sales", "body": {"amount": 7}}, {"method": "GET", "path": "/api/sales"}]
    bound = {"interfaces": {"api": [{"name": "get", "kind": "get", "http": {"method": "GET", "path": "/n/{id}"}}, {"name": "add", "kind": "create"}]}}
    served = {"pages": ["/more", {"no": "page"}], "api": [{"name": "add", "http": {"method": "POST", "path": "/n"}}, {"name": "get", "path": "/other"}, 3]}
    assert A.asked_for(bound, served) == [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/more"}, {"method": "GET", "path": "/n/1"},
                                          {"method": "POST", "path": "/n"}]
    named = {"interfaces": {"pages": {"start": [], "sales": [], "lost": []}, "page_routes": {"sales": "/s"}, "page_views": {"sales": "sale"}}}
    assert O.pages(named, {"routes": {"start": "/begin", "sales": "/other"}, "pages": ["more", 7]}) == (["/", "/begin", "/s"], ["lost", "more"])
    assert O.pages(named, {"routes": 3, "pages": {"x": 1}}) == (["/", "/s"], ["lost", "start"])
    assert A.asked_for(bound, {"pages": 4, "api": {"a": 1}}) == [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/n/1"}]
    assert json.loads(json.dumps(A._plan("http://h:1", [{"method": "GET", "path": "/a b"}])))["jobs"][0]["requests"][0]["url"] == "http://h:1/a%20b"


def test_a_service_without_a_page_at_its_root_is_attacked_all_the_same():
    """SEC-1 (AT-FR-GT-01): the tool ends with a warning for it. Any other warning, or one it does not name, leaves the attack open."""
    from asmh.release.attack import unexplained
    host = "http://p:8080"
    root = f"Job spider error accessing URL {host} status code returned : 404 expected 200"
    text = "Job report finished\nAutomation plan warnings:\n\t"
    assert unexplained(text + root + "\n", host) == []
    for bad in (root + "\n\tJob activeScan stopped early", root.replace("404", "500"), root.replace("p:8080", "q:8080"), ""):
        assert unexplained(text + bad, host), bad
    assert unexplained("no word about it", host)
