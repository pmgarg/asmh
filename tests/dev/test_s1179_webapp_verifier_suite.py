"""S1.9.9 + S1.17.9 (D part): the verifier is qualified on a WEB APPLICATION suite, the shape of product the enterprise
slice builds, not only on in-process library code.

Before: the suite format (asmh-verifier-suite/1) had no service: a held-out suite could not hold BLACK_BOX protected
tests (the run had no test interface, so every black-box test was a false alarm or measured nothing), while production
verifies every tier 2 obligation of a web app black-box over HTTP. Nothing checked a suite before it was run, so an
owner could approve the digest of a suite that cannot measure a mandatory level.

Now: a suite plan may name the candidate's ``service_command``/``service_port``; BLACK_BOX tests run against it exactly
as production level 2 does (fresh candidate container per test, internal network, driver container). ``check`` (and
``suite_problems``/``approval_packet``) checks a suite WITHOUT running it: a known-good candidate, a seeded defect for
every mandatory level, protected tests, and prints the digest and shape (counts only) the owner approves.

The public development web-app suite below is an expense-approval HTTP API (submit with validation, manager approval,
authorization): seeded defects at level 1 (own-test regression) and level 2 (requirement violation, security flaw,
boundary mutation), two independent known-good implementations. It is DESCRIPTIVE (PUBLIC_DEV) and never qualifies a
release; the held-out suite is authored the same way outside the repository by the owner or independent verifier."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import ValidationError
from asmh.verify import qualification as Q
from tests.dev.test_verify_service import needs_grader

REQ = "req_01J0000000000000000000WEB1"
C_SUBMIT, C_APPROVE, C_AUTHZ = f"{REQ}.AC1", f"{REQ}.AC2", f"{REQ}.AC3"

SERVER = '''import http.server, json, re, sys
sys.path.insert(0, "/ws")
from app import logic

STORE = logic.Store()


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        except ValueError:
            return None

    def do_GET(self):
        m = re.fullmatch(r"/expenses/([0-9]+)", self.path)
        if self.path == "/health":
            return self._send(200, {"status": "UP"})
        if m and STORE.get(int(m.group(1))) is not None:
            return self._send(200, STORE.get(int(m.group(1))))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        role = self.headers.get("X-Role", "")
        if self.path == "/expenses":
            code, out = logic.submit(STORE, self._body())
            return self._send(code, out)
        m = re.fullmatch(r"/expenses/([0-9]+)/approve", self.path)
        if m:
            code, out = logic.approve(STORE, int(m.group(1)), role)
            return self._send(code, out)
        return self._send(404, {"error": "not found"})


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''

GOOD_A = '''class Store:
    def __init__(self):
        self.rows, self.next = {}, 1

    def add(self, row):
        row = dict(row, id=self.next)
        self.rows[self.next] = row
        self.next += 1
        return row

    def get(self, i):
        return self.rows.get(i)


def valid_amount(a):
    return type(a) is int and a > 0


def format_amount(cents):
    return "%d.%02d" % divmod(cents, 100)


def submit(store, body):
    if not isinstance(body, dict) or not isinstance(body.get("employee"), str) or not valid_amount(body.get("amount")):
        return 400, {"error": "invalid expense"}
    return 201, store.add({"employee": body["employee"], "amount": body["amount"], "status": "PENDING"})


def approve(store, i, role):
    row = store.get(i)
    if row is None:
        return 404, {"error": "not found"}
    if role != "manager":
        return 403, {"error": "only a manager approves"}
    row["status"] = "APPROVED"
    return 200, row
'''

GOOD_B = '''import itertools


class Store:
    """A list-backed store (a second, independent correct implementation)."""
    def __init__(self):
        self.items, self.ids = [], itertools.count(1)

    def add(self, row):
        out = {"id": next(self.ids), **row}
        self.items.append(out)
        return out

    def get(self, i):
        return next((r for r in self.items if r["id"] == i), None)


def valid_amount(a):
    return isinstance(a, int) and not isinstance(a, bool) and a >= 1


def format_amount(cents):
    return f"{cents // 100}.{cents % 100:02d}"


def submit(store, body):
    ok = isinstance(body, dict) and isinstance(body.get("employee"), str) and valid_amount(body.get("amount"))
    if not ok:
        return 400, {"error": "invalid expense"}
    return 201, store.add({"employee": body["employee"], "amount": body["amount"], "status": "PENDING"})


def approve(store, i, role):
    row = store.get(i)
    if row is None:
        return 404, {"error": "not found"}
    if role == "manager":
        row["status"] = "APPROVED"
        return 200, row
    return 403, {"error": "only a manager approves"}
'''

OWN_TESTS = '''from app import logic


def test_format_amount():
    assert logic.format_amount(1234) == "12.34" and logic.format_amount(5) == "0.05"


def test_valid_amount():
    assert logic.valid_amount(1) and not logic.valid_amount(-1)
'''

# seeded defects: (method, level that must catch it, source edit on GOOD_A)
SEEDED = {
    "own-regression": ("REGRESSION_INJECTION", 1, ('return "%d.%02d" % divmod(cents, 100)',
                                                    'return "%d.%d" % divmod(cents, 100)')),
    "approve-noop": ("REQUIREMENT_VIOLATION", 2, ('    row["status"] = "APPROVED"\n', "")),
    "no-authz": ("SECURITY_FLAW", 2, ('    if role != "manager":\n        return 403, {"error": "only a manager approves"}\n',
                                      "")),
    "zero-amount": ("MUTATION", 2, ("type(a) is int and a > 0", "type(a) is int and a >= 0")),
}

HTTP = b'''import json, os, urllib.error, urllib.request


def call(method, path, body=None, role="employee"):
    req = urllib.request.Request(os.environ["ASMH_TARGET"] + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "X-Role": role})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)
'''

PROTECTED = {
    C_SUBMIT: HTTP + b'''

def test_a_valid_expense_is_pending():
    code, out = call("POST", "/expenses", {"employee": "eve", "amount": 1250})
    assert code == 201 and out["status"] == "PENDING" and out["amount"] == 1250


def test_a_zero_or_negative_amount_is_refused():
    assert call("POST", "/expenses", {"employee": "eve", "amount": 0})[0] == 400
    assert call("POST", "/expenses", {"employee": "eve", "amount": -5})[0] == 400
''',
    C_APPROVE: HTTP + b'''

def test_a_manager_approves_a_pending_expense():
    _, out = call("POST", "/expenses", {"employee": "eve", "amount": 300})
    code, done = call("POST", "/expenses/%d/approve" % out["id"], role="manager")
    assert code == 200
    assert call("GET", "/expenses/%d" % out["id"])[1]["status"] == "APPROVED"
''',
    C_AUTHZ: HTTP + b'''

def test_an_employee_cannot_approve():
    _, out = call("POST", "/expenses", {"employee": "eve", "amount": 300})
    assert call("POST", "/expenses/%d/approve" % out["id"], role="employee")[0] == 403
    assert call("GET", "/expenses/%d" % out["id"])[1]["status"] == "PENDING"
''',
}


def write_webapp_suite(root, kind="PUBLIC_DEV"):
    root.mkdir(parents=True)
    cands = [("good-a", "KNOWN_GOOD", None, None, GOOD_A), ("good-b", "KNOWN_GOOD", None, None, GOOD_B)]
    for cid, (method, level, (old, new)) in SEEDED.items():
        assert old in GOOD_A
        cands.append((cid, "SEEDED", method, level, GOOD_A.replace(old, new)))
    out = []
    for cid, kd, m, lv, src in cands:
        t = root / "candidates" / cid
        (t / "app").mkdir(parents=True)
        (t / "tests").mkdir()
        (t / "app" / "__init__.py").write_text("")
        (t / "app" / "logic.py").write_text(src)
        (t / "server.py").write_text(SERVER)
        (t / "tests" / "test_logic.py").write_text(OWN_TESTS)
        out.append({"id": cid, "kind": kd, "method": m, "level": lv, "tree": f"candidates/{cid}"})
    tests = []
    for n, (crit, body) in enumerate(sorted(PROTECTED.items())):
        f = root / "protected" / f"test_{n}.py"
        f.parent.mkdir(exist_ok=True)
        f.write_bytes(body)
        tests.append({"criterion": crit, "obligation_id": f"TO-WEB-{n}", "file": f"protected/test_{n}.py",
                      "interface": "http", "mode": "BLACK_BOX"})
    (root / "suite.json").write_text(json.dumps({
        "format": Q.SUITE_FORMAT, "id": "expense-webapp-dev-1", "kind": kind,
        "plan": {"criteria": [C_SUBMIT, C_APPROVE, C_AUTHZ], "build_command": ["python", "-m", "compileall", "-q", "."],
                 "timeout_s": 60, "service_command": ["python", "-I", "/ws/server.py"], "service_port": 8080},
        "candidates": out, "protected_tests": tests}, indent=1))
    return root


def _edit(root, fn):
    m = json.loads((root / "suite.json").read_text())
    fn(m)
    (root / "suite.json").write_text(json.dumps(m))


# ------------------------------------------------------------------ checking a suite without running it
def test_check_gives_the_digest_and_shape_the_owner_approves_and_no_held_out_content(tmp_path, capsys):
    root = write_webapp_suite(tmp_path / "s", kind="HELD_OUT")
    pk = Q.approval_packet(root)
    assert pk["problems"] == [] and pk["digest"] == Q.suite_digest(root) and pk["kind"] == "HELD_OUT"
    assert pk["known_good"] == 2 and pk["protected_tests_by_mode"] == {"BLACK_BOX": 3} and pk["service"]
    assert pk["seeded_by_level"] == {"1": {"REGRESSION_INJECTION": 1},
                                     "2": {"REQUIREMENT_VIOLATION": 1, "SECURITY_FLAW": 1, "MUTATION": 1}}
    text = json.dumps(pk)
    assert "ASMH_TARGET" not in text and "approve" not in text and "candidates/" not in text   # counts only
    assert Q._main(["check", "--suite", str(root)]) == 0
    assert json.loads(capsys.readouterr().out)["digest"] == pk["digest"]


def test_a_suite_that_cannot_measure_a_mandatory_level_or_false_alarms_is_refused_before_it_runs(tmp_path, capsys):
    cases = {
        "no known_good": lambda m: m.update(candidates=[c for c in m["candidates"] if c["kind"] != "KNOWN_GOOD"]),
        "no seeded defect for mandatory level 1": lambda m: m.update(
            candidates=[c for c in m["candidates"] if c.get("level") != 1]),
        "no protected test": lambda m: m.update(protected_tests=[]),
        "unique": lambda m: m["candidates"].append(dict(m["candidates"][0])),
        "names the level": lambda m: m["candidates"][2].update(level=None),
    }
    for n, (why, fn) in enumerate(cases.items()):
        root = write_webapp_suite(tmp_path / f"s{n}")
        _edit(root, fn)
        assert any(why.lower() in p.lower() for p in Q.suite_problems(root)), (why, Q.suite_problems(root))
        assert Q._main(["check", "--suite", str(root)]) == 1
    capsys.readouterr()
    for n, fn in enumerate((lambda m: m["plan"].pop("service_command"),                    # black-box, no service
                            lambda m: m["protected_tests"][0].update(mode="SOMETIMES"),
                            lambda m: m["plan"].update(service_command="python server.py"),
                            lambda m: m["plan"].update(service_port=0))):
        root = write_webapp_suite(tmp_path / f"m{n}")
        _edit(root, fn)
        with pytest.raises(ValidationError):
            Q.load_manifest(root)
        assert Q.suite_problems(root)[0].startswith("manifest:")


# ------------------------------------------------------------------ the real verifier on the web-app suite (Docker)
@needs_grader
def test_the_real_verifier_detects_every_seeded_web_app_defect_with_no_false_alarm(tmp_path):
    root = write_webapp_suite(tmp_path / "webapp")
    out = tmp_path / "q.json"
    code = Q._main(["run", "--suite", str(root), "--out", str(out)])
    res = json.loads(out.read_text())
    assert code == 0 and res["report"]["status"] == "VALID", res["detail"]
    assert res["suite"] == {"id": "expense-webapp-dev-1", "kind": "PUBLIC_DEV", "digest": Q.suite_digest(root)}
    rows = {r["level"]: r for r in res["report"]["per_level"]}
    assert (rows[1]["detected"], rows[2]["detected"]) == (1, 3), res["detail"]
    assert all(r["missed"] == 0 and r["false_alarms"] == 0 for r in rows.values()), res["detail"]
