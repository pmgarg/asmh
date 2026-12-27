"""P0C-06: what this code base accepts against a JSON Schema is what the contract accepts. Python's `$` also matches before a final
newline and its JSON parser and number type take NaN and the infinities; ajv (tools/ajv_check, in CI on the generated newline
examples) does not. Beside the running validator: the id and digest checks of the code, and the two servers that read requests."""
import ast
import json
import pathlib
import re
import threading
import urllib.error
import urllib.request

import pytest

from asmh.core.interfaces import is_digest, is_id, new_id, parse_json
from asmh.schemas import k5, validator_for
from asmh.schemas.registry import ecma_pattern

ROOT = pathlib.Path(__file__).resolve().parents[2]
EX = ROOT / "asmh/schemas/examples"
MANIFEST = json.loads((EX / "manifest.json").read_text())["schemas"]
CONSTANTS = [float("nan"), float("inf"), float("-inf")]


def _leaves(o, path=()):
    for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
        yield (*path, k), v
        yield from _leaves(v, (*path, k))


def _with(inst, path, value):
    out = json.loads(json.dumps(inst))
    at = out
    for k in path[:-1]:
        at = at[k]
    at[path[-1]] = value
    return out


def _rules(key, path_value):
    return [e for e in k5().validator(key).iter_errors(path_value)]


def test_no_field_with_a_pattern_or_format_takes_a_final_newline():
    """nl_ajv.py over every full example: a field whose value a rule ends (it refuses "\\x01" at its end) refuses a newline too."""
    checked = 0
    for key, e in MANIFEST.items():
        inst = json.loads((EX / key.removesuffix(".schema.json") / "valid-full.json").read_text())
        for path, v in _leaves(inst):
            if isinstance(v, str) and _rules(key, _with(inst, path, v + "\x01")):
                assert _rules(key, _with(inst, path, v + "\n")), (key, path)
                checked += 1
    assert checked > 700


def test_every_pattern_that_ends_a_value_has_a_newline_example_for_the_second_validator():
    names = [x for e in MANIFEST.values() for x in e["invalid"] if x["file"].startswith("invalid-newline-")]
    assert {x["keyword"] for x in names} == {"pattern", "format"} and len(names) >= 20


def test_no_number_of_a_contract_is_nan_or_infinite():
    checked = 0
    for key in MANIFEST:
        inst = json.loads((EX / key.removesuffix(".schema.json") / "valid-full.json").read_text())
        for path, v in _leaves(inst):
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                assert all(_rules(key, _with(inst, path, c)) for c in CONSTANTS), (key, path)
                checked += 1
    assert checked > 90


@pytest.mark.parametrize("pattern,yes,no", [
    ("^a$", ["a"], ["a\n", "ab"]), (r"^a\$$", ["a$"], ["a", "a$\n"]), ("^[$a]+$", ["a$"], ["a$\n"]), ("^(a|b$)", ["ax", "b"], ["b\n"]),
    ("^[]$]$", ["]", "$"], ["$\n"]), (r"^[\]$]$", ["]", "$"], ["]\n"]), ("^(sha256)[-:].+", ["sha256:x\n"], ["sha256:\n"]), ("a", ["ba\n"], ["b"])])
def test_a_dollar_is_the_end_of_the_value(pattern, yes, no):
    v = validator_for({"pattern": pattern})
    assert [v.is_valid(x) for x in yes + no] == [True] * len(yes) + [False] * len(no)


def test_the_names_of_an_object_are_read_the_same_way():
    v = validator_for({"patternProperties": {"^a$": {"type": "number"}}, "additionalProperties": False})
    assert v.is_valid({"a": 1}) and not v.is_valid({"a\n": 1}) and not v.is_valid({"a\n": "x"}) and not v.is_valid({"a": "x"})
    v = validator_for({"patternProperties": {"^a$": {"type": "number"}}, "additionalProperties": {"type": "string"}})
    assert v.is_valid({"a\n": "x"}) and not v.is_valid({"a\n": 1})
    assert not validator_for({"propertyNames": {"pattern": "^a$"}}).is_valid({"a\n": 1})


def test_every_other_validator_of_the_code_is_made_by_the_same_constructor():
    """The reference comparator keeps the library's reading: it is compared with the frozen kernel case by case."""
    made = [str(p.relative_to(ROOT)) for p in sorted((ROOT / "asmh").rglob("*.py"))
            if re.search(r"(?:Draft202012|\b_)Validator\((?!\s*\))", p.read_text())]
    assert made == ["asmh/arch/compat.py", "asmh/schemas/registry.py"]          # the comparator, and the constructor itself


def test_no_check_of_a_digest_or_id_ends_at_a_newline():
    """A pattern for an id, digest, commit or name that is matched whole ends with \\Z, not `$`."""
    fixed = re.compile(r"\^(?:\(\?:)?(?:sha256[:-]|\[0-9a-f\]|art_|prj_|odr-|cred:|\(\[a-z\]\{3\}\)_|\[a-z\]\{3\}_).*\$\Z")
    found = []
    for p in sorted((ROOT / "asmh").rglob("*.py")):
        if "schemas/models" in str(p):
            continue
        for n in ast.walk(ast.parse(p.read_text())):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                    and n.func.value.id == "re" and n.func.attr in ("compile", "match") and n.args \
                    and isinstance(n.args[0], ast.Constant) and fixed.match(str(n.args[0].value)):
                found.append(f"{p.relative_to(ROOT)}:{n.lineno}")
    assert found == []


def test_an_id_or_digest_with_a_newline_is_none():
    d, i = "sha256:" + "0" * 64, new_id("tsk")
    assert is_digest(d) and is_id(i) and not is_digest(d + "\n") and not is_id(i + "\n")


@pytest.mark.parametrize("text", ["NaN", "Infinity", "-Infinity", "1e999", '{"a": [1, NaN]}', "{", b'{"a": -1e999}'])
def test_what_is_no_json_number_is_no_json(text):
    with pytest.raises(ValueError):
        parse_json(text)


def test_ordinary_json_is_read_as_before():
    assert parse_json(b'{"a": 1e3, "b": [null, "NaN", 0.1, -2]}') == {"a": 1000.0, "b": [None, "NaN", 0.1, -2]}


def _post(url, raw):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=raw, method="POST"), timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


@pytest.mark.parametrize("raw,status,calls", [(b'{"cost_usd": 1.5}', 200, 1), (b'{"cost_usd": NaN}', 400, 0),
                                              (b'{"cost_usd": 1e999}', 400, 0), (b'{"cost_usd": -Infinity}', 400, 0)])
def test_the_api_answers_400_and_calls_nothing(raw, status, calls):
    from asmh.api.http import serve_in_thread
    from asmh.api.server import Response
    seen = []

    class App:
        def handle(self, *a, **k):
            seen.append(k)
            return Response(200, {})
    srv, url = serve_in_thread(App())
    try:
        assert _post(url + "/v1/projects", raw) == status and len(seen) == calls
    finally:
        srv.shutdown()


def test_the_channel_of_an_agent_answers_400_and_calls_nothing(tmp_path):
    import http.client
    import socket

    from asmh.adapters.pi.channel import serve_json
    seen, sock = [], tmp_path / "s"
    srv, t = serve_json(sock, lambda path, headers, body: seen.append(body) or (200, {}))
    assert isinstance(t, threading.Thread)
    try:
        for raw, want in ((b'{"cost_usd": NaN}', 400), (b'{"cost_usd": 1}', 200)):
            c = http.client.HTTPConnection("x", timeout=10)
            c.sock = socket.socket(socket.AF_UNIX)
            c.sock.connect(str(sock))
            c.request("POST", "/x", body=raw)
            assert c.getresponse().status == want
        assert seen == [{"cost_usd": 1}]
    finally:
        srv.shutdown()


def test_the_pattern_translation_is_of_the_schemas_as_written():
    assert ecma_pattern("^x$").pattern == r"^x\Z" and k5().schema("common.schema.json")["$defs"]["digest"]["pattern"].endswith("$")
