"""Protected tests that make an object from declared data and call its member functions (owner decision 4 of 2026-12-24, slice 2 task
S2-T1; S2.7.4). The body is data, reviewed and stored like every protected test; the host is the controller's; the candidate supplies
the installed library only. Probed here: a declaration that is not plain identifiers, data for the wrong objects, an object that
cannot be made, a body the product manifest tries to bring, and a library that does nothing."""
from __future__ import annotations

import copy
import json
import os
import subprocess
from pathlib import Path

import pytest

from asmh.verify import testhost_tests as TT
from asmh.verify.api import TESTHOST_MEMBER_EXAMPLE
from asmh.verify.native_verify import NativeToolchain, native_plan
from asmh.verify.service import freeze
from asmh.verify.test_values import QUESTION
from asmh.verify.testhost_runtime import call_problems, host_source, library_problems
from tests.dev.test_native_verify import needs_native
from tests.dev.test_testhost_product import git

DOC = '{"a":[0,1,2,3,4,5,6,7,8,9,100]}'
HPP = """#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>
namespace lst {
enum Error { OK, BAD_PATH, OUT_OF_RANGE };
class Text { public: explicit Text(const std::string& s) : text(s) { if (s.empty()) throw std::length_error("empty"); } std::string text; };
class Value { public: Value(Error e, std::int64_t v) : err(e), val(v) {} Value(const Value&) = delete;
  Error error() const { return err; }
  const std::int64_t& number() const { if (err != OK) throw std::runtime_error("no value"); return val; }
  private: Error err; std::int64_t val; };
class Doc { public: explicit Doc(const Text& t); Value at_path(const std::string& path) const; private: std::vector<std::int64_t> xs; };
class Parser { public: explicit Parser(std::size_t capacity = 100) : cap(capacity) {} Doc parse(const Text& t); private: std::size_t cap; };
}
"""
CPP = """#include "lst/lst.hpp"
#include <cstdlib>
namespace lst {
Doc Parser::parse(const Text& t) { return Doc(t); }
Doc::Doc(const Text& t) {
  std::size_t i = t.text.find('[');
  while (i != std::string::npos && t.text[i] != ']') { xs.push_back(std::strtoll(t.text.c_str() + i + 1, nullptr, 10)); i = t.text.find_first_of(",]", i + 1); }
}
Value Doc::at_path(const std::string& path) const {
  std::size_t open = path.find('['), close = path.find(']');
  if (open == std::string::npos || close == std::string::npos) return Value(BAD_PATH, 0);
  if (close + 1 != path.size()) return Value(BAD_PATH, 0);
  std::size_t n = std::strtoull(path.c_str() + open + 1, nullptr, 10);
  if (n >= xs.size()) return Value(OUT_OF_RANGE, 0);
  return Value(OK, xs[n]);
}
}
"""
# the defect of S2-T1: text after the closing bracket joins the index
DEFECT = ("  if (close + 1 != path.size()) return Value(BAD_PATH, 0);\n"
          "  std::size_t n = std::strtoull(path.c_str() + open + 1, nullptr, 10);",
          "  std::size_t n = std::strtoull((path.substr(open + 1, close - open - 1) + path.substr(close + 1)).c_str(), nullptr, 10);")
FILES = {"include/lst/lst.hpp": HPP, "src/lst.cpp": CPP, "build.sh": """#!/bin/sh
set -eu
p="$ASMH_BUILD_OUT/pkg"; mkdir -p "$p/lib" "$p/include" "$ASMH_BUILD_OUT/dist"
g++ -O1 -std=c++17 -fPIC -shared -Iinclude -o "$p/lib/liblst.so" src/lst.cpp
cp -R include/. "$p/include/"; tar -czf "$ASMH_BUILD_OUT/dist/lst.tar.gz" -C "$p" lib include
""", "install.sh": '#!/bin/sh\nset -eu\ntar -xzf "$ARTIFACT" -C "$PREFIX"\n'}
NATIVE = native_plan({"build_command": ["sh", "build.sh"],
                      "native": {"artifact": "dist/lst.tar.gz", "install_script": "install.sh"}}, 2)
LIB = {"headers": ["lst/lst.hpp"], "link": ["lst"], "std": "c++17", "objects": [
    {"name": "parser", "type": "lst::Parser", "params": []}, {"name": "text", "type": "lst::Text", "params": ["string"]},
    {"name": "doc", "on": "parser", "member": "parse", "params": ["object:text"]},
    {"name": "value", "on": "doc", "member": "at_path", "params": ["string"]}],
    "functions": [{"name": "error", "on": "value", "member": "error", "params": [], "enumerators": ["lst::OK", "lst::BAD_PATH"]},
                  {"name": "number", "on": "value", "member": "number", "params": []}]}


def check(cid: str, fn: str, path: str, expected, field: str = "result", doc: str = DOC) -> dict:
    return {"id": cid, "actions": [{"op": "call", "fn": fn, "args": [], "objects": {"text": [doc], "value": [path]}}],
            "oracle": {"type": "EXPECTED_OUTPUT", "field": field, "expected": expected}}


def body(*checks, lib=LIB) -> bytes:
    return json.dumps({"format": TT.FORMAT, "library": lib, "checks": list(checks)}).encode()


T1 = body(check("malformed", "error", ".a[1]0", "BAD_PATH"), check("valid", "number", ".a[1]", 1),
          check("valid-has-no-error", "error", ".a[1]", "OK"),
          check("malformed-has-no-value", "number", ".a[1]0", "std::runtime_error", "exception"))


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    """{variant: an open native session with the library built and installed}"""
    opened = {}
    for name, edit in (("correct", None), ("defect", DEFECT)):
        root = tmp_path_factory.mktemp(name)
        for f, text in FILES.items():
            (root / "repo" / f).parent.mkdir(parents=True, exist_ok=True)
            if edit and f == "src/lst.cpp":
                assert text.count(edit[0]) == 1
                text = text.replace(*edit)
            (root / "repo" / f).write_text(text)
        git(root / "repo", "init", "-q")
        git(root / "repo", "add", "-A")
        git(root / "repo", "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", name)
        s = NativeToolchain().open(freeze(root / "repo", git(root / "repo", "rev-parse", "HEAD"), root / "snap"), NATIVE)
        s.__enter__()
        ok, why, _ = s.build()
        assert ok, why
        opened[name] = s
    yield opened
    for s in opened.values():
        s.__exit__(None, None, None)


@needs_native
def test_the_defect_of_s2_t1_fails_and_the_correct_library_passes(installed):
    assert installed["correct"].protected(T1) == ("PASS", None, "4 checks passed")
    out, cls, why = installed["defect"].protected(T1)
    assert (out, cls) == ("FAIL", "TEST_FAILED") and "check malformed:" in why and "check valid:" not in why


@needs_native
def test_an_object_that_cannot_be_made_fails_even_when_its_exception_is_the_expected_one(installed):
    out, cls, why = installed["correct"].protected(body(check("x", "number", ".a[1]", "std::length_error", "exception", doc="")))
    assert (out, cls) == ("FAIL", "TEST_FAILED") and "making object text threw std::length_error" in why
    out, _, why = installed["correct"].protected(body(check("x", "number", ".a[1]", None, "exception", doc="")))
    assert out == "FAIL" and "not reached" in why


@needs_native
def test_an_enumerator_the_test_does_not_name_is_reported_as_its_number(installed):
    assert installed["correct"].protected(body(check("x", "error", ".a[99]", "2")))[0] == "PASS"
    plain = copy.deepcopy(LIB)
    del plain["functions"][0]["enumerators"]
    assert installed["correct"].protected(body(check("x", "error", ".a[1]0", 1), lib=plain))[0] == "PASS"


@pytest.mark.parametrize("at, key, value", [
    ("objects", "type", "lst::Text; system(\"x\")"), ("objects", "type", "lst::Text\n"), ("objects", "name", "a b"),
    ("objects", "name", "parser"), ("objects", "params", ["object:doc"]), ("objects", "params", ["object:text"]),
    ("objects", "params", "string"), ("objects", "enumerators", ["lst::OK"]), ("functions", "on", "nothing"),
    ("functions", "on", ["value"]), ("functions", "member", "error() + 1"), ("functions", "member", None),
    ("functions", "symbol", "lst::x"), ("functions", "enumerators", ["1 || true"]), ("functions", "enumerators", ["a::OK", "b::OK"])])
def test_a_declaration_that_is_not_plain_data_is_refused(at, key, value):
    lib = copy.deepcopy(LIB)
    lib[at][1 if at == "objects" else 0][key] = value
    assert library_problems({"interfaces": {"library": lib}}, members=True)
    with pytest.raises(ValueError):
        host_source({"interfaces": {"library": lib}}, members=True)
    assert TT.parse(body(check("x", "error", "[1]", "OK"), lib=lib))[0] is None


@pytest.mark.parametrize("objects", [{}, {"text": [DOC]}, {"text": [DOC], "value": [1]}, {"text": [DOC], "value": []}, None,
                                     {"text": [DOC], "value": ["[1]"], "parser": []}, {"text": [DOC], "value": ["[1]"], "x": [1]}])
def test_a_call_gives_data_for_exactly_the_objects_it_makes(objects):
    a = {"op": "call", "fn": "error", "args": [], "objects": objects}
    assert call_problems({"interfaces": {"library": LIB}}, a)[2]
    assert TT.parse(body({"id": "x", "actions": [a], "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": "OK"}}))[0] is None


def test_the_manifest_of_a_product_cannot_declare_objects():
    man = {"interfaces": {"library": LIB}}
    assert library_problems(man, members=True) == [] and "only by a protected test" in library_problems(man)[0]
    with pytest.raises(ValueError, match="only by a protected test"):
        host_source(man)
    free = {**LIB, "functions": [{"name": "f", "symbol": "lst::f", "params": ["object:text"]}]}
    assert library_problems({"interfaces": {"library": free}}, members=True)            # a free function takes data only


def test_the_analysis_reads_the_objects_and_the_member_functions():
    comp = {"interfaces": [{"id": "IF-1", "kind": "LIBRARY_API", "name": "lst", "signature": {"operation": "at_path"}}]}
    ob = {"id": "TO-1", "interfaces": ["IF-1"]}
    got = TT.analyse_checks(T1, ob, comp, values=[".a[1]0", DOC, "BAD_PATH"], negative=True)
    assert all(c["ok"] for c in got.values()), got
    assert got["values"]["detail"].startswith(QUESTION)                         # the document and the path are only sent
    other = {"interfaces": [dict(comp["interfaces"][0], signature={"operation": "minify"}, name="other")]}
    assert not TT.analyse_checks(T1, ob, other, values=None, negative=False)["operation"]["ok"]
    assert TT.null_library_runs(T1)["status"] == "OK"
    assert TT.null_library_runs(body(check("x", "error", ".a[1]", "OK")))["passed_on"] == ["always_one_answer"]
    assert TT.null_library_runs(body(check("x", "error", ".a[1]", "OK"), check("y", "error", ".a[1]0", "BAD_PATH")))["status"] == "OK"
    echo = TT.null_library_runs(body(check("x", "number", ".a[1]", DOC)))
    assert echo["status"] == "VACUOUS" and echo["passed_on"] == ["returns_first_argument", "always_one_answer"]
    assert TT.parse(json.dumps(TESTHOST_MEMBER_EXAMPLE).encode())[1] == []


# ------------------------------------------------------------------ the real S2-T1 on the pinned simdjson (needs its source)
SIMDJSON = os.environ.get("ASMH_SIMDJSON_TREE")
S2_T1_LIB = {"headers": ["simdjson.h"], "link": ["simdjson"], "std": "c++17", "objects": [
    {"name": "parser", "type": "simdjson::ondemand::parser", "params": []},
    {"name": "json", "type": "simdjson::padded_string", "params": ["string"]},
    {"name": "doc", "on": "parser", "member": "iterate", "params": ["object:json"]},
    {"name": "found", "on": "doc", "member": "at_path", "params": ["string"]},
    {"name": "number", "on": "found", "member": "get_int64", "params": []}],
    "functions": [{"name": "error", "on": "found", "member": "error", "params": [],
                   "enumerators": ["simdjson::SUCCESS", "simdjson::INVALID_JSON_POINTER"]},
                  {"name": "value", "on": "number", "member": "value", "params": []}]}


@needs_native
@pytest.mark.skipif(not SIMDJSON, reason="set ASMH_SIMDJSON_TREE to an unpacked simdjson v3.9.4")
def test_s2_t1_on_the_real_library(tmp_path):
    from tests.dev.slice2_dry_run import PACKAGING
    repo = tmp_path / "repo"
    subprocess.run(["cp", "-R", SIMDJSON, str(repo)], check=True)
    subprocess.run(["rm", "-rf", str(repo / ".git")], check=True)
    for n, text in PACKAGING.items():
        Path(repo / n).write_text(text)
    git(repo, "init", "-q")
    git(repo, "add", "-A", "-f")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "intake")
    native = native_plan({"build_command": ["sh", "asmh-build.sh"], "native": {
        "artifact": "dist/simdjson.tar.gz", "install_script": "asmh-install.sh"}}, 2)

    def call_(cid, fn, path, expected, field="result"):
        return {"id": cid, "actions": [{"op": "call", "fn": fn, "args": [], "objects": {"json": [DOC], "found": [path]}}],
                "oracle": {"type": "EXPECTED_OUTPUT", "field": field, "expected": expected}}
    with NativeToolchain().open(freeze(repo, git(repo, "rev-parse", "HEAD"), tmp_path / "snap"), native) as s:
        ok, why, _ = s.build()
        assert ok, why
        valid = body(call_("valid", "value", ".a[1]", 1), call_("no-error", "error", ".a[1]", "SUCCESS"),
                     call_("name", "error", "[", "INVALID_JSON_POINTER"), lib=S2_T1_LIB)
        assert s.protected(valid)[0] == "PASS", s.protected(valid)
        out, cls, why = s.protected(body(call_("malformed", "error", ".a[1]0", "INVALID_JSON_POINTER"), lib=S2_T1_LIB))
        assert (out, cls) == ("FAIL", "TEST_FAILED") and "SUCCESS" in why, (out, cls, why)       # the defect of the pinned commit
