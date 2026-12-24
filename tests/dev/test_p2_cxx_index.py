"""S2.1.1 (FR-RU-01; LLD C08.1; AT-FR-RU-01), offline: the C++ constructs of simdjson v3.9.4 (SLICE-2) that the Tree-sitter grammar has no
rule for are indexed with their symbols and lines, and what is not valid C++ is named as not parsed, never counted. The snippets are
this project's own, one per construct; the whole library is checked by discovery_eval_repos.py (network).

A file counts as parsed only when every preprocessor view of it is free of errors. The judge of "valid C++" here is the compiler of the
pinned gcc image: it accepts every snippet of VALID and refuses every one of INVALID, so a rule that hid an error would show up.
Nothing a repository writes can mark a file as parsed; it controls only its own text.

Two files of simdjson stay unparsed: a header with a missing parenthesis and one brace too many, included for editors only (no build reads it),
and an example that must fail to compile. Their shapes are here (`upstream typo`, `must not compile`): the named exception of CR-0060 to the 100 % of
AT-FR-RU-01, by path and digest. What the full check gave is
committed (simdjson_index.py: RESULT) and compared here with the two files of the exception and with the code that reads C++ today."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import ValidationError, thaw
from asmh.evals.api import load_protocol
from asmh.repo import cmacros
from asmh.repo.api import RepoIndex, build_index
from asmh.repo.cmacros import macros
from asmh.repo.langs import extract, parser
from asmh.verify.native_verify import NATIVE_IMAGE
from tests.dev.repo_fixture import git, make_repo
from tests.dev.simdjson_index import EXAMPLE, NOT_CXX, TYPO, measure, reader, recorded
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_repo import VM, baseline, world  # noqa: F401

BOX = "template <typename T> struct box {\n  T value;\n  template <typename U> U as() &;\n  template <typename U> U as() &&;\n};\n"
VALID = {  # name: (files, {symbol: (first line, last line)}, names the index must still refer to)
    "deleted out of class": ({"a.cpp": BOX + "struct item {};\ntemplate <> template <> item box<item>::as<item>() & = delete;\n"
                                             "template <> template <> item box<item>::as<item>() && {\n  return value;\n}\n"},
                             {"a.cpp::box.as<item>": (7, 7), "a.cpp::box.as<item>#8": (8, 10), "a.cpp::item": (6, 6)}, {"item"}),
    "unnamed enumeration with a base": ({"a.cpp": "using word = unsigned;\nstruct view {\n  enum : word { none = word(-1) };\n"
                                                  "  int size() { return 1; }\n};\n"},
                                        {"a.cpp::view": (2, 5), "a.cpp::view.size": (4, 4)}, {"word", "none"}),
    "braced default argument": ({"a.cpp": "struct opt { int a; int b; };\nconstexpr int base = 1;\nstruct tester {\n"
                                          "  bool one(int value, opt expected = {});\n  bool two(opt expected = {base, 2}, int n = 0);\n"
                                          "  bool three() { return true; }\n};\n"},
                                {"a.cpp::tester": (3, 7), "a.cpp::tester.three": (6, 6)}, {"opt", "base"}),
    "macro for a type": ({"a.cpp": "template <class A, class B> struct pair_of { using type = A; };\n"
                                   "#define SAME(T, U) typename pair_of<T, U>::type\n\ntemplate <class A, class B>\n"
                                   "bool equal(A left,\n           SAME(A, B) right) {\n  return left == right;\n}\n"},
                         {"a.cpp::equal": (5, 8)}, {"SAME"}),
    "macro arguments that are no expression": ({"a.cpp": "struct node { int at(int i) { return i; } int operator[](int i) { return i; } };\n"
                                                         "#define PICK(N, X) case N: return n X;\n#define ZERO(T, V) (void)T(V);\n"
                                                         "int pick(node n, int which) {\n  ZERO(bool, which);\n  switch (which) {\n"
                                                         "    PICK(1, .at(which));\n    PICK(2, [which]);\n  }\n  return 0;\n}\n"},
                                               {"a.cpp::pick": (4, 11)}, {"PICK", "at"}),
    "macro block of an outside library": ({"a.cpp": "#include <list.h>\nint sum(list_head *head, int all) {\n  int n = 0;\n"
                                                    "  switch (all) {\n  case 1:\n    list_foreach(head, i) { n += i->v; }\n    break;\n  }\n"
                                                    "  return n;\n}\n"},
                                          {"a.cpp::sum": (2, 10)}, {"list_foreach", "head", "n", "v"}),
}
VALID["empty bodies on two lines"] = (
    {"a.cpp": "enum : unsigned { one = 1 };\nstruct S { S(); S(const S&); ~S(); };\nS::S() =\n    default;\nS::S(const S&) = default\n;\n"
              "S::~S()\n=\n\n  default;\nint first(int x) {\n  return x;\n}\n"},
    {"a.cpp::S": (2, 2), "a.cpp::first": (11, 13)}, {"one", "S"})
VALID["macro argument on two lines"] = (
    {"a.cpp": "#define CAST(T, V) (void)(T)(V);\nint f(int w) {\n  CAST(unsigned\n    char, w);\n  CAST(int,\n w)\n  return 0;\n}\n"
              "int after() {\n  return 1;\n}\n"}, {"a.cpp::f": (2, 8), "a.cpp::after": (9, 11)}, {"CAST", "w"})
VALID["macros that end a statement or open a block"] = (
    {"a.cpp": "#include <cstdio>\n#define LOG(x) printf(x);\n#define TWICE(x) do { LOG(x) LOG(x) } while (0);\n#define SAY(x) LOG(x)\n"
              "#define EACH(i, n) for (int i = 0; i < n; i++)\n#define WHEN(x) if (x)\nvoid f(int n) {\n  LOG(\"a\")\n  TWICE(\"b\")\n"
              "  SAY(\"c\")\n  EACH(i, n) { n--; }\n  WHEN(n) { n++; }\n  if (n)\n    EACH(k, n) { n--; }\n}\n"}, {"a.cpp::f": (7, 15)}, {"LOG", "SAY", "EACH", "WHEN"})
OUTSIDE = "struct list_head { list_head *next; int v; };\n#define list_foreach(h, i) for (list_head *i = h; i; i = i->next)\n"
VECTOR = {"a.h": "#include <altivec.h>\nusing block = __vector unsigned char;\nstatic_assert(sizeof(__vector unsigned char) == 16, \"\");\n"
                 "inline block mix(block a) {\n  return a + ((block)(__vector int){0, 0, 8, 8});\n}\n"}
INVALID = {
    "upstream typo": "#include <string>\nnamespace a {\nnamespace b {}\nnamespace c {\n\ninline int f(std::string s) {\n"
                     "  if (s.empty() || (s.front() != '.' && s.front() != '[') {\n    return 1;\n  }\n  return 0;\n}\n\n}\n}\n}\n",
    "must not compile": "int main() {\n#if FAILING\n    xxx\n#else\n#endif\n}\n",
    "misspelt keyword": "#include <list.h>\nint f(int x) {\n  switch (x) {\n  case 1:\n    whlie (x) { x--; }\n  }\n  return x;\n}\n",
    "block after a call": "#include <list.h>\nint list_len(int x) { return x; }\nint f(int x) {\n  switch (x) {\n  case 1:\n    list_len(x) { x--; }\n  }\n  return x;\n}\n",
    "block after a declared function": "#include <list.h>\nextern int list_len(int);\nint f(int x) {\n  switch (x) {\n  case 1:\n    list_len(x) { x--; }\n  }\n  return x;\n}\n",
    "default without a comma": "struct o { int a; int b; };\nstruct t { bool f(o x = {1 2}); };\n",
    "base without a type": "struct v { enum : { none = 1 }; };\n",
    "base of two names": "enum : int foo bar { one = 1 };\n",
    "base with empty names": "enum : int:::: { one = 1 };\n",
    "statement macro without its semicolon": "#include <cstdio>\n#define LOG(x) printf(x)\nvoid f() {\n  LOG(\"a\")\n  LOG(\"b\")\n}\n",
    "block after a macro that is an expression": "#include <cstdio>\n#define LOG(x) printf(x)\nvoid f(int x) {\n  x++;\n  LOG(\"a\") { x--; }\n}\n",
    "block after a plain call": "int len(int x) { return x; }\nint f(int x) {\n  x++;\n  len(x) { x--; }\n  return x;\n}\n",
    "block after a macro that ends a statement": "#define SET(x) x = \nint f(int x) {\n  x++;\n  SET(x) { x--; }\n  return x;\n}\n",
    "statement macro in an expression": "#include <cstdio>\n#define LOG(x) printf(x);\nint f(int x) {\n  x = 1 +\n  LOG(\"a\")\n  (2;\n}\n",
    "statement as a default argument": "struct o { int a; int b; };\nstruct t { bool f(o x = {return}); };\n",
    "deleted twice": "struct v { void f(); };\nvoid v::f() = delete = delete;\n",
    "macro argument with an open bracket": "#define PICK(N, X) case N: return n X;\nint f(int *n, int w) {\n  switch (w) {\n    PICK(1, [w);\n  }\n  return 0;\n}\n",
    "type macro without its end": "#define SAME(T) typename T::type\ntemplate <class A> bool f(SAME(A x) { return true; }\n",
}


def compiles(files: dict[str, str], name: str, *flags: str) -> bool:
    src = "".join(f"cat > /tmp/{n} <<'EOF_ASMH'\n{t}EOF_ASMH\n" for n, t in {**files, "list.h": OUTSIDE}.items())
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", NATIVE_IMAGE, "sh", "-c",
                        f"{src}g++ -std=c++17 -fsyntax-only -I/tmp {' '.join(flags)} /tmp/{name}; echo EXIT:$?"],
                       capture_output=True, text=True, timeout=300)
    assert "EXIT:" in r.stdout, r.stderr                      # no compiler is no verdict
    return r.stdout.strip().endswith("EXIT:0")


def indexed(tmp_path, files):
    return build_index(tmp_path / "r", make_repo(tmp_path / "r", files))


@pytest.mark.parametrize("name", sorted(VALID))
def test_a_valid_construct_the_grammar_lacks_is_indexed_with_its_symbols_and_lines(name, tmp_path):             # AT-FR-RU-01
    files, symbols, names = VALID[name]
    assert parser("cpp").parse(files["a.cpp"].encode()).root_node.has_error                 # else the case proves nothing
    assert compiles(files, "a.cpp")
    ix = indexed(tmp_path, files)
    assert ix.coverage()["ratio"] == 1.0, ix.unparsed
    got = {i[4:]: (s.start, s.end) for i, s in ix.symbols.items()}
    assert {k: got.get(k) for k in symbols} == symbols, got
    text = files["a.cpp"].encode()
    used = {(u.name, u.line) for u in extract("cpp", text, macros([text])).uses}
    assert names <= {n for n, _line in used} and all(n in files["a.cpp"].splitlines()[line - 1] for n, line in used), used


def test_the_vector_keyword_of_the_compiler_is_no_error(tmp_path):
    """`__vector` is a keyword of GCC and Clang for POWER only: the x86 compiler of the pinned image cannot judge this snippet."""
    assert parser("cpp").parse(VECTOR["a.h"].encode()).root_node.has_error
    ix = indexed(tmp_path, VECTOR)
    assert ix.coverage()["ratio"] == 1.0 and (ix.symbols["sym:a.h::mix"].start, ix.symbols["sym:a.h::mix"].end) == (4, 6)
    broken = {"a.h": VECTOR["a.h"].replace("8, 8", "8 8")}
    assert indexed(tmp_path / "b", broken).coverage()["ratio"] == 0.0


@pytest.mark.parametrize("name", sorted(INVALID))
def test_what_is_no_valid_cxx_is_named_and_never_counted_as_parsed(name, tmp_path):
    files = {"a.cpp": INVALID[name], "ok.cpp": "int ok() { return 1; }\n"}
    assert not compiles(files, "a.cpp", "-DFAILING=1")
    ix = indexed(tmp_path, files)
    cov = ix.coverage()
    assert cov["unparsed"] == ["a.cpp"] and cov["ratio"] == 0.5 and "syntax errors" in ix.unparsed["a.cpp"], ix.unparsed


def split_lines(text: str):
    """``text`` with each blank between two tokens of its code replaced by a line end, one at a time, and all at once."""
    code = cmacros._code(text.encode())
    at = [m.start() for m in re.finditer(rb"(?<=[^\s]) (?=[^\s])", code) if code[m.start() - 1:m.start()] != b'"']
    for cut in [[i] for i in at] + [at]:
        b = bytearray(text.encode())
        for i in cut:
            b[i] = 10
        yield bytes(b)


@pytest.mark.parametrize("name", sorted([*VALID, *INVALID]))
def test_no_step_writes_over_a_line_end(name):
    """Every view has the length and the line ends of the source, wherever a line ends (LF and CRLF)."""
    text = VALID[name][0]["a.cpp"] if name in VALID else INVALID[name]
    known, seen = macros([text.encode()]), 0
    for src in split_lines(text):
        for s in (src, src.replace(b"\n", b"\r\n")):
            for v in cmacros.views(s, known)[0]:
                seen += 1
                assert len(v) == len(s) and [i for i, c in enumerate(v) if c in b"\r\n"] == [i for i, c in enumerate(s) if c in b"\r\n"], s
    assert seen


@pytest.mark.parametrize("wrong", ["writes over a line end", "changes the length"])
def test_a_step_that_moves_a_line_makes_the_file_unparsed(wrong, tmp_path, monkeypatch):
    def put(buf, a, text):
        buf[a:a + len(text)] = text if wrong == "writes over a line end" else text + b" "
    files = VALID["empty bodies on two lines"][0]
    assert indexed(tmp_path / "a", files).coverage()["ratio"] == 1.0
    monkeypatch.setattr(cmacros, "_put", put)
    assert indexed(tmp_path / "b", files).coverage()["unparsed"] == ["a.cpp"]


API = {"a.cpp": "#define API __attribute__((unused))\nenum : unsigned { one = 1 };\nint f(int x) {\n  return x API + 1;\n}\n",
       "b.cpp": "enum : unsigned { two = 2 };\nint g(int x) {\n  return x;\n}\n"}


def test_a_file_read_by_a_repairing_step_is_named_and_its_impact_is_never_complete(world):  # noqa: F811
    """No reader without a compiler can refuse a macro at a wrong place: the file counts as parsed, the index names the step, and the
    impact analysis of the composed plane says it. The file that needed no such step is not marked."""
    assert not compiles(API, "a.cpp") and compiles(API, "b.cpp")
    p, repo, _c, plane = world
    for n, t in API.items():
        (repo / n).write_text(t)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "native")
    base = git(repo, "rev-parse", "HEAD").strip()
    ru = plane(VM()).repository
    baseline(p, repo, base, 1)
    ru.step(p.prj)
    ix, meta, why = ru.current()
    assert why is None and thaw(meta["coverage"])["repaired"] == ["a.cpp"] and ix.repaired == {"a.cpp": "attribute macro API at lines [4]"}

    def macro_reasons(path, old, new):
        git(repo, "checkout", "-q", "--detach", base)
        (repo / path).write_text(API[path].replace(old, new))
        git(repo, "commit", "-qam", "next")
        rep, _comps, problem = ru.impact_of(f"tsk_{path}", git(repo, "rev-parse", "HEAD").strip(), repo)
        assert problem is None
        return rep["completeness"], [u for u in rep["uncertainty"] if u["kind"] == "MACRO_OR_TEMPLATE"]
    done, reasons = macro_reasons("a.cpp", "+ 1", "+ 2")
    assert done == "APPROXIMATE" and [u["location"] for u in reasons] == ["a.cpp"] and "attribute macro API" in reasons[0]["expansion"]
    assert macro_reasons("b.cpp", "return x", "return -x")[1] == []
    old = {k: v for k, v in ix.to_record().items() if k != "repaired"}
    with pytest.raises(ValidationError):                       # an index stored before the mark existed says nothing about it: built again
        RepoIndex.from_record({**old, "format": "asmh-repo-index/1"})


def test_the_files_of_simdjson_that_are_not_parsed_are_exactly_the_recorded_ones(tmp_path):
    """The committed result of the full check names exactly the two files of CR-0060,
    at their digests, in the protocol's commit, read by today's code; and the constructs of the library in small, the two mistakes
    under their upstream names, give exactly these two. With the library at hand (ASMH_SIMDJSON_TREE, as in CI) the whole check runs."""
    subject = next(s for s in load_protocol()["slices"] if s["id"] == "SLICE-2")["selection"]["subject"]
    got = recorded()
    assert {p: f["sha256"] for p, f in got["not_parsed"].items()} == NOT_CXX and got["commit"] == subject["commit"]
    assert (got["source_files"], got["parsed"]) == (449, 447) and "CR-0060" in got["acceptance"]
    assert got["reader"] == reader(), "the code that reads C++ changed: repeat the full check (tests/dev/simdjson_index.py)"
    small = {f"src/{n}.cpp": files["a.cpp"] for n, (files, _s, _n) in enumerate(VALID.values())}
    small.update({"include/vector.h": VECTOR["a.h"], TYPO: INVALID["upstream typo"], EXAMPLE: INVALID["must not compile"]})
    assert set(indexed(tmp_path / "s", small).coverage()["unparsed"]) == set(NOT_CXX)
    small[TYPO] = small[TYPO].replace("(s.empty() ||", "((s.empty()) ||").replace("'[') {", "'[')) {")[:-2]     # corrected: no longer the recorded two
    assert indexed(tmp_path / "c", small).coverage()["unparsed"] == [EXAMPLE]
    if tree := os.environ.get("ASMH_SIMDJSON_TREE"):
        shutil.copytree(Path(tree), tmp_path / "full", ignore=shutil.ignore_patterns(".git"))
        assert measure(tmp_path / "full", subject["commit"]) == got
