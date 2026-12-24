"""S2.1.1 (FR-RU-01; LLD C08.1; AT-FR-RU-01), offline: the C++ constructs of simdjson v3.9.4 (SLICE-2) that the Tree-sitter grammar has no
rule for are indexed with their symbols and lines, and what is not valid C++ is named as not parsed, never counted. The snippets are
this project's own, one per construct; the whole library is checked by discovery_eval_repos.py (network).

A file counts as parsed only when every preprocessor view of it is free of errors. The judge of "valid C++" here is the compiler of the
pinned gcc image: it accepts every snippet of VALID and refuses every one of INVALID, so a rule that hid an error would show up.
Nothing a repository writes can mark a file as parsed; it controls only its own text.

Two files of simdjson stay unparsed: a header with a missing parenthesis and one brace too many, included for editors only (no build reads it),
and an example that must fail to compile. Their shapes are here (`upstream typo`, `must not compile`): AT-FR-RU-01 asks for 100 %, so the
full check stays red until the owner decides on the named exception (CR draft simdjson-unparsable-files)."""
from __future__ import annotations

import subprocess

import pytest

from asmh.repo.api import build_index
from asmh.repo.cmacros import macros
from asmh.repo.langs import extract, parser
from asmh.verify.native_verify import NATIVE_IMAGE
from tests.dev.repo_fixture import make_repo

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
