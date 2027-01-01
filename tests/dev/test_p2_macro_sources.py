"""S2.1.1, AT-FR-RU-01 (coverage of tracked source files): C and C++ files the grammar cannot read before their macros are expanded.

A file counts as parsed only when every view of it parses without an error (asmh/repo/cmacros.py); a real syntax error, in any branch
of a conditional, leaves it unparsed with its lines. The repository's author writes both the macros and the files: the worst a false
#define does is to blank its own name, and the reference to it stays in the index."""
from __future__ import annotations

import pytest

from asmh.repo.api import build_index
from tests.dev.repo_fixture import make_repo

DEFS = """#if defined(_MSC_VER)
#define LIB_INLINE __forceinline
#define LIB_IF_CONSTEXPR if constexpr
#else
#define LIB_INLINE __attribute__((always_inline)) inline
#define LIB_IF_CONSTEXPR if
#endif
#define LIB_NOWARN(X) _Pragma(#X)
#define LIB_QUIET LIB_NOWARN(GCC) LIB_INLINE
#define LIB_SEP ", "
#define CHECK(a, b) do { if ((a) != (b)) { return false; } } while (0);
"""
CODE = """LIB_QUIET
LIB_INLINE bool same(int a, int b) noexcept {
  CHECK( a, b )
  LIB_IF_CONSTEXPR (sizeof(int) == 4) { return first(); }
  const char *s = "a" LIB_SEP "b";
  return
#if WITH_X
    only_x() &&
#elif WITH_Y
    only_y() &&
#else
    neither() &&
#endif
    true;
}
"""


def index(tmp_path, **files):
    return build_index(tmp_path, make_repo(tmp_path, {k.replace("__", "."): v for k, v in files.items()}))


def test_a_macro_heavy_file_is_read_whole(tmp_path):
    ix = index(tmp_path, defs__h=DEFS, code__h=CODE, use__cpp='#include "code.h"\nint first() { return 1; }\nint neither() { return 2; }\n')
    assert ix.coverage()["ratio"] == 1.0, ix.unparsed
    f = next(s for s in ix.symbols.values() if s.file == "code.h" and s.name == "same")
    assert (f.start, f.end) == (2, 15)                                   # the lines of the file, not of a view
    from asmh.repo.langs import extract
    from asmh.repo import cmacros
    ex = extract("cpp", CODE.encode(), cmacros.macros([DEFS.encode()]))
    used = {u.name for u in ex.uses}
    assert {"only_x", "only_y", "neither", "first", "LIB_INLINE", "CHECK", "a", "b"} <= used    # every branch, and the macros
    assert extract("cpp", CODE.encode()).errors                          # without the repository's macros it does not parse


@pytest.mark.parametrize("bad", [
    CODE.replace("true;", "true"), CODE.replace("only_y() &&", "only_y( &&"), CODE.replace("#endif", ""),
    CODE + "int broken( {\n", CODE.replace("LIB_QUIET", "NOT_DEFINED_HERE stray stray"),
    "#if A\nint f( {\n#else\nint f() { return 1; }\n#endif\n", "#if A\nint f() { return 1; }\n#else\nint f( {\n#endif\n"])
def test_a_syntax_error_in_any_branch_leaves_the_file_unparsed(tmp_path, bad):
    ix = index(tmp_path, defs__h=DEFS, code__h=bad)
    assert "syntax errors at lines" in ix.unparsed["code.h"] and ix.coverage()["parsed"] == 1


def test_macro_names_in_strings_and_comments_are_left_alone(tmp_path):
    from asmh.repo import cmacros
    src = b'LIB_INLINE int f() { return g("LIB_INLINE ( x"); } // LIB_INLINE\n'
    (view,), aside, types, foreign, repaired = cmacros.views(src, cmacros.macros([DEFS.encode()]))
    assert view == src.replace(b"LIB_INLINE int", b"           int") and aside == [("LIB_INLINE", 1)] and not types and not foreign
    assert repaired == [("attribute macro LIB_INLINE", 1)]
