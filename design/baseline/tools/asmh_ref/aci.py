"""Draft.6 (P24 SWE-agent §2-§3, §5.1; FR-RT-12, FR-RT-15, LLD C11.6). Reference behaviour of the harness-supplied builder tools when a
runtime adapter uses ASMH's own tool set. Deterministic: windowed viewer, capped summarised search, batch edit with a syntax guard,
concise observations with history collapse. A runtime's native tools are probed against the same behaviour by the conformance suite."""
import ast, json, re

WINDOW = 100          # P24 Table 3: 100 lines 18.0%, 30 lines 14.3%, full file 12.7%
SEARCH_CAP = 50       # P24 §3: more than 50 results -> no results, ask for a more specific query
KEEP_OBS = 5          # P24 §3, Table 3: observations before the last 5 collapsed (full history 15.0%)
EMPTY_OUTPUT = "Your command ran successfully and did not produce any output."

PARSERS = {".py": lambda s: ast.parse(_nobom(s)), ".pyi": lambda s: ast.parse(_nobom(s)), ".pyw": lambda s: ast.parse(_nobom(s)), ".json": lambda s: json.loads(s), ".ipynb": lambda s: ast.parse(_nb_code(s))}
PY_EXT = (".py", ".pyi", ".pyw", ".ipynb")
PY_NAMES = ("SConstruct", "SConscript", "wscript")   # build files that are Python programs by name
# Round 3 (RV24-P24-a): Python is recognised by extension (.py, .pyi, .pyw) or by a shebang naming any Python interpreter (python, python3.x,
# pypy, pypy3, "env -S python3"), after a UTF-8 byte-order mark; the BOM is ignored for parsing, as the Python tokenizer does for source files.
_PY_SHEBANG = re.compile(r"^#!.*\b(python|pypy|graalpy|ipython|uv\s+run)[0-9.]*\b")
# Round 4 (RV25-P24-a: PEP 723 'uv run --script', graalpy, SConstruct, sh/python trampolines and notebook cells were unguarded): the language is
# decided from the extension, the name, the shebang, an 'exec python' trampoline in the first lines, notebook code cells, and finally from content:
# a file of unknown language whose text parses as Python and defines or imports something is treated as Python. The language is decided once,
# from the text BEFORE the edit, so an edit that breaks the syntax cannot also switch the guard off.
_TRAMPOLINE = re.compile(r"exec\s+\S*(python|pypy|graalpy)", re.I)
def _nb_code(s):
    nb = json.loads(s); out = []
    for c in nb.get("cells", []):
        if c.get("cell_type") == "code":
            src = c.get("source", ""); src = "".join(src) if isinstance(src, list) else str(src)
            out.append("\n".join(l for l in src.split("\n") if not l.lstrip().startswith(("%", "!"))))
    return "\n".join(out) + "\n"
def _looks_python(text):
    try: tree = ast.parse(_nobom(text))
    except Exception: return False
    return any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)) for n in tree.body)
def _nobom(s): return s[1:] if isinstance(s, str) and s.startswith("\ufeff") else s
# Review round 23 (RV23-P24-a/b): P24 App. A.1 guards with flake8 --select F821,F822,F831,E111,E112,E113,E999,E902. The reference guard
# uses the same checks: compile() (E999: syntax, 'break' outside a loop, duplicate arguments), pyflakes (F821 undefined name, F822 undefined
# name in __all__, F831 duplicate argument) and pycodestyle (E111-E113 indentation). The language is detected from the extension OR the
# shebang line, so an extension-less Python script is guarded too.
LINT_CODES = ("E999", "F821", "F822", "F831", "E111", "E112", "E113")


def language(path, text):
    ext = re.search(r"(\.[A-Za-z0-9]+)$", path or "")
    e = ext.group(1).lower() if ext else ""
    if e in PARSERS: return e
    if (path or "").rsplit("/", 1)[-1] in PY_NAMES: return ".py"
    head = _nobom(text or "").split("\n", 3)
    if _PY_SHEBANG.match(head[0]): return ".py"
    if head[0].startswith("#!") and any(_TRAMPOLINE.search(l) for l in head[1:3]): return ".py"
    if _looks_python(text or ""): return ".py"
    return None


def parses(path, text, lang=None):
    """True / False for a language with a parser, None when no parser is registered (the guard then cannot judge; see conformance)."""
    p = PARSERS.get(lang or language(path, text) or "")
    if p is None: return None
    try: p(text); return True
    except Exception: return False


def lint(path, text, lang=None):
    """Multiset of (code, subject) findings of the P24 lint set; None when the language has no linter (JSON: parse only)."""
    lang = lang or language(path, text)
    if lang not in PY_EXT: return None
    if lang == ".ipynb":
        try: text = _nb_code(text)
        except Exception: return [("E999", "notebook is not valid JSON")]
    text = _nobom(text)
    out = []
    try: tree = compile(text, path or "<edit>", "exec", ast.PyCF_ONLY_AST | ast.PyCF_ALLOW_TOP_LEVEL_AWAIT, dont_inherit=True); compile(tree, path or "<edit>", "exec")
    except SyntaxError as e: return [("E999", str(e.msg))]
    try:
        from pyflakes import checker, messages as M_
        for m in checker.Checker(tree, filename=path or "<edit>").messages:
            code = {M_.UndefinedName: "F821", M_.UndefinedExport: "F822", M_.DuplicateArgument: "F831"}.get(type(m))
            if code: out.append((code, str(m.message_args[0]) if m.message_args else ""))
    except ImportError: out.append(("NO_LINTER", "pyflakes"))
    try:
        import pycodestyle
        class _R(pycodestyle.BaseReport):
            def error(self, line, col, text_, check):
                c = text_[:4]
                if c in LINT_CODES: out.append((c, ""))
        sg = pycodestyle.StyleGuide(select=["E111", "E112", "E113"], quiet=True, reporter=_R)
        sg.input_file(path or "<edit>", lines=[l + "\n" for l in text.split("\n")])
    except ImportError: out.append(("NO_LINTER", "pycodestyle"))
    return sorted(out)


def view(path, text, first=1):
    lines = text.split("\n"); n = len(lines)
    first = max(1, min(int(first), max(1, n - WINDOW + 1))); last = min(n, first + WINDOW - 1)
    body = [f"{i}:{lines[i - 1]}" for i in range(first, last + 1)]
    return {"header": f"[File: {path} ({n} lines total)]", "above": first - 1, "below": n - last, "lines": body}


def search(files, term):
    """files: {path: text}. Summarised: per-file match counts; over SEARCH_CAP matches returns no results and a refine message."""
    hits = {p: sum(1 for l in t.split("\n") if term in l) for p, t in sorted(files.items())}
    hits = {p: c for p, c in hits.items() if c}
    total = sum(hits.values())
    if total > SEARCH_CAP:
        return {"results": {}, "total": total, "message": f"More than {SEARCH_CAP} matches for {term!r}; please narrow your search."}
    return {"results": hits, "total": total, "message": None}


def apply_edits(path, text, edits):
    """edits: [(start, end, replacement)] 1-based inclusive line ranges against the CURRENT text, applied in order as one batch.
    The guard parses only the batch result (P24 §3; FR-RT-15: a multi-step edit that is unparseable between steps is accepted). A batch that
    makes a previously parseable file unparseable is discarded: the file is unchanged and the agent sees the would-be result and the original."""
    cur = text.split("\n")
    for (s, e, rep) in edits:
        if not (1 <= s <= e + 1 and e <= len(cur)): return {"applied": False, "text": text, "error": f"invalid range {s}-{e} for {len(cur)} lines"}
        cur = cur[:s - 1] + rep.split("\n") + cur[e:]
    new = "\n".join(cur)
    bad = _introduced(path, text, new)
    if bad:
        return {"applied": False, "text": text, "error": f"Your proposed edit has introduced syntax errors ({', '.join(sorted({c for c, _ in bad}))}). Your changes have NOT been applied.",
                "findings": bad, "would_be": view(path, new, edits[0][0] - 3)["lines"], "original": view(path, text, edits[0][0] - 3)["lines"]}
    return {"applied": True, "text": new, "error": None, "guard": _guard_kind(path, new), "view": view(path, new, edits[-1][0] - 3)}


def _guard_kind(path, text):
    return "LINTED" if lint(path, text) is not None else ("NO_PARSER" if parses(path, text) is None else "PARSED")


def _introduced(path, old, new):
    """Findings the edit introduces (multiset difference), so a file that already had findings can still be edited (P24 FR-RT-15:
    only the batch result is judged). Parse-only languages: a parseable file becoming unparseable."""
    lang = language(path, old)                       # decided once, from the text before the edit (round 4)
    lo, ln = lint(path, old, lang), lint(path, new, lang)
    if lo and any(c == "E999" for c, _ in lo):       # the file did not compile before: the edit may be the repair; only a parse regression counts
        return [("PARSE", "")] if parses(path, old, lang) is True and parses(path, new, lang) is False else []
    if ln is not None:
        rest = list(lo or [])
        intro = []
        for f in ln:
            if f in rest: rest.remove(f)
            else: intro.append(f)
        return intro
    if parses(path, old, lang) is True and parses(path, new, lang) is False: return [("PARSE", "")]
    return []


def observation(output):
    return output if output.strip() else EMPTY_OUTPUT


def history(observations):
    """Observations before the last KEEP_OBS are collapsed to one line each (the action trace stays; stale file contents go)."""
    k = len(observations) - KEEP_OBS
    return [f"Old output omitted ({len(o.splitlines())} lines)" if i < k else o for i, o in enumerate(observations)]


def replace_unique(path, text, old, new):
    """C11.6 default edit form (P26 R5): exact unique-substring replacement, then the same syntax guard as apply_edits."""
    n = text.count(old) if old else 0
    if n != 1: return {"applied": False, "text": text, "error": f"old text must occur exactly once (found {n})"}
    out = text.replace(old, new, 1)
    bad = _introduced(path, text, out)
    if bad:
        return {"applied": False, "text": text, "error": f"Your proposed edit has introduced syntax errors ({', '.join(sorted({c for c, _ in bad}))}). Your changes have NOT been applied.", "findings": bad}
    return {"applied": True, "text": out, "error": None, "guard": _guard_kind(path, out)}
