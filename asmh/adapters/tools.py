"""Harness-supplied builder tools (S1.6.2, S1.6.7; FR-RT-11, FR-RT-12, FR-RT-15; LLD C11.6; P24 §2-§3, App A.1).

At most six tools (FR-RT-12): `view`, `search`, `edit`, `write`, `shell`. Behaviour follows the reference kernel
(asmh_ref/aci.py) with one deliberate difference, fixing reviewer finding RV24/RV25-P24-a: when the Python linter is
not available the guard FAILS CLOSED (an edit of a Python file is refused with GUARD_UNAVAILABLE) instead of
judging only syntax.

* view: a 100-line window with the path, total lines and the counts of lines above and below.
* search: per-file match counts; more than 50 matches gives no results and asks for a narrower query.
* edit: exact unique-substring replacement, or a batch of line-range edits judged only on the batch result, so a
  multi-step edit that is unparseable between steps is accepted. A batch that introduces a lint finding the file did
  not have is refused, the file stays byte-identical, and the agent sees the would-be result and the original.
  Python findings: E999 (syntax, duplicate arguments, indentation errors), F821, F822, F831 (pyflakes), E111
  (indentation not a multiple of four; by its source line, never its line number, and introduced only when the file
  has more of them after the change). Shell: a parseable script becoming unparseable (`bash -n`). JSON: same; the
  configuration files whose tools read comments (tsconfig.json, .vscode/*.json) may hold them.
* a file keeps its own line endings: the agent reads and writes "\n", an existing CRLF file stays CRLF.
* write: creating or overwriting a file passes the same guard as an edit against the old content.
* shell: run by the shim (timeouts, output cap, offloading); an empty output gets an explicit message.

The module is self-contained (standard library plus pyflakes) so the same file runs inside the sandbox; its digest is
part of the adapter digest.
"""
from __future__ import annotations

import ast
import difflib
import io
import json
import os
import re
import subprocess
import sys
import tokenize
from pathlib import Path
from typing import Any, Callable

WINDOW = 100
SEARCH_CAP = 50
KEEP_OBS = 5
EMPTY_OUTPUT = "Your command ran successfully and did not produce any output."
TOOLS = ("view", "search", "edit", "write", "shell")
PY_EXT = (".py", ".pyi", ".pyw", ".ipynb")
SH_EXT = (".sh", ".bash")
PY_NAMES = ("SConstruct", "SConscript", "wscript")
_PY_SHEBANG = re.compile(r"^#!.*\b(python|pypy|graalpy|ipython|uv\s+run)[0-9.]*\b")
_SH_SHEBANG = re.compile(r"^#!.*\b(ba)?sh\b")
_TRAMPOLINE = re.compile(r"exec\s+\S*(python|pypy|graalpy)", re.I)
HOST_NAMES = ("SConstruct", "SConscript")      # SCons puts its own names (Environment, Glob, ...) into these files
NB_NAMES = ("display", "get_ipython", "In", "Out", "exit", "quit")       # IPython's, in every notebook
# JSON files whose own tools read comments and trailing commas (TypeScript, ESLint, VS Code, dev containers, SWC)
_JSONC = re.compile(r"(^|/)(([tj]sconfig[^/]*|\.eslintrc|devcontainer|\.devcontainer|api-extractor|\.babelrc)\.json"
                    r"|\.(vscode|devcontainer)/[^/]+\.json)$")
_JSON_STRING = r'"(?:\\.|[^"\\\n])*"'
LINT_CODES = ("E999", "F821", "F822", "F831", "E111", "E112", "E113")


def _nobom(s: str) -> str:
    return s[1:] if s.startswith("﻿") else s


def _nb_code(s: str) -> str:
    nb = json.loads(s)
    out = []
    for c in nb.get("cells", []):
        if c.get("cell_type") == "code":
            src = c.get("source", "")
            src = "".join(src) if isinstance(src, list) else str(src)
            out.append("\n".join(x for x in src.split("\n") if not x.lstrip().startswith(("%", "!"))))
    return "\n".join(out) + "\n"


def _plain_json(s: str) -> str:
    """JSON with comments as plain JSON: comments and trailing commas out, strings untouched."""
    s = re.sub(_JSON_STRING + r"|//[^\n]*|/\*.*?\*/", lambda m: m[0] if m[0][0] == '"' else " ", _nobom(s), flags=re.S)
    return re.sub(_JSON_STRING + r"|,(?=\s*[}\]])", lambda m: m[0] if m[0][0] == '"' else "", s)


def _looks_python(text: str) -> bool:
    try:
        tree = ast.parse(_nobom(text))
    except Exception:
        return False
    return any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom))
               for n in tree.body)


def language(path: str, text: str) -> str | None:
    """Decided once, from the text BEFORE an edit (A-R4-8): extension, build-file name, shebang, exec trampoline,
    notebook, then Python-parsing content that defines or imports something."""
    m = re.search(r"(\.[A-Za-z0-9]+)$", path or "")
    e = m.group(1).lower() if m else ""
    if e in PY_EXT or e == ".json":
        return e
    if e in SH_EXT:                                       # R31 P17-c: the interpreter named in the file runs it, whatever the name says
        return ".py" if _PY_SHEBANG.match(_nobom(text or "").split("\n", 1)[0]) else e
    if (path or "").rsplit("/", 1)[-1] in PY_NAMES:
        return ".py"
    head = _nobom(text or "").split("\n", 3)
    if _PY_SHEBANG.match(head[0]):
        return ".py"
    if head[0].startswith("#!") and any(_TRAMPOLINE.search(x) for x in head[1:3]):
        return ".py"
    if _SH_SHEBANG.match(head[0]):
        return ".sh"
    if _looks_python(text or ""):
        return ".py"
    return None


def _bash_parses(text: str) -> bool:
    r = subprocess.run(["bash", "-n"], input=text.encode(), capture_output=True, timeout=20)
    return r.returncode == 0


def parses(path: str, text: str, lang: str | None = None) -> bool | None:
    lang = lang or language(path, text)
    try:
        if lang in (".py", ".pyi", ".pyw"):
            ast.parse(_nobom(text))
        elif lang == ".ipynb":
            ast.parse(_nb_code(text))
        elif lang == ".json":
            json.loads(_plain_json(text) if _JSONC.search(path or "") else text)
        elif lang in SH_EXT:
            return _bash_parses(text)
        else:
            return None
        return True
    except Exception:
        return False


def _indent_step(text: str) -> int | None:
    """The file's own indentation when it is not four spaces (its smallest odd indent), else None."""
    try:
        widths = [len(t.string) for t in tokenize.generate_tokens(io.StringIO(_nobom(text)).readline)
                  if t.type == tokenize.INDENT and "\t" not in t.string]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None
    step = min(widths, default=4)
    return step if step % 4 and all(w % step == 0 for w in widths) else None


def _e111(text: str) -> list[tuple[str, str]]:
    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.INDENT and "\t" not in tok.string and len(tok.string) % 4:
                out.append(("E111", tok.line.strip()))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return out


def lint(path: str, text: str, lang: str | None = None) -> list[tuple[str, str]] | None:
    """Findings of the P24 lint set as a sorted multiset; None when the language has no linter. NO_LINTER when
    pyflakes is missing (the guard then refuses, see `_introduced`)."""
    lang = lang or language(path, text)
    if lang not in PY_EXT:
        return None
    if lang == ".ipynb":
        try:
            text = _nb_code(text)
        except Exception:
            return [("E999", "notebook is not valid JSON")]
    text = _nobom(text)
    try:
        tree = compile(text, path or "<edit>", "exec", ast.PyCF_ONLY_AST | ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
                       dont_inherit=True)
        compile(tree, path or "<edit>", "exec")
    except SyntaxError as e:
        return [("E999", str(e.msg))]
    out = []
    try:
        from pyflakes import checker, messages as m
        codes = {m.UndefinedName: "F821", m.UndefinedExport: "F822", m.DuplicateArgument: "F831"}
        for msg in checker.Checker(tree, filename=path or "<edit>",
                                   builtins=set(NB_NAMES) if lang == ".ipynb" else None).messages:
            code = codes.get(type(msg))
            if code and not (code == "F821" and (path or "").rsplit("/", 1)[-1] in HOST_NAMES):
                out.append((code, str(msg.message_args[0]) if msg.message_args else ""))
    except ImportError:
        out.append(("NO_LINTER", "pyflakes"))
    out += _e111(text)
    return sorted(out)


# what the model gateway and the runtime show in place of a secret or personal value (asmh/security/telemetry.py MARK; this file runs
# alone in the sandbox). The model saw the mark, the file holds the value: written back, the mark would destroy it (owner decision 27)
_MARK = re.compile(r"\[REDACTED_[A-Z]{3,8}\]|\[asmh: redacted secret material\]")


def _marks(old: str | None, new: str) -> list[tuple[str, str]]:
    """The marks that `new` holds more often than `old`."""
    return [("REDACTION_MARK", f"{m} stands for a value that you were not shown. Keep the line that holds the value as it is and edit "
             "only lines without the mark. If the product itself needs this exact text, write it with the shell tool")
            for m in sorted(set(_MARK.findall(new))) if new.count(m) > (old or "").count(m)]


def _introduced(path: str, old: str | None, new: str) -> list[tuple[str, str]]:
    return _marks(old, new) or _new_findings(path, old, new)


def _new_findings(path: str, old: str | None, new: str) -> list[tuple[str, str]]:
    lang = language(path, old if old is not None else new)
    if old is None:                                   # a new file: every finding is new
        ln = lint(path, new, lang)
        if ln is not None:
            return ln
        return [("PARSE", "")] if parses(path, new, lang) is False else []
    lo, ln = lint(path, old, lang), lint(path, new, lang)
    if ln is not None and any(c == "NO_LINTER" for c, _ in ln):
        return [("GUARD_UNAVAILABLE", "pyflakes is not installed: Python edits are refused (fail closed)")]
    if lo and any(c == "E999" for c, _ in lo):        # the edit may be the repair: only a parse regression counts
        return [("PARSE", "")] if parses(path, old, lang) is True and parses(path, new, lang) is False else []
    if ln is not None:
        rest = list(lo or [])
        intro = []
        for f in ln:
            if f in rest:
                rest.remove(f)
            else:
                intro.append(f)
        # CORE2-03: a changed line of a file indented its own way is no new finding; one more of them is, unless the whole file
        # keeps to the indentation it had (V-SDD-06)
        step = _indent_step(old)
        if step and _indent_step(new) == step:
            return [f for f in intro if f[0] != "E111"]
        rise = sum(c == "E111" for c, _ in ln) - sum(c == "E111" for c, _ in lo or [])
        return [f for f in intro if f[0] != "E111" or rise > 0]
    if parses(path, old, lang) is True and parses(path, new, lang) is False:
        return [("PARSE", "")]
    return []


def view(path: str, text: str, first: int = 1) -> dict[str, Any]:
    lines = text.split("\n")
    n = len(lines)
    first = max(1, min(int(first), max(1, n - WINDOW + 1)))
    last = min(n, first + WINDOW - 1)
    return {"header": f"[File: {path} ({n} lines total)]", "above": first - 1, "below": n - last,
            "lines": [f"{i}:{lines[i - 1]}" for i in range(first, last + 1)]}


def search(files: dict[str, str], term: str) -> dict[str, Any]:
    hits = {p: sum(1 for x in t.split("\n") if term in x) for p, t in sorted(files.items())}
    hits = {p: c for p, c in hits.items() if c}
    total = sum(hits.values())
    if total > SEARCH_CAP:
        return {"results": {}, "total": total,
                "message": f"More than {SEARCH_CAP} matches for {term!r}; please narrow your search."}
    return {"results": hits, "total": total, "message": None if total else f"No matches for {term!r}."}


def _refused(path, text, new, bad, first):
    return {"applied": False, "text": text, "findings": bad,
            "error": f"Your proposed edit has introduced errors ({', '.join(sorted({c for c, _ in bad}))}). "
                     "Your changes have NOT been applied.",
            "would_be": view(path, new, first)["lines"], "original": view(path, text, first)["lines"]}


def apply_edits(path: str, text: str, edits: list[tuple[int, int, str]]) -> dict[str, Any]:
    cur = text.split("\n")
    for s, e, rep in edits:
        if not (1 <= s <= e + 1 and e <= len(cur)):
            return {"applied": False, "text": text, "error": f"invalid range {s}-{e} for {len(cur)} lines"}
        cur = cur[:s - 1] + rep.split("\n") + cur[e:]
    new = "\n".join(cur)
    bad = _introduced(path, text, new)
    if bad:
        return _refused(path, text, new, bad, edits[0][0] - 3)
    return {"applied": True, "text": new, "error": None, "view": view(path, new, edits[-1][0] - 3)}


def replace_unique(path: str, text: str, old: str, new: str) -> dict[str, Any]:
    n = text.count(old) if old else 0
    if n != 1:
        return {"applied": False, "text": text, "error": f"old text must occur exactly once (found {n})"}
    out = text.replace(old, new, 1)
    bad = _introduced(path, text, out)
    if bad:
        line = text[:text.index(old)].count("\n") + 1
        return _refused(path, text, out, bad, line - 3)
    return {"applied": True, "text": out, "error": None}


def observation(output: str) -> str:
    return output if output.strip() else EMPTY_OUTPUT


def history(observations: list[str]) -> list[str]:
    k = len(observations) - KEEP_OBS
    return [f"Old output omitted ({len(o.splitlines())} lines)" if i < k else o for i, o in enumerate(observations)]


# ----------------------------------------------------------------------------------------- file-system front end

def _resolve(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    if p != root and root not in p.parents:
        raise PermissionError(f"path {rel!r} is outside the workspace")
    return p


MAX_FILE = 16 << 20                      # bytes of a file that the tools read whole; a file of holes claims any size


class TooLarge(ValueError):
    pass


def _read(p: Path, errors: str = "strict") -> tuple[str, str]:
    """(the file as it is, its text with "\\n" line ends: what the tools show, match and count lines by)."""
    with open(p, "rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise TooLarge(f"{p.name} is larger than {MAX_FILE >> 20} MB: read a part of it with a command (head, sed -n)")
    raw = data.decode("utf-8", errors)
    return raw, raw.replace("\r\n", "\n")


def _own_endings(raw: str, new: str) -> str:
    """`new` (the changed text, "\\n" line ends) with the line endings of the file it changes: every line that stays keeps
    its own, a changed or added line takes the one most lines of the file have (CORE2-04)."""
    crlf = raw.count("\r\n")
    if not crlf:
        return new
    new = new.replace("\r\n", "\n")
    if crlf == raw.count("\n"):
        return new.replace("\n", "\r\n")
    parts = re.split(r"(\r?\n)", raw)
    old, ends, lines = parts[::2], parts[1::2], new.split("\n")
    out = ["\r\n" if 2 * crlf > len(ends) else "\n"] * (len(lines) - 1)
    for a, b, n in difflib.SequenceMatcher(None, old, lines, autojunk=False).get_matching_blocks():
        for k in range(n):
            if a + k < len(ends) and b + k < len(out):
                out[b + k] = ends[a + k]
    return "".join(x + e for x, e in zip(lines, [*out, ""]))


def _write(p: Path, text: str) -> None:
    p.write_bytes(text.encode("utf-8"))


def run_tool(root: str | Path, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Apply one file tool to the workspace `root` (shell is run by the shim, not here). Writes happen only after the
    guard accepted the change; a refused change leaves the file byte-identical."""
    root = Path(root).resolve()
    if tool == "view":
        p = _resolve(root, args["path"])
        return view(args["path"], _read(p, "replace")[1], int(args.get("first", 1)))
    if tool == "search":
        base = _resolve(root, args.get("path", "."))
        files, large = {}, []
        it = [base] if base.is_file() else sorted(x for x in base.rglob("*") if x.is_file() and ".git" not in x.parts
                                                  and ".asmh" not in x.parts)
        for f in it:
            try:
                name = os.fsencode(f.relative_to(root).as_posix()).decode("utf-8", "backslashreplace")     # V-RD-04
                text = _read(f)[1]
                if args["term"] in text:                    # the others count nothing and are not held
                    files[name] = text
            except TooLarge:
                large.append(name)
            except (UnicodeDecodeError, OSError):
                continue
        found = search(files, args["term"])
        return {**found, "not_searched": {"files": len(large), "larger_than_mb": MAX_FILE >> 20, "first": large[:5]}} if large else found
    if tool == "edit":
        p = _resolve(root, args["path"])
        raw, text = _read(p)
        if "edits" in args:
            edits = args["edits"]
            if not isinstance(edits, list) or not all(
                    isinstance(x, list) and len(x) == 3 and type(x[0]) is int and type(x[1]) is int
                    and isinstance(x[2], str) for x in edits):
                return {"applied": False, "error": "edits must be a list of [start_line, end_line, replacement] "
                        "(integer, integer, string). The file has NOT been changed."}
            res = apply_edits(args["path"], text, [(s, e, r) for s, e, r in edits])
        else:
            old = args["old"].replace("\r\n", "\n") if raw != text else args["old"]
            res = replace_unique(args["path"], text, old, args["new"])
        if res["applied"]:
            _write(p, _own_endings(raw, res["text"]))
        res.pop("text", None)
        return res
    if tool == "write":
        p = _resolve(root, args["path"])
        raw, old = _read(p, "replace") if p.exists() else ("", None)
        bad = _introduced(args["path"], old, args["content"])
        if bad:
            return {"applied": False, "findings": bad, "error": f"Your proposed write has introduced errors "
                    f"({', '.join(sorted({c for c, _ in bad}))}). The file has NOT been changed."}
        p.parent.mkdir(parents=True, exist_ok=True)
        _write(p, _own_endings(raw, args["content"]))
        return {"applied": True, "error": None}
    raise ValueError(f"unknown file tool {tool!r} (tools: {', '.join(TOOLS)})")


# K6 tool.call names the tool registered in B's registry (asmh/security/contracts/builtin-tools.yaml, S1.5.5), with
# params in that tool's input_schema. Pi keeps its own tool names and shapes; this is the only translation.
SHELL_ARGV = ("bash", "-c")         # exactly the argv the shim runs (Runtime.tool), so the decision covers the command


def permission_requests(read_text: Callable[[str], str], tool: str, args: dict[str, Any]
                        ) -> list[tuple[str, dict[str, Any]]] | None:
    """The registered (tool, params) permission requests one Pi tool call needs; every one must be allowed before
    the call runs. `read_text(path)` reads a workspace file as the tool would. None: the call cannot be described
    in registered terms (it is refused, never run).
    view -> read_file {path}; write -> write_file {path, content}; edit -> edit_file {path, old, new}, one request
    per replaced span (a line-range edit names the exact lines it replaces, read from the file as the earlier spans
    of the same call leave it); search -> search {pattern[, path]}; shell -> shell {argv}.
    Paths are as Pi named them (relative to the working directory; a run output is `outputs/<name>`). The write roots
    B's floor checks them against come from trusted run data (the runtime's confinement_of port), never params."""
    return _registered(read_text, tool, args)


def _registered(read_text: Callable[[str], str], tool: str, args: dict[str, Any]
                ) -> list[tuple[str, dict[str, Any]]] | None:
    try:
        if tool == "view":
            return [("read_file", {"path": str(args["path"])})]
        if tool == "write":
            return [("write_file", {"path": str(args["path"]), "content": str(args["content"])})]
        if tool == "search":
            params = {"pattern": str(args["term"])}
            if args.get("path") is not None:
                params["path"] = str(args["path"])
            return [("search", params)]
        if tool == "shell":
            return [("shell", {"argv": [*SHELL_ARGV, str(args["command"])]})]
        if tool == "edit":
            path = str(args["path"])
            if "edits" not in args:
                return [("edit_file", {"path": path, "old": str(args["old"]), "new": str(args["new"])})]
            edits = args["edits"]
            if not isinstance(edits, list) or not edits or not all(
                    isinstance(x, list) and len(x) == 3 and type(x[0]) is int and type(x[1]) is int
                    and isinstance(x[2], str) for x in edits):
                return None
            cur = read_text(path).split("\n")
            out = []
            for s, e, rep in edits:
                if not (1 <= s <= e + 1 and e <= len(cur)):
                    return None
                out.append(("edit_file", {"path": path, "old": "\n".join(cur[s - 1:e]), "new": rep}))
                cur = cur[:s - 1] + rep.split("\n") + cur[e:]
            return out
    except (KeyError, TypeError, ValueError, OSError):
        return None
    return None


def reader(root: str | Path) -> Callable[[str], str]:
    """read_text for permission_requests over one workspace root (the same path resolution as run_tool)."""
    base = Path(root).resolve()
    return lambda rel: _read(_resolve(base, rel))[1]


def main(argv: list[str]) -> int:                     # python3 asmh_tools.py <root> <tool> <json-args>
    try:
        out = run_tool(argv[1], argv[2], json.loads(argv[3]))
        code = 0
    except Exception as e:                            # reported to the agent as a tool error
        out, code = {"error": f"{type(e).__name__}: {e}"}, 1
    sys.stdout.write(json.dumps(out))
    return code


if __name__ == "__main__":
    os.umask(0o022)
    raise SystemExit(main(sys.argv))


# S1.5.5 (NFR-SE-04, AT-NFR-SE-04): the registered tool definitions this runtime's tools are exposed as. Every K6
# request a Pi tool makes is one of these (permission_requests above), so these are the definitions the adapter
# "loads": at each launch they are admitted against B's registry (asmh.security.api ToolRegistry.admit) by their
# canonical digest (record_digest of name, version, description, permissions, input_schema; tools/gen_tool_registry).
# A registry entry that is missing, not ACTIVE or pinned to another definition refuses the run before it starts.
REGISTERED_DEFINITIONS: dict[str, dict] = {
    "read_file": {"name": "read_file", "version": "1", "description": "Read a file inside the task workspace.",
                  "permissions": ["workspace.read"],
                  "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"],
                                   "additionalProperties": False}},
    "write_file": {"name": "write_file", "version": "1",
                   "description": "Create or replace a file inside the task workspace.",
                   "permissions": ["workspace.write"],
                   "input_schema": {"type": "object", "properties": {"path": {"type": "string"},
                                                                     "content": {"type": "string"}},
                                    "required": ["path", "content"], "additionalProperties": False}},
    "edit_file": {"name": "edit_file", "version": "1", "description": "Replace an exact text span in a workspace file.",
                  "permissions": ["workspace.write"],
                  "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "old": {"type": "string"},
                                                                    "new": {"type": "string"}},
                                   "required": ["path", "old", "new"], "additionalProperties": False}},
    "search": {"name": "search", "version": "1", "description": "Search workspace files for a pattern.",
               "permissions": ["workspace.read"],
               "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"},
                                                                 "path": {"type": "string"}},
                                "required": ["pattern"], "additionalProperties": False}},
    "shell": {"name": "shell", "version": "1",
              "description": "Run a command in the sandbox with the sandbox network policy.",
              "permissions": ["workspace.write", "process.exec"],
              "input_schema": {"type": "object", "properties": {
                  "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                  "network": {"type": "string", "enum": ["none"]}, "timeout_s": {"type": "integer", "minimum": 1}},
                  "required": ["argv"], "additionalProperties": False}},
}
REGISTERED_AS = {"view": ("read_file",), "write": ("write_file",), "edit": ("edit_file",), "search": ("search",),
                 "shell": ("shell",)}


def definition_digest(name: str) -> str:
    from asmh.core.interfaces import record_digest
    return record_digest(dict(REGISTERED_DEFINITIONS[name]))


def registered_definition_digests() -> dict[str, str]:
    """{registered tool name: canonical definition digest} of every tool this runtime exposes (S1.17.5: the tool
    versions a configuration baseline binds)."""
    return {n: definition_digest(n) for n in sorted(REGISTERED_DEFINITIONS)}


def admit_tools(registry, offered) -> dict[str, str]:
    """Admit, against `registry` (ToolRegistry: admit(name, observed_digest) raises PolicyDenied), the registered
    definition behind every offered Pi tool. Returns {registered name: digest}. A Pi tool with no registered
    definition is refused (PolicyDenied), never offered unadmitted."""
    from asmh.core.interfaces import PolicyDenied
    out: dict[str, str] = {}
    for t in offered:
        names = REGISTERED_AS.get(t)
        if not names:
            raise PolicyDenied(f"tool {t!r} has no registered definition (NFR-SE-04)", tool=t)
        for n in names:
            d = definition_digest(n)
            registry.admit(n, d)
            out[n] = d
    return out
