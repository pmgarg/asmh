"""What a file of a tree is to a check that reads source code (S2.2.2, S2.2.3): a check over "the product's source" may only speak for the
files it can read, so it must know which files hold source it does not read.

:func:`language` answers from the name first and the content second; it never guesses in favour of a check: a file it cannot place is
``UNKNOWN``, which a caller treats as source nobody read. Nothing is left out by directory or by a "generated" or "vendored" mark, as the
candidate chooses both. A tree's own words about itself (.gitattributes) are not read.

What is trusted to be no source, although the candidate writes it: the extensions and names of data below, as the repository index takes them
(code kept in a .txt is taken for data); and, only while their text shows no sign of code (:func:`_shows_code`), the names people and tools
give to documents and settings (LICENSE-MIT, .clang-format, .xignore) and a text that is prose (:func:`_prose`). A document's name
on a file with a function or an import in it is therefore ``UNKNOWN``, not data."""
from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from asmh.repo.langs import EXTENSIONS, UNSUPPORTED_SOURCE

UNKNOWN = "unknown"
# source with functions or imports, in no grammar of the index
OTHER_SOURCE = {**{e: e[1:] for e in UNSUPPORTED_SOURCE}, ".pyw": "python", ".pyx": "cython", ".pxd": "cython", ".pxi": "cython",
                ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".fish": "shell", ".ps1": "powershell",
                ".psm1": "powershell", ".bat": "batch", ".cmd": "batch", ".groovy": "groovy", ".gradle": "groovy",
                ".clj": "clojure", ".cljs": "clojure", ".vb": "vb", ".pas": "pascal", ".f": "fortran", ".f90": "fortran", ".f95": "fortran",
                ".for": "fortran", ".s": "assembly", ".asm": "assembly", ".c++": "cpp", ".h++": "cpp", ".inl": "cpp", ".tpp": "cpp",
                ".tcc": "cpp", ".cu": "cuda", ".cuh": "cuda", ".cl": "opencl", ".tcl": "tcl", ".coffee": "coffeescript", ".lisp": "lisp",
                ".el": "lisp", ".scm": "scheme", ".rkt": "racket", ".nim": "nim", ".v": "verilog", ".sv": "verilog", ".vhd": "vhdl",
                ".vhdl": "vhdl", ".awk": "awk", ".phtml": "php", ".jsp": "jsp", ".asp": "asp", ".aspx": "asp", ".erb": "ruby", ".rake": "ruby",
                ".pm": "perl", ".mli": "ml", ".fsx": "fs", ".hrl": "erl", ".lhs": "hs", ".adb": "ada", ".ads": "ada", ".cob": "cobol",
                ".cbl": "cobol", ".sol": "solidity", ".astro": "astro", ".d": "d", ".bzl": "starlark", ".star": "starlark",
                ".wsgi": "python", ".tf": "hcl", ".hcl": "hcl", ".robot": "robot", ".nix": "nix"}
MARKUP = (".html", ".htm", ".xhtml", ".svg", ".j2", ".jinja", ".jinja2", ".tmpl", ".mustache", ".hbs")     # source only with a script in it
_SCRIPT = re.compile(r"<script\b[^>]*>\s*[^\s<]", re.I)
_ROUTINE = re.compile(r"\bcreate\s+(?:or\s+\w+\s+)?(?:\w+\s+)?(?:function|procedure|package|trigger)\b", re.I)    # else .sql states tables and data
DATA = frozenset((
    ".md .rst .txt .adoc .tex .bib .log .json .jsonl .json5 .jsonc .yaml .yml .toml .ini .cfg .conf .config .properties .env .xml .xsd .xsl .csv .tsv "
    ".css .scss .sass .less .lock .sum .mod .work .in .typed .pem .crt .cer .key .pub .asc .sig .sha256 .graphql .avsc .po .pot .diff .patch .map .cmake "
    ".mk .ninja .pc .editorconfig .example .sample .template .dockerfile .service .plist .http .feature .snap .golden .out .expected .dat .license "
    ".markdown .rtf .webmanifest .geojson .ndjson .md5 .sha1 .sha512 .prisma .styl .org .ics .vcf .eml .mbox .vtt .srt .gpx .kml .har .drawio .rng .dtd .mo .ftl "
    ".strings .resx .approved .received .rest .dist .timer .socket .target .desktop .rules .toc .bnf .ebnf .puml .mmd .dot .wat").split())
NAMES = frozenset((
    "todo makefile gnumakefile dockerfile containerfile "
    "procfile caddyfile crontab hosts manifest pipfile .gitignore .gitattributes .gitkeep .gitmodules .mailmap .dockerignore .npmignore .npmrc .nvmrc .env "
    ".editorconfig .prettierrc .eslintrc .babelrc .flake8 .coveragerc .pylintrc .python-version .tool-versions").split())
# files of a tool that hold source in its language, whatever their extension
SOURCE_NAMES = {"jenkinsfile": "groovy", "gemfile": "ruby", "rakefile": "ruby", "vagrantfile": "ruby", "podfile": "ruby", "brewfile": "ruby",
                "guardfile": "ruby", "fastfile": "ruby", "sconstruct": "python", "sconscript": "python", "wscript": "python", "build": "starlark",
                "workspace": "starlark", "build.bazel": "starlark", "tiltfile": "starlark", "meson.build": "meson", "configure": "shell",
                "gradlew": "shell", ".bashrc": "shell", ".bash_profile": "shell", ".profile": "shell", ".zshrc": "shell", ".envrc": "shell",
                ".irbrc": "ruby", ".pryrc": "ruby"}
# documents (a licence with any suffix that is no extension of source: LICENSE-MIT, LICENSE.Apache-2.0, COPYING.LESSER) and settings read by a tool
_DOCUMENT = re.compile(r"(?:(?:un)?licen[sc]es?|copying|copyright|notices?|patents)(?:[-_.].*)?|(?:authors|contributors|contributing|maintainers|owners|"
                       r"credits|thanks|changelog|changes|history|news|releases?|readme|install|security|support|governance|code_of_conduct|"
                       r"codeowners|version|cname)(?:[-_][^.]*)?")
_SETTINGS = re.compile(r"\.(?:[a-z0-9_-]*ignore|clang-format|clang-tidy|clangd|gitconfig|gitmessage|git-blame-ignore-revs|yarnrc|stylelintrc|"
                       r"browserslistrc|jshintrc|jscsrc|lintstagedrc|markdownlintrc|yamllint|hadolintrc|rubocop|ruby-version|ruby-gemset|node-version|"
                       r"java-version|terraform-version|isort|style|yapf|nojekyll|htaccess|curlrc|wgetrc|inputrc|bowerrc|slugignore|swcrc|"
                       r"nycrc|mocharc|commitlintrc|releaserc|sequelizerc|cursorrules|dir-locals|ctags|valgrindrc|cmake-format)")
_CODE = re.compile(r"^\s*(?:(?:export|default|public|private|protected|internal|static|async|pub|inline|extern)\s+)*(?:function|def|class|struct|fn|func|sub|"
                   r"proc|import|require|include|namespace|module|const|let|var|val|void|int|bool|char|auto)\b[^.\n]*[({;=<\"'`]|"
                   r"^\s*(?:import\s+[\w.:/]+(?:\s+as\s+\w+)?|from\s+[\w.]+\s+import\b.*|(?:use|using|package)\s+[\w.:]+\s*;|package\s+\w+)\s*$|"
                   r"^\s*#\s*(?:include|define|if|ifdef|ifndef|pragma)\b|=>|\)\s*\{|\$\(|^\s*[\w.]+\(\)\s*[;{]?\s*$|\brequire\s*\(|"
                   r"^\s*(?:fi|done|esac|;;)\s*$|(?:;|^)\s*(?:then|do)\s*$|&&|\|\|", re.M)
_SENTENCES = re.compile(r"[A-Z(][^{}\[\]<>=;$`\\|&@#%^~*_+\"]*[.:!?]")
_SHEBANG = re.compile(r"#!\s*(\S+)(?:\s+(?:-\S+\s+)*(\S+))?")


def git_text(raw: bytes) -> str:
    """What git printed, as text that can be stored. Git prints a file's lines and names in the bytes they have: a byte that is no UTF-8 reads
    as its escape (``caf\\xe9.py``), the same one in a listing and in a diff. A file with such a name is not found by it."""
    return raw.decode("utf-8", "backslashreplace")


def tree_file(root: str | os.PathLike, path: str) -> Path:
    """The file a tracked path stands for, through its links. OSError when it leads to nothing, in a circle or out of the repository: what lies
    there is the machine's, not the product's, and is never read for it."""
    try:
        to = (Path(root) / path).resolve(strict=True)
    except RuntimeError as e:
        raise OSError(str(e)) from None
    if not to.is_relative_to(Path(root).resolve()):
        raise OSError(f"{path} is a link out of the repository")
    return to


def _shows_code(text: str, settings: bool = False) -> bool:
    """Whether a text shows a sign of code: a statement of Python that defines, imports, calls, decides or (but in ``settings``) assigns
    something, if it parses as Python; else the words and marks functions, imports, calls and blocks are written with in the languages above."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return _CODE.search(text) is not None
    return _CODE.search(text) is not None or any(isinstance(n, (ast.Call, ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                                                ast.Lambda, ast.For, ast.While, ast.If, ast.With, ast.Try, *(() if settings else (ast.Assign,)))) for n in ast.walk(tree))


def _prose(text: str) -> bool:
    """Whether a text is sentences and nothing else: every paragraph starts with a capital, ends as a sentence does and has four words or more;
    no character that quotes, assigns, groups a block, expands or redirects in a programming language, no path, no name with a dot or a
    call in it, and it is no Python. A function, an import or a loop cannot be written so; bare words that a shell would take for a command could."""
    parts = [p.strip() for p in re.split(r"\n\s*\n", text.strip())]
    return all(_SENTENCES.fullmatch(p) and len(p.split()) >= 4 and not re.search(r"\w\(|\w\.\w|/|(?:^|\s)-\w|^\s*\S+\s*$", p, re.M) for p in parts) \
        and not _shows_code(text)


def _word_list(text: str) -> bool:
    """Whether a text is a sorted list of ten or more different words, one on a line: a dictionary. Commands stand in the order they run in."""
    lines = [x.casefold() for x in text.split("\n") if x]
    return len(lines) >= 10 and len(set(lines)) == len(lines) and lines == sorted(lines) and all(re.fullmatch(r"[^\W\d_]+(?:['-][^\W\d_]+)*", x) for x in lines)


def language(path: str, text: str) -> str | None:
    """The source language of a file, None for a file that holds no source (data, prose, configuration, a binary), ``UNKNOWN`` when neither
    its name nor its content says which."""
    name = path.rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    known = EXTENSIONS.get(ext) or OTHER_SOURCE.get(ext)
    prog = None
    if m := _SHEBANG.match(text):
        prog = m[1].rsplit("/", 1)[-1]
        prog = (m[2] or "").rsplit("/", 1)[-1] if prog == "env" else prog
        prog = "python" if re.fullmatch(r"python[\d.]*|pypy[\d.]*", prog) else prog or UNKNOWN
    if known and not (known == "shell" and prog == "python"):         # R31 P17-c: a script's first line names what runs it, not its extension
        return known
    if prog:
        return prog
    if name in SOURCE_NAMES:
        return SOURCE_NAMES[name]
    if "\0" in text or not text.strip():
        return None
    if ext in MARKUP:
        return "javascript" if _SCRIPT.search(text) else None
    if ext == ".sql":
        return "sql" if _ROUTINE.search(text) else None
    if ext in DATA or name in NAMES or name.startswith((".env.", "dockerfile.", "makefile.")):
        return None
    if _DOCUMENT.fullmatch(name) and not _shows_code(text) or _SETTINGS.fullmatch(name) and not _shows_code(text, settings=True):
        return None
    return None if not ext and (_prose(text) or _word_list(text)) else UNKNOWN


def python_code(path: str, text: str) -> str | None:
    """The Python of a file, for every check that reads imports; None: the file is no Python. R31 P17-c: what the edit guard judges as
    Python (by name, first line or content) is Python here too, and Cython, which imports as Python does, so no file is guarded as Python and then left out by a resolver. A notebook
    gives the code of its cells. Raises ValueError for a notebook that does not read."""
    from asmh.adapters.api import edit_language, notebook_code            # the guard's file runs inside the sandbox and can import nothing of asmh
    kind = edit_language(path, text)
    if kind == ".ipynb":
        try:
            return notebook_code(text)
        except (ValueError, AttributeError, TypeError) as e:
            raise ValueError(f"{path}: not a notebook ({type(e).__name__})") from None
    return text.lstrip("\ufeff") if kind in (".py", ".pyi", ".pyw") or language(path, text) in ("python", "cython") else None


__all__ = ["UNKNOWN", "python_code", "git_text", "language", "tree_file"]
