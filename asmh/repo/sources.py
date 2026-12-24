"""What a file of a tree is to a check that reads source code (S2.2.2, S2.2.3): a check over "the product's source" may only speak for the
files it can read, so it must know which files hold source it does not read.

:func:`language` answers from the name first and the content second; it never guesses in favour of a check: a file it cannot place is
``UNKNOWN``, which a caller treats as source nobody read. Nothing is left out by directory or by a "generated" or "vendored" mark, as the
candidate chooses both. A tree's own words about itself (.gitattributes) are not read."""
from __future__ import annotations

import os
import re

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
                ".cbl": "cobol", ".sol": "solidity", ".astro": "astro", ".d": "d", ".bzl": "starlark", ".star": "starlark"}
MARKUP = (".html", ".htm", ".xhtml", ".svg", ".j2", ".jinja", ".jinja2", ".tmpl", ".mustache", ".hbs")     # source only with a script in it
_SCRIPT = re.compile(r"<script\b[^>]*>\s*[^\s<]", re.I)
_ROUTINE = re.compile(r"\bcreate\s+(?:or\s+\w+\s+)?(?:\w+\s+)?(?:function|procedure|package|trigger)\b", re.I)    # else .sql states tables and data
DATA = frozenset((
    ".md .rst .txt .adoc .tex .bib .log .json .jsonl .json5 .jsonc .yaml .yml .toml .ini .cfg .conf .config .properties .env .xml .xsd .xsl .csv .tsv "
    ".css .scss .sass .less .lock .sum .mod .work .in .typed .pem .crt .cer .key .pub .asc .sig .sha256 .graphql .avsc .po .pot .diff .patch .map .cmake "
    ".mk .ninja .pc .editorconfig .example .sample .template .dockerfile .service .plist .http .feature .snap .golden .out .expected .dat .license").split())
NAMES = frozenset((
    "license licence copying notice authors contributors changelog changes readme todo version makefile gnumakefile dockerfile containerfile "
    "procfile codeowners manifest pipfile .gitignore .gitattributes .gitkeep .gitmodules .mailmap .dockerignore .npmignore .npmrc .nvmrc .env "
    ".editorconfig .prettierrc .eslintrc .babelrc .flake8 .coveragerc .pylintrc .python-version .tool-versions").split())
_SHEBANG = re.compile(r"#!\s*(\S+)(?:\s+(?:-\S+\s+)*(\S+))?")


def language(path: str, text: str) -> str | None:
    """The source language of a file, None for a file that holds no source (data, prose, configuration, a binary), ``UNKNOWN`` when neither
    its name nor its content says which."""
    name = path.rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    known = EXTENSIONS.get(ext) or OTHER_SOURCE.get(ext)
    if known:
        return known
    if m := _SHEBANG.match(text):
        prog = m[1].rsplit("/", 1)[-1]
        prog = (m[2] or "").rsplit("/", 1)[-1] if prog == "env" else prog
        return "python" if re.fullmatch(r"python[\d.]*|pypy[\d.]*", prog) else prog or UNKNOWN
    if "\0" in text or not text.strip():
        return None
    if ext in MARKUP:
        return "javascript" if _SCRIPT.search(text) else None
    if ext == ".sql":
        return "sql" if _ROUTINE.search(text) else None
    if ext in DATA or name in NAMES or name.startswith((".env.", "dockerfile.", "makefile.")):
        return None
    return UNKNOWN


__all__ = ["UNKNOWN", "language"]
