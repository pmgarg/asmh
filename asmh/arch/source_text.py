"""What the controller can read of a tracked source file, and why that may not be all of it (S2.4.1; LLD C10.2, FR-AC-05).

`read_source` gives the text (:class:`Reading`: text, doubts); `read_rows` the rows of a table; asmh.arch.api_spec what an API
specification declares. One rule for every kind of source: a reading that is lossy (bytes that are no text, a second value of a
key that hides the first, a row whose cells do not fit its header, a part a rendered page does not show) carries the reason as a
doubt, and an extraction from a reading with a doubt is never certain. The doubts follow the FILE, not the way it is cited: a table with
odd rows or a document with a key given twice is doubtful as TEXT and CODE too. `uncommented` is the file without its comments: words that
are only in a comment are not what the file states.

Trust: the bytes are the tracked file's. HTML is never certain. NOT detected: what the pictures of a Markdown, rst or AsciiDoc text show,
its style sheets and front matter; comments of a language `_COMMENTS` does not list, and dead code, docstrings or text a program never
prints; a second row of a table that contradicts the first; a spreadsheet's formulas; prose that takes a quotation back ("until 2024")."""
from __future__ import annotations

import codecs
import csv
import io
import re
import unicodedata

from asmh.arch.api_spec import TWICE, SpecError, names_twice, proto_text
from asmh.arch.pdf_text import Reading, read_pdf

TABLES = {".csv": ",", ".tsv": "\t"}
SPECS = (".json", ".yaml", ".yml", ".proto")
WEB = (".html", ".htm", ".xhtml", ".svg")
TEXTS = (".txt", ".md", ".markdown", ".rst", ".adoc", ".xml", *WEB)
# what a requirement can cite and nothing here reads: a claim about it is always the owner's question
OPAQUE = (".docx", ".doc", ".odt", ".rtf", ".xlsx", ".xls", ".ods", ".pptx", ".ppt", ".odp", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
          ".tif", ".tiff", ".webp", ".vsdx", ".drawio")
MAX_CHARS = 4_000_000
_C = "js jsx mjs ts tsx java c h cc cpp cxx hpp hh cs go rs kt kts swift scala dart php groovy proto css scss less json5 jsonc"
_HASH = "py pyi rb sh bash zsh yaml yml toml cfg conf ini properties env tf hcl r pl pm mk cmake dockerfile gitignore graphql ex exs jl nix"
_BLOCK, _LINE = r"/\*.*?(?:\*/|\Z)", r"(?<![:\w])//[^\n]*"
_COMMENTS = {**{f".{x}": rf"{_BLOCK}|{_LINE}" for x in _C.split()}, **{f".{x}": r"(?:(?<=\s)|(?<![^\n]))#[^\n]*" for x in _HASH.split()},
             **{x: rf"{_BLOCK}|--[^\n]*" for x in (".sql", ".lua", ".hs", ".adb", ".vhd")}}
_COMMENTS[".php"] += "|(?<=\\s)#[^\\n]*"
for _x in (".ini", ".cfg", ".properties"):
    _COMMENTS[_x] += r"|(?<![^\n])[ \t]*[;!][^\n]*"
_MARKUP = r"<!--.*?(?:-->|\Z)"
_HIDDEN = {                                                  # what a rendered text file does not show, or shows struck through
    ".md": rf"{_MARKUP}|(?m:^ {{0,3}}\[[^\]\n]+\]:[^\n]*)|~~.*?~~|<(del|s|strike)\b.*?</\1\s*>",
    ".rst": r"(?m:^([ \t]*)\.\.(?=\s|\Z)(?!(?:[ \t]+(?:[\w:+.-]+::|_|\[|\|)))(?:[ \t][^\n]*|)(?:\n(?:[ \t]*\n)*\1[ \t]+[^\n]*)*)",
    ".adoc": r"(?ms:^////+[ \t]*$.*?(?:^////+[ \t]*$|\Z))|(?m:^//(?!/)[^\n]*)"}
_HIDDEN[".markdown"] = _HIDDEN[".md"]
# what may hide a part of the page in ways that depend on the renderer
_PERHAPS = {
    ".md": r"<(?:del|s|strike|details|script|style|template|title|textarea|noscript|select|iframe|object|svg|canvas|audio|video|dialog|head|sup|sub)\b|"
           r"<[a-z][\w-]*\s[^>]*\b(?:hidden|style|class|aria-\w+|width|height|color|size)\b|<[!?]",
    ".rst": r"(?m:^[ \t]*\.\.[ \t]+(?:only|ifconfig|raw|include|meta|todo|class|role|replace|container)::)|(?<![\w|])\|[^|\s](?:[^|\n]*[^|\s])?\||:(?:strike|del|sup|sub|raw[\w-]*):`",
    ".adoc": r"(?m:^(?:ifdef|ifndef|ifeval|include)::)|\[[^\]\n]*(?:line-through|hidden|role|\.)[^\]\n]*\]#|\^[^\s^]+\^|\{[\w-]+\}|pass:"}
_PERHAPS[".markdown"] = _PERHAPS[".md"]
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069\u2060-\u2064\U000e0000-\U000e007f]")


def is_pdf(body: bytes) -> bool:
    return body[:1024].lstrip().startswith(b"%PDF-")


def suffix(path: str) -> str:
    return m.group().lower() if (m := re.search(r"\.[^./]*\Z", path)) else ""


def uncommented(path: str, text: str) -> str:
    """The text without what is only a comment of the file, or in a text to be rendered what is not shown or struck through. It cuts too
    much rather than too little (a "#" inside a quoted YAML value): words that are then missing become a question."""
    kind = suffix(path)
    if (rx := _HIDDEN.get(kind) or _COMMENTS.get(kind)) is None and (kind in TEXTS or kind in WEB):
        rx = _MARKUP
    return text if rx is None else re.sub(rx, " \ufffc ", text, flags=re.S | (re.I if kind in _HIDDEN else 0))


def _hides(path: str, text: str) -> bool:
    """Whether a text to be rendered has parts that are not shown; the address of a link is none (its words are looked for apart)."""
    rx = _HIDDEN.get(suffix(path), _MARKUP)
    return any(not re.match(r" {0,3}\[[^\]\n]+\]:[ \t]*(?!#|<>|<#)\S", m.group()) for m in re.finditer(rx, text, re.S | re.I))


def read_source(path: str, body: bytes, code: bool = False) -> Reading:
    """The text of a tracked file: a PDF's pages, else the file's characters. ``code``: the file is cited for its exact characters,
    so markup is not a doubt."""
    if is_pdf(body) or suffix(path) == ".pdf":
        return read_pdf(body)
    if body.startswith(b"version https://git-lfs.github.com/spec/"):
        return Reading(None, ("the repository holds only a Git LFS pointer to the file, not its content",))
    doubts = []
    wide = body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    if not wide and b"\0" in body or suffix(path) in OPAQUE and suffix(path) != ".drawio":
        return Reading(None, ("not a text file the controller can read",))
    try:
        text = body.decode("utf-16" if wide else "utf-8-sig")
    except UnicodeDecodeError:
        text = body.decode("utf-16" if wide else "utf-8-sig", "replace")
        doubts.append("the file holds bytes that are not text in its encoding (shown as \ufffd)")
    if any(unicodedata.category(c) == "Cc" and c not in "\t\n\r\f" for c in text):
        doubts.append("the file holds control characters")
    if _BIDI.search(text):
        doubts.append("the file holds invisible characters that change what a reader sees")
    if not code and (suffix(path) in WEB or re.match(r"\s*<(?:!doctype html|html)\b", text, re.I)):
        doubts.append("the file is web page source: comments, scripts and hidden parts are not told apart from what the page shows")
    elif not code and suffix(path) in TEXTS and (_hides(path, text) or (rx := _PERHAPS.get(suffix(path))) and re.search(rx, text, re.I)):
        doubts.append("the file holds comments or parts that the rendered page does not show, shows struck through or builds itself")
    if suffix(path) in TABLES:
        doubts += read_rows(text, TABLES[suffix(path)])[1]
    elif suffix(path) in (".json", ".yaml", ".yml"):
        try:
            doubts += [TWICE] if names_twice(text, suffix(path) == ".json") else []
        except SpecError as e:
            doubts.append(f"the file cannot be read as {suffix(path)[1:].upper()}: {e}")
    if not text.strip():
        doubts.append("the file is empty")
    if len(text) > MAX_CHARS:
        return Reading(None, ("the file holds more text than the controller reads",))
    return Reading(text, tuple(dict.fromkeys(doubts)))


def read_rows(text: str, delimiter: str) -> tuple[list[list[str]], tuple[str, ...]]:
    """(the rows with their cells' spaces normalised, why they may be wrong)."""
    doubts = []
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter, strict=True))
    except csv.Error:
        return [], ("the file is not a well-formed table",)
    rows = [[" ".join(c.split()) for c in row] for row in rows if row]
    if rows and rows[0] and rows[0][0].startswith("#"):
        doubts.append("its first row is a comment, so its header is not certain")
    if rows and len(set(rows[0])) != len(rows[0]):
        doubts.append("two of its columns have one name")
    if rows and all(len(r) == 1 for r in rows) and any(c in rows[0][0] for c in ",;\t|" if c != delimiter):
        doubts.append("its cells are separated by another character than its name says")
    if odd := [n for n, r in enumerate(rows, 1) if len(r) != len(rows[0])]:
        doubts.append(f"{len(odd)} of its rows do not have the cells of the first row (row {odd[0]} is the first), so their columns are not certain")
    return rows, tuple(doubts)


__all__ = ["OPAQUE", "Reading", "SPECS", "TABLES", "TEXTS", "is_pdf", "proto_text", "read_rows", "read_source", "suffix", "uncommented"]
