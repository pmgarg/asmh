"""What the controller can read of a tracked source file, and why that may not be all of it (S2.4.1; LLD C10.2, FR-AC-05).

`read_source` gives the text (:class:`Reading`: text, doubts); `read_rows` the rows of a table and `spec_doubts` what a parsed API
specification leaves out. One rule for every kind of source: a reading that is lossy (bytes that are no text, a second value of a
key that hides the first, a row whose cells do not fit its header, a comment a rendered page does not show) carries the reason as a
doubt, and an extraction from a reading with a doubt is never certain. Trust: the bytes are the tracked file's; what its author hides
in ways not named here (a spreadsheet's formula text, words in white on a web page) is not detected, so HTML is never certain."""
from __future__ import annotations

import codecs
import csv
import io
import json
import re
import unicodedata
from typing import Any, Iterator, Mapping

import yaml

from asmh.arch.pdf_text import Reading, read_pdf

TABLES = {".csv": ",", ".tsv": "\t"}
SPECS = (".json", ".yaml", ".yml", ".proto")
WEB = (".html", ".htm", ".xhtml", ".svg")
TEXTS = (".txt", ".md", ".markdown", ".rst", ".adoc", ".xml", *WEB)
# what a requirement can cite and nothing here reads: a claim about it is always the owner's question
OPAQUE = (".docx", ".doc", ".odt", ".rtf", ".xlsx", ".xls", ".ods", ".pptx", ".ppt", ".odp", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
          ".tif", ".tiff", ".webp", ".vsdx", ".drawio")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069\u2060-\u2064\U000e0000-\U000e007f]")


def is_pdf(body: bytes) -> bool:
    return body[:1024].lstrip().startswith(b"%PDF-")


def suffix(path: str) -> str:
    return m.group().lower() if (m := re.search(r"\.[^./]*\Z", path)) else ""


def visible_markup(text: str) -> str:
    """The text without its markup comments."""
    return _COMMENT.sub(" ", text)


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
    elif not code and suffix(path) in TEXTS and "<!--" in text:
        doubts.append("the file holds comments that the rendered page does not show")
    if not text.strip():
        doubts.append("the file is empty")
    return Reading(text, tuple(doubts))


def read_rows(text: str, delimiter: str) -> tuple[list[list[str]], tuple[str, ...]]:
    """(the rows with their cells' spaces normalised, why they may be wrong)."""
    doubts = []
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter, strict=True))
    except csv.Error:
        return [], ("the file is not a well-formed table",)
    rows = [[" ".join(c.split()) for c in row] for row in rows if row]
    if odd := [n for n, r in enumerate(rows, 1) if len(r) != len(rows[0])]:
        doubts.append(f"{len(odd)} of its rows do not have the cells of the first row (row {odd[0]} is the first), so their columns are not certain")
    return rows, tuple(doubts)


def proto_text(text: str) -> str:
    """A Protocol Buffers source without its comments: a message or a field in one is not declared."""
    return re.sub(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*.*?(?:\*/|\Z)|//[^\n]*""", lambda m: m.group() if m.group()[0] in "\"'" else " ", text, flags=re.S)


class _Twice(ValueError):
    pass


def _once(pairs: list[tuple[Any, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise _Twice(k)
        out[k] = v
    return out


def _yaml_twice(node: Any, seen: set[int]) -> bool:
    """Whether a mapping of the YAML document names a key twice (the parser keeps only the last)."""
    if id(node) in seen:
        return False
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        keys = [(k.tag, k.value) for k, _v in node.value if isinstance(k, yaml.ScalarNode)]
        return len(keys) != len(set(keys)) or any(_yaml_twice(v, seen) for _k, v in node.value)
    return isinstance(node, yaml.SequenceNode) and any(_yaml_twice(v, seen) for v in node.value)


def _references(doc: Any) -> Iterator[str]:
    stack = [doc]
    seen: set[int] = set()
    while stack:
        x = stack.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        if isinstance(x, Mapping):
            if isinstance(x.get("$ref"), str):
                yield x["$ref"]
            stack += x.values()
        elif isinstance(x, list):
            stack += x


def spec_doubts(path: str, body: bytes, doc: Any) -> tuple[str, ...]:
    """What the parsed specification ``doc`` does not hold of the file: a key given twice, parts in other files; for Protocol Buffers
    the messages its reader cannot take (nested, with a oneof or a map)."""
    doubts = []
    text = body.decode("utf-8", "replace")
    if isinstance(doc, str):
        plain = proto_text(text)
        if re.search(r"\bmessage\s+\w+\s*\{[^{}]*\{", plain) or re.search(r"\bmap\s*<", plain):
            doubts.append("the specification has nested messages, choices or maps, which are not read")
        if re.search(r"^\s*import\b", plain, re.M):
            doubts.append("the specification uses other files, which are not read")
        return tuple(doubts)
    try:
        twice = False
        if path.lower().endswith(".json"):
            json.loads(text, object_pairs_hook=_once)
        else:
            twice = _yaml_twice(yaml.compose(text, Loader=yaml.SafeLoader), set())
    except (_Twice, RecursionError):
        twice = True
    if twice:
        doubts.append("the specification gives a key twice, and only one of the values is read")
    if any(not r.startswith("#") for r in _references(doc)):
        doubts.append("the specification uses other files, which are not read")
    if doc.get("webhooks") or any(isinstance(p, Mapping) and "$ref" in p for p in doc["paths"].values()):
        doubts.append("the specification has webhooks or referenced paths, which are not read")
    return tuple(doubts)


__all__ = ["OPAQUE", "Reading", "SPECS", "TABLES", "TEXTS", "is_pdf", "proto_text", "read_rows", "read_source", "spec_doubts", "suffix", "visible_markup"]
