"""What the character codes of a PDF font mean and how wide they are, for `asmh.arch.pdf_text` (ISO 32000-1, 9.6 to 9.10).

A code's meaning comes from the font's ToUnicode table, and where the font also names a standard encoding, from that too: when the two
differ the code has no meaning here (UNKNOWN) and ``Font.doubts`` says so. Without a table, from the standard encoding and the glyph
names of its Differences. NOT detected: a font file whose glyph SHAPES are other characters than its table or its glyph names say (the
shapes are not looked at), when no standard encoding of the font contradicts the table."""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from asmh.arch.pdf_file import Bad, Document, Lexer, Limit, Name, Op, Stream

UNKNOWN = "\ufffd"
MAX_CODES = 400_000                     # entries one table may state
CONTRADICTED = "a font whose character table contradicts its encoding"
UNREAD = "a font whose character codes this reader cannot read"
DRAWN = "a font whose letters are drawings of the file"
MAPPED = "a font whose letters are chosen by a table of the file, which is not checked against what the text says"
_LATIN = {"WinAnsiEncoding": "cp1252", "MacRomanEncoding": "mac_roman", "StandardEncoding": "ascii"}
_PICTORIAL = re.compile(r"symbol|dingbat|webding|wingding", re.I)
_BASE = re.compile(r"(Helvetica|Arial|Times|TimesNewRoman|Courier|CourierNew)(?:PS)?(?:MT)?(?:[-,](Roman|Bold|Italic|Oblique|BoldItalic|"
                   r"BoldOblique))?(?:MT)?\Z")
_METRICS = {                                             # Adobe Core 14 AFM: the advances of U+0020 to U+007E
    "Helvetica": (
        "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 "
        "278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 "
        "667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 "
        "556 333 500 278 556 500 722 500 500 500 334 260 334 584 "),
    "Helvetica-Bold": (
        "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 "
        "333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 "
        "667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 "
        "611 389 556 333 611 556 778 556 556 500 389 280 389 584 "),
    "Times-Roman": (
        "250 333 408 500 500 833 778 180 333 333 500 564 250 333 250 278 500 500 500 500 500 500 500 500 500 500 278 "
        "278 564 564 564 444 921 722 667 667 722 611 556 722 722 333 389 722 611 889 722 722 556 722 667 556 611 722 "
        "722 944 722 722 611 333 278 333 469 500 333 444 500 444 500 444 333 500 500 278 278 500 278 778 500 500 500 "
        "500 333 389 278 500 500 722 500 500 444 480 200 480 541 "),
    "Times-Bold": (
        "250 333 555 500 500 1000 833 278 333 333 500 570 250 333 250 278 500 500 500 500 500 500 500 500 500 500 333 "
        "333 570 570 570 500 930 722 667 722 722 667 611 778 778 389 500 778 667 944 722 778 611 778 722 556 667 722 "
        "722 1000 722 722 667 333 278 333 581 500 333 500 556 444 556 444 333 500 556 278 333 556 278 833 556 500 556 "
        "556 444 389 333 556 500 722 500 500 444 394 220 394 520 "),
    "Times-Italic": (
        "250 333 420 500 500 833 778 214 333 333 500 675 250 333 250 278 500 500 500 500 500 500 500 500 500 500 333 "
        "333 675 675 675 500 920 611 611 667 722 611 611 722 722 333 444 667 556 833 667 722 611 722 611 500 556 722 "
        "611 833 611 556 556 389 278 389 422 500 333 500 500 444 500 444 278 500 500 278 278 444 278 722 500 500 500 "
        "500 389 389 278 500 444 667 444 444 389 400 275 400 541 "),
    "Times-BoldItalic": (
        "250 389 555 500 500 833 778 278 333 333 500 570 250 333 250 278 500 500 500 500 500 500 500 500 500 500 333 "
        "333 570 570 570 500 832 667 667 667 722 667 667 722 778 389 500 667 611 889 722 722 611 722 667 556 611 722 "
        "667 889 667 611 611 333 278 333 570 500 333 500 500 444 500 444 333 500 556 278 278 500 278 778 556 500 500 "
        "500 389 389 278 556 444 667 500 444 389 348 220 348 570 "),
}
_NAMES = dict(zip("zero one two three four five six seven eight nine".split(), "0123456789")) | dict(zip(
    ("space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus comma hyphen period slash "
     "colon semicolon less equal greater question at bracketleft backslash bracketright asciicircum underscore grave braceleft bar "
     "braceright asciitilde").split(), " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")) | {
    "quoteleft": "\u2018", "quoteright": "\u2019", "quotedblleft": "\u201c", "quotedblright": "\u201d", "quotesinglbase": "\u201a",
    "quotedblbase": "\u201e", "endash": "\u2013", "emdash": "\u2014", "minus": "\u2212", "bullet": "\u2022", "ellipsis": "\u2026",
    "Euro": "\u20ac", "sterling": "\u00a3", "yen": "\u00a5", "cent": "\u00a2", "section": "\u00a7", "degree": "\u00b0",
    "germandbls": "\u00df", "ae": "\u00e6", "AE": "\u00c6", "oslash": "\u00f8", "Oslash": "\u00d8", "dotlessi": "\u0131",
    "ff": "ff", "fi": "fi", "fl": "fl", "ffi": "ffi", "ffl": "ffl", "nbspace": "\u00a0", "multiply": "\u00d7", "plusminus": "\u00b1",
    "lessequal": "\u2264", "greaterequal": "\u2265", "notequal": "\u2260"}
_ACCENTS = {"acute": "\u0301", "grave": "\u0300", "circumflex": "\u0302", "dieresis": "\u0308", "tilde": "\u0303", "ring": "\u030a",
            "cedilla": "\u0327", "caron": "\u030c"}


def fold(t: str) -> str:
    """Characters that look the same are the same: compatibility forms, the hyphens, the apostrophes."""
    return unicodedata.normalize("NFKC", t).translate({0xAD: "-", 0x2010: "-", 0x2011: "-", 0x2212: "-", 0x2019: "'", 0x2018: "`", 0xB5: "\u03bc"})


def glyph_name(name: str) -> str | None:
    """The character a glyph name of the Adobe Glyph List stands for; None when the name says nothing ("g12")."""
    name = name.split(".")[0]
    if len(name) == 1 and name.isalpha():
        return name
    if name in _NAMES:
        return _NAMES[name]
    if m := re.fullmatch(r"uni([0-9A-F]{4})|u([0-9A-F]{4,6})", name):
        n = int(m.group(1) or m.group(2), 16)
        return chr(n) if n <= 0x10FFFF and not 0xD800 <= n < 0xE000 else None
    if name[1:] in _ACCENTS and name[0].isalpha():
        c = unicodedata.normalize("NFC", name[0] + _ACCENTS[name[1:]])
        return c if len(c) == 1 else None
    return None


class Font:
    """``size``: bytes per code; ``meaning`` and ``widths`` by code; ``width`` for the others (None: not known)."""

    def __init__(self, size: int = 1) -> None:
        self.size, self.meaning, self.widths, self.width = size, {}, {}, None
        self.doubts: set[str] = set()
        self.glyphs: dict[int, Any] = {}                     # Type3: code -> the content stream that draws it
        self.matrix, self.resources = (0.001, 0.0, 0.0, 0.001, 0.0, 0.0), {}
        self.boxes: dict[int, Any] = {}                      # Type3: code -> what its drawing covers (asmh.arch.pdf_text)

    def codes(self, s: bytes) -> list[int]:
        return list(s) if self.size == 1 else [int.from_bytes(s[i:i + 2], "big") for i in range(0, len(s), 2)]


def read_font(doc: Document, f: Any) -> Font:
    f = doc.get(f)
    if not isinstance(f, dict):
        out = Font()
        out.doubts.add(UNREAD)
        return out
    out = Font(2 if f.get("Subtype") == "Type0" else 1)
    table = None
    if isinstance(tu := doc.get(f.get("ToUnicode")), Stream):
        table = to_unicode(doc.decode(tu), doc.spend)
    elif tu is not None:
        out.doubts.add(UNREAD)
    base = str(doc.get(f.get("BaseFont")) or "")
    if out.size == 2:
        _composite(doc, f, out)
        out.meaning = table or {}
        return out
    if f.get("Subtype") == "Type3":
        out.doubts.add(DRAWN)                                # each glyph is a small page of its own: it can hold anything
        _drawn(doc, f, out)
    core = _BASE.match(base) if doc.get(f.get("FontDescriptor")) is None else None
    own = _encoding(doc, f, core)
    if _PICTORIAL.search(base) and table is None and f.get("Subtype") != "Type3":
        out.doubts.add(UNREAD)                               # its glyphs are not the letters a text encoding names
        own = {}
    out.meaning = dict(own)
    for c, t in (table or {}).items():
        if c in own and fold(own[c]) != fold(t):
            out.meaning[c] = UNKNOWN
            out.doubts.add(CONTRADICTED)
        else:
            out.meaning[c] = t
    _widths(doc, f, core, out, own)
    return out


def _drawn(doc: Document, f: dict, out: Font) -> None:
    """The drawings of a Type3 font by character code."""
    procs, enc, m = doc.get(f.get("CharProcs")), doc.get(f.get("Encoding")), doc.get(f.get("FontMatrix"))
    m = [doc.get(x) for x in m] if isinstance(m, list) else []
    if len(m) == 6 and all(type(x) in (int, float) for x in m):
        out.matrix = tuple(m)
    out.resources, at = doc.get(f.get("Resources")) or {}, 0
    for x in (doc.get(enc.get("Differences")) or ()) if isinstance(enc, dict) else ():
        doc.spend(1)
        x = doc.get(x)
        if type(x) is int:
            at = x
        elif isinstance(x, Name):
            if isinstance(procs, dict) and str(x) in procs:
                out.glyphs[at] = doc.get(procs[str(x)])
            at += 1


def _composite(doc: Document, f: dict, out: Font) -> None:
    kids = doc.get(f.get("DescendantFonts"))
    d = doc.get(kids[0]) if isinstance(kids, list) and len(kids) == 1 else None
    if doc.get(f.get("Encoding")) != "Identity-H" or not isinstance(d, dict):
        out.doubts.add(UNREAD)
        return
    if (own := doc.get(d.get("CIDToGIDMap"))) is not None and own != "Identity":
        out.doubts.add(MAPPED)
    dw, w = doc.get(d.get("DW")), doc.get(d.get("W")) or []
    out.width = dw if isinstance(dw, (int, float)) else 1000
    i, left = 0, MAX_CODES
    while isinstance(w, list) and i + 1 < len(w):
        a, b = doc.get(w[i]), doc.get(w[i + 1])
        doc.spend(len(b) if isinstance(b, list) else 1)
        if type(a) is int and isinstance(b, list):
            out.widths.update({a + k: x for k, x in enumerate(b[:65536]) if isinstance(x, (int, float))})
            i += 2
        elif type(a) is int and type(b) is int and i + 2 < len(w) and isinstance(x := doc.get(w[i + 2]), (int, float)):
            doc.spend(max(0, min(b, 65535) - a) >> 2)
            out.widths.update({k: x for k in range(a, min(b, 65535) + 1)})
            i, left = i + 3, left - max(0, min(b, 65535) - a)
            if left < 0:
                raise Limit("font widths")
        else:
            raise Bad("font widths")


def _encoding(doc: Document, f: dict, core: Any) -> dict[int, str]:
    """The meaning the font's own encoding states: a standard one, and the Differences whose glyph names mean a character."""
    enc = doc.get(f.get("Encoding"))
    named = doc.get(enc.get("BaseEncoding")) if isinstance(enc, dict) else enc
    latin = _LATIN.get(str(named)) if isinstance(named, Name) else "ascii" if core else None
    if f.get("Subtype") == "Type3" and not isinstance(named, Name):
        latin = None
    out = {}
    for c in range(32, 256) if latin else ():
        t = bytes([c]).decode(latin, "ignore")
        if t and t != "\x7f":
            out[c] = {"'": "\u2019", "`": "\u2018"}.get(t, t) if latin == "ascii" else t
    at = 0
    for x in (doc.get(enc.get("Differences")) or ()) if isinstance(enc, dict) else ():
        doc.spend(1)
        x = doc.get(x)
        if type(x) is int:
            at = x
        elif isinstance(x, Name):
            t = glyph_name(x)
            out.pop(at, None)
            if t is not None:
                out[at] = t
            at += 1
    return out


def _widths(doc: Document, f: dict, core: Any, out: Font, own: dict[int, str]) -> None:
    first, ws, unit = doc.get(f.get("FirstChar")), doc.get(f.get("Widths")), 1.0
    if f.get("Subtype") == "Type3":
        m = doc.get(f.get("FontMatrix"))
        unit = m[0] * 1000 if isinstance(m, list) and len(m) == 6 and isinstance(m[0], (int, float)) else 1.0
    if type(first) is int and isinstance(ws, list):
        out.widths = {first + k: w * unit for k, x in enumerate(ws[:256]) if isinstance(w := doc.get(x), (int, float))}
    elif core and core.group(1).startswith("Courier"):
        out.width = 600
    elif core:
        style = core.group(2) or ""
        name = "Times-" + (style if style in ("Bold", "Italic", "BoldItalic") else "Roman") if core.group(1).startswith("Times") \
            else "Helvetica-Bold" if style.startswith("Bold") else "Helvetica"
        table = [int(x) for x in _METRICS[name].split()]
        for c, t in own.items():
            base = ord({"\u2019": "'", "\u2018": "`"}.get(t) or unicodedata.normalize("NFKD", t)[0])
            out.widths[c] = table[base - 32] if 32 <= base < 127 else 1000


def to_unicode(body: bytes, spend: Any = lambda _n: None) -> dict[int, str]:
    """The bfchar and bfrange sections of a ToUnicode table. A code it gives two meanings, or one no reader can see (a control or a
    private character, one letter that is said to be several digits or a whole word), is UNKNOWN."""
    lx, table, stack = Lexer(body), {}, []

    left = MAX_CODES

    def put(code: int, raw: bytes) -> None:
        nonlocal left
        left -= 1
        spend(3)
        if left < 0:
            raise Limit("character table")
        t = raw.decode("utf-16-be", "replace")
        plain = unicodedata.normalize("NFKC", t)
        if not t or any(unicodedata.category(c) in ("Cc", "Co", "Cn", "Cs") and c not in "\t\n\r" for c in t) \
                or len(t) > 1 and sum(c.isdigit() for c in t) > 1 or sum(c.isalnum() for c in plain) > 4 or table.get(code, t) != t:
            t = UNKNOWN
        table[code] = t
    while (t := lx.next()) is not None:
        spend(1)
        if not isinstance(t, Op):
            stack.append(t)
            continue
        if t == "endbfchar":
            for a, b in zip(stack[::2], stack[1::2]):
                if isinstance(a, bytes) and isinstance(b, bytes) and 0 < len(a) <= 2:
                    put(int.from_bytes(a, "big"), b)
        elif t == "endbfrange":
            for a, b, c in zip(stack[::3], stack[1::3], stack[2::3]):
                if not (isinstance(a, bytes) and isinstance(b, bytes) and 0 < len(a) == len(b) <= 2):
                    continue
                lo, hi = int.from_bytes(a, "big"), int.from_bytes(b, "big")
                for k in range(lo, hi + 1):
                    if isinstance(c, list):
                        if k - lo < len(c) and isinstance(c[k - lo], bytes):
                            put(k, c[k - lo])
                    elif isinstance(c, bytes) and c:
                        put(k, (int.from_bytes(c, "big") + k - lo).to_bytes(len(c) + 1, "big")[-len(c):])
        stack = []
    return table


__all__ = ["CONTRADICTED", "DRAWN", "Font", "UNKNOWN", "UNREAD", "read_font", "to_unicode"]
