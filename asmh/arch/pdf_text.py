"""Text of a PDF file, by the controller itself (S2.4.1; LLD C10.2, FR-AC-05): no model, no dependency.

``pdf_text(data)`` returns the text the document's own pages show, or None when this reader cannot tell what they show. It reads
the page tree of the document's last trailer (the newest definition of every object, object streams included), the FlateDecode,
ASCIIHexDecode and ASCII85Decode filters, and the text operators of each page; a character is mapped by its font's ToUnicode table
or, for a font with a standard Latin encoding, by that encoding.

Fail closed: a file that is encrypted, has another filter, no readable page tree, or more than MAX_TEXT decoded bytes gives None. A
glyph whose meaning is not known (an embedded font without ToUnicode, a scanned page has none at all) becomes U+FFFD, so a statement
over it is never found, and neither is one split by the page layout. The caller treats "not found" as low confidence, which the owner
is asked about; the reader can only fail to find what is there, not find what is not. It reads untrusted bytes: nothing is executed,
and nesting, object count and decoded size are bounded."""
from __future__ import annotations

import base64
import re
import zlib
from typing import Any, Iterator

MAX_TEXT, MAX_OBJECTS, MAX_DEPTH, MAX_PAGES = 32 * 1024 * 1024, 200_000, 40, 5_000
UNKNOWN = "\ufffd"
_WS = b"\x00\t\n\x0c\r "
_DELIM = b"()<>[]{}/%"
_TOKEN = re.compile(rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]+")
_NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)\Z")
_OBJ = re.compile(rb"(?<![0-9])(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj(?![A-Za-z])")
_ESC = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
_LATIN = {"WinAnsiEncoding": "cp1252", "MacRomanEncoding": "mac_roman", "StandardEncoding": "ascii"}
_STANDARD_FONTS = ("Helvetica", "Times", "Courier", "Arial")


class _Bad(Exception):
    """The file is not one this reader understands."""


class Name(str):
    pass


class Op(str):
    pass


class Ref(tuple):
    pass


class Stream:
    def __init__(self, d: dict, raw: bytes) -> None:
        self.d, self.raw = d, raw


class _Lexer:
    """The PDF objects and operators of a byte string, from ``pos``."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.b, self.i = data, pos

    def _skip(self) -> None:
        b, n = self.b, len(self.b)
        while self.i < n:
            if b[self.i] in _WS:
                self.i += 1
            elif b[self.i] == 0x25:                       # % comment
                ends = [x for x in (b.find(b"\n", self.i), b.find(b"\r", self.i)) if x >= 0]
                self.i = min(ends) if ends else n
            else:
                return

    def _string(self) -> bytes:
        b, out, depth = self.b, bytearray(), 1
        self.i += 1
        while self.i < len(b):
            c = b[self.i:self.i + 1]
            self.i += 1
            if c == b"\\":
                e = b[self.i:self.i + 1]
                self.i += 1
                if e in b"01234567" and e:
                    m = re.compile(rb"[0-7]{1,3}").match(b, self.i - 1)
                    self.i = m.end()
                    out.append(int(m.group(), 8) & 0xFF)
                elif e == b"\r":
                    self.i += b[self.i:self.i + 1] == b"\n"
                elif e != b"\n":
                    out += _ESC.get(e, e)
            elif c == b"(":
                depth += 1
                out += c
            elif c == b")":
                depth -= 1
                if not depth:
                    return bytes(out)
                out += c
            else:
                out += c
        raise _Bad("unterminated string")

    def next(self, depth: int = 0) -> Any:
        """The next object, an Op for a bare word (the closing brackets included), None at the end."""
        if depth > MAX_DEPTH:
            raise _Bad("nesting")
        self._skip()
        b, i = self.b, self.i
        if i >= len(b):
            return None
        two, c = b[i:i + 2], b[i:i + 1]
        if two == b"<<":
            self.i += 2
            d: dict = {}
            while (k := self.next(depth + 1)) != Op(">>") or not isinstance(k, Op):
                if not isinstance(k, Name):
                    raise _Bad("dictionary key")
                d[str(k)] = self._value(depth + 1)
            return d
        if two == b">>":
            self.i += 2
            return Op(">>")
        if c == b"(":
            return self._string()
        if c == b"<":
            j = b.find(b">", i)
            if j < 0:
                raise _Bad("hex string")
            self.i = j + 1
            return _hex(b[i + 1:j])
        if c == b"[":
            self.i += 1
            out = []
            while True:
                v = self._value(depth + 1, closing=True)
                if isinstance(v, Op) and v == "]":
                    return out
                out.append(v)
        if c == b"/":
            m = _TOKEN.match(b, i + 1)
            self.i = m.end() if m else i + 1
            raw = m.group() if m else b""
            return Name(re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x.group(1), 16)]), raw).decode("latin-1"))
        if c in (b"]", b"{", b"}", b")", b">"):
            self.i += 1
            return Op(c.decode())
        m = _TOKEN.match(b, i)
        self.i = m.end()
        w = m.group()
        if _NUMBER.match(w):
            return float(w) if b"." in w else int(w) if len(w) < 20 else 0.0
        return {b"true": True, b"false": False}.get(w, Op(w.decode("latin-1")))

    def _value(self, depth: int, closing: bool = False) -> Any:
        """An object inside a dictionary or an array: ``n g R`` is a reference; ``null`` stays an Op nobody reads."""
        v = self.next(depth)
        if v is None or isinstance(v, Op) and v != "null" and not (closing and v == "]"):
            raise _Bad("unexpected end or word in an object")
        if type(v) is int and v >= 0:
            m = re.compile(rb"[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+R(?![A-Za-z0-9])").match(self.b, self.i)
            if m:
                self.i = m.end()
                return Ref((v, int(m.group(1))))
        return v


def _hex(raw: bytes) -> bytes:
    h = re.sub(rb"[\x00\t\n\x0c\r ]", b"", raw)
    if re.search(rb"[^0-9A-Fa-f]", h):
        raise _Bad("hex string")
    return bytes.fromhex((h + b"0" * (len(h) % 2)).decode())


class _Document:
    def __init__(self, data: bytes) -> None:
        self.data, self.left = data, MAX_TEXT
        self.at: dict[int, int] = {}                        # object number -> offset of its LAST definition in the file
        for m in _OBJ.finditer(data):
            self.at[int(m.group(1))] = m.end()
            if len(self.at) > MAX_OBJECTS:
                raise _Bad("too many objects")
        self.cache: dict[int, Any] = {}
        self.packed: dict[int, Any] = {}
        roots = []
        for m in re.finditer(rb"(?<![A-Za-z])trailer(?![A-Za-z])", data):
            d = _Lexer(data, m.end()).next()
            if isinstance(d, dict):
                roots.append((m.start(), d))
        for n, pos in sorted(self.at.items(), key=lambda x: x[1]):
            head = data[pos:pos + 4096]
            if b"/ObjStm" in head or b"/XRef" in head:
                o = self.get(Ref((n, 0)))
                if isinstance(o, Stream) and o.d.get("Type") == "XRef":
                    roots.append((pos, o.d))
                elif isinstance(o, Stream) and o.d.get("Type") == "ObjStm":
                    self._unpack(o)
        if any("Encrypt" in d for _, d in roots):
            raise _Bad("encrypted")
        roots = [d for _, d in sorted(roots, key=lambda x: x[0]) if "Root" in d]
        if not roots:
            raise _Bad("no trailer")
        # a linearised file has its first trailer in front; every trailer of one document names the same catalogue
        if len({str(d["Root"]) for d in roots}) != 1:
            raise _Bad("the trailers name different catalogues")
        self.root = self.get(roots[-1]["Root"])

    def _unpack(self, s: Stream) -> None:
        body, n, first = self.decode(s), self.get(s.d.get("N")), self.get(s.d.get("First"))
        if type(n) is not int or type(first) is not int or not 0 <= n <= MAX_OBJECTS:
            raise _Bad("object stream")
        lx = _Lexer(body)
        head = [lx.next() for _ in range(2 * n)]
        if any(type(x) is not int for x in head):
            raise _Bad("object stream")
        for num, off in zip(head[::2], head[1::2]):
            if num in self.at or num in self.packed:
                # which definition is the newer needs the cross-reference table: this reader does not guess
                raise _Bad("an object is defined twice")
            self.packed[num] = _Lexer(body, first + off)._value(0)

    def get(self, v: Any, depth: int = 0) -> Any:
        """The object a reference names (itself for a direct object)."""
        if not isinstance(v, Ref):
            return v
        n = v[0]
        if depth > MAX_DEPTH:
            raise _Bad("reference chain")
        if n in self.cache:
            return self.cache[n]
        if n in self.packed:
            return self.get(self.packed[n], depth + 1)
        if n not in self.at:
            return None
        lx = _Lexer(self.data, self.at[n])
        o = lx._value(0)
        if isinstance(o, dict):
            m = re.compile(rb"[\x00\t\n\x0c\r ]*stream(\r\n|\n|\r)").match(self.data, lx.i)
            if m:
                size = self.get(o.get("Length"), depth + 1)
                end = m.end() + size if type(size) is int and size >= 0 else -1
                if end < 0 or not re.compile(rb"[\x00\t\n\x0c\r ]*endstream").match(self.data, end):
                    raise _Bad("stream length")
                o = Stream(o, self.data[m.end():end])
        self.cache[n] = o = self.get(o, depth + 1)
        return o

    def decode(self, s: Stream) -> bytes:
        f = self.get(s.d.get("Filter"))
        raw, filters = s.raw, [] if f is None else [self.get(x) for x in f] if isinstance(f, list) else [f]
        parms = self.get(s.d.get("DecodeParms"))
        parms = parms if isinstance(parms, list) else [parms]
        if any(isinstance(p := self.get(x), dict) and self.get(p.get("Predictor", 1)) != 1 for x in parms):
            raise _Bad("predictor")
        for name in filters:
            if name in ("FlateDecode", "Fl"):
                z = zlib.decompressobj()
                try:
                    raw = z.decompress(raw, self.left + 1)
                except zlib.error:
                    raise _Bad("deflate") from None
                if not z.eof:
                    raise _Bad("deflate data incomplete or larger than the limit")
            elif name in ("ASCIIHexDecode", "AHx"):
                raw = _hex(raw.split(b">")[0])
            elif name in ("ASCII85Decode", "A85"):
                try:
                    raw = base64.a85decode(raw.split(b"~>")[0], ignorechars=_WS)
                except ValueError:
                    raise _Bad("ascii85") from None
            else:
                raise _Bad(f"filter {name}")
            self.left -= len(raw)
            if self.left < 0:
                raise _Bad("too large")
        return raw

    def pages(self) -> Iterator[tuple[dict, dict]]:
        """(page, its resources) in document order."""
        if not isinstance(self.root, dict):
            raise _Bad("no catalogue")
        seen, count = set(), 0
        stack = [(self.root.get("Pages"), {})]
        while stack:
            ref, inherited = stack.pop()
            if isinstance(ref, Ref):
                if ref in seen:
                    raise _Bad("page tree loop")
                seen.add(ref)
            node = self.get(ref)
            if not isinstance(node, dict):
                raise _Bad("page tree")
            res = self.get(node.get("Resources"))
            res = res if isinstance(res, dict) else inherited
            kids = self.get(node.get("Kids"))
            if isinstance(kids, list):
                stack += [(k, res) for k in reversed(kids)]
                continue
            count += 1
            if count > MAX_PAGES:
                raise _Bad("too many pages")
            yield node, res

    # ------------------------------------------------------------------ fonts
    def font(self, f: Any) -> "_Font":
        f = self.get(f)
        if not isinstance(f, dict):
            return _Font(1, {}, None)
        out = self._encoding(f)
        out.widths = self._widths(f)
        return out

    def _widths(self, f: dict) -> dict[int, float]:
        """Character code -> its advance in 1/1000 of the font size; a code not in it has no known advance."""
        out: dict[int, float] = {}
        if f.get("Subtype") != "Type0":
            first, ws = self.get(f.get("FirstChar")), self.get(f.get("Widths"))
            if type(first) is int and isinstance(ws, list) and f.get("Subtype") != "Type3":
                out = {first + k: w for k, x in enumerate(ws[:256]) if isinstance(w := self.get(x), (int, float))}
            return out
        kids = self.get(f.get("DescendantFonts"))
        d = self.get(kids[0]) if isinstance(kids, list) and kids else None
        w = self.get(d.get("W")) if isinstance(d, dict) else None
        if self.get(f.get("Encoding")) != "Identity-H" or not isinstance(w, list):
            return out
        i = 0
        while i + 1 < len(w):
            a, b = self.get(w[i]), self.get(w[i + 1])
            if type(a) is int and isinstance(b, list):
                out.update({a + k: x for k, x in enumerate(b[:65536]) if isinstance(x, (int, float))})
                i += 2
            elif type(a) is int and type(b) is int and i + 2 < len(w) and isinstance(w[i + 2], (int, float)):
                out.update({k: w[i + 2] for k in range(a, min(b, a + 65535) + 1)})
                i += 3
            else:
                return {}
        return out

    def _encoding(self, f: dict) -> "_Font":
        two = f.get("Subtype") == "Type0"
        tu = self.get(f.get("ToUnicode"))
        if isinstance(tu, Stream):
            return _cmap(self.decode(tu), 2 if two else 1)
        enc, base = self.get(f.get("Encoding")), str(self.get(f.get("BaseFont")) or "")
        if two or f.get("Subtype") == "Type3":
            return _Font(2 if two else 1, {}, None)
        if isinstance(enc, Name) and enc in _LATIN:
            return _Font(1, {}, _LATIN[enc])
        if enc is None and base.startswith(_STANDARD_FONTS) and "FontDescriptor" not in f:
            return _Font(1, {}, "ascii")
        return _Font(1, {}, None)                            # its own encoding: what a code shows is not known


class _Font:
    def __init__(self, width: int, table: dict[bytes, str], latin: str | None) -> None:
        self.width, self.table, self.latin, self.widths = width, table, latin, {}

    def advance(self, s: bytes) -> float | None:
        """How far showing ``s`` moves, in 1/1000 of the font size; None when a width is not known."""
        ws = [self.widths.get(int.from_bytes(s[i:i + self.width], "big")) for i in range(0, len(s), self.width)]
        return None if None in ws else sum(ws)

    def text(self, s: bytes) -> str:
        if self.latin:
            return s.decode(self.latin, "replace")
        return "".join(self.table.get(s[i:i + self.width], UNKNOWN) for i in range(0, len(s), self.width))


def _cmap(body: bytes, width: int) -> _Font:
    """The ToUnicode table: its bfchar and bfrange sections. Codes of another width than the font's stay unknown."""
    lx, table, stack = _Lexer(body), {}, []
    u = lambda b: b.decode("utf-16-be", "replace")           # noqa: E731
    while (t := lx.next()) is not None:
        if not isinstance(t, Op):
            stack.append(t)
            continue
        if t == "endcodespacerange":
            widths = {len(x) for x in stack if isinstance(x, bytes)}
            if len(widths) != 1:
                return _Font(width, {}, None)
            width = widths.pop()
        elif t == "endbfchar":
            for a, b in zip(stack[::2], stack[1::2]):
                if isinstance(a, bytes) and isinstance(b, bytes):
                    table[a] = u(b)
        elif t == "endbfrange":
            for a, b, c in zip(stack[::3], stack[1::3], stack[2::3]):
                if not (isinstance(a, bytes) and isinstance(b, bytes) and len(a) == len(b)):
                    continue
                lo, hi = int.from_bytes(a, "big"), int.from_bytes(b, "big")
                for k in range(lo, min(hi, lo + 0xFFFF) + 1):
                    if isinstance(c, list):
                        d = c[k - lo] if k - lo < len(c) and isinstance(c[k - lo], bytes) else None
                    else:
                        d = (int.from_bytes(c, "big") + k - lo).to_bytes(len(c) + 1, "big")[-len(c):] if isinstance(c, bytes) and c else None
                    if d is not None:
                        table[k.to_bytes(len(a), "big")] = u(d)
        stack = []
    return _Font(width, table, None)


def _page_text(doc: _Document, page: dict, resources: dict) -> str:
    contents = doc.get(page.get("Contents"))
    parts = [doc.get(c) for c in contents] if isinstance(contents, list) else [contents]
    body = b"\n".join(doc.decode(p) for p in parts if isinstance(p, Stream))
    declared = doc.get(resources.get("Font"))
    declared = declared if isinstance(declared, dict) else {}
    fonts: dict[str, _Font] = {}
    font, out, args = _Font(1, {}, None), [], []
    # the horizontal distance shown since the last positioning (None: not known), and whether it is plain (no extra spacing)
    size, moved, plain = 0.0, None, True
    lx = _Lexer(body)
    while (t := lx.next()) is not None:
        if not isinstance(t, Op):
            args.append(t)
            continue
        if t == "Tf" and len(args) >= 2:
            name = str(args[-2])
            if name not in fonts:
                fonts[name] = doc.font(declared.get(name))
            font, size = fonts[name], float(args[-1]) if isinstance(args[-1], (int, float)) else 0.0
        elif t in ("Tc", "Tw", "Tz"):
            plain = plain and args[-1:] in ([0], [100])
        elif t in ("Tj", "'", '"') and args and isinstance(args[-1], bytes):
            out.append(("\n" if t != "Tj" else "") + font.text(args[-1]))
            step = font.advance(args[-1])
            moved = None if moved is None or step is None or t != "Tj" else moved + step * size / 1000
        elif t == "TJ" and args and isinstance(args[-1], list):
            for x in args[-1]:
                if isinstance(x, bytes):
                    out.append(font.text(x))
                    step = font.advance(x)
                elif isinstance(x, (int, float)):
                    if x < -200:                                     # a gap of a word space, not kerning
                        out.append(" ")
                    step = -x
                moved = None if moved is None or step is None else moved + step * size / 1000
        elif t in ("Td", "TD", "T*", "Tm", "BT"):
            # a new position starts new text, unless it is exactly where the text shown last ended (a renderer that places
            # every glyph): two table cells are never joined into one number
            on = t == "Td" and plain and moved is not None and size > 0 and len(args) >= 2 and args[-1] == 0 \
                and isinstance(args[-2], (int, float)) and abs(args[-2] - moved) <= 0.12 * size
            if not on:
                out.append("\n")
            moved = 0.0
        elif t == "BI":                                              # an inline image: its bytes are no operators
            j = re.compile(rb"[\x00\t\n\x0c\r ]EI(?=[\x00\t\n\x0c\r ]|\Z)").search(body, lx.i)
            if j is None:
                raise _Bad("inline image")
            lx.i = j.end()
        args = []
    return "".join(out)


def pdf_text(data: bytes) -> str | None:
    """The text of the document's pages, one after the other, or None (module docstring)."""
    if not isinstance(data, (bytes, bytearray)) or not bytes(data[:1024]).lstrip().startswith(b"%PDF-"):
        return None
    try:
        doc = _Document(bytes(data))
        return "\n".join(_page_text(doc, p, r) for p, r in doc.pages())
    except (_Bad, RecursionError, OverflowError, ValueError, KeyError, TypeError, IndexError):
        return None


__all__ = ["pdf_text"]
