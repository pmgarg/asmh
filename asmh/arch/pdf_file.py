"""The objects of a PDF file (ISO 32000-1, 7.2 to 7.5), for `asmh.arch.pdf_text`: no dependency, nothing is executed.

An object is found only through the file's cross-reference information, from the last ``startxref``: classic tables, cross-reference
streams, hybrid files (XRefStm) and every earlier section they name (Prev), the newest entry of an object first. Bytes that merely look
like an object, a table or a trailer (inside a stream, a string, a comment, after an update) are never read. Refused with ``Bad``,
never guessed: missing or damaged cross-reference data, an entry that names another object than the one at its place, two entries
of one section that differ, bytes after the end of the file, a stream whose length is not what the file says, an encrypted file,
another filter than Flate, ASCIIHex and ASCII85 or another predictor than PNG. ``Limit`` (a ``Bad``): the bounds on decoded size,
objects, nesting and work. Every loop whose length the file chooses is charged with ``Document.spend``; one unit is about a
microsecond. What is not foreseen here ends at the limits of the reading process (asmh.arch.source_host)."""
from __future__ import annotations

import base64
import re
import zlib
from typing import Any

MAX_TEXT, MAX_OBJECTS, MAX_DEPTH, MAX_WORK = 32 * 1024 * 1024, 1_000_000, 40, 20_000_000
_WS = b"\x00\t\n\x0c\r "
_TOKEN = re.compile(rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]+")
_NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)\Z")
_BLANK = re.compile(rb"(?:[\x00\t\n\x0c\r ]+|%[^\r\n]*)*")
_FAST = re.compile(rb"[\x00\t\n\x0c\r ]*(?:([+-]?\d{1,15}(?:\.\d*)?|[+-]?\.\d+)|([A-Za-z'\"][A-Za-z0-9*'\"]*)|<([0-9A-Fa-f]*)>)(?=[\x00\t\n\x0c\r \[\]<>()/]|\Z)")   # most tokens
_OCTAL = re.compile(rb"[0-7]{1,3}")
_REF = re.compile(rb"[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+R(?![A-Za-z0-9])")
_ESC = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


class Bad(Exception):
    """What is read here is not something this reader understands."""


class Limit(Bad):
    """A bound of the whole reading is exceeded."""


class Name(str):
    pass


class Op(str):
    pass


class Ref(tuple):
    pass


class Stream:
    def __init__(self, d: dict, raw: bytes) -> None:
        self.d, self.raw = d, raw


class Lexer:
    """The PDF objects and operators of a byte string, from ``pos``."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.b, self.i = data, pos

    def _skip(self) -> None:
        self.i = _BLANK.match(self.b, self.i).end()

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
                    m = _OCTAL.match(b, self.i - 1)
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
        raise Bad("unterminated string")

    def next(self, depth: int = 0) -> Any:
        """The next object, an Op for a bare word (the closing brackets included), None at the end."""
        if depth > MAX_DEPTH:
            raise Limit("nesting")
        if m := _FAST.match(self.b, self.i):
            self.i = m.end()
            w = m.group(k := m.lastindex)
            if k == 1:
                return float(w) if b"." in w else int(w)
            if k == 3:
                return bytes.fromhex((w if len(w) % 2 == 0 else w + b"0").decode())
            return {b"true": True, b"false": False}.get(w, Op(w.decode("latin-1")))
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
                    raise Bad("dictionary key")
                if str(k) in d:
                    raise Bad("a dictionary names a key twice")
                v = self.value(depth + 1)
                d[str(k)] = v
            return d
        if two == b">>":
            self.i += 2
            return Op(">>")
        if c == b"(":
            return self._string()
        if c == b"<":
            j = b.find(b">", i)
            if j < 0:
                raise Bad("hex string")
            self.i = j + 1
            return hex_bytes(b[i + 1:j])
        if c == b"[":
            self.i += 1
            out = []
            while True:
                v = self.value(depth + 1, closing=True)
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
            if len(w) > 100:
                raise Bad("a number nobody can mean")        # never read as another number: it may say where text stands
            return float(w) if b"." in w else int(w)
        return {b"true": True, b"false": False}.get(w, Op(w.decode("latin-1")))

    def value(self, depth: int, closing: bool = False) -> Any:
        """An object inside a dictionary or an array: ``n g R`` is a reference; ``null`` stays an Op, which ``Document.get`` reads as absent."""
        v = self.next(depth)
        if v is None or isinstance(v, Op) and v != "null" and not (closing and v == "]"):
            raise Bad("unexpected end or word in an object")
        if type(v) is int and v >= 0:
            m = _REF.match(self.b, self.i)
            if m:
                self.i = m.end()
                return Ref((v, int(m.group(1))))
        return v


def hex_bytes(raw: bytes) -> bytes:
    h = re.sub(rb"[\x00\t\n\x0c\r ]", b"", raw)
    if re.search(rb"[^0-9A-Fa-f]", h):
        raise Bad("hex string")
    return bytes.fromhex((h + b"0" * (len(h) % 2)).decode())


_HEAD = re.compile(rb"[\x00\t\n\x0c\r ]*(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj(?![A-Za-z])")
_STREAM = re.compile(rb"[\x00\t\n\x0c\r ]*stream(\r\n|\n|\r)")
_ENDSTREAM = re.compile(rb"[\x00\t\n\x0c\r ]*endstream")
_ENDOBJ = re.compile(rb"(?:[\x00\t\n\x0c\r ]+|%[^\r\n]*)*endobj")
_START = re.compile(rb"startxref[\x00\t\n\x0c\r ]+(\d{1,12})[\x00\t\n\x0c\r ]+%%EOF[\x00\t\n\x0c\r ]*\Z")
_SECTION = re.compile(rb"[\x00\t\n\x0c\r ]*(\d{1,10})[ \t]+(\d{1,10})[ \t]*(?:\r\n|\n|\r)")
_ENTRY = re.compile(rb"[\r\n ]*(\d{10}) (\d{5}) ([nf])(?=[ \r\n])")


class Document:
    """``trailer`` is the newest one; ``get`` gives the object a reference names, None for one the file does not define."""

    def __init__(self, data: bytes) -> None:
        self.data, self.left, self.work = data, MAX_TEXT, MAX_WORK
        self.entries: dict[int, tuple] = {}                 # object number -> (1, offset, generation) | (2, object stream, index) | (0,)
        self.cache: dict[tuple, Any] = {}
        self.packed: dict[int, tuple[bytes, list[int], int]] = {}
        m = _START.search(data, max(0, len(data) - 2048))
        if m is None:
            raise Bad("no cross-reference information at the end of the file")
        trailers, at, seen = [], int(m.group(1)), set()
        while True:
            if at in seen:
                raise Bad("cross-reference sections in a loop")
            seen.add(at)
            entries, d = self._section(at)
            if "Encrypt" in d:
                raise Bad("encrypted")
            trailers.append(d)
            for n, e in entries.items():
                self.entries.setdefault(n, e)
            if len(self.entries) > MAX_OBJECTS or len(seen) > 1000:
                raise Limit("too many objects")
            if "Prev" not in d:
                break
            at = d["Prev"]
            if type(at) is not int:
                raise Bad("cross-reference chain")
        self.trailer = trailers[0]
        if not isinstance(self.trailer.get("Root"), Ref):
            raise Bad("no catalogue")

    def spend(self, n: int) -> None:
        self.work -= n + 1
        if self.work < 0:
            raise Limit("too much content")

    def _section(self, at: int) -> tuple[dict[int, tuple], dict]:
        if self.data[at:at + 4] != b"xref":
            return self._xref_stream(at)
        out, i = {}, at + 4
        while m := _SECTION.match(self.data, i):
            first, count, i = int(m.group(1)), int(m.group(2)), m.end()
            self.spend(min(count, len(self.data)))
            for n in range(first, first + count):
                m = _ENTRY.match(self.data, i)
                if m is None or len(out) > MAX_OBJECTS:
                    raise Bad("damaged cross-reference table")
                self._add(out, n, (1, int(m.group(1)), int(m.group(2))) if m.group(3) == b"n" else (0,))
                i = m.end()
        lx = Lexer(self.data, i)
        if lx.next() != "trailer" or not isinstance(d := lx.next(), dict):
            raise Bad("damaged cross-reference table")
        if "XRefStm" in d:                                  # a hybrid file: its stream defines what the table calls free
            if type(d["XRefStm"]) is not int:
                raise Bad("cross-reference chain")
            more, _d = self._xref_stream(d["XRefStm"])
            for n, e in more.items():
                if n not in out or out[n] == (0,):
                    out[n] = e
                else:
                    self._add(out, n, e)
        return out, d

    @staticmethod
    def _add(out: dict[int, tuple], n: int, e: tuple) -> None:
        if out.setdefault(n, e) != e:
            raise Bad("a cross-reference section gives an object two places")

    def _xref_stream(self, at: int) -> tuple[dict[int, tuple], dict]:
        s = self._at(at, None)
        if not isinstance(s, Stream) or s.d.get("Type") != "XRef":
            raise Bad("no cross-reference information where the file says it is")
        w, size = s.d.get("W"), s.d.get("Size")
        index = s.d.get("Index", [0, size])
        if not (isinstance(w, list) and len(w) >= 3 and all(type(x) is int and 0 <= x <= 8 for x in w)
                and isinstance(index, list) and len(index) % 2 == 0 and all(type(x) is int and x >= 0 for x in index)):
            raise Bad("damaged cross-reference stream")
        if sum(index[1::2]) > MAX_OBJECTS:
            raise Limit("too many objects")
        self.spend(sum(index[1::2]) * 2)
        body, step, out, i = self.decode(s), sum(w), {}, 0
        if step == 0 or len(body) < step * sum(index[1::2]):
            raise Bad("damaged cross-reference stream")
        for first, count in zip(index[::2], index[1::2]):
            for n in range(first, first + count):
                f, j = [], i
                for k in w[:3]:
                    f.append(int.from_bytes(body[j:j + k], "big"))
                    j += k
                kind = f[0] if w[0] else 1
                self._add(out, n, (kind, f[1], f[2]) if kind in (1, 2) else (0,))
                i += step
        return out, s.d

    # ------------------------------------------------------------------------------------------------ objects
    def _at(self, at: int, want: tuple[int, int] | None, depth: int = 0) -> Any:
        """The object at an offset, which must be the one ``want`` names (None: a cross-reference stream, whatever its number)."""
        m = _HEAD.match(self.data, at)
        if m is None or want is not None and (int(m.group(1)), int(m.group(2))) != want:
            raise Bad("the cross-reference information names another object than the file has there")
        lx = Lexer(self.data, m.end())
        o = lx.value(0)
        self.spend(lx.i - at >> 2)
        if isinstance(o, dict) and (m := _STREAM.match(self.data, lx.i)):
            size = self.get(o.get("Length"), depth + 1)
            end = m.end() + size if type(size) is int and size >= 0 else -1
            if end < 0 or not (e := _ENDSTREAM.match(self.data, end)):
                raise Bad("stream length")
            if "F" in o:
                raise Bad("a stream in another file")
            self.spend(size >> 8)
            o, lx.i = Stream(o, self.data[m.end():end]), e.end()
        if not _ENDOBJ.match(self.data, lx.i):
            raise Bad("an object without its end")
        return o

    def get(self, v: Any, depth: int = 0) -> Any:
        """The object a reference names (itself for a direct object); None for null and for an object the file does not define."""
        if not isinstance(v, Ref):
            return None if isinstance(v, Op) else v
        if depth > MAX_DEPTH:
            raise Limit("reference chain")
        if v in self.cache:
            return self.cache[v]
        e, o = self.entries.get(v[0], (0,)), None
        size = self.trailer.get("Size")
        if e[0] and type(size) is int and v[0] >= size:
            raise Bad("an object beyond the size the file states")
        if e[0] == 1 and e[2] == v[1]:
            o = self._at(e[1], (v[0], v[1]), depth)
        elif e[0] == 2 and v[1] == 0:
            o = self._packed(v[0], e[1], e[2], depth)
        self.cache[v] = o = self.get(o, depth + 1)
        return o

    def _packed(self, n: int, stream: int, index: int, depth: int) -> Any:
        if stream not in self.packed:
            if self.entries.get(stream, (0,))[0] != 1:
                raise Bad("object stream")
            s = self.get(Ref((stream, self.entries[stream][2])), depth + 1)
            if not isinstance(s, Stream) or s.d.get("Type") != "ObjStm":
                raise Bad("object stream")
            body, count, first = self.decode(s), self.get(s.d.get("N")), self.get(s.d.get("First"))
            if type(count) is not int or type(first) is not int or not 0 <= count <= MAX_OBJECTS:
                raise Bad("object stream")
            lx = Lexer(body[:first])
            self.spend(2 * count)
            head = [lx.next() for _ in range(2 * count)]
            if any(type(x) is not int for x in head):
                raise Bad("object stream")
            self.packed[stream] = body, head, first
        body, head, first = self.packed[stream]
        if 2 * index + 1 >= len(head) or head[2 * index] != n:
            raise Bad("the cross-reference information names another object than the object stream has there")
        lx = Lexer(body, first + head[2 * index + 1])
        o = lx.value(0)
        self.spend(max(0, lx.i - first - head[2 * index + 1]) >> 2)
        return o

    # ------------------------------------------------------------------------------------------------ filters
    def decode(self, s: Stream) -> bytes:
        f, parms = self.get(s.d.get("Filter")), self.get(s.d.get("DecodeParms"))
        raw, filters = s.raw, [] if f is None else [self.get(x) for x in f] if isinstance(f, list) else [f]
        parms = [self.get(x) for x in parms] if isinstance(parms, list) else [parms]
        for k, name in enumerate(filters):
            if name in ("FlateDecode", "Fl"):
                z = zlib.decompressobj()
                try:
                    raw = z.decompress(raw, self.left + 1)
                except zlib.error:
                    raise Bad("deflate") from None
                if len(raw) > self.left:
                    raise Limit("too large")
                if not z.eof:
                    raise Bad("deflate data incomplete")
                raw = self._unpredicted(raw, parms[k] if k < len(parms) else None)
            elif name in ("ASCIIHexDecode", "AHx"):
                raw = hex_bytes(raw.split(b">")[0])
            elif name in ("ASCII85Decode", "A85"):
                try:
                    raw = base64.a85decode(raw.split(b"~>")[0], ignorechars=_WS)
                except ValueError:
                    raise Bad("ascii85") from None
            else:
                raise Bad("filter " + re.sub(r"[^A-Za-z0-9]", "", str(name))[:20])
            self.spend(len(raw) >> 5)
            self.left -= len(raw)
            if self.left < 0:
                raise Limit("too large")
        return raw

    def _unpredicted(self, raw: bytes, p: Any) -> bytes:
        """PNG prediction undone (each row carries its own type); TIFF prediction is refused."""
        kind = self.get(p.get("Predictor", 1)) if isinstance(p, dict) else 1
        if kind == 1:
            return raw
        colors, bits, columns = (self.get(p.get(k, d)) for k, d in (("Colors", 1), ("BitsPerComponent", 8), ("Columns", 1)))
        if kind not in range(10, 16) or any(type(x) is not int or not 0 < x < 1 << 20 for x in (colors, bits, columns)):
            raise Bad("predictor")
        width, bpp = (colors * bits * columns + 7) // 8, max(1, colors * bits // 8)
        if len(raw) % (width + 1):
            raise Bad("predictor")
        out, prior = bytearray(), bytes(width)
        for i in range(0, len(raw), width + 1):
            row, how = bytearray(raw[i + 1:i + 1 + width]), raw[i]
            if how > 4:
                raise Bad("predictor")
            self.spend(width * (0, 1, 1, 1, 2)[how] + 1)
            for x in range(width) if how else ():
                a, b, c = row[x - bpp] if x >= bpp else 0, prior[x], prior[x - bpp] if x >= bpp else 0
                near = a + b - c
                row[x] = (row[x] + (a if how == 1 else b if how == 2 else (a + b) // 2 if how == 3 else
                                    min((abs(near - a), 0, a), (abs(near - b), 1, b), (abs(near - c), 2, c))[2])) & 0xFF
            out += row
            prior = bytes(row)
        return bytes(out)


__all__ = ["Bad", "Document", "Lexer", "Limit", "Name", "Op", "Ref", "Stream"]
