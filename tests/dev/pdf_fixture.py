"""PDF files written by hand for tests: objects, the cross-reference data in each form ISO 32000-1 has, and one page to vary."""
from __future__ import annotations

import zlib

HELVETICA = b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"


def stream(body: bytes, extra: bytes = b"") -> bytes:
    return b"<</Length %d%s>>\nstream\n%s\nendstream" % (len(body), extra, body)


def show(text: str, x: int = 50, y: int = 700, size: int = 12) -> bytes:
    return b"BT /F1 %d Tf %d %d Td (%s) Tj ET\n" % (size, x, y, text.encode("latin-1"))


def objects(content: bytes, *, page: bytes = b"", resources: bytes = b"", font: bytes = HELVETICA, filt: bytes = b"", catalog: bytes = b"",
            more: dict[int, bytes] | None = None) -> dict[int, bytes]:
    """The objects of a one-page document: 4 is the content, 5 the font F1; ``page``, ``resources`` and ``catalog`` are added entries."""
    return {1: b"<</Type/Catalog/Pages 2 0 R%s>>" % catalog, 2: b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            3: b"<</Type/Page/Parent 2 0 R%s%s/Resources<</Font<</F1 5 0 R>>%s>>>>" % (
                b"" if b"/MediaBox" in page else b"/MediaBox[0 0 612 792]", page if b"/Contents" in page else page + b"/Contents 4 0 R", resources),
            4: stream(content, filt), 5: font, **(more or {})}


def table(offsets: dict[int, int], trailer: bytes) -> bytes:
    """A classic table (one section per object) and its trailer."""
    return b"xref\n0 1\n0000000000 65535 f \n" + b"".join(b"%d 1\n%010d 00000 n \n" % (n, at) for n, at in sorted(offsets.items())) + \
        b"trailer\n<</Size %d/Root 1 0 R%s>>\n" % (max(offsets) + 1, trailer)


def end(at: int) -> bytes:
    return b"startxref\n%d\n%%%%EOF\n" % at


def classic(objs: dict[int, bytes], trailer: bytes = b"", head: bytes = b"%PDF-1.4\n") -> bytes:
    out, at = bytearray(head), {}
    for n, o in objs.items():
        at[n] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (n, o)
    x = len(out)
    return bytes(out + table(at, trailer) + end(x))


def update(pdf: bytes, objs: dict[int, bytes], size: int = 100) -> bytes:
    """An incremental update: newer versions of ``objs`` and a table that names the earlier one."""
    prev = int(pdf.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
    out, at = bytearray(pdf), {}
    for n, o in objs.items():
        at[n] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (n, o)
    x = len(out)
    return bytes(out + table(at, b"/Prev %d" % prev).replace(b"/Size %d" % (max(at) + 1), b"/Size %d" % size) + end(x))


def predicted(rows: list[bytes], kind: int) -> bytes:
    """PNG prediction of equal rows (1 Sub, 2 Up, 3 Average, 4 Paeth), one byte per component."""
    out, prior = b"", bytes(len(rows[0]))
    for r in rows:
        line = bytearray()
        for i, v in enumerate(r):
            a, b, c = r[i - 1] if i else 0, prior[i], prior[i - 1] if i else 0
            p = a + b - c
            near = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2]
            line.append((v - {0: 0, 1: a, 2: b, 3: (a + b) // 2, 4: near}[kind]) & 0xFF)
        out, prior = out + bytes([kind]) + bytes(line), r
    return out


def modern(objs: dict[int, bytes], kind: int = 2, hybrid: bool = False) -> bytes:
    """Cross-reference stream with a PNG predictor; every object that is no stream sits in an object stream. ``hybrid``: a classic
    table for the streams, whose XRefStm names the rest."""
    inside = {n: o for n, o in objs.items() if b"stream\n" not in o}
    packer, xref = max(objs) + 1, max(objs) + 2
    head, body = b"", b""
    for n, o in inside.items():
        head, body = head + b"%d %d " % (n, len(body)), body + o + b" "
    outside = {n: o for n, o in objs.items() if n not in inside}
    outside[packer] = stream(zlib.compress(head + body), b"/Type/ObjStm/N %d/First %d/Filter/FlateDecode" % (len(inside), len(head)))
    out, at = bytearray(b"%PDF-1.5\n"), {}
    for n, o in outside.items():
        at[n] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (n, o)
    order, x = list(inside), len(out)
    rows = [bytes([0]) + bytes(4)] + [(b"\2" + packer.to_bytes(3, "big") + bytes([order.index(n)])) if n in inside else
                                      b"\1" + (x if n == xref else at[n]).to_bytes(3, "big") + b"\0" for n in range(1, xref + 1)]
    out += b"%d 0 obj\n" % xref + stream(zlib.compress(predicted(rows, kind)), b"/Type/XRef/W[1 3 1]/Size %d/Root 1 0 R/Filter/FlateDecode"
                                         b"/DecodeParms<</Predictor 12/Columns 5>>" % (xref + 1)) + b"\nendobj\n"
    if hybrid:
        y = len(out)
        return bytes(out + table(at, b"/XRefStm %d" % x).replace(b"/Size %d" % (packer + 1), b"/Size %d" % (xref + 1)) + end(y))
    return bytes(out + end(x))


def pdf(content: bytes, **kw: bytes) -> bytes:
    return classic(objects(content, **kw))
