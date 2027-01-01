"""Text of a PDF file, by the controller itself (S2.4.1; LLD C10.2, FR-AC-05): no model, no dependency.

``read_pdf(data)`` gives a :class:`Reading`: the text the document's pages show, one after the other, and the ``doubts``, every reason
why the pages show more, less or other than that text, each with the page it is about, and where it is about some letters only (unknown or
drawn letters, a raised digit, texts that touch or overprint, text painted over or struck through) the part of the page's height they
stand in. A statement is certain (C10.2:
confidence 1.0) only when no doubt concerns the place it stands in (asmh.arch.reading);
a caller that uses the text without the doubts states more than was read. ``text`` is None when the file itself cannot be read
(asmh.arch.pdf_file: objects come from the cross-reference information only, or the file is refused).

Read: the page tree, page contents and the form XObjects they paint (own Matrix, BBox, Resources), the text operators with their
position, colour, clipping and what is painted before and after them. Left out of the text, with a doubt: text the page does not
show at all (render modes 3 and 7, outside the page box or a clipping path). Kept, with a doubt: text that may not be readable
(colour of its background, or a colour a default colour space or transfer function changes, outlines in dashes, painted over, struck
through, cut by a clip, under 3 points, printed over other text, mirrored), text that touches other text on its line without following it in
the file ("1" drawn before "500"), text close beside other text of its line in another order than the file shows them, and letters whose
meaning is not known (U+FFFD). Not read, with a doubt: pictures, annotations that show something, optional content, patterns, soft masks
(their group can show text), drawings that are more than lines, boxes and ovals, attachments, dynamic forms, content that is missing or
cannot be decoded. A page tree whose nodes contradict each other (a page with kids, a wrong count or parent) is refused: viewers show
different pages of it.

NOT detected, so a certain reading rests on it:
* a font file whose glyph shapes are other characters than the font's own tables say (asmh.arch.pdf_fonts). C10.2 asks for
  confirmation where extraction has an ERROR RATE (a model's description of a picture). The character table is the file's own statement
  of its text, the one every viewer copies, searches and reads aloud; a table that lies is made on purpose, by who commits the source,
  who could as well state another limit openly. Asking about it would ask about every PDF with an embedded font. So: 1.0, and stated here;
* letters drawn from separate lines, boxes or ovals only ("l", "0", a comma or a slash beside a number, a pixel font), and what lines, boxes
  and arrows between texts mean;
* an embedded ICC profile that maps a colour to another one than its kind (gray, RGB, CMYK) says, and what a printer's own black plate shows;
* what a doubtful part of a page, or another page, says ABOUT a statement found in a part without a doubt ("see the exceptions in figure 2"):
  the designer is shown every doubt of the file;
* the order in which texts that stand apart are read (columns, table cells, more than half a letter height between them):
  it is the file's order. A text BETWEEN two that follow each other in the file, on their line, is a doubt at any distance; one that stands
  further than that beside the end of a line, before its next line, is taken for another column or cell;
* what a script of the file would change, or a viewer adds that is not in the file.

It reads untrusted bytes: nothing is executed; nesting, object count, decoded size and work are bounded (beyond: no text), and the control
plane runs it in a process with limits of its own (asmh.arch.source_host)."""
from __future__ import annotations

import math
import re
import unicodedata
from typing import Any, Iterator

from asmh.arch.pdf_file import Bad, Document, Lexer, Limit, Name, Op, Ref, Stream
from asmh.arch.pdf_fonts import DRAWN, UNKNOWN, Font, read_font
from asmh.arch.reading import Reading

MAX_PAGES, MAX_OPS, MAX_ARGS, MAX_CHARS = 5_000, 5_000_000, 1_000, 4_000_000
MAX_NESTED, FORM_OPS = 20, 200            # forms inside forms; what painting one form counts for, whatever it holds
MAX_SPOTS = 300                           # places of one page with doubts of their own
TINY = 3.0                                # points: smaller text is not readable in print
CONTRAST = 1.5                            # the ratio of luminances (WCAG 2) below which text counts as not visible
GRID = 32
_EI = re.compile(rb"[\x00\t\n\x0c\r ]EI(?=[\x00\t\n\x0c\r ]|\Z)")
_IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
OUT, PART, IN = 0, 1, 2

NO_TEXT = "no text could be read"
PICTURE = "a picture, which is not read"
DRAWING = "a drawing, which is not read"
PATTERN = "a pattern fill, which is not read"
ANNOTATION = "an annotation (note, form field, stamp), which is not read"
OPTIONAL = "optional content (a layer a viewer can hide or show)"
MISSING = "content that is missing or cannot be read"
HIDDEN = "invisible text, left out"
OFF_PAGE = "text outside the page or its clipping area, left out"
CUT = "text cut off by the page edge or a clipping area"
FAINT = "text in the colour of its background, or in a colour this reader cannot tell"
COVERED = "text with something painted over it"
STRUCK = "text with a line through it"
SMALL = "text too small to read"
OVERPRINT = "text printed over other text"
MIRRORED = "mirrored text"
LETTERS = "letters whose meaning is not known"
RAISED = "a raised or lowered digit beside a number"
TOUCHING = "texts that touch on one line but stand apart in the file (what they say together is not known)"
MASKED = "text under a transparency effect this reader does not compute"
SOFT_MASK = "something painted through a soft mask, whose own content is not read"
ORDER = "text placed beside other text in another order than the file shows them"


def _mul(a: tuple, b: tuple) -> tuple:
    return (a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3], a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3],
            a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5])


def _at(m: tuple, x: float, y: float) -> tuple[float, float]:
    return x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5]


def _numbers(args: list, n: int) -> list[float]:
    got = args[-n:]
    if len(got) != n or any(type(x) not in (int, float) for x in got):
        raise Bad("operands")
    return got


def _bounds(points: Any) -> tuple[float, float, float, float]:
    xs, ys = [p[0] for p in points], [p[1] for p in points]
    return min(xs), min(ys), max(xs), max(ys)


def _crosses(p: tuple, q: tuple, b: tuple) -> bool:
    """Whether the segment p-q has a point inside the box."""
    t0, t1 = 0.0, 1.0
    for a, c, lo, hi in ((p[0], q[0], b[0], b[2]), (p[1], q[1], b[1], b[3])):
        d = c - a
        if abs(d) < 1e-9:
            if a <= lo or a >= hi:
                return False
            continue
        u, v = sorted(((lo - a) / d, (hi - a) / d))
        t0, t1 = max(t0, u), min(t1, v)
        if t0 >= t1:
            return False
    return True


class _Area:
    """A filled or clipping area of the page: polygons (curves flattened) and the rule that says what is inside."""

    def __init__(self, polygons: list[list[tuple]], even_odd: bool = False) -> None:
        self.polygons, self.even_odd = [p for p in polygons if len(p) > 1], even_odd
        self.box = _bounds([q for p in self.polygons for q in p]) if self.polygons else None
        b = self.box
        self.rectangle = len(self.polygons) == 1 and {(round(x, 3), round(y, 3)) for x, y in self.polygons[0]} == {
            (round(x, 3), round(y, 3)) for x in (b[0], b[2]) for y in (b[1], b[3])} and len(self.polygons[0]) in (4, 5)
        self.size = sum(map(len, self.polygons))

    def holds(self, b: tuple) -> int:
        """Whether the box ``b`` lies in the area (IN), partly (PART) or not at all (OUT)."""
        a = self.box
        if a is None or a[0] >= b[2] or a[2] <= b[0] or a[1] >= b[3] or a[3] <= b[1]:
            return OUT
        if self.rectangle:
            return IN if a[0] <= b[0] and a[1] <= b[1] and a[2] >= b[2] and a[3] >= b[3] else PART
        x, y, wind, crossed = (b[0] + b[2]) / 2, (b[1] + b[3]) / 2, 0, 0
        for poly in self.polygons:
            p = poly[-1]
            for q in poly:
                if _crosses(p, q, b):
                    return PART
                if (p[1] <= y) != (q[1] <= y) and p[0] + (y - p[1]) * (q[0] - p[0]) / (q[1] - p[1]) > x:
                    crossed, wind = crossed + 1, wind + (1 if q[1] > p[1] else -1)
                p = q
        return IN if (crossed % 2 if self.even_odd else wind) else OUT


class _Stroke(_Area):
    """A painted line: every segment, as wide as it is drawn."""

    def __init__(self, polygons: list[list[tuple]], width: float) -> None:
        super().__init__(polygons)
        self.half = max(width / 2, 0.1)
        if self.box:
            self.box = (self.box[0] - self.half, self.box[1] - self.half, self.box[2] + self.half, self.box[3] + self.half)

    def holds(self, b: tuple) -> int:
        h = self.half
        wide = (b[0] - h, b[1] - h, b[2] + h, b[3] + h)
        return PART if any(_crosses(p, q, wide) for poly in self.polygons for p, q in zip(poly, poly[1:])) else OUT


def _simple(poly: list[tuple]) -> bool:
    """A line, a box or an oval (one convex turn): what tables, frames and rules are made of. Anything else can be a drawn letter."""
    pts = [p for i, p in enumerate(poly) if i == 0 or math.dist(p, poly[i - 1]) > 1e-3]
    closed = len(pts) > 2 and math.dist(pts[0], pts[-1]) <= 1e-3
    pts = pts[:-1] if closed else pts
    if len(pts) < 3:
        return True
    n = len(pts)
    seg = [(pts[(i + 1) % n][0] - pts[i][0], pts[(i + 1) % n][1] - pts[i][1]) for i in range(n if closed else n - 1)]
    turns = [math.atan2(u[0] * v[1] - u[1] * v[0], u[0] * v[0] + u[1] * v[1]) for u, v in zip(seg, seg[1:] + seg[:1] if closed else seg[1:])]
    size = max(1.0, *(abs(c) for u in seg for c in u))
    bend = 0.02 if size > 1 else 0.05                       # rounding of coordinates
    return (all(t >= -bend for t in turns) or all(t <= bend for t in turns)) and abs(sum(turns)) <= 2 * math.pi + 0.1


class _Grid:
    """Boxes of one page by place, so that only the near ones are compared. Everything outside the page is clamped to its edge; a box
    over much of the page is in ``wide``, not in every cell. Every look is charged with what it touches."""

    def __init__(self, box: tuple, spend: Any) -> None:
        self.x, self.y, self.w, self.h = box[0], box[1], (box[2] - box[0]) / GRID, (box[3] - box[1]) / GRID
        self.cells: dict[tuple[int, int], list] = {}
        self.items: list = []
        self.wide: list[int] = []
        self.spend = spend

    def _span(self, b: tuple) -> tuple[range, range]:
        def k(v: float, o: float, s: float) -> int:
            return int(max(0.0, min(GRID - 1.0, (v - o) / s)))
        return range(k(b[0], self.x, self.w), k(b[2], self.x, self.w) + 1), range(k(b[1], self.y, self.h), k(b[3], self.y, self.h) + 1)

    def add(self, b: tuple, item: Any) -> None:
        xs, ys = self._span(b)
        if len(xs) * len(ys) > 2 * GRID:
            self.wide.append(len(self.items))
        else:
            self.spend(len(xs) * len(ys))
            for i in xs:
                for j in ys:
                    self.cells.setdefault((i, j), []).append(len(self.items))
        self.items.append(item)

    def near(self, b: tuple) -> list:
        xs, ys = self._span(b)
        if len(xs) * len(ys) >= len(self.items):
            self.spend(len(self.items))
            return list(self.items)
        got = set(self.wide)
        for i in xs:
            for j in ys:
                cell = self.cells.get((i, j), ())
                self.spend(len(cell))
                got.update(cell)
        self.spend(len(got))
        return [self.items[i] for i in sorted(got)]


class _State:
    """The graphics state; a colour is RGB in 0..1, None when this reader cannot tell it. ``copy`` is what ``q`` keeps."""

    def __init__(self) -> None:
        self.ctm, self.clips = _IDENTITY, ()
        self.fill = self.stroke = (0.0, 0.0, 0.0)
        self.fill_space = self.stroke_space = "DeviceGray"
        self.tile = False                                    # the fill is a pattern that paints content of its own
        self.fill_alpha = self.stroke_alpha = 1.0
        self.mask = self.blend = False                       # a soft mask, a blend mode
        self.altered = False                                 # a transfer function or a default colour space: no colour is what it says
        self.dash = False
        self.line = 1.0
        self.font, self.size, self.tc, self.tw, self.tz, self.tl, self.rise, self.mode = None, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0

    @property
    def effect(self) -> bool:
        return self.mask or self.blend

    def copy(self) -> "_State":
        s = _State.__new__(_State)
        s.__dict__.update(self.__dict__)
        return s


class _Run:
    """Text shown in one go along one line in one style: what the checks look at."""

    def __init__(self, s: _State, at: tuple, along: tuple, up: tuple, style: tuple) -> None:
        self.s, self.at, self.end, self.along, self.up, self.style = s, at, at, along, up, style
        self.parts: list[str] = []
        self.first = self.last = None                        # where its first and last visible letter start and end
        self.why: set[str] = set()                           # doubts about these letters only
        self.drawn: list[tuple] = []                         # what the drawings of its letters cover
        self.after: _Run | None = None                       # the run it goes on from without a gap
        self.edges = ["", ""]                                # its first and last visible letter
        self.low = self.high = None                          # the part of the page's height it stands in


def _luminance(c: tuple) -> float:
    r, g, b = (x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a: tuple, b: tuple) -> float:
    x, y = sorted((_luminance(a), _luminance(b)))
    return (y + 0.05) / (x + 0.05)


def _blend(over: tuple, alpha: float, under: tuple) -> tuple:
    return tuple(alpha * a + (1 - alpha) * b for a, b in zip(over, under))


class _Page:
    """One page: its content run operator by operator. ``out`` holds texts and runs in the order of the file."""

    def __init__(self, doc: "_Pages", node: dict, resources: dict, box: tuple) -> None:
        self.doc, self.doubts = doc, set()
        self.spots: list[tuple[str, float, float]] = []      # doubts about one place of the page
        self.out: list = []
        self.s, self.saved = _State(), []
        self.page = _Area([[(box[0], box[1]), (box[2], box[1]), (box[2], box[3]), (box[0], box[3])]])
        self.s.clips = (self.page,)
        self.paints, self.shown = _Grid(box, doc.spend), _Grid(box, doc.spend)     # what is painted, the boxes of the text shown
        self.path: list[list[tuple]] = []
        self.clip_next: bool | None = None
        self.tm = self.tlm = _IDENTITY
        self.adrift = False                                  # a letter without a width came before on this line: the place is a guess
        self.run: _Run | None = None
        self.prior: tuple | None = None                      # (end, along, size) of the text shown last
        self.latest: _Run | None = None                      # the run shown last
        self.forms: list = []
        parts = doc.get(node.get("Contents"))
        if parts is None and node.get("Contents") is not None:
            self.doubts.add(MISSING)
        body = []
        for c in parts if isinstance(parts, list) else [] if parts is None else [parts]:
            try:
                p = doc.get(c)
                if not isinstance(p, Stream):
                    raise Bad("content part")
                body.append(doc.decode(p))
            except Limit:
                raise
            except Bad:
                self.doubts.add(MISSING)
        self._defaults(resources)
        self._content(b"\n".join(body), resources)
        self.flush()
        self._between()
        self._annotations(node)

    def lines(self) -> list[tuple[str, float | None, float | None]]:
        """The text line by line, each with the part of the page's height its letters stand in."""
        out, words, low, high = [], [], None, None
        for x in (*self.out, "\n"):
            if isinstance(x, _Run) and x.parts != ["\n"]:
                words += x.parts
                if x.low is not None:
                    low, high = min(x.low, low if low is not None else x.low), max(x.high, high if high is not None else x.high)
            elif x == " ":
                words.append(x)
            else:
                out.append(("".join(words), low, high))
                words, low, high = [], None, None
        return out

    def _defaults(self, resources: dict) -> None:
        """Default colour spaces give the device colours another meaning; only one that is a plain space of the same kind does not."""
        d = self.doc.get(resources.get("ColorSpace"))
        for key, probe in (("DefaultGray", [0.0]), ("DefaultRGB", [0.0] * 3), ("DefaultCMYK", [0.0, 0.0, 0.0, 1.0])) if isinstance(d, dict) else ():
            space = self.doc.get(d.get(key))
            if space is not None:
                name = str(self.doc.get(space[0])) if isinstance(space, list) and space else str(space)
                got = self._rgb(space, probe) if name in ("ICCBased", "CalGray", "CalRGB", "DeviceGray", "DeviceRGB", "DeviceCMYK") else None
                if got is None or max(got) > 0.05:
                    self.s.altered = True

    def _annotations(self, node: dict) -> None:
        got = self.doc.get(node.get("Annots"))
        if got is None and node.get("Annots") is not None:
            self.doubts.add(MISSING)
        for a in got if isinstance(got, list) else ():
            self.doc.spend(1)
            a = self.doc.get(a)
            if not isinstance(a, dict):
                self.doubts.add(MISSING)
                continue
            flags, kind = self.doc.get(a.get("F")), self.doc.get(a.get("Subtype"))
            if type(flags) is int and flags & 2 or kind == "Popup" or kind == "Link" and self.doc.get(a.get("AP")) is None:
                continue                                     # hidden on screen and in print, or a link: it shows no text
            self.doubts.add(ANNOTATION)

    # ------------------------------------------------------------------------------------------------ the operators
    def _content(self, body: bytes, resources: dict) -> None:
        lx, args, depth, lenient = Lexer(body), [], len(self.saved), 0
        try:
            while (t := lx.next()) is not None:
                self.doc.spend_op()
                if not isinstance(t, Op) or t == "null":
                    args.append(t)
                    if len(args) > MAX_ARGS:
                        raise Limit("operands")
                    continue
                if t == "BI":
                    self.flush()
                    self._picture()
                    m = _EI.search(body, lx.i)
                    if m is None:
                        raise Bad("inline image")
                    lx.i = m.end()
                elif t in ("BX", "EX"):
                    lenient += 1 if t == "BX" else -1
                elif (f := _OPERATORS.get(str(t))) is not None:
                    f(self, args, resources)
                elif t not in _IGNORED and lenient <= 0:
                    raise Bad("operator")
                args = []
        except Limit:
            raise
        except (Bad, ValueError, OverflowError, ZeroDivisionError):
            self.doubts.add(MISSING)
        self.flush()
        del self.saved[depth + 1:]                           # a form leaves no saved state behind
        if len(self.saved) > depth:
            self.s = self.saved.pop()

    def _save(self, _a: list, _r: dict) -> None:
        if len(self.saved) > 10_000:
            raise Limit("saved states")
        self.saved.append(self.s.copy())

    def _restore(self, _a: list, _r: dict) -> None:
        if len(self.saved) > (self.forms[-1][1] if self.forms else 0):
            self.flush()
            self.s = self.saved.pop()

    def _cm(self, a: list, _r: dict) -> None:
        self.s.ctm = _mul(tuple(_numbers(a, 6)), self.s.ctm)

    def _gs(self, a: list, r: dict) -> None:
        g = self._resource(r, "ExtGState", a)
        if not isinstance(g, dict):
            raise Bad("graphics state")
        self.flush()
        self.doc.spend(len(g))
        for key, v in g.items():
            v = self.doc.get(v)
            if key in ("ca", "CA") and isinstance(v, (int, float)):
                setattr(self.s, "fill_alpha" if key == "ca" else "stroke_alpha", min(1.0, max(0.0, float(v))) * self.group_alpha)
            elif key == "SMask":                             # each stays until it is set again, whatever else a later state sets
                self.s.mask = v != "None"
            elif key == "BM":
                self.s.blend = (self.doc.get(v[0]) if isinstance(v, list) and v else v) not in ("Normal", "Compatible")
            elif key in ("TR", "TR2"):
                self.s.altered = self.s.altered or v is not None and v not in ("Identity", "Default")
            elif key == "D" and isinstance(v, list) and v:
                self.s.dash = self._dashes(v[0])
            elif key == "LW" and isinstance(v, (int, float)):
                self.s.line = float(v)
            elif key == "Font" and isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)):
                self.s.font, self.s.size = self.doc.font(v[0]), float(v[1])

    def _dashes(self, v: Any) -> bool:
        v = self.doc.get(v)
        return not isinstance(v, list) or bool(v)

    def _d(self, a: list, _r: dict) -> None:
        self.s.dash = len(a) != 2 or self._dashes(a[0])

    @property
    def group_alpha(self) -> float:
        return self.forms[-1][2] if self.forms else 1.0

    def _resource(self, r: dict, kind: str, a: list) -> Any:
        if not a or not isinstance(a[-1], Name):
            raise Bad("operands")
        d = self.doc.get(r.get(kind))
        return self.doc.get(d.get(str(a[-1]))) if isinstance(d, dict) else None

    # ---- paths
    def _m(self, a: list, _r: dict) -> None:
        self.path.append([_at(self.s.ctm, *_numbers(a, 2))])

    def _l(self, a: list, _r: dict) -> None:
        self._line_to([_at(self.s.ctm, *_numbers(a, 2))])

    def _line_to(self, points: list[tuple]) -> None:
        if not self.path:
            raise Bad("path")
        if len(p := self.path[-1]) > 2 and p[-1] == p[0] and p[-1] is p[0]:
            self.path.append([p[0]])                         # after a closed part the next one starts at its first point
        self.path[-1] += points

    def _c(self, a: list, _r: dict, form: str = "c") -> None:
        n = _numbers(a, 6 if form == "c" else 4)
        pts = [_at(self.s.ctm, n[i], n[i + 1]) for i in range(0, len(n), 2)]
        if not self.path:
            raise Bad("path")
        p0 = self.path[-1][-1]
        p1, p2, p3 = pts if form == "c" else (p0, *pts) if form == "v" else (pts[0], pts[1], pts[1])
        self._line_to([tuple((1 - t) ** 3 * p0[k] + 3 * t * (1 - t) ** 2 * p1[k] + 3 * t * t * (1 - t) * p2[k] + t ** 3 * p3[k]
                             for k in (0, 1)) for t in (i / 8 for i in range(1, 9))])

    def _h(self, _a: list, _r: dict) -> None:
        if self.path and len(self.path[-1]) > 1:
            self.path[-1].append(self.path[-1][0])

    def _re(self, a: list, _r: dict) -> None:
        x, y, w, h = _numbers(a, 4)
        p = [_at(self.s.ctm, *q) for q in ((x, y), (x + w, y), (x + w, y + h), (x, y + h))]
        self.path.append([*p, p[0]])

    def _paint(self, op: str) -> None:
        path, clip, self.path, self.clip_next = self.path, self.clip_next, [], None
        if op != "n" or clip is not None:
            self.flush()
        self.doc.spend(sum(map(len, path)) * 4)
        if op != "n" and path:
            if not all(_simple(p) for p in path):
                self.doubts.add(DRAWING)
            if op[0] in "fFbB":
                if self.s.tile:
                    self.doubts.add(PATTERN)
                self._painted(_Area(path, op.endswith("*")), self.s.fill, self.s.fill_alpha)
            if op[0] in "SsbB":
                if op[0] in "sb":
                    path = [[*p, p[0]] for p in path]
                self._painted(_Stroke(path, self.s.line * self._scale()), self.s.stroke, self.s.stroke_alpha)
        if clip is not None:
            self.s.clips += (_Area(path, clip),)
            if len(self.s.clips) > 500:
                raise Limit("clipping areas")

    def _scale(self) -> float:
        m = self.s.ctm
        return math.sqrt(abs(m[0] * m[3] - m[1] * m[2]))

    def _painted(self, area: _Area, colour: tuple | None, alpha: float) -> None:
        if area.box is None or alpha <= 0:
            return
        if self.s.mask:
            self.doubts.add(SOFT_MASK)                       # the mask's group can draw letters, which show through what is painted
        colour = None if self.s.effect or self.s.altered else colour
        for run, box in self.shown.near(area.box):
            if COVERED not in run.why and self._holds(area, self.s.clips, box) != OUT:
                run.why.add(COVERED)                         # said once, however often it is painted over
                self._spot(COVERED, run)
        self.paints.add(area.box, (area, self.s.clips, colour, alpha))

    def _holds(self, area: _Area, clips: tuple, box: tuple) -> int:
        self.doc.spend(area.size)
        got = area.holds(box)
        for c in clips if got != OUT else ():
            self.doc.spend(c.size)
            got = min(got, c.holds(box))
        return got

    def _draws(self, shading: Any) -> bool:
        """Whether a shading can show letters: any but a gradient along a line or between circles is a picture of its own."""
        x = self.doc.get(shading)
        x = x.d if isinstance(x, Stream) else x
        return not isinstance(x, dict) or self.doc.get(x.get("ShadingType")) not in (2, 3)

    def _shade(self, a: list, r: dict) -> None:
        self.flush()
        if self._draws(self._resource(r, "Shading", a)):
            self.doubts.add(DRAWING)
        self._painted(self.s.clips[-1], None, self.s.fill_alpha)

    def _picture(self) -> None:
        self.doubts.add(PICTURE)
        m = self.s.ctm
        self._painted(_Area([[_at(m, 0, 0), _at(m, 1, 0), _at(m, 1, 1), _at(m, 0, 1)]]), None, self.s.fill_alpha)

    # ---- colours
    def _colour(self, a: list, r: dict, stroke: bool, space: Any = None) -> None:
        """The colour the operands name in ``space`` (default: the current one)."""
        self.flush()
        which = "stroke" if stroke else "fill"
        space = space or getattr(self.s, which + "_space")
        pattern = bool(a) and isinstance(a[-1], Name)
        if pattern:
            p = self._resource(r, "Pattern", a)
            tile = isinstance(p, Stream) or not isinstance(p, dict) or self._draws(p.get("Shading"))
        setattr(self.s, which, None if pattern else self._rgb(space, [x for x in a if type(x) in (int, float)]))
        if not stroke:
            self.s.tile = pattern and tile

    def _space(self, a: list, r: dict, stroke: bool) -> None:
        self.flush()
        if not a or not isinstance(a[-1], Name):
            raise Bad("operands")
        named = self._resource(r, "ColorSpace", a)
        space = named if named is not None else str(a[-1])
        setattr(self.s, ("stroke" if stroke else "fill") + "_space", space)
        n = len(space[1]) if isinstance(space, list) and space[:1] == ["DeviceN"] and len(space) > 1 and isinstance(space[1], list) else 1
        first = [1.0] * n if isinstance(space, list) and space[:1] in (["Separation"], ["DeviceN"]) else None
        setattr(self.s, "stroke" if stroke else "fill", self._rgb(space, first))
        if not stroke:
            self.s.tile = False

    def _rgb(self, space: Any, v: list | None, depth: int = 0) -> tuple | None:
        """The colour in RGB, or None. ``v`` None: the first colour of the space (black where it has components)."""
        space = self.doc.get(space)
        name, more = (str(self.doc.get(space[0])), space[1:]) if isinstance(space, list) and space else (str(space), [])
        if depth > 4:
            return None
        if name == "ICCBased" and more:
            s = self.doc.get(more[0])
            n = self.doc.get(s.d.get("N")) if isinstance(s, Stream) else None
            name = {1: "DeviceGray", 3: "DeviceRGB", 4: "DeviceCMYK"}.get(n, "") if type(n) is int else ""
        size = {"DeviceGray": 1, "G": 1, "DeviceRGB": 3, "RGB": 3, "DeviceCMYK": 4, "CMYK": 4}.get(name)
        if name in ("CalGray", "CalRGB"):
            return self._calibrated(name, self.doc.get(more[0]) if more else None, v)
        if size is not None:
            v = v if v is not None else [0.0, 0.0, 0.0, 1.0] if size == 4 else [0.0] * size
            if len(v) != size:
                return None
            v = [min(1.0, max(0.0, float(x))) for x in v]
            return tuple(v * 3) if size == 1 else tuple(v) if size == 3 else tuple((1 - x) * (1 - v[3]) for x in v[:3])
        if name == "Separation" and len(more) == 3 and v and len(v) == 1:
            f = self.doc.get(more[2])                        # what a screen shows, also of a colour named Black
            if isinstance(f, dict) and self.doc.get(f.get("FunctionType")) == 2:
                c0, c1, n = (self.doc.get(f.get(k, d)) for k, d in (("C0", [0.0]), ("C1", [1.0]), ("N", 1)))
                self.doc.spend(len(c0) if isinstance(c0, list) else 1)
                if isinstance(c0, list) and isinstance(c1, list) and len(c0) == len(c1) and isinstance(n, (int, float)) and n > 0 \
                        and all(type(x) in (int, float) for x in c0 + c1):
                    t = min(1.0, max(0.0, float(v[0]))) ** n
                    return self._rgb(more[1], [p + t * (q - p) for p, q in zip(c0, c1)], depth + 1)
        return None

    def _calibrated(self, name: str, d: Any, v: list | None) -> tuple | None:
        """A CalGray or CalRGB colour in sRGB; None when its parameters are not readable."""
        n = 1 if name == "CalGray" else 3
        v = [0.0] * n if v is None else v
        if not isinstance(d, dict) or len(v) != n:
            return None
        def numbers(key: str, size: int, default: list) -> list:
            x = self.doc.get(d.get(key))
            x = default if x is None else [self.doc.get(y) for y in x] if isinstance(x, list) else [x]
            if len(x) != size or any(type(y) not in (int, float) for y in x):
                raise Bad("colour space")
            return x
        white, gamma = numbers("WhitePoint", 3, [0.0]), numbers("Gamma", n, [1.0] * n)
        if min(white) <= 0 or min(gamma) <= 0:
            return None
        abc = [min(1.0, max(0.0, float(x))) ** g for x, g in zip(v, gamma)]
        m = numbers("Matrix", 9, [1, 0, 0, 0, 1, 0, 0, 0, 1]) if n == 3 else None
        x, y, z = [sum(abc[k] * m[3 * k + i] for k in range(3)) / white[i] for i in range(3)] if m else abc * 3
        x, z = x * 0.9505, z * 1.089
        lin = (3.2406 * x - 1.5372 * y - 0.4986 * z, -0.9689 * x + 1.8758 * y + 0.0415 * z, 0.0557 * x - 0.204 * y + 1.057 * z)
        return tuple(12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055 for c in (min(1.0, max(0.0, c)) for c in lin))

    # ---- XObjects
    def _do(self, a: list, r: dict) -> None:
        self.flush()
        x = self._resource(r, "XObject", a)
        if not isinstance(x, Stream):
            self.doubts.add(MISSING)
            return
        if x.d.get("OC") is not None:
            self.doubts.add(OPTIONAL)
        if x.d.get("Subtype") != "Form":
            self._picture()
            return
        if len(self.forms) >= MAX_NESTED or any(f[0] is x for f in self.forms):
            self.doubts.add(MISSING)
            return
        self.doc.spend_op(FORM_OPS)
        m, box, res = (self.doc.get(x.d.get(k)) for k in ("Matrix", "BBox", "Resources"))
        m, box = [self.doc.get(v) for v in m or _IDENTITY], [self.doc.get(v) for v in box or ()]
        m, box = tuple(_numbers(m, 6)), _numbers(box, 4)
        try:
            body = self.doc.decode(x)
        except Limit:
            raise
        except Bad:
            self.doubts.add(MISSING)
            return
        if self.s.effect:
            self.doubts.add(MASKED)
        self._save([], {})
        tm, path = (self.tm, self.tlm, self.adrift), self.path
        grouped = self.doc.get(x.d.get("Group")) is not None
        alpha = self.s.fill_alpha if grouped else self.group_alpha
        if grouped:
            self.s.stroke_alpha = alpha                       # a group starts opaque and is painted with the alpha of its caller
        self.s.ctm = _mul(m, self.s.ctm)
        self.s.clips += (_Area([[_at(self.s.ctm, *q) for q in ((box[0], box[1]), (box[2], box[1]), (box[2], box[3]), (box[0], box[3]))]]),)
        self.forms.append((x, len(self.saved), alpha))
        self.path = []
        if isinstance(res, dict):
            self._defaults(res)
        self._content(body, res if isinstance(res, dict) else r)
        self.forms.pop()
        self.s = self.saved.pop()
        (self.tm, self.tlm, self.adrift), self.path = tm, path

    def _marked(self, a: list, _r: dict) -> None:
        if a and a[0] == "OC":
            self.doubts.add(OPTIONAL)

    # ---- text
    def _bt(self, _a: list, _r: dict) -> None:
        self.tm, self.tlm, self.adrift = _IDENTITY, _IDENTITY, False

    def _tf(self, a: list, r: dict) -> None:
        if len(a) < 2:
            raise Bad("operands")
        self.s.size = float(_numbers(a, 1)[0])
        d = self.doc.get(r.get("Font"))
        self.s.font = self.doc.font(d.get(str(a[-2])) if isinstance(d, dict) else None)

    def _td(self, a: list, _r: dict) -> None:
        x, y = _numbers(a, 2)
        m = self.tlm
        self.adrift = False
        self.tm = self.tlm = (m[0], m[1], m[2], m[3], x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5])

    def _big_td(self, a: list, r: dict) -> None:
        self.s.tl = -_numbers(a, 1)[0]
        self._td(a, r)

    def _set_tm(self, a: list, _r: dict) -> None:
        self.tm = self.tlm = tuple(_numbers(a, 6))
        self.adrift = False

    def _tj(self, a: list, _r: dict) -> None:
        if not a or not isinstance(a[-1], bytes):
            raise Bad("operands")
        self._show(a[-1])

    def _next_line(self, a: list, r: dict) -> None:
        self._td([0, -self.s.tl], r)
        self._tj(a, r)

    def _next_line_spaced(self, a: list, r: dict) -> None:
        self.s.tw, self.s.tc = _numbers(a[:-1], 2)
        self._next_line(a, r)

    def _big_tj(self, a: list, _r: dict) -> None:
        if not a or not isinstance(a[-1], list):
            raise Bad("operands")
        for x in a[-1]:
            if isinstance(x, bytes):
                self._show(x)
            elif type(x) in (int, float):
                self._advance(-x / 1000 * self.s.size * self.s.tz)
                if x < -200:                                 # a gap of a word space, not kerning
                    self._gap(" ")
            else:
                raise Bad("operands")

    def _advance(self, x: float) -> None:
        m = self.tm
        self.tm = (m[0], m[1], m[2], m[3], x * m[0] + m[4], x * m[1] + m[5])

    def _gap(self, what: str) -> None:
        self.flush()
        self.out.append(what)
        self.prior = None

    def _show(self, raw: bytes) -> None:
        s = self.s
        font = s.font
        if font is None:
            raise Bad("no font")
        t = _mul(self.tm, s.ctm)
        along, up = math.hypot(t[0], t[1]) * abs(s.size * s.tz), math.hypot(t[2], t[3]) * abs(s.size)
        if not (along > 0 and up > 0 and along < 1e6 and up < 1e6):
            self.doubts |= {SMALL, *font.doubts}
            return
        if min(along, up) < TINY / self.doc.unit:
            self.doubts.add(SMALL)
        if (t[0] * t[3] - t[1] * t[2]) * s.tz < 0:
            self.doubts.add(MIRRORED)
        k = 1 if s.size * s.tz > 0 else -1
        h = math.hypot(t[0], t[1])
        d = (t[0] / h * k, t[1] / h * k)
        at = _at(t, 0, s.rise)
        codes = font.codes(raw)
        self.doc.spend(len(codes) + len(s.clips))
        joined = self._place(at, d, up)
        style = (id(font), s.fill, s.stroke, s.fill_alpha, s.stroke_alpha, s.effect, s.mode, round(up, 3), d, s.clips)
        run = self.run
        if run is None or not joined or run.style != style:
            before = self.run or self.latest
            self.flush()
            h = math.hypot(t[2], t[3])
            sign = 1 if s.size > 0 else -1
            run = self.run = _Run(s.copy(), at, d, (t[2] / h * sign * up, t[3] / h * sign * up), style)
            run.after, run.why = before if joined else None, set(font.doubts)
            self.out.append(run)
        x, unit = 0.0, s.size / 1000
        for c in codes:
            ch, w = font.meaning.get(c, UNKNOWN), font.widths.get(c, font.width)
            if w and w > 0 and ch != "\xad" and all(unicodedata.category(x) in ("Cf", "Cc") and x not in "\t\r\n" for x in ch):
                ch = UNKNOWN                                 # something as wide as a letter, and the table says there is nothing to see
            if ch == UNKNOWN:
                run.why.add(LETTERS)
            if DRAWN in font.doubts:
                self._drawing(run, font, c, _mul((s.size * s.tz, 0, 0, s.size, x, s.rise), t))
            if w is None:                                    # where the next letters of the line stand is not known
                self.adrift, w = True, 500
                # a font the file does not have can be any other; and a spot is a part of the page's height: a line that goes up is in many
                if id(font) in self.doc.absent or abs(d[1]) > 0.01:
                    self.doubts.add(LETTERS)
            if self.adrift:
                run.why.add(LETTERS)
            step = (w * unit + s.tc + (s.tw if c == 32 and font.size == 1 else 0.0)) * s.tz
            if ch and not ch.isspace():
                if step * k <= 0.35 * abs(w * unit * s.tz) and w >= 0 and not (w == 0 and _attached(ch)):
                    run.why.add(OVERPRINT)
                begin = _at(t, x, s.rise)
                run.first = run.first or begin
                run.last = _at(t, x + w * unit * s.tz, s.rise)
                run.edges = [run.edges[0] or ch[0], ch[-1]]
            if s.tc * k > 0.6 * abs(s.size):
                run.parts.append(" ")                        # letters this far apart are words of their own
            run.parts.append(ch.replace("\n", " "))
            x += step
        self._advance(x)
        run.end = _at(_mul(self.tm, s.ctm), 0, s.rise)
        self.prior = (run.end, d, up)

    def _drawing(self, run: _Run, font: Font, code: int, m: tuple) -> None:
        """What the drawing of a Type3 letter covers, so that the doubt is about that place; when it cannot be told, about the page."""
        if code not in font.boxes:
            font.boxes[code] = _covers(self.doc, font, code)
        box = font.boxes[code]
        if box is None:
            self.doubts.add(DRAWN)
        elif box:
            m = _mul(font.matrix, m)
            run.drawn.append(_bounds([_at(m, x, y) for x in (box[0], box[2]) for y in (box[1], box[3])]))

    def _place(self, at: tuple, d: tuple, up: float) -> bool:
        """Whether text at ``at`` goes on exactly where the text shown last ended: if not, a new line of text begins, so two table
        cells are never joined into one number (closer than the end is kerning: "Te"), and the parts of one number in two fonts always are.
        Texts that touch without following each other in the file are found by ``_touching``."""
        if self.prior is None:
            return False
        end, way, size = self.prior
        dx, dy = at[0] - end[0], at[1] - end[1]
        along, off = dx * way[0] + dy * way[1], -dx * way[1] + dy * way[0]
        near = min(up, size)
        if abs(way[0] - d[0]) + abs(way[1] - d[1]) < 0.01 and -0.28 * near <= along <= 0.12 * near and abs(off) <= 0.05 * near:
            return True
        self._gap("\n")
        return False

    def _touching(self, run: _Run, box: tuple) -> None:
        """Other text on the same line, before, after or inside this run, that it touches without being its direct continuation: the
        page shows one word or number ("1" drawn before "500"), the file two texts. Digits count as touching over a narrow space too."""
        up = math.hypot(*run.up)
        d = run.along
        a0, a1 = sorted(p[0] * d[0] + p[1] * d[1] for p in (run.first, run.last))
        base = -run.first[0] * d[1] + run.first[1] * d[0]
        joined, r = set(), run                               # the runs it goes on from, each without a gap ("1", ".", "5")
        while (r := r.after) is not None and len(joined) < 20:
            joined.add(id(r))
        for other, _box in self.shown.near((box[0] - up, box[1] - up, box[2] + up, box[3] + up)):
            if id(other) in joined or abs(other.along[0] - d[0]) + abs(other.along[1] - d[1]) > 0.02:
                continue
            size = math.hypot(*other.up)
            off = abs(-other.first[0] * d[1] + other.first[1] * d[0] - base)
            if off > 0.7 * max(up, size):
                continue
            b0, b1 = sorted(p[0] * d[0] + p[1] * d[1] for p in (other.first, other.last))
            near, gap = min(up, size), max(a0 - b1, b0 - a1)
            meet = (other.edges[1], run.edges[0]) if a0 - b1 >= b0 - a1 else (run.edges[1], other.edges[0])
            digits = all(c.isdigit() for c in meet) or off > 0.05 * near and _power(*meet)
            if gap >= (0.4 if digits else 0.2) * near:
                continue
            if off > 0.35 * max(up, size) and not digits:
                continue                                     # a mark above or below, or another line
            if other is self.latest and a0 - b1 >= 0.12 * near and off <= 0.05 * near and not digits:
                continue                                     # a narrow space between two words in their order
            if other is self.latest and a0 - b1 >= -0.28 * near and off > 0.05 * near and not any(c.isdigit() for c in meet):
                continue                                     # an index or an exponent of a letter, in the order of the page
            for r in (run, other):
                self._spot(RAISED if digits and off > 0.05 * near else TOUCHING, r)

    def _spot(self, why: str, run: _Run) -> None:
        self.spots.append((why, run.low, run.high))

    # ------------------------------------------------------------------------------------------------ is it shown?
    def flush(self) -> None:
        """The run is over: is it on the page, in a colour one can see, and not over other text?"""
        run, self.run = self.run, None
        if run is None:
            return
        points = [(p[0] + f * run.up[0], p[1] + f * run.up[1]) for p in (run.at, run.end, run.first or run.at, run.last or run.at) for f in (-0.25, 0.9)]
        for b in run.drawn:
            points += [(b[0], b[1]), (b[2], b[3])]
        _x, run.low, _z, run.high = _bounds(points)
        for why in run.why:
            self._spot(why, run)
        if run.first is None:
            return
        s = run.s
        a = [(p[0] + f * run.up[0], p[1] + f * run.up[1]) for p in (run.first, run.last) for f in (0.08, 0.6)]       # what makes a letter or digit readable
        box = _bounds(a)
        inset = min(0.1 * math.hypot(*run.up), (box[2] - box[0]) / 4)
        box = (box[0] + inset, box[1], max(box[2] - inset, box[0] + inset + 1e-3), max(box[3], box[1] + 1e-3))
        if s.mode in (3, 7):
            self.doubts.add(HIDDEN)
            run.parts = ["\n"]
            return
        if s.mode > 3:
            self.doubts.add(MASKED)                          # its letters become a clipping area
        where = IN
        for c in s.clips:
            self.doc.spend(c.size)
            where = min(where, c.holds(box))
        if where == OUT:
            self.doubts.add(OFF_PAGE)
            run.parts = ["\n"]
            return
        if where == PART:
            self.doubts.add(CUT)
        if s.effect:
            self.doubts.add(MASKED)
        elif DRAWN not in run.why and not self._visible(run, box, math.hypot(*run.up)):
            self.doubts.add(FAINT)                           # a drawn letter paints itself: its own doubt stands
        for under, other in self.shown.near(box):
            self.doc.spend(1)
            if other[0] < box[2] and box[0] < other[2] and other[1] < box[3] and box[1] < other[3]:
                w = min(box[2], other[2]) - max(box[0], other[0])
                if w > min(0.15 * math.hypot(*run.up), 0.25 * min(box[2] - box[0], other[2] - other[0])):        # a point is narrow
                    self._spot(OVERPRINT, run)
                    self._spot(OVERPRINT, under)
        self._order(run, box)
        self._touching(run, box)
        self.shown.add(box, (run, box))
        self.latest = run

    def _order(self, run: _Run, box: tuple) -> None:
        """Whether the run stands where the file shows it: a digit put later into the gap before "5" makes "15" of it, and the text
        says "5 1". Text close beside the run must be the text shown just before it, and stand before it."""
        up = math.hypot(*run.up)
        (x, y), (dx, dy) = run.first, run.along
        words = "".join(run.parts).strip()
        left: tuple | None = None                            # (its end, the run, whether it matters): the nearest one before this run
        for other, _box in self.shown.near((box[0] - up, box[1] - up, box[2] + up, box[3] + up)):
            self.doc.spend(1)
            size = max(up, math.hypot(*other.up))
            off = abs((other.first[1] - y) * dx - (other.first[0] - x) * dy)
            if other.along[0] * dx + other.along[1] * dy < 0.99 or off > 0.7 * size:
                continue
            start, end = ((p[0] - x) * dx + (p[1] - y) * dy for p in (other.first, other.last))
            theirs = "".join(other.parts).strip()
            after = start - ((run.last[0] - x) * dx + (run.last[1] - y) * dy)
            raised = off > 0.25 * size                       # an exponent or an index: it matters between digits (RAISED)
            if -0.3 * size < after <= 0.5 * size and start > 0 and not (raised and not _power(words[-1:], theirs[:1])):
                self._spot(ORDER, run)
            if -0.5 * size <= end < 0.3 * size and start < 0 and (left is None or end >= left[0]):
                left = (end, other, not raised or _power(theirs[-1:], words[:1]))
        if left is not None and left[2] and left[1] is not self.latest:
            self._spot(ORDER, run)

    def _between(self) -> None:
        """Two texts of one line that follow each other in the file, with a third on that line between them, however wide the gaps are:
        the file says "approval is needed" and the page "approval is not needed". Whether the third was shown before or after them."""
        runs = [x for x in self.out if isinstance(x, _Run) and x.first is not None and x.parts != ["\n"]]
        for a, b in zip(runs, runs[1:]):
            (dx, dy), size = a.along, max(math.hypot(*a.up), math.hypot(*b.up))
            if b.along[0] * dx + b.along[1] * dy < 0.99:
                continue

            def place(p: tuple) -> tuple[float, float]:
                return (p[0] - a.last[0]) * dx + (p[1] - a.last[1]) * dy, (p[1] - a.last[1]) * dx - (p[0] - a.last[0]) * dy

            gap, off = place(b.first)
            if gap <= 0 or abs(off) > 0.7 * size:
                continue
            side = [(p[0] + f * a.up[0], p[1] + f * a.up[1]) for p in (a.last, b.first) for f in (-0.7, 0.9)]
            for other, _box in self.shown.near(_bounds(side)):
                self.doc.spend(1)
                if other is a or other is b or other.along[0] * dx + other.along[1] * dy < 0.99:
                    continue
                (start, rise), (end, _) = place(other.first), place(other.last)
                text = "".join(other.parts).strip()
                raised = min(abs(rise), abs(rise - off)) > 0.25 * size
                if min(end, gap) - max(start, 0.0) < 0.5 * (end - start) or abs(rise) > 0.7 * size or raised and len(text) < 3 and not (
                        _power(a.edges[1], text[:1]) or _power(text[-1:], b.edges[0])):
                    continue                                 # beside them, on another line, or the mark of a footnote
                for x in (a, b, other):
                    self._spot(ORDER, x)

    def _visible(self, run: _Run, box: tuple, up: float) -> bool:
        """Whether the text has another colour than everything it can stand on: the page (white) and what was painted there before."""
        s = run.s
        if s.altered:
            return False
        width = s.line * math.sqrt(abs(s.ctm[0] * s.ctm[3] - s.ctm[1] * s.ctm[2]))
        if s.mode in (1, 5) and (s.dash or width < 0.1):     # outlines in pieces, or too thin to be seen
            return False
        under, wide = [], box[2] - box[0]
        for area, clips, colour, alpha in reversed(self.paints.near(box)):
            got = self._holds(area, clips, box)
            if got == OUT:
                continue
            if got == PART and (isinstance(area, _Stroke) or area.box[3] - area.box[1] <= 0.5 * (box[3] - box[1])) \
                    and min(area.box[2], box[2]) - max(area.box[0], box[0]) >= 0.5 * wide:
                self._spot(STRUCK, run)
            under.append((got, colour, alpha))
            if got == IN and alpha == 1.0 and colour is not None:
                break
        grounds: set = {(1.0, 1.0, 1.0)}
        for got, colour, alpha in reversed(under):
            if colour is None:
                return False
            new = {_blend(colour, alpha, g) for g in grounds}
            grounds = new if got == IN else grounds | new
            if len(grounds) > 64:
                return False
        if s.mode in (2, 6) and width > 0.03 * up and not (
                s.stroke is not None and all(_contrast(_blend(s.stroke, s.stroke_alpha, g), g) >= CONTRAST for g in grounds)):
            return False                                     # an outline in the colour of the ground eats the letter
        inks = [(s.fill, s.fill_alpha)] * (s.mode in (0, 2, 4, 6)) + [(s.stroke, s.stroke_alpha)] * (s.mode in (1, 2, 5, 6))
        return any(ink is not None and all(_contrast(_blend(ink, alpha, g), g) >= CONTRAST for g in grounds) for ink, alpha in inks)


def _power(last: str, first: str) -> bool:
    """Whether a letter raised or lowered beside a digit makes another number of it: 10 and a raised 2 or -3."""
    return last.isdigit() and (first.isdigit() or first != "" and first in "+-\u2212\u2013")


def _covers(doc: Document, font: Font, code: int) -> tuple | None:
    """The box, in glyph space, of everything the drawing of a Type3 letter can paint (control points and line widths included): () for a
    letter without a drawing, None when the drawing does more than paint paths and pictures."""
    if code not in font.glyphs:
        return ()
    if not isinstance(s := font.glyphs[code], Stream):
        return None
    lx, args, m, saved, points, wide = Lexer(doc.decode(s)), [], _IDENTITY, [], [], 1.0
    while (t := lx.next()) is not None:
        doc.spend(3)
        if not isinstance(t, Op):
            args.append(t)
            continue
        if t in ("m", "l", "c", "v", "y"):
            n = _numbers(args, len(args))
            points += [_at(m, n[i], n[i + 1]) for i in range(0, len(n) - 1, 2)]
        elif t == "re":
            x, y, w, h = _numbers(args, 4)
            points += [_at(m, *q) for q in ((x, y), (x + w, y), (x + w, y + h), (x, y + h))]
        elif t == "cm":
            m = _mul(tuple(_numbers(args, 6)), m)
        elif t == "q":
            saved.append(m)
        elif t == "Q" and saved:
            m = saved.pop()
        elif t == "w":
            wide = max(wide, abs(_numbers(args, 1)[0]))
        elif t in ("Do", "BI"):
            if t == "Do":
                d = doc.get(font.resources.get("XObject")) if isinstance(font.resources, dict) else None
                x = doc.get(d.get(str(args[-1]))) if isinstance(d, dict) and args else None
                if not isinstance(x, Stream) or x.d.get("Subtype") != "Image":
                    return None
            else:
                end = _EI.search(lx.b, lx.i)
                if end is None:
                    return None
                lx.i = end.end()
            points += [_at(m, *q) for q in ((0, 0), (1, 0), (1, 1), (0, 1))]
        elif t not in _DRAWS:
            return None
        if t in ("S", "s", "B", "B*", "b", "b*") and points:
            edge = wide * 10 * max(1.0, *(abs(x) for x in m[:4]))      # mitred corners reach ten line widths
            b = _bounds(points)
            points = [(b[0] - edge, b[1] - edge), (b[2] + edge, b[3] + edge)]
        args = []
    return _bounds(points) if points else ()


_DRAWS = {"d0", "d1", "h", "f", "F", "f*", "S", "s", "B", "B*", "b", "b*", "n", "W", "W*", "g", "G", "rg", "RG", "k", "K", "J", "j", "M", "d", "i", "ri", "Q"}


def _attached(ch: str) -> bool:
    return all(unicodedata.category(c)[0] in "MC" for c in ch)


def _set(name: str, scale: float = 1.0):
    def f(page: _Page, a: list, _r: dict) -> None:
        setattr(page.s, name, _numbers(a, 1)[0] * scale)
    return f


def _device(space: str, stroke: bool):
    def f(page: _Page, a: list, r: dict) -> None:
        setattr(page.s, ("stroke" if stroke else "fill") + "_space", space)
        page._colour(a, r, stroke, space)
    return f


def _clip(even_odd: bool):
    def f(page: _Page, _a: list, _r: dict) -> None:
        page.clip_next = even_odd
    return f


_OPERATORS = {
    "q": _Page._save, "Q": _Page._restore, "cm": _Page._cm, "gs": _Page._gs, "d": _Page._d, "w": _set("line"), "m": _Page._m, "l": _Page._l, "c": _Page._c,
    "v": lambda p, a, r: p._c(a, r, "v"), "y": lambda p, a, r: p._c(a, r, "y"), "h": _Page._h, "re": _Page._re, "W": _clip(False), "W*": _clip(True),
    **{op: (lambda p, a, r, op=op: p._paint(op)) for op in ("f", "F", "f*", "B", "B*", "b", "b*", "S", "s", "n")},
    "sh": _Page._shade, "Do": _Page._do, "BDC": _Page._marked, "BMC": _Page._marked,
    **{op: _device(space, stroke) for op, space, stroke in (("g", "DeviceGray", False), ("G", "DeviceGray", True), ("rg", "DeviceRGB", False),
                                                            ("RG", "DeviceRGB", True), ("k", "DeviceCMYK", False), ("K", "DeviceCMYK", True))},
    "cs": lambda p, a, r: p._space(a, r, False), "CS": lambda p, a, r: p._space(a, r, True),
    **{op: (lambda p, a, r, stroke=stroke: p._colour(a, r, stroke)) for op, stroke in (("sc", False), ("scn", False), ("SC", True), ("SCN", True))},
    "BT": _Page._bt, "Tf": _Page._tf, "Td": _Page._td, "TD": _Page._big_td, "Tm": _Page._set_tm,
    "T*": lambda p, a, r: p._td([0, -p.s.tl], r), "Tj": _Page._tj, "'": _Page._next_line, '"': _Page._next_line_spaced, "TJ": _Page._big_tj,
    "Tc": _set("tc"), "Tw": _set("tw"), "Tz": _set("tz", 0.01), "TL": _set("tl"), "Ts": _set("rise"), "Tr": _set("mode"),
}
_IGNORED = {"ET", "EMC", "MP", "DP", "ri", "i", "J", "j", "M"}      # they change neither what is shown nor where


class _Pages(Document):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.ops, self.unit, self.fonts = MAX_OPS, 1.0, {}
        self.absent: set[int] = set()

    def spend_op(self, n: int = 1) -> None:
        self.ops -= n
        if self.ops < 0:
            raise Limit("too much content")

    def font(self, f: Any) -> Font:
        key = f if isinstance(f, Ref) else id(f)             # a font written into the resources: kept with it, so the id stays its own
        if key not in self.fonts:
            self.spend(FORM_OPS)
            self.fonts[key] = (f, read_font(self, f))
            if not isinstance(self.get(f), dict):
                self.absent.add(id(self.fonts[key][1]))      # nothing in the file describes it
        return self.fonts[key][1]

    def pages(self) -> Iterator[dict]:
        """The pages in document order, each with what it inherits (Resources, MediaBox, CropBox). A viewer finds its way by Type, Kids,
        Count and Parent, each by another of them: a tree in which they contradict each other shows other pages in another viewer."""
        root = self.get(self.trailer["Root"])
        if not isinstance(root, dict):
            raise Bad("no catalogue")
        seen, count, stack = set(), 0, [(root.get("Pages"), {}, None)]
        while stack:
            ref, inherited, parent = stack.pop()
            if isinstance(parent, int):                      # the pages below a node are over: ``ref`` is their stated count
                if ref != count - parent:
                    raise Bad("page tree: a count that is not the number of pages")
                continue
            if isinstance(ref, Ref):
                if ref in seen:
                    raise Bad("page tree loop")
                seen.add(ref)
            node = self.get(ref)
            if not isinstance(node, dict):
                raise Bad("page tree")
            up, kind, kids = node.get("Parent"), self.get(node.get("Type")), self.get(node.get("Kids"))
            if up is not None and up != parent or up is None and inherited:
                raise Bad("page tree: a node that names another parent")
            if kind not in (None, "Pages" if isinstance(kids, list) else "Page") or "Kids" in node and not isinstance(kids, list):
                raise Bad("page tree: a page with kids, or a node without them")
            inherited = {**inherited, **{k: node[k] for k in ("Resources", "MediaBox", "CropBox") if self.get(node.get(k)) is not None}}
            if isinstance(kids, list):
                stack += [(self.get(node.get("Count")), {}, count), *((k, inherited, ref) for k in reversed(kids))]
                continue
            count += 1
            if count > MAX_PAGES:
                raise Limit("too many pages")
            yield {**node, **inherited}

    def box(self, page: dict) -> tuple | None:
        """The part of the page a viewer shows: its media box, within its crop box."""
        got = []
        for k in ("MediaBox", "CropBox"):
            v = self.get(page.get(k))
            if v is None:
                continue
            v = [self.get(x) for x in v] if isinstance(v, list) else []
            if len(v) != 4 or any(type(x) not in (int, float) for x in v):
                return None
            got.append((min(v[0], v[2]), min(v[1], v[3]), max(v[0], v[2]), max(v[1], v[3])))
        if "MediaBox" not in page:
            return None
        b = got[0] if len(got) == 1 else (*map(max, got[0][:2], got[1][:2]), *map(min, got[0][2:], got[1][2:]))
        return b if b[2] - b[0] > 1 and b[3] - b[1] > 1 else None

    def beside_the_pages(self) -> list[str]:
        """What the document holds that its pages do not show."""
        root = self.get(self.trailer["Root"])
        names, form = self.get(root.get("Names")), self.get(root.get("AcroForm"))
        out = []
        if self.get(root.get("Collection")) is not None or self.get(root.get("AF")) or \
                isinstance(names, dict) and self.get(names.get("EmbeddedFiles")) is not None:
            out.append("the file carries attachments, which are not read")
        if isinstance(form, dict) and self.get(form.get("XFA")) is not None:
            out.append("the file is a dynamic form, whose fields are not read")
        return out


def _where(pages: list[int]) -> str:
    return f"page{'s' if len(pages) > 1 else ''} {', '.join(map(str, pages[:5]))}" + (f" and {len(pages) - 5} more" if len(pages) > 5 else "")


def read_pdf(data: bytes) -> Reading:
    """The text of the document's pages, where its lines stand, and every doubt about it with its place (module docstring). The caller
    that serves others runs it in a process of its own (asmh.arch.source_host): the bounds here are on work, not on time."""
    at = data[:1024].find(b"%PDF-")
    if at < 0:
        return Reading(None, ("not a PDF file",))
    try:
        doc, texts, lines, spots, size = _Pages(data[at:]), [], [], [], 0
        for n, page in enumerate(doc.pages(), 1):
            box, res, unit = doc.box(page), doc.get(page.get("Resources")), doc.get(page.get("UserUnit"))
            if box is None:
                spots.append((MISSING, n, None, None))       # without a page size nothing says what is on the page
                continue
            doc.unit = float(unit) if isinstance(unit, (int, float)) and unit > 0 else 1.0
            p = _Page(doc, page, res if isinstance(res, dict) else {}, box)
            for text, low, high in p.lines():
                texts.append(text)
                lines.append((n, low, high))
                size += len(text) + 1
            if size > MAX_CHARS:
                raise Limit("too much text")
            places = dict.fromkeys(p.spots)
            if len(places) > MAX_SPOTS:                      # doubts all over the page are doubts about the page
                places = dict.fromkeys((d, None, None) for d, _low, _high in places)
            spots += [(d, n, None, None) for d in sorted(p.doubts)] + [(d, n, low, high) for d, low, high in places]
        where: dict[str, list[int]] = {}
        for d, n, _low, _high in spots:
            if n not in where.setdefault(d, []):
                where[d].append(n)
        text, whole = "\n".join(texts), doc.beside_the_pages()
        whole += [] if text.strip() else [NO_TEXT]
        doubts = [f"{d} ({_where(v)})" for d, v in sorted(where.items(), key=lambda x: (x[1][0], x[0]))] + whole
        return Reading(text, tuple(doubts), tuple(lines), (*((d, 0, None, None) for d in whole), *spots))
    except (Bad, RecursionError, OverflowError, ValueError, KeyError, TypeError, IndexError, AttributeError, ZeroDivisionError) as e:
        return Reading(None, ("the file cannot be read as a PDF" + (f": {e}" if isinstance(e, Bad) else ""),))


__all__ = ["Reading", "read_pdf"]
