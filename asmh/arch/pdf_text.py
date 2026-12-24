"""Text of a PDF file, by the controller itself (S2.4.1; LLD C10.2, FR-AC-05): no model, no dependency.

``read_pdf(data)`` gives a :class:`Reading`: the text the document's pages show, one after the other, and the ``doubts``, every reason
why the pages show more, less or other than that text. The reading is certain (C10.2: confidence 1.0) only with a text and no doubt;
a caller that uses the text without the doubts states more than was read. ``text`` is None when the file itself cannot be read
(asmh.arch.pdf_file: objects come from the cross-reference information only, or the file is refused).

Read: the page tree, page contents and the form XObjects they paint (own Matrix, BBox, Resources), the text operators with their
position, colour, clipping and what is painted before and after them. Left out of the text, with a doubt: text the page does not
show at all (render modes 3 and 7, outside the page box or a clipping path). Kept, with a doubt: text that may not be readable
(colour of its background, painted over, struck through, cut by a clip, under 3 points, printed over other text, mirrored), letters
whose meaning is not known (U+FFFD) and text that stands close beside other text of its line in another order than the file shows them.
Not read, with a doubt: pictures, annotations that show something, optional content, patterns, soft masks (their group can show text),
drawings that are more than lines, boxes and ovals, attachments, dynamic forms, content that is missing or cannot be decoded. A page
tree whose nodes contradict each other (a page with kids, a wrong count or parent) is refused: viewers show different pages of it.

NOT detected, so a certain reading rests on it:
* a font file whose glyph shapes are other characters than the font's own tables say (asmh.arch.pdf_fonts). C10.2 asks for
  confirmation where extraction has an ERROR RATE (a model's description of a picture). The character table is the file's own statement
  of its text, the one every viewer copies, searches and reads aloud; a table that lies is made on purpose, by who commits the source,
  who could as well state another limit openly. Asking about it would ask about every PDF with an embedded font. So: 1.0, and stated here;
* letters drawn from separate lines, boxes or ovals only ("l", "0", a pixel font), and what lines, boxes and arrows between texts mean;
* the order in which texts that stand apart are read (columns, table cells, more than half a letter height between them): it is the
  file's order;
* what a script of the file would change, or a viewer adds that is not in the file.

It reads untrusted bytes: nothing is executed; nesting, object count, decoded size and work are bounded (beyond: no text)."""
from __future__ import annotations

import math
import re
import unicodedata
from functools import lru_cache
from typing import Any, Iterator, NamedTuple

from asmh.arch.pdf_file import Bad, Document, Lexer, Limit, Name, Op, Ref, Stream
from asmh.arch.pdf_fonts import UNKNOWN, Font, read_font

MAX_PAGES, MAX_OPS, MAX_WORK = 5_000, 5_000_000, 20_000_000
MAX_NESTED, FORM_OPS = 20, 200            # forms inside forms; what painting one form counts for, whatever it holds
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
MASKED = "text under a transparency effect this reader does not compute"
SOFT_MASK = "something painted through a soft mask, whose own content is not read"
ORDER = "text placed beside other text in another order than the file shows them"


class Reading(NamedTuple):
    """What a source file says, as far as the controller can read it: the text (None: none), and why it may not be all or right."""
    text: str | None
    doubts: tuple[str, ...] = ()

    @property
    def certain(self) -> bool:
        return self.text is not None and not self.doubts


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
    """Boxes of one page by place, so that only the near ones are compared. Everything outside the page is clamped to its edge."""

    def __init__(self, box: tuple) -> None:
        self.x, self.y, self.w, self.h = box[0], box[1], (box[2] - box[0]) / GRID, (box[3] - box[1]) / GRID
        self.cells: dict[tuple[int, int], list] = {}
        self.items: list = []

    def _span(self, b: tuple) -> Iterator[tuple[int, int]]:
        def k(v: float, o: float, s: float) -> int:
            return int(max(0.0, min(GRID - 1.0, (v - o) / s)))
        return ((i, j) for i in range(k(b[0], self.x, self.w), k(b[2], self.x, self.w) + 1)
                for j in range(k(b[1], self.y, self.h), k(b[3], self.y, self.h) + 1))

    def add(self, b: tuple, item: Any) -> None:
        for c in self._span(b):
            self.cells.setdefault(c, []).append(len(self.items))
        self.items.append(item)

    def near(self, b: tuple) -> list:
        return [self.items[i] for i in sorted({i for c in self._span(b) for i in self.cells.get(c, ())})]


class _State:
    """The graphics state; a colour is RGB in 0..1, None when this reader cannot tell it. ``copy`` is what ``q`` keeps."""

    def __init__(self) -> None:
        self.ctm, self.clips = _IDENTITY, ()
        self.fill = self.stroke = (0.0, 0.0, 0.0)
        self.fill_space = self.stroke_space = "DeviceGray"
        self.tile = False                                    # the fill is a pattern that paints content of its own
        self.fill_alpha = self.stroke_alpha = 1.0
        self.mask = self.blend = False                       # a soft mask, a blend mode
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
        self.out: list = []
        self.s, self.saved = _State(), []
        self.page = _Area([[(box[0], box[1]), (box[2], box[1]), (box[2], box[3]), (box[0], box[3])]])
        self.s.clips = (self.page,)
        self.paints, self.shown = _Grid(box), _Grid(box)     # what is painted, the boxes of the text shown
        self.path: list[list[tuple]] = []
        self.clip_next: bool | None = None
        self.tm = self.tlm = _IDENTITY
        self.run: _Run | None = None
        self.prior: tuple | None = None                      # (end, along, size, last letter) of the text shown last
        self.before: _Run | None = None                      # the run that ended last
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
        self._content(b"\n".join(body), resources)
        self.flush()
        self._annotations(node)

    def text(self) -> str:
        return "".join(x if isinstance(x, str) else "".join(x.parts) for x in self.out)

    def _annotations(self, node: dict) -> None:
        got = self.doc.get(node.get("Annots"))
        if got is None and node.get("Annots") is not None:
            self.doubts.add(MISSING)
        for a in got if isinstance(got, list) else ():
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
                if not isinstance(t, Op) or t == "null":
                    args.append(t)
                    continue
                self.doc.spend_op()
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
        for key, v in g.items():
            v = self.doc.get(v)
            if key in ("ca", "CA") and isinstance(v, (int, float)):
                setattr(self.s, "fill_alpha" if key == "ca" else "stroke_alpha", min(1.0, max(0.0, float(v))) * self.group_alpha)
            elif key == "SMask":                             # each stays until it is set again, whatever else a later state sets
                self.s.mask = v != "None"
            elif key == "BM":
                self.s.blend = (self.doc.get(v[0]) if isinstance(v, list) and v else v) not in ("Normal", "Compatible")
            elif key == "LW" and isinstance(v, (int, float)):
                self.s.line = float(v)
            elif key == "Font" and isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)):
                self.s.font, self.s.size = self.doc.font(v[0]), float(v[1])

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
        colour = None if self.s.effect else colour
        for run, box in self.shown.near(area.box):
            if self._holds(area, self.s.clips, box) != OUT:
                self.doubts.add(COVERED)
                break
        self.paints.add(area.box, (area, self.s.clips, colour, alpha))

    def _holds(self, area: _Area, clips: tuple, box: tuple) -> int:
        self.doc.spend(area.size)
        got = area.holds(box)
        for c in clips if got != OUT else ():
            self.doc.spend(c.size)
            got = min(got, c.holds(box))
        return got

    def _shade(self, _a: list, _r: dict) -> None:
        self.flush()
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
            tile = isinstance(p, Stream) or not isinstance(p, dict)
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
        size = {"DeviceGray": 1, "G": 1, "CalGray": 1, "DeviceRGB": 3, "RGB": 3, "CalRGB": 3, "DeviceCMYK": 4, "CMYK": 4}.get(name)
        if size is not None:
            v = v if v is not None else [0.0, 0.0, 0.0, 1.0] if size == 4 else [0.0] * size
            if len(v) != size:
                return None
            v = [min(1.0, max(0.0, float(x))) for x in v]
            return tuple(v * 3) if size == 1 else tuple(v) if size == 3 else tuple((1 - x) * (1 - v[3]) for x in v[:3])
        if name == "Separation" and len(more) == 3 and v and len(v) == 1:
            if self.doc.get(more[0]) in ("Black", "All"):
                return (1.0 - min(1.0, max(0.0, float(v[0]))),) * 3
            f = self.doc.get(more[2])
            if isinstance(f, dict) and self.doc.get(f.get("FunctionType")) == 2:
                c0, c1, n = (self.doc.get(f.get(k, d)) for k, d in (("C0", [0.0]), ("C1", [1.0]), ("N", 1)))
                if isinstance(c0, list) and isinstance(c1, list) and len(c0) == len(c1) and isinstance(n, (int, float)) and n > 0 \
                        and all(type(x) in (int, float) for x in c0 + c1):
                    t = min(1.0, max(0.0, float(v[0]))) ** n
                    return self._rgb(more[1], [p + t * (q - p) for p, q in zip(c0, c1)], depth + 1)
        return None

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
        tm, path = (self.tm, self.tlm), self.path
        grouped = self.doc.get(x.d.get("Group")) is not None
        alpha = self.s.fill_alpha if grouped else self.group_alpha
        if grouped:
            self.s.stroke_alpha = alpha                       # a group starts opaque and is painted with the alpha of its caller
        self.s.ctm = _mul(m, self.s.ctm)
        self.s.clips += (_Area([[_at(self.s.ctm, *q) for q in ((box[0], box[1]), (box[2], box[1]), (box[2], box[3]), (box[0], box[3]))]]),)
        self.forms.append((x, len(self.saved), alpha))
        self.path = []
        self._content(body, res if isinstance(res, dict) else r)
        self.forms.pop()
        self.s = self.saved.pop()
        (self.tm, self.tlm), self.path = tm, path

    def _marked(self, a: list, _r: dict) -> None:
        if a and a[0] == "OC":
            self.doubts.add(OPTIONAL)

    # ---- text
    def _bt(self, _a: list, _r: dict) -> None:
        self.tm = self.tlm = _IDENTITY

    def _tf(self, a: list, r: dict) -> None:
        if len(a) < 2:
            raise Bad("operands")
        self.s.size = float(_numbers(a, 1)[0])
        d = self.doc.get(r.get("Font"))
        self.s.font = self.doc.font(d.get(str(a[-2])) if isinstance(d, dict) else None)

    def _td(self, a: list, _r: dict) -> None:
        x, y = _numbers(a, 2)
        m = self.tlm
        self.tm = self.tlm = (m[0], m[1], m[2], m[3], x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5])

    def _big_td(self, a: list, r: dict) -> None:
        self.s.tl = -_numbers(a, 1)[0]
        self._td(a, r)

    def _set_tm(self, a: list, _r: dict) -> None:
        self.tm = self.tlm = tuple(_numbers(a, 6))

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
        if font.doubts:
            self.doubts |= font.doubts
        t = _mul(self.tm, s.ctm)
        along, up = math.hypot(t[0], t[1]) * abs(s.size * s.tz), math.hypot(t[2], t[3]) * abs(s.size)
        if not (along > 0 and up > 0 and along < 1e6 and up < 1e6):
            self.doubts.add(SMALL)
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
        joined = self._place(at, d, up, font.meaning.get(codes[0], "") if codes else "")
        style = (id(font), s.fill, s.stroke, s.fill_alpha, s.stroke_alpha, s.effect, s.mode, round(up, 3), d, s.clips)
        run = self.run
        if run is None or not joined or run.style != style:
            self.flush()
            h = math.hypot(t[2], t[3])
            sign = 1 if s.size > 0 else -1
            run = self.run = _Run(s.copy(), at, d, (t[2] / h * sign * up, t[3] / h * sign * up), style)
            self.out.append(run)
        x, unit, last = 0.0, s.size / 1000, ""
        for c in codes:
            ch, w = font.meaning.get(c, UNKNOWN), font.widths.get(c, font.width)
            if ch == UNKNOWN:
                self.doubts.add(LETTERS)
            if w is None:
                self.doubts.add(LETTERS)                     # no width: where the next letters stand is not known
                w = 500
            step = (w * unit + s.tc + (s.tw if c == 32 and font.size == 1 else 0.0)) * s.tz
            if ch and not ch.isspace():
                if step * k <= 0.35 * abs(w * unit * s.tz) and w >= 0 and not (w == 0 and _attached(ch)):
                    self.doubts.add(OVERPRINT)
                begin = _at(t, x, s.rise)
                run.first = run.first or begin
                run.last = _at(t, x + w * unit * s.tz, s.rise)
            if s.tc * k > 0.6 * abs(s.size):
                run.parts.append(" ")                        # letters this far apart are words of their own
            run.parts.append(ch)
            last = ch or last
            x += step
        self._advance(x)
        run.end = _at(_mul(self.tm, s.ctm), 0, s.rise)
        self.prior = (run.end, d, up, last[-1:])

    def _place(self, at: tuple, d: tuple, up: float, first: str) -> bool:
        """Whether text at ``at`` goes on exactly where the text shown last ended: if not, a new line of text begins, so two table
        cells are never joined into one number (closer than the end is kerning: "Te"), and the parts of one number in two fonts always are."""
        if self.prior is None:
            return False
        end, way, size, last = self.prior
        dx, dy = at[0] - end[0], at[1] - end[1]
        along, off = dx * way[0] + dy * way[1], -dx * way[1] + dy * way[0]
        near = min(up, size)
        if abs(way[0] - d[0]) + abs(way[1] - d[1]) < 0.01 and -0.28 * near <= along <= 0.12 * near and abs(off) <= 0.05 * near:
            return True
        if 0.05 * near < abs(off) <= 0.7 * max(up, size) and abs(along) <= 0.3 * near and _power(last, first):
            self.doubts.add(RAISED)
        self._gap("\n")
        return False

    # ------------------------------------------------------------------------------------------------ is it shown?
    def flush(self) -> None:
        """The run is over: is it on the page, in a colour one can see, and not over other text?"""
        run, self.run = self.run, None
        if run is None or run.first is None:
            return
        before, self.before = self.before, run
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
        elif not self._visible(s, box):
            self.doubts.add(FAINT)
        for _run, other in self.shown.near(box):
            self.doc.spend(1)
            if other[0] < box[2] and box[0] < other[2] and other[1] < box[3] and box[1] < other[3]:
                w = min(box[2], other[2]) - max(box[0], other[0])
                if w > min(0.15 * math.hypot(*run.up), 0.25 * min(box[2] - box[0], other[2] - other[0])):        # a point is narrow
                    self.doubts.add(OVERPRINT)
                    break
        self._order(run, box, before)
        self.shown.add(box, (run, box))

    def _order(self, run: _Run, box: tuple, before: _Run | None) -> None:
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
                self.doubts.add(ORDER)
            if -0.5 * size <= end < 0.3 * size and start < 0 and (left is None or end >= left[0]):
                left = (end, other, not raised or _power(theirs[-1:], words[:1]))
        if left is not None and left[2] and left[1] is not before:
            self.doubts.add(ORDER)

    def _visible(self, s: _State, box: tuple) -> bool:
        """Whether the text has another colour than everything it can stand on: the page (white) and what was painted there before."""
        under, wide = [], box[2] - box[0]
        for area, clips, colour, alpha in reversed(self.paints.near(box)):
            got = self._holds(area, clips, box)
            if got == OUT:
                continue
            if got == PART and (isinstance(area, _Stroke) or area.box[3] - area.box[1] <= 0.5 * (box[3] - box[1])) \
                    and min(area.box[2], box[2]) - max(area.box[0], box[0]) >= 0.5 * wide:
                self.doubts.add(STRUCK)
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
        inks = [(s.fill, s.fill_alpha)] * (s.mode in (0, 2, 4, 6)) + [(s.stroke, s.stroke_alpha)] * (s.mode in (1, 2, 5, 6))
        return any(ink is not None and all(_contrast(_blend(ink, alpha, g), g) >= CONTRAST for g in grounds) for ink, alpha in inks)


def _power(last: str, first: str) -> bool:
    """Whether a letter raised or lowered beside a digit makes another number of it: 10 and a raised 2 or -3."""
    return last.isdigit() and (first.isdigit() or first != "" and first in "+-\u2212\u2013")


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
    "q": _Page._save, "Q": _Page._restore, "cm": _Page._cm, "gs": _Page._gs, "w": _set("line"), "m": _Page._m, "l": _Page._l, "c": _Page._c,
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
_IGNORED = {"ET", "EMC", "MP", "DP", "ri", "i", "d", "J", "j", "M"}      # they change neither what is shown nor where


class _Pages(Document):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.ops, self.work, self.unit, self.fonts = MAX_OPS, MAX_WORK, 1.0, {}

    def spend_op(self, n: int = 1) -> None:
        self.ops -= n
        if self.ops < 0:
            raise Limit("too much content")

    def spend(self, n: int) -> None:
        self.work -= n + 1
        if self.work < 0:
            raise Limit("too much content")

    def font(self, f: Any) -> Font:
        if not isinstance(f, Ref):
            return read_font(self, f)
        if f not in self.fonts:
            self.fonts[f] = read_font(self, f)
        return self.fonts[f]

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


@lru_cache(maxsize=4)                      # a compilation and a context ask for the same file again
def read_pdf(data: bytes) -> Reading:
    """The text of the document's pages and every doubt about it (module docstring)."""
    at = data[:1024].find(b"%PDF-") 
    if at < 0:
        return Reading(None, ("not a PDF file",))
    try:
        doc, texts, where = _Pages(data[at:]), [], {}
        for n, page in enumerate(doc.pages(), 1):
            box, res, unit = doc.box(page), doc.get(page.get("Resources")), doc.get(page.get("UserUnit"))
            if box is None:
                where.setdefault(MISSING, []).append(n)      # without a page size nothing says what is on the page
                continue
            doc.unit = float(unit) if isinstance(unit, (int, float)) and unit > 0 else 1.0
            p = _Page(doc, page, res if isinstance(res, dict) else {}, box)
            texts.append(p.text())
            for d in p.doubts:
                where.setdefault(d, []).append(n)
        doubts = [f"{d} ({_where(v)})" for d, v in sorted(where.items(), key=lambda x: (x[1][0], x[0]))] + doc.beside_the_pages()
        text = "\n".join(texts)
        return Reading(text, tuple(doubts if text.strip() else [*doubts, NO_TEXT]))
    except (Bad, RecursionError, OverflowError, ValueError, KeyError, TypeError, IndexError, AttributeError, ZeroDivisionError) as e:
        return Reading(None, ("the file cannot be read as a PDF" + (f": {e}" if isinstance(e, Bad) else ""),))


__all__ = ["Reading", "read_pdf"]
