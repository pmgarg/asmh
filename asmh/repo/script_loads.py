"""What a script or a page loads: the files its text names, and the places where it can load one that the text does not name.

Read from the syntax tree, so a comment, a text or a word that looks like an import is none (V-YB-02). Only what is certain is named: a place
that loads something by a name put together at run time is reported with its line, never guessed. Not looked into: code that a program puts
together as text and then runs (`eval`, `Function`, a worker made from such a text), as the text of a program cannot show what it says, and
files that it loads through a function of another library, but for `System.import` and jQuery's `getScript`, or one whose own name is put together."""
from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Iterator

MODULE, ADDRESS = "module", "address"      # named from the file's own place | an address a browser asks the server for
# modules of a JavaScript runtime that start programs, load by any name or run code apart
OPEN_MODULES = frozenset(("child_process", "module", "cluster", "vm", "worker_threads", "inspector"))
_HOSTS = frozenset(("Deno", "Bun"))
_WORKERS = frozenset(("Worker", "SharedWorker"))
_AMD = frozenset(("require", "exports", "module"))                          # what an AMD loader itself hands over
_REGISTERS = frozenset(("register", "addModule"))                       # navigator.serviceWorker.register(..), audioWorklet.addModule(..)
_META = frozenset(("url", "env", "hot", "dirname", "filename", "main"))    # import.meta members that load nothing
_LOADERS = re.compile(rb"\b(?:import|require|importScripts|Worker|SharedWorker)\b")
_WORTH_READING = re.compile(r"import|export|require|define|Worker|worklet|Deno|Bun|createElement|<script|getBuiltinModule|getScript|binding|dlopen|\\u", re.I)
_ASKED = re.compile(r"typeof\s*\(?\s*(?:require|module|exports|define)\b")
_CALLS = re.compile(r"\b(?:import|require|importScripts|(?:Shared)?Worker)\s*\(")            # a loader called, and not the word alone
_BOUND = re.compile(r"[@:#].+|(?:v|x|on|bind|ng)[-:].+")                                # an attribute whose value a page library runs as code
_WEB = re.compile(r"(?:https?:)?//[^/?#\s]+[/?#]", re.I)                       # an address whose host the text states
_GLOBAL = frozenset(("window", "self", "globalThis", "global"))
# the words at a place that `_Reader.node` judges: only the parts of the tree that hold one are visited
_WORDS = re.compile(rb"\b(?:import|export|require|define|importScripts|Worker|SharedWorker|Deno|Bun|createElement|createElementNS|createObjectURL|src|href|setAttribute|"
                    rb"register|addModule|getBuiltinModule|binding|_linkedBinding|dlopen|write|writeln|getScript|assign)\b|\\u|\b(?:window|self|globalThis|global)\s*\[")
MAX_WORK = 60_000_000                                                   # bytes looked at in one text: about 40 MB of an ordinary library
_NAMES = frozenset(("identifier", "shorthand_property_identifier_pattern"))
# above a name: it gets a value there that this file does not state
_GIVES = frozenset(("formal_parameters", "required_parameter", "optional_parameter", "rest_pattern", "array_pattern", "update_expression", "catch_clause",
                    "import_specifier", "import_clause", "namespace_import"))
_DECLARES = frozenset(("function_declaration", "generator_function_declaration", "function_expression", "class_declaration", "class", "enum_declaration"))
_HOLE = "__asmh_value__"
_HOLES = {"{{": "}}", "{%": "%}", "{#": "#}", "<%": "%>"}
_OPENS = re.compile(r"\{[{%#]|<%")
_PYTHON_IN_PAGE = re.compile(r"(?:.*[/+-])?m?py(?:thon)?[\d.]*", re.I)
_SCRIPT_TYPES = re.compile(r"(?:module|(?:text|application)/(?:x-)?(?:java|ecma)script[\d.]*|text/(?:babel|jsx|typescript|tsx)|jsx|tsx?|js)?", re.I)


@dataclass
class Loads:
    named: list[tuple[str, str, int]] = field(default_factory=list)        # (MODULE | ADDRESS, the name in the text, line)
    unread: list[str] = field(default_factory=list)                        # "line N: why"

    def add(self, other: "Loads", down: int = 0) -> None:
        self.named += [(k, s, n + down) for k, s, n in other.named]
        self.unread += [re.sub(r"^line (\d+)", lambda m: f"line {int(m[1]) + down}", u) for u in other.unread]


@lru_cache(maxsize=64)                     # one tree is judged against several rules, and beside its target branch
def script_loads(text: str, language: str = "javascript") -> Loads:
    """The loads of a program text in JavaScript or TypeScript (`language`: javascript, typescript or tsx). The caller changes nothing in it."""
    from asmh.repo.langs import parser
    out = Loads()
    if not _WORTH_READING.search(text):
        return out
    src = text.encode("utf-8", "surrogatepass")
    try:
        _Reader(src, out).read(parser(language).parse(src).root_node)
    except _TooMuch:
        out.unread.append("line 1: the text is too large or too deeply nested to be read")
    return out


class _TooMuch(Exception):
    pass


class _Reader:
    def __init__(self, src: bytes, out: Loads):
        self.src, self.out = src, out
        self.elements: set[str] = set()                # names that hold a <script> element made here
        self.blobs: set[str] = set()                   # names that hold the address of a text made here
        self.own: set[str] = set()                     # names of the file's own: what it declares or imports is not the runtime's
        self.left = MAX_WORK

    def text(self, n: Any) -> str:
        self.left -= n.end_byte - n.start_byte
        if self.left < 0:
            raise _TooMuch()
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def unsure(self, n: Any, why: str) -> None:
        self.out.unread.append(f"line {n.start_point[0] + 1}: {why}")

    def read(self, root: Any) -> None:
        places = [m.start() for m in _WORDS.finditer(self.src)]
        for n, _up in self.walk(root, places):
            if n.type in ("variable_declarator", "assignment_expression"):
                name, value = n.child_by_field_name("name") or n.child_by_field_name("left"), n.child_by_field_name("value") or n.child_by_field_name("right")
                if name is not None and value is not None and value.type == "call_expression":
                    if self.makes_script(value):
                        self.elements.add(self.text(name))
                    elif self.makes_blob(value) and name.type == "identifier":
                        self.blobs.add(self.text(name))
        if self.blobs:                                               # one such assignment says nothing of the name's other values
            held = sorted(m.start() for m in re.finditer("|".join(rf"(?<![\w$]){re.escape(b)}(?![\w$])" for b in sorted(self.blobs)).encode(), self.src))
            self.blobs -= {self.text(n) for n, up in self.walk(root, held) if n.type in _NAMES and up and self.gives_another(n, up[0])}
        for n in root.children:                                      # at the top of the file, where a name holds for all of it
            self.declares(n.child_by_field_name("declaration") or n if n.type == "export_statement" else n)
        if self.elements:                                            # what is set on them, by whatever member's name
            places = sorted({*places, *(m.start() for m in re.finditer("|".join(re.escape(e) for e in sorted(self.elements)).encode(), self.src))})
        for n, up in self.walk(root, places):
            self.node(n, up)

    def walk(self, root: Any, places: list[int]) -> Iterator[tuple[Any, tuple]]:
        """(node, the nodes above it from the nearest on, as nested pairs) of every node that holds one of the places, in the order of the text."""
        todo: list[tuple[Any, tuple]] = [(root, ())]
        while todo:
            n, up = todo.pop()
            i = bisect.bisect_left(places, n.start_byte)
            if i == len(places) or places[i] >= n.end_byte:
                continue
            self.left -= 1 + n.child_count
            if self.left < 0:
                raise _TooMuch()
            yield n, up
            todo += [(c, (n, up)) for c in reversed(n.children)]

    def declares(self, n: Any) -> None:
        if n.type == "import_statement":
            self.own |= {self.text(x) for c in n.children if c.type == "import_clause" for x in _walk(c) if x.type == "identifier"}
        elif n.type in ("function_declaration", "generator_function_declaration", "class_declaration", "enum_declaration", "interface_declaration", "type_alias_declaration"):
            self.own.add(self.text(n.child_by_field_name("name")))
        elif n.type in ("lexical_declaration", "variable_declaration"):
            for d in n.named_children:
                value = d.child_by_field_name("value") if d.type == "variable_declarator" else None
                if value is not None and value.type in ("arrow_function", "function_expression", "class", "object", "array"):
                    self.own.add(self.text(d.child_by_field_name("name")))

    def gives_another(self, n: Any, up: Any) -> bool:
        """Whether the name `n` stands where it gets a value (`up`: the node above it) that is not the address of a text made here."""
        if up.type in ("variable_declarator", "assignment_expression"):
            to, value = up.child_by_field_name("name") or up.child_by_field_name("left"), up.child_by_field_name("value") or up.child_by_field_name("right")
            return to == n and value is not None and not self.makes_blob(value)
        if up.type in ("assignment_pattern", "object_assignment_pattern", "for_in_statement", "augmented_assignment_expression"):
            return up.child_by_field_name("left") == n
        return up.type in _GIVES or n.type == "shorthand_property_identifier_pattern" or up.type == "pair_pattern" and up.child_by_field_name("value") == n \
            or up.type == "arrow_function" and up.child_by_field_name("parameter") == n \
            or up.type in _DECLARES and up.child_by_field_name("name") == n

    def makes_blob(self, n: Any) -> bool:
        return n.type == "call_expression" and self.text(n.child_by_field_name("function")).endswith("URL.createObjectURL")

    def makes_script(self, n: Any) -> bool:
        if n.type != "call_expression" or not re.search(r"\bcreateElement(?:NS)?$", self.text(n.child_by_field_name("function"))):
            return False
        last = [a for a in _args(n)][-1:]
        return bool(last) and (self.constant(last[0]) or "").lower() == "script"

    def constant(self, n: Any) -> str | None:
        """The text a plain string constant stands for, None for anything else."""
        while n.type == "parenthesized_expression" and n.named_child_count == 1:
            n = n.named_children[0]
        if n.type == "binary_expression":
            parts = [self.constant(x) for x in self.pieces(n)]
            return None if not parts or None in parts else "".join(parts)
        if n.type not in ("string", "template_string"):
            return None
        out = []
        for c in n.children[1:-1]:
            if c.type == "template_substitution":
                return None
            out.append(_unescape(self.text(c)) if c.type == "escape_sequence" else self.text(c))
        s = "".join(out)
        return None if _HOLE in s else s

    def pieces(self, n: Any) -> list[Any]:
        """The parts of `a + b + c`, from the left; empty for another operator."""
        out = []
        while n.type == "binary_expression":
            if self.text(n.child_by_field_name("operator")) != "+":
                return []
            out.append(n.child_by_field_name("right"))
            n = n.child_by_field_name("left")
        return [n, *reversed(out)]

    def beginning(self, n: Any) -> str:
        """The part of a name that the text states before its first value: "https://host/a?key=" of `"https://host/a?key=" + key`."""
        while n.type in ("parenthesized_expression", "binary_expression"):
            parts = n.named_children[:1] if n.type == "parenthesized_expression" else self.pieces(n)
            if not parts:
                return ""
            n = parts[0]
        if n.type == "template_string":
            out = []
            for c in n.children[1:-1]:
                if c.type == "template_substitution":
                    break
                out.append(_unescape(self.text(c)) if c.type == "escape_sequence" else self.text(c))
            return "".join(out).split(_HOLE)[0]
        return (self.constant(n) or "") if n.type == "string" and _HOLE not in self.text(n) else self.text(n)[1:].split(_HOLE)[0] if n.type == "string" else ""

    def name(self, kind: str, n: Any, what: str) -> None:
        s = self.constant(n)
        if s is None and _WEB.match(at := self.beginning(n)):              # the rest is a version or a key of a web address
            s = at
        if s is None and kind == ADDRESS and (self.makes_blob(n) or n.type == "identifier" and self.text(n) in self.blobs):
            return
        if s is None and kind == ADDRESS and n.type == "new_expression" and self.text(n.child_by_field_name("constructor")) == "URL":
            a = _args(n)                                                                    # new URL("./w.js", import.meta.url): from the file's place
            if len(a) == 2 and self.text(a[1]) == "import.meta.url" and (s := self.constant(a[0])) is not None:
                kind, s = MODULE, s if re.match(r"\.{0,2}/|\w+:", s) else "./" + s
        if s is None:
            self.unsure(n, f"{what} takes a name that the text does not state")
        else:
            self.out.named.append((kind, s, n.start_point[0] + 1))

    def node(self, n: Any, up: tuple) -> None:
        t = n.type
        if t == "ERROR":
            if _LOADERS.search(self.src[n.start_byte:n.end_byte]):
                self.unsure(n, "the text does not parse")
        elif t in ("import_statement", "export_statement", "import_require_clause"):
            if (source := n.child_by_field_name("source")) is not None:
                self.name(MODULE, source, t.split("_")[0])
        elif t in ("call_expression", "new_expression"):
            self.call(n, up)
        elif t == "meta_property" and self.text(n) == "import.meta":
            p = up[0]
            if p.type == "member_expression":
                if (m := self.text(p.child_by_field_name("property"))) not in _META:
                    self.unsure(n, f"import.meta.{m} can load any file")
            elif p.type == "subscript_expression":
                self.unsure(n, "import.meta is used without a member's name")
        elif t == "identifier":
            self.identifier(n, up)
        elif t == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if self.member(left) in ("src", "href") \
                    and (self.text(left.child_by_field_name("object")) in self.elements or self.makes_script(left.child_by_field_name("object"))):
                self.name(ADDRESS, right, "a script element")

    def member(self, n: Any) -> str | None:
        """The member that `a.b` or `a["b"]` names, None where the text does not state it."""
        if n.type == "member_expression":
            return self.text(n.child_by_field_name("property"))
        return self.constant(n.child_by_field_name("index")) if n.type == "subscript_expression" else None

    def identifier(self, n: Any, up: tuple) -> None:
        s, p = self.text(n), up[0]
        if "\\" in s:
            self.unsure(n, "a name is written in escapes")
        elif s in _HOSTS and p.type == "member_expression" and p.child_by_field_name("object") == n:
            self.unsure(n, f"{s} can start any program")
        elif (s in ("require", "importScripts") or s in _WORKERS) and s not in self.own and not self.harmless(s, n, p, up):
            self.unsure(n, f"{s} is used other than by a plain call")

    def harmless(self, s: str, n: Any, p: Any, up: tuple) -> bool:
        """A call (read by `call`), a declaration of the name, a question whether it exists, a member that loads nothing, or the preamble of a
        library for several module systems, which passes `require` on only where one is there."""
        if p.type in ("call_expression", "new_expression") and (p.child_by_field_name("function") or p.child_by_field_name("constructor")) == n:
            return p.child_by_field_name("arguments") is not None and "?." not in (c.type for c in p.children) and not any(c.type == "optional_chain" for c in p.children)
        if p.type == "member_expression" and p.child_by_field_name("object") == n \
                and self.text(p.child_by_field_name("property")) in ("resolve", "main", "cache", "config", "prototype", "amd"):
            return True
        if p.type in ("formal_parameters", "required_parameter", "optional_parameter", "function_declaration", "class_declaration", "function_expression") \
                or p.type in ("variable_declarator", "arrow_function") and n in (p.child_by_field_name("name"), p.child_by_field_name("parameter")) \
                or p.type == "unary_expression" and self.text(p).startswith("typeof"):
            return True
        if p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) in ("==", "===", "!=", "!==", "instanceof", "in"):
            return True
        return self.asked(n, up)

    def asked(self, n: Any, up: tuple) -> bool:
        """Whether a place is reached only where the text has asked if this module system is there. Not for a worker: one is there in every browser."""
        worker = n.type == "identifier" and self.text(n) in _WORKERS
        while up:
            p, up = up
            self.left -= 1
            q = p.child_by_field_name("condition") if p.type in ("if_statement", "ternary_expression") else \
                p.child_by_field_name("left") if p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) in ("&&", "||") else None
            if q is not None and (q.start_byte <= n.start_byte < q.end_byte or not worker and _ASKED.search(self.text(q))):
                return True
        return False

    def call(self, n: Any, up: tuple) -> None:
        f, a = n.child_by_field_name("function") or n.child_by_field_name("constructor"), _args(n)
        if f is None:
            return
        if f.type in ("member_expression", "subscript_expression"):
            obj, prop = self.text(f.child_by_field_name("object")), self.member(f)
            name = f"{obj}.{prop}" if prop else self.text(f)
        else:
            obj, prop, name = "", None, self.text(f)
            if name in self.own:
                return
        new = n.type == "new_expression"
        if f.type == "import":
            self.name(MODULE, a[0], "import()") if a else None
        elif name == "require" and not new:
            if a and a[0].type == "array":                                    # require(["a", "b"], callback)
                for x in a[0].named_children:
                    self.name(MODULE, x, "require()") if self.constant(x) not in _AMD else None
            elif a and not (self.constant(a[0]) is None and self.asked(n, up)                   # a library passes a name on, or takes a part of itself
                            and (a[0].type == "identifier" or (at := self.beginning(a[0])).startswith("./") and ".." not in at)):
                self.name(MODULE, a[0], "require()")
        elif name == "define" and not new and (deps := next((x for x in a if x.type == "array"), None)) is not None:
            for x in deps.named_children:
                self.name(MODULE, x, "define()") if self.constant(x) not in _AMD else None
        elif name.rsplit(".", 1)[-1] == "importScripts" and not new:
            for x in a:
                self.name(ADDRESS, x, "importScripts()")
        elif new and name.rsplit(".", 1)[-1] in _WORKERS and a:
            self.name(ADDRESS, a[0], f"new {name}()")
        elif prop:
            if prop == "require" and (obj == "module" or obj in _GLOBAL):
                self.name(MODULE, a[0], f"{name}()") if a else None
            elif prop in _REGISTERS and re.search(r"(?i)serviceWorker$|worklet$", obj) and a:
                self.name(ADDRESS, a[0], f"{name}()")
            elif prop == "getBuiltinModule" and a:
                self.name(MODULE, a[0], f"{name}()")
            elif (prop, obj) == ("import", "System") and a:
                self.name(MODULE, a[0], f"{name}()")
            elif prop == "getScript" and obj in ("$", "jQuery") and a:
                self.name(ADDRESS, a[0], f"{name}()")
            elif name == "Object.assign" and a and (self.makes_script(a[0]) or self.text(a[0]) in self.elements):
                for x in (p for o in a[1:] if o.type == "object" for p in o.named_children if p.type == "pair"):
                    if self.text(x.child_by_field_name("key")).strip("'\"") in ("src", "href"):
                        self.name(ADDRESS, x.child_by_field_name("value"), "a script element")
            elif prop in ("binding", "_linkedBinding", "dlopen") and obj == "process":
                self.unsure(n, f"{name} can load any part of the runtime")
            elif prop == "setAttribute" and len(a) == 2 and obj in self.elements and self.constant(a[0]) in ("src", "href"):
                self.name(ADDRESS, a[1], "a script element")
            elif prop in ("write", "writeln") and re.search(r"\bdocument$", obj):
                for x in a:
                    if (s := self.constant(x)) and "<script" in s.lower():
                        self.out.add(page_loads(s), n.start_point[0])


def _args(n: Any) -> list[Any]:
    a = n.child_by_field_name("arguments")
    return [c for c in a.named_children if c.type != "comment"] if a is not None and a.type == "arguments" else []


def _walk(root: Any) -> Iterator[Any]:
    todo = [root]
    while todo:
        n = todo.pop()
        yield n
        todo += reversed(n.children)


def _unescape(s: str) -> str:
    if s[1:] in ("\n", "\r\n", "\r", "\u2028", "\u2029"):
        return ""
    if m := re.fullmatch(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\})", s):
        code = int(m[1] or m[2] or m[3], 16)
        return chr(code) if code < 0x110000 else "\ufffd"
    return {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}.get(s[1:], s[1:])


# ------------------------------------------------------------------------------------------------ pages
_QUOTED = re.compile(r"""'([^']*)'|"([^"]*)\"""")


def _stated(value: str) -> str | None:
    """The file or folder that a template's value names in its text ({{ url_for('static', filename='app.js') }}), None where it names none, or
    where it puts the name together or chooses it."""
    texts, code = [a or b for a, b in _QUOTED.findall(value)], _QUOTED.sub("''", value[2:-2]).strip("-=%@! \n")
    if code in ("STATIC_URL", "MEDIA_URL"):                                  # Django's own settings: each ends with a stroke
        return "/"
    if re.search(r"[+~%?]|\b(?:if|else|or|and)\b|''\.\w", code):
        return None
    given = re.findall(r"""\b(?:filename|path)\s*=\s*['"]([^'"]*)['"]""", value) \
        or [x for x in texts if re.search(r"/$|\.[A-Za-z0-9]+$", x) and not re.fullmatch(r"v?[\d.]+", x)]
    return given[0] if len(given) == 1 and not re.search(r"[{}%]", given[0]) else None


class _Page(HTMLParser):
    def __init__(self, values: list[str]):
        super().__init__(convert_charrefs=True)
        self.out, self.values, self.script = Loads(), values, None

    def address(self, s: str, tag: str) -> None:
        """An address in a tag. Of one that a template puts together the file's own name counts, where the text states it."""
        s = re.split(r"[?#]", s, maxsplit=1)[0]                            # ?v={{ version }}
        if _HOLE in s:
            if _WEB.match(s.split(_HOLE)[0]):
                return
            if (stated := self.filled(s)) is None:
                self.out.unread.append(f"line {self.getpos()[0]}: <{tag}> takes a name that the text does not state")
                return
            s = stated
        self.out.named.append((ADDRESS, s.strip(), self.getpos()[0]))

    def filled(self, s: str) -> str | None:
        """The address with the names its values state; of one with other values the end after the last of them, when it is a whole file name
        ({{ base }}/js/app.js). None: a value stands in the file's name itself (/js/{{ page }}.js), so nobody knows which file it is."""
        s = re.sub(rf"^(?:https?:)?//(?=[^/]*{_HOLE})", "/", s)                    # the host is a value: it can be this server
        s = re.sub(_HOLE + r"(\d+)_", lambda m: _stated(self.values[int(m[1])]) or m[0], s)
        if _HOLE in s:
            s = re.sub(r"^\d+_", "", s.rsplit(_HOLE, 1)[1])
            if not s.startswith("/"):
                return None
        last = s.rsplit("/", 1)[-1].strip()
        return None if not re.fullmatch(r"[^.\s].*\.\w+", last) else s if _WEB.match(s) else "/" + s.strip().lstrip("/")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): v or "" for k, v in attrs}
        at = self.getpos()[0] - 1
        if tag == "script":
            kind = a.get("type", a.get("lang", "")).split(";")[0].strip()
            if _PYTHON_IN_PAGE.fullmatch(kind):
                self.out.unread.append(f"line {at + 1}: a program in Python inside a page")
            elif src := next((a[k] for k in ("src", "href", "xlink:href") if a.get(k)), None):
                self.address(src, tag)
            elif kind.lower() == "importmap" or _SCRIPT_TYPES.fullmatch(kind):
                lang = a.get("lang", kind).lower()
                self.script = ("map" if kind.lower() == "importmap" else "tsx" if "tsx" in lang else "typescript" if "ts" in lang.split("/")[-1][:2] or "typescript" in lang
                               else "javascript", at, [])
        elif tag in ("py-script", "mpy-script"):
            self.out.unread.append(f"line {at + 1}: a program in Python inside a page")
        elif tag == "link" and a.get("href") and (a.get("rel", "").lower() == "modulepreload" or a.get("as", "").lower() in ("script", "worker")):
            self.address(a["href"], tag)
        for k, v in a.items():
            code = v if re.fullmatch(r"on[a-z]+", k) else v.split(":", 1)[1] if re.match(r"\s*javascript:", v, re.I) else ""
            bound = "" if code or not _BOUND.fullmatch(k) else v                                   # there a word such as Worker names a thing of the product
            if _LOADERS.search(code.encode("utf-8", "replace")) or re.search(r"\b(?:Deno|Bun|createElement|write)\b", code):
                self.out.add(script_loads(code), at)
            elif _CALLS.search(bound) or re.search(r"\b(?:Deno|Bun|createElement|write)\b", bound):
                self.out.add(script_loads(f"({bound})" if bound.lstrip().startswith("{") else bound), at)

    handle_startendtag = handle_starttag

    def handle_data(self, data: str) -> None:
        if self.script:
            self.script[2].append((self.getpos()[0], data))

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.end_script()

    def end_script(self) -> None:
        if self.script and self.script[2]:
            kind, _at, parts = self.script
            text, at = "".join(d for _n, d in parts), parts[0][0] - 1
            if kind == "map":
                try:
                    doc = json.loads(text)
                    maps = [doc.get("imports") or {}, *(doc.get("scopes") or {}).values()]
                    self.out.named += [(ADDRESS, v, at + 1) for m in maps for v in m.values() if v]
                except (ValueError, AttributeError, RecursionError):
                    self.out.unread.append(f"line {at + 1}: an import map that cannot be read")
            else:
                self.out.add(script_loads(text, kind), at)
        self.script = None


def _in_address(before: str) -> bool:
    """Whether a place stands inside the value of `src` or `href`: a statement there chooses the name, elsewhere it states none."""
    at = max(before.rfind('="'), before.rfind("='"))
    return at >= 0 and before[at + 1] not in before[at + 2:] and before[:at].endswith(("src", "href"))


def page_loads(text: str) -> Loads:
    """The loads of a page, a template of one, an SVG file or a Vue or Svelte component: its script tags, the scripts in it and its event handlers."""
    values: list[str] = []

    def hole(s: str, before: str) -> str:
        if s.startswith("{{") and _CALLS.search(s):                  # two braces of a script, or a value that loads: read as it stands
            return s
        values.append(s)
        lines = "\n" * s.count("\n")
        return lines if s.startswith("{#") or s.startswith("{%") and "static" not in s and not _in_address(before) else f"{_HOLE}{len(values) - 1}_{lines}"
    out, at, ends = [], 0, {}
    for m in _OPENS.finditer(text):
        if m.start() < at:
            continue
        end = _HOLES[m[0]]
        if ends.get(end, 0) >= 0 and ends.get(end, 0) < m.end():
            ends[end] = text.find(end, m.end())                       # looked for once from each place on, so an open one costs nothing twice
        if ends[end] >= 0:
            out += [text[at:m.start()], hole(text[m.start():ends[end] + 2], text[max(0, m.start() - 1000):m.start()])]
            at = ends[end] + 2
    p = _Page(values)
    p.feed("".join([*out, text[at:]]))
    p.close()
    p.end_script()
    return p.out

