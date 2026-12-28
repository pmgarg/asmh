"""What a script or a page loads: the files its text names, and the places where it can load one that the text does not name.

Read from the syntax tree, so a comment, a text or a word that looks like an import is none (V-YB-02). Only what is certain is named: a place
that can load a script and does not say which is reported with its line, never guessed and never passed over (DEC28, CR-0078 clause 5): a name put
together at run time, a text that the program runs (`eval`, `Function`, a worker or a script element made from a text) unless the text stands
there and is read too, a loader of another library, a member of the global object by a name put together, `require` handed on, a script element
whose address, text or kind is not stated, and a page written at run time. What cannot be seen in one text: a library's function whose name does
not say that it loads scripts and that gets no file name of a script, and the global object under another name."""
from __future__ import annotations

import base64
import bisect
import binascii
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Iterator
from urllib.parse import unquote

MODULE, ADDRESS = "module", "address"      # named from the file's own place | an address a browser asks the server for
FOLDER = "folder"                          # an address under which an import map lets every file of a folder be loaded
# modules of a JavaScript runtime that start programs, load by any name or run code apart
OPEN_MODULES = frozenset(("child_process", "module", "cluster", "vm", "worker_threads", "inspector"))
_HOSTS = frozenset(("Deno", "Bun"))
_WORKERS = frozenset(("Worker", "SharedWorker"))
_AMD = frozenset(("require", "exports", "module"))                          # what an AMD loader itself hands over
_REGISTERS = frozenset(("register", "addModule"))                       # navigator.serviceWorker.register(..), audioWorklet.addModule(..)
_META = frozenset(("url", "env", "hot", "dirname", "filename", "main"))    # import.meta members that load nothing
_LOADERS = re.compile(rb"\b(?:import|require|importScripts|Worker|SharedWorker)\b")
# whether a text is read at all: asked of it as it stands, so no form with a blank or a comment between two words is in here (DEC28B-04)
_WORTH_READING = re.compile(r"import|export|require|define|Worker|worklet|Deno|Bun|createElement|script|getBuiltinModule|\beval\b|\bFunction\b|set(?:Timeout|Interval)|\b(?:window|self|global(?:This)?)\b|document|\.[cm]?[jt]sx?\b|srcdoc|__asmh_value__|dataType|createContextualFragment|constructor|getScript|register|binding|dlopen|\\(?:[ux0-7]|\r?\n)", re.I)
_CALLS = re.compile(r"\b(?:import|require|importScripts|(?:Shared)?Worker)(?:\s|/\*.*?\*/|//[^\n]*\n)*\(", re.S)            # a loader called, and not the word alone
_BOUND = re.compile(r"[@:#].+|(?:v|x|on|bind|ng)[-:].+")                                # an attribute whose value a page library runs as code
_WEB = re.compile(r"(?:https?:)?//[^/?#\s]+[/?#]", re.I)                       # an address whose host the text states
_GLOBAL = frozenset(("window", "self", "globalThis", "global"))
_HOLE = "__asmh_value__"                                                # where a page had a value of its template
# the words at a place that `_Reader.node` judges: only the parts of the tree that hold one are visited
_WORDS = re.compile(rb"\b(?:import|export|require|define|importScripts|Worker|SharedWorker|Deno|Bun|createElement|createElementNS|createObjectURL|src|href|setAttribute|"
                    rb"register|addModule|getBuiltinModule|binding|_linkedBinding|dlopen|write|writeln|getScript|assign|eval|execScript|Function|setTimeout|setInterval|createContextualFragment|dataType)\b|__asmh_value__|\bconstructor\b|\\(?:[ux0-7]|\r?\n)|\b(?:window|self|globalThis|global)\s*\["
                    rb"|(?i:['\"<]script\b)|\.[cm]?[jt]sx?['\"`?]|(?i:script|module|js)s?\s*\(")
# a function that says by its name that it loads scripts or modules; one of the file's own is read where it stands
_LIBRARY = re.compile(r"(?:load|get|inject|import|include|add|append|insert|fetch|require|run|exec|execute|use|lazy|async)\w*(?:Script|JS|Js)s?|"
                      r"(?:load|import|fetch|require)\w*Modules?|requirejs|loadjs|\$script|yepnope")
_SCRIPT_FILE = re.compile(r"(?:[^\s<>{}|]*/)?[^\s/<>{}|]+\.[cm]?[jt]sx?(?:[?#]\S*)?")           # a text that is the address of a script file, and nothing else
_ALIAS = re.compile(rb"(?<![\w$.])([\w$]+)\s*=\s*(?:window|self|globalThis|global)\s*(?=[;,)\n]|\Z)")
_PUTS = frozenset(("append", "appendChild", "prepend", "insertBefore", "before", "after", "replaceWith", "replaceChild", "removeChild", "contains", "insertAdjacentElement"))
_ELEMENT_TEXT = frozenset(("text", "textContent", "innerText", "innerHTML"))
_FUNCTIONS = frozenset(("function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration"))
MAX_WORK = 60_000_000                                                   # bytes looked at in one text: about 40 MB of an ordinary library
_NAMES = frozenset(("identifier", "shorthand_property_identifier_pattern"))
# above a name: it gets a value there that this file does not state
_GIVES = frozenset(("formal_parameters", "required_parameter", "optional_parameter", "rest_pattern", "array_pattern", "update_expression", "catch_clause",
                    "import_specifier", "import_clause", "namespace_import"))
_DECLARES = frozenset(("function_declaration", "generator_function_declaration", "function_expression", "class_declaration", "class", "enum_declaration"))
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
        self.blob_texts: dict[str, list[Any]] = {}
        self.made: dict[str, list[tuple[Any, Any]]] = {}      # name -> (the function it is made in, the call that makes it) of a <script> element
        self.seen: set[int] = set()                    # calls that make a script element whose address or text was judged
        self.globals = set(_GLOBAL)                    # the global object, also under a name that this text gives it
        self.own: set[str] = set()                     # names of the file's own: what it declares or imports is not the runtime's
        self.left = MAX_WORK

    def text(self, n: Any) -> str:
        self.left -= n.end_byte - n.start_byte
        if self.left < 0:
            raise _TooMuch()
        t = self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")
        return re.sub(r"\s+", "", t) if n.type in ("member_expression", "meta_property") else t

    def unsure(self, n: Any, why: str) -> None:
        self.out.unread.append(f"line {n.start_point[0] + 1}: {why}")

    def one_way(self, root: Any) -> None:
        """What may be written in several ways in one of them, before anything is looked for in the text (DEC28B-04): a comment as blanks. An
        escape for a plain character of a name has no use but to hide it, so it is reported."""
        parts, at = [], 0
        for m in re.finditer(rb"//|/\*|<!--|-->", self.src):
            n = root.descendant_for_byte_range(m.start(), m.start() + 1) if m.start() >= at else None
            if n is not None and n.type in ("comment", "html_comment"):
                parts += [self.src[at:n.start_byte], re.sub(rb"[^\r\n]", b" ", self.src[n.start_byte:n.end_byte])]
                at = n.end_byte
        self.src = b"".join([*parts, self.src[at:]])
        for m in re.finditer(rb"\\u(?:00([2-7][0-9a-fA-F])|\{0*([2-7][0-9a-fA-F])\})", self.src):
            if (n := root.descendant_for_byte_range(m.start(), m.start() + 1)).type.endswith("_identifier"):       # others: `identifier`
                self.unsure(n, "a name is written with an escape for a plain character")

    def read(self, root: Any) -> None:
        self.one_way(root)
        places = [m.start() for m in _WORDS.finditer(self.src)]
        for n, _up in self.walk(root, places):
            if n.type in ("variable_declarator", "assignment_expression"):
                name, value = n.child_by_field_name("name") or n.child_by_field_name("left"), n.child_by_field_name("value") or n.child_by_field_name("right")
                if name is not None and value is not None and value.type == "call_expression":
                    if self.makes_script(value, unstated=True):
                        self.elements.add(self.text(name))
                        if self.makes_script(value):
                            scope, up = None, _up
                            while up and scope is None:
                                p, up = up
                                scope = p if p.type in _FUNCTIONS else None
                            self.made.setdefault(self.text(name), []).append((scope or root, value))
                    elif self.makes_blob(value) and name.type == "identifier":
                        self.blobs.add(self.text(name))
                        self.blob_texts.setdefault(self.text(name), []).append(value)
        if self.blobs:                                               # one such assignment says nothing of the name's other values
            held = sorted(m.start() for m in re.finditer("|".join(rf"(?<![\w$]){re.escape(b)}(?![\w$])" for b in sorted(self.blobs)).encode(), self.src))
            self.blobs -= {self.text(n) for n, up in self.walk(root, held) if n.type in _NAMES and up and self.gives_another(n, up[0])}
        for n in root.children:                                      # at the top of the file, where a name holds for all of it
            self.declares(n.child_by_field_name("declaration") or n if n.type == "export_statement" else n)
        if re.search(rb"(?<![\w$.])self\s*=\s*this\b", self.src):       # the old way to keep the object of a method
            self.globals.discard("self")
        self.globals |= {m[1].decode() for m in _ALIAS.finditer(self.src)}
        if more := sorted(self.globals - _GLOBAL):
            places = sorted({*places, *(m.start() for m in re.finditer(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, more))})\s*[.\[]".encode(), self.src))})
        if self.elements:                                            # what is set on them, by whatever member's name
            places = sorted({*places, *(m.start() for m in re.finditer("|".join(re.escape(e) for e in sorted(self.elements)).encode(), self.src))})
        for n, up in self.walk(root, places):
            self.node(n, up)
        for n, up in self.walk(root, places):                        # last: what was judged above is known now
            if n.type == "call_expression" and n.start_byte not in self.seen and self.makes_script(n) and not self.is_named(n, up):
                self.unsure(n, "a script element is made and the text does not state what it loads")
        for name, made in self.made.items():
            for scope, value in made:
                self.element(name, scope, value)

    def is_named(self, n: Any, up: tuple) -> bool:
        p = up[0]
        return p.type in ("variable_declarator", "assignment_expression") and self.text(p.child_by_field_name("name") or p.child_by_field_name("left")) in self.made

    def element(self, name: str, scope: Any, value: Any) -> None:
        """A script element under a name: what it loads or says is judged where it is set (`node`, `call`). Here: whether it is set at all, and whether
        the element is handed to something that can set it."""
        said = False
        held = [m.start() + scope.start_byte for m in re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w$])".encode(), self.src[scope.start_byte:scope.end_byte])]
        for n, up in self.walk(scope, held):
            if not up or self.text(n) != name or n.type not in ("identifier", "member_expression", "subscript_expression"):
                continue
            p, above = up
            t = p.type
            if t in ("member_expression", "subscript_expression") and p.child_by_field_name("object") == n:
                m, over = self.member(p), above[0] if above else None
                if m is None:
                    self.unsure(n, "a script element gets a member that the text does not state")
                    said = True
                elif over is not None and (over.type == "assignment_expression" and over.child_by_field_name("left") == p and m in {"src", "href", *_ELEMENT_TEXT}
                                           or over.type == "call_expression" and m in ("setAttribute", "append", "appendChild")):
                    said = True
            elif t == "arguments":
                f = above[0].child_by_field_name("function") or above[0].child_by_field_name("constructor")
                call = self.text(f) if f is not None else ""
                if call == "Object.assign" and p.named_children[:1] == [n]:
                    said = True
                elif call.rsplit(".", 1)[-1] not in _PUTS or "." not in call:
                    self.unsure(n, "a script element is handed to a function that can say what it loads")
                    said = True
            elif not (t in ("variable_declarator", "assignment_expression") and (p.child_by_field_name("name") or p.child_by_field_name("left")) == n
                      or t in ("binary_expression", "unary_expression", "if_statement", "parenthesized_expression", "expression_statement", "sequence_expression")):
                self.unsure(n, "a script element is handed on")
                said = True
        if not said:
            self.unsure(value, "a script element is made and the text does not state what it loads")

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

    def makes_script(self, n: Any, unstated: bool = False) -> bool:
        """`createElement('script')`. ``unstated``: also one whose tag the text does not state."""
        if n.type != "call_expression" or not (m := re.search(r"\bcreateElement(NS)?$", self.text(n.child_by_field_name("function")))):
            return False
        tag = _args(n)[1 if m[1] else 0:][:1]
        said = self.constant(tag[0]) if tag else ""
        return unstated and said is None or (said or "").lower() in ("script", "svg:script")

    def runs(self, n: Any, what: str, language: str = "javascript") -> None:
        """A text that the program runs as a script: read as well where it stands there, else reported."""
        s = self.constant(n)
        if s is None:
            self.unsure(n, f"{what} runs a text that this text does not state")
        else:
            self.out.add(script_loads(s, language), n.start_point[0])

    def blob(self, n: Any, at: Any, what: str) -> None:
        """A worker or module whose address is a text made here (`URL.createObjectURL(new Blob(['...']))`)."""
        b = _args(n)[:1]
        parts = _args(b[0])[:1] if b and b[0].type == "new_expression" and self.text(b[0].child_by_field_name("constructor")).endswith("Blob") else []
        texts = [self.constant(x) for x in parts[0].named_children] if parts and parts[0].type == "array" else [None]
        if None in texts:
            self.unsure(at, f"{what} runs a text that this text does not state")
        else:
            self.out.add(script_loads("".join(texts)), at.start_point[0])

    def data(self, s: str, n: Any, what: str) -> None:
        """An address that is itself the script: `data:text/javascript,...`."""
        head, _, body = s.partition(",")
        try:
            text = base64.b64decode(unquote(body), validate=True).decode() if head.lower().endswith(";base64") else unquote(body)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            self.unsure(n, f"{what} runs a text that cannot be read")
        else:
            self.out.add(script_loads(text), n.start_point[0])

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
        if s is None and (self.makes_blob(n) or n.type == "identifier" and self.text(n) in self.blobs):
            for b in [n] if n.type != "identifier" else self.blob_texts[self.text(n)]:
                self.blob(b, n, what)
            return
        if s is None and kind == ADDRESS and n.type == "new_expression" and self.text(n.child_by_field_name("constructor")) == "URL":
            a = _args(n)                                                                    # new URL("./w.js", import.meta.url): from the file's place
            if len(a) == 2 and self.text(a[1]) == "import.meta.url" and (s := self.constant(a[0])) is not None:
                kind, s = MODULE, s if re.match(r"\.{0,2}/|\w+:", s) else "./" + s
        s = s if s is None else re.sub(r"[\t\r\n]", "", s)                 # as the reader of an address does
        if s is None:
            self.unsure(n, f"{what} takes a name that the text does not state")
        elif s.lstrip().lower().startswith("data:"):
            self.data(s.strip(), n, what)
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
            m = self.member(left)
            if m in ("src", "href") or m in _ELEMENT_TEXT:
                obj = left.child_by_field_name("object")
                if direct := self.makes_script(obj):
                    self.seen.add(obj.start_byte)
                if m in ("src", "href") and (direct or self.text(obj) in self.elements):
                    self.name(ADDRESS, right, "a script element")
                elif m in _ELEMENT_TEXT and (direct or self.text(obj) in self.made):
                    self.runs(right, "a script element")
        elif t in ("member_expression", "subscript_expression") and self.text(n.child_by_field_name("object")) in self.globals - self.own \
                and (m := self.member(n)) in ("eval", "require", "importScripts", *_WORKERS):
            p = up[0]
            if not (p.type in ("call_expression", "new_expression") and (p.child_by_field_name("function") or p.child_by_field_name("constructor")) == n
                    or p.type in ("unary_expression", "member_expression") or p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) not in ("||", "&&", "??")
                    or p.type == "assignment_expression" and p.child_by_field_name("left") == n or self.asks(n, up)):
                self.unsure(n, f"{m} is used other than by a plain call")
        elif t in ("jsx_opening_element", "jsx_self_closing_element") and self.text(n.child_by_field_name("name") or n).lower() == "script":
            self.jsx(n, up)
        elif t == "subscript_expression" and self.text(n.child_by_field_name("object")) in self.globals - self.own and self.member(n) is None \
                and n.child_by_field_name("index").type != "number":
            p = up[0]
            if not (p.type == "assignment_expression" and p.child_by_field_name("left") == n or p.type == "unary_expression"):
                self.unsure(n, "a member of the global object is used by a name that the text does not state")

    def jsx(self, n: Any, up: tuple) -> None:
        given: dict[str, list[Any]] = {}
        twice, spread = False, False                                           # what stands last counts at run time; a compiler may refuse it
        for x in n.named_children:
            if x.type == "jsx_attribute" and x.named_children:
                twice = twice or self.text(x.named_children[0]) in given
                given[self.text(x.named_children[0])] = x.named_children[1:]
                spread = spread and self.text(x.named_children[0]) != "src"
            elif x != n.child_by_field_name("name") and x.type != "comment":
                spread = True

        def value(v: list[Any]) -> Any:
            return v[0].named_children[0] if v and v[0].type == "jsx_expression" and v[0].named_child_count else v[0] if v else n
        if twice or spread:
            self.unsure(n, "a script element whose address or text is not stated" if spread else "a script element with an attribute given twice")
        elif "src" in given:
            self.name(ADDRESS, value(given["src"]), "a script element")
        elif "dangerouslySetInnerHTML" in given:
            self.unsure(n, "a script element whose address or text is not stated")
        elif n.type == "jsx_opening_element":
            for c in up[0].named_children:
                if c.type == "jsx_expression" and c.named_child_count:
                    self.runs(c.named_children[0], "a script element")
                elif c.type == "jsx_text":
                    self.out.add(script_loads(self.text(c)), c.start_point[0])

    def member(self, n: Any) -> str | None:
        """The member that `a.b` or `a["b"]` names, None where the text does not state it."""
        if n.type == "member_expression":
            return self.text(n.child_by_field_name("property"))
        return self.constant(n.child_by_field_name("index")) if n.type == "subscript_expression" else None

    def path(self, n: Any) -> str:
        """`a["b"].c` as `a.b.c`, however its members are written; the text itself where a member is not stated."""
        named = []
        while (m := self.member(n)) is not None:
            named.append(m)
            n = n.child_by_field_name("object")
        return ".".join([self.text(n), *reversed(named)])

    def identifier(self, n: Any, up: tuple) -> None:
        s, p = self.text(n), up[0]
        if s.startswith(_HOLE):
            if p.type == "expression_statement":
                self.unsure(n, "a script whose text is a value of the template")
        elif "\\" in s:
            self.unsure(n, "a name is written in escapes")
        elif s in _HOSTS and p.type == "member_expression" and p.child_by_field_name("object") == n:
            self.unsure(n, f"{s} can start any program")
        elif s == "eval" and s not in self.own and not (p.type in ("call_expression", "unary_expression") and p.child_by_field_name("function") in (n, None)):
            self.unsure(n, "eval is handed on")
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
        return self.asks(n, up) or s == "require" and self.given_to_a_reader(n, p, up)

    def asks(self, n: Any, up: tuple) -> bool:
        """Whether the name stands in a question if this module system is there."""
        while up:
            p, up = up
            self.left -= 1
            q = p.child_by_field_name("condition") if p.type in ("if_statement", "ternary_expression") else \
                p.child_by_field_name("left") if p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) in ("&&", "||") else None
            if q is not None and q.start_byte <= n.start_byte < q.end_byte:
                return True
            if p.type in ("call_expression", "new_expression", *_FUNCTIONS):
                return False
        return False

    def given_to_a_reader(self, n: Any, p: Any, up: tuple) -> bool:
        """`(function (factory) { factory(require, exports) })(function (require, exports) {...})`: the function that gets `require` stands in this text
        and calls it `require`, so each of its calls is read."""
        if p.type != "arguments" or (call := up[1][0]).type != "call_expression" or (f := call.child_by_field_name("function")).type != "identifier":
            return False
        at, name, up = p.named_children.index(n), self.text(f), up[1][1]
        while up:
            fn, up = up
            self.left -= 1
            if fn.type not in _FUNCTIONS:
                continue
            took = [self.text(x) for x in _parameters(fn)]
            if name not in took:
                continue
            while up and up[0].type in ("parenthesized_expression", "unary_expression"):
                up = up[1]
            given = _args(up[0]) if up and up[0].type == "call_expression" else []
            to = given[took.index(name)] if len(given) > took.index(name) else None
            inner = _parameters(to) if to is not None and to.type in _FUNCTIONS else []
            return len(inner) > at and self.text(inner[at]) == "require"
        return False

    def call(self, n: Any, up: tuple) -> None:
        f, a = n.child_by_field_name("function") or n.child_by_field_name("constructor"), _args(n)
        if f is None:
            return
        if f.type in ("member_expression", "subscript_expression"):
            obj, prop = self.path(f.child_by_field_name("object")), self.member(f)
            name = f"{obj}.{prop}" if prop else self.text(f)
        else:
            obj, prop, name = "", None, self.text(f)
            if name in self.own:
                return
        new, last = n.type == "new_expression", name.rsplit(".", 1)[-1]
        plain = not prop or obj in self.globals
        if f.type == "import":
            self.name(MODULE, a[0], "import()") if a else None
        elif name == "require" and not new:
            if a and a[0].type == "array":                                    # require(["a", "b"], callback)
                for x in a[0].named_children:
                    self.name(MODULE, x, "require()") if self.constant(x) not in _AMD else None
            elif a:
                self.name(MODULE, a[0], "require()")
        elif name == "define" and not new and (deps := next((x for x in a if x.type == "array"), None)) is not None:
            for x in deps.named_children:
                self.name(MODULE, x, "define()") if self.constant(x) not in _AMD else None
        elif name.rsplit(".", 1)[-1] == "importScripts" and not new:
            for x in a:
                self.name(ADDRESS, x, "importScripts()")
        elif new and name.rsplit(".", 1)[-1] in _WORKERS and a:
            self.name(ADDRESS, a[0], f"new {name}()")
        elif (last in ("eval", "execScript") and plain and not new or f.type == "parenthesized_expression" and re.search(r"\beval\s*\)$", name)) and a:
            self.runs(a[0], last if plain and prop is None and f.type == "identifier" else "eval")
        elif (last == "Function" and plain or name.endswith(".constructor.constructor")) and a:
            self.runs(a[-1], "Function")
        elif last in ("setTimeout", "setInterval") and plain and a and self.says_text(a[0]):
            self.runs(a[0], last)
        elif self.vnode(n, a):
            pass
        elif prop:
            if prop == "require" and (obj == "module" or obj in self.globals):
                self.name(MODULE, a[0], f"{name}()") if a else None
            elif prop in _REGISTERS and re.search(r"(?i)(?:serviceWorker|worklet)$", obj) and a:
                self.name(ADDRESS, a[0], f"{name}()")
            elif prop == "getBuiltinModule" and a:
                self.name(MODULE, a[0], f"{name}()")
            elif (prop, obj) == ("import", "System") and a:
                self.name(MODULE, a[0], f"{name}()")
            elif prop == "getScript" and obj in ("$", "jQuery") and a:
                self.name(ADDRESS, a[0], f"{name}()")
            elif name == "Object.assign" and a and (self.makes_script(a[0]) or self.text(a[0]) in self.elements):
                self.seen.add(a[0].start_byte)
                if not all([self.given(o) for o in a[1:]]):
                    self.unsure(n, "a script element whose address or text is not stated")
            elif prop == "createContextualFragment" and a:
                self.page(a[0], name)
            elif prop in ("binding", "_linkedBinding", "dlopen") and obj == "process":
                self.unsure(n, f"{name} can load any part of the runtime")
            elif prop == "setAttribute" and len(a) == 2 and (obj in self.elements or self.makes_script(f.child_by_field_name("object"))):
                key = (self.constant(a[0]) or "").lower() or None               # an element of a page knows no large letters in a name
                if self.makes_script(f.child_by_field_name("object")):
                    self.seen.add(f.child_by_field_name("object").start_byte)
                if key in ("src", "href"):
                    self.name(ADDRESS, a[1], "a script element")
                elif key is None and obj in self.made:
                    self.unsure(n, "a script element gets an attribute that the text does not state")
            elif prop in ("append", "appendChild") and obj in self.made:
                for x in a:
                    self.runs(_args(x)[0] if self.text(x).startswith("document.createTextNode(") and _args(x) else x, "a script element")
            elif prop in ("write", "writeln") and re.search(r"\bdocument$", obj):
                for x in a:
                    self.page(x, name)
            else:
                self.library(n, name, prop, a)
        else:
            self.library(n, name, name, a)

    def page(self, n: Any, what: str) -> None:
        """A piece of a page written at run time: its scripts run."""
        if (s := self.constant(n)) is None:
            self.unsure(n, f"{what} writes a page that the text does not state")
        elif "<script" in s.lower():
            self.out.add(page_loads(s), n.start_point[0])

    def says_text(self, n: Any) -> bool:
        while n.type == "parenthesized_expression" and n.named_child_count == 1:
            n = n.named_children[0]
        return n.type in ("string", "template_string") or n.type == "binary_expression" and any(self.says_text(x) for x in self.pieces(n))

    def given(self, o: Any) -> bool:
        """The address or text that an object literal gives a script element. False: the text does not state whether there is one."""
        if o.type in ("null", "undefined"):
            return True
        if o.type != "object":
            return False
        for x in o.named_children:
            key = self.text(x.child_by_field_name("key")).strip("'\"") if x.type == "pair" else self.text(x)
            if x.type not in ("pair", "shorthand_property_identifier", "method_definition", "comment") or key.startswith("["):
                return False
            value = x.child_by_field_name("value") if x.type == "pair" else x
            if key in ("src", "href"):
                self.name(ADDRESS, value, "a script element")
            elif key in _ELEMENT_TEXT:
                self.runs(value, "a script element")
            elif key == "dangerouslySetInnerHTML":
                return False
        return True

    def vnode(self, n: Any, a: list[Any]) -> bool:
        """`h('script', {src: ...})`, `jsx('script', {...})`: a script element that a library makes from its name and its attributes."""
        if len(a) < 2 or n.type != "call_expression" or (self.constant(a[0]) or "").lower() != "script" or a[1].type in ("string", "arrow_function", "function_expression", "number"):
            return False
        if not self.given(a[1]):
            self.unsure(n, "a script element whose address or text is not stated")
        return True

    def library(self, n: Any, name: str, last: str, a: list[Any]) -> None:
        """A loader that this text does not hold: a function that says so by its name, a request whose answer is run, or any that gets a script's address."""
        if name == "$" or not a or name.startswith("console."):
            return
        for o in (x for x in a if x.type == "object"):                         # $.ajax({url, dataType: "script"})
            got = {self.text(p.child_by_field_name("key")).strip("'\""): p.child_by_field_name("value") for p in o.named_children if p.type == "pair"}
            if "dataType" in got and any(p.type == "spread_element" for p in o.named_children):
                self.unsure(o, f"{name}() takes values that the text does not state")
                return
            if "dataType" in got and re.search(r"(?i)\bscript\b", self.constant(got["dataType"]) or "script"):
                self.name(ADDRESS, got["url"], f"{name}()") if "url" in got else self.unsure(o, f"{name}() takes a name that the text does not state")
                return
        if _LIBRARY.fullmatch(last):
            for x in (a[0].named_children if a[0].type == "array" else a[:1]):
                if x.type not in ("function_expression", "arrow_function", "object", "number", "true", "false"):
                    self.name(ADDRESS, x, f"{name}()")
            return
        for x in [y for z in a for y in (z.named_children if z.type == "array" else [z])]:
            if x.type in ("string", "template_string") and (s := self.constant(x)) and _SCRIPT_FILE.fullmatch(s.strip()):
                self.out.named.append((ADDRESS, s.strip(), x.start_point[0] + 1))


def _args(n: Any) -> list[Any]:
    a = n.child_by_field_name("arguments")
    return [c for c in a.named_children if c.type != "comment"] if a is not None and a.type == "arguments" else []


def _parameters(fn: Any) -> list[Any]:
    one, many = fn.child_by_field_name("parameter"), fn.child_by_field_name("parameters")
    return [one] if one is not None else [x.child_by_field_name("pattern") or x for x in many.named_children if x.type != "comment"] if many is not None else []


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
    if m := re.fullmatch(r"\\([0-3]?[0-7]{1,2})", s):
        return chr(int(m[1], 8))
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


_BOUND_ADDRESS = re.compile(r"(?:[vx]-bind)?:(?:src|href)|[vx]-bind")            # an address that a page library computes


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(out := dict(pairs)) != len(pairs):
        raise ValueError("a name stands twice")
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is no JSON")


class _Page(HTMLParser):
    def __init__(self, values: list[str]):
        super().__init__(convert_charrefs=True)
        self.out, self.values, self.script = Loads(), values, None
        self.base = ""                                                     # <base href>: what a relative address on the page starts from

    def unread(self, why: str) -> None:
        self.out.unread.append(f"line {self.getpos()[0]}: {why}")

    def address(self, s: str, tag: str, kind: str = ADDRESS) -> None:
        """An address in a tag. Of one that a template puts together the file's own name counts, where the text states it."""
        s = re.sub(r"[\t\r\n]", "", s).strip()
        if self.base and not re.match(r"/|[\w+.-]+:", s) and not s.startswith(_HOLE):
            if _HOLE in self.base:
                return self.unread(f"<{tag}> takes an address below a base that the text does not state")
            s = self.base.rpartition("/")[0] + "/" + s if "/" in self.base else s
        if s.lstrip().lower().startswith("data:") and tag == "script":
            self.out.add(script_loads(f"import({json.dumps(s.strip())})"), self.getpos()[0] - 1)
            return
        s = re.split(r"[?#]", s, maxsplit=1)[0]                            # ?v={{ version }}
        if _HOLE in s:
            if _WEB.match(s.split(_HOLE)[0]):
                return
            if (stated := self.filled(s)) is None:
                self.unread(f"<{tag}> takes a name that the text does not state")
                return
            s = stated
        self.out.named.append((kind, s.strip(), self.getpos()[0]))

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
        a: dict[str, str] = {}
        twice: set[str] = set()
        for k, v in attrs:                                     # DEC28-21: of two a browser keeps the first, other readers the last, a compiler neither
            if a.setdefault(k.lower(), v or "") != (v or ""):
                twice.add(k.lower())
        at = self.getpos()[0] - 1
        if tag == "component" and any(re.fullmatch(r"\W*script\W*", v or "") for k, v in attrs if k.lower() in ("is", ":is", "v-bind:is")):
            tag = "script"
            twice |= {"is"} if len({v for k, v in attrs if k.lower() in ("is", ":is", "v-bind:is")}) > 1 else set()
        if tag in ("script", "link", "base") and (odd := sorted(twice & {"src", "href", "xlink:href", "type", "lang", "rel", "as", "is"})):
            self.unread(f"<{tag}> gives {odd[0]} twice, with two values")
        if tag == "base" and a.get("href", "").strip() and not self.base:
            self.base = a["href"].strip()
        if tag == "script":
            kind = a.get("type", a.get("lang", "")).split(";")[0].strip()
            if _HOLE in kind:
                self.out.unread.append(f"line {at + 1}: a script whose kind the text does not state")
            elif _PYTHON_IN_PAGE.fullmatch(kind):
                self.out.unread.append(f"line {at + 1}: a program in Python inside a page")
            elif bound := next((a[k] for k in a if _BOUND_ADDRESS.fullmatch(k)), None):
                if m := re.fullmatch(r"""\s*(['"`])([^'"`$\\]+)\1\s*""", bound):
                    self.address(m[2], tag)
                else:
                    self.unread(f"<{tag}> takes a name that the text does not state")
            elif src := {a[k] for k in ("src", "href", "xlink:href") if a.get(k)}:
                if len(src) > 1:                                               # a page loads src, a drawing href
                    self.unread(f"<{tag}> gives two addresses")
                for x in sorted(src):
                    self.address(x, tag)
            elif kind.lower() == "importmap" or _SCRIPT_TYPES.fullmatch(kind):
                lang = a.get("lang", kind).lower()
                self.script = ("map" if kind.lower() == "importmap" else "tsx" if "tsx" in lang else "typescript" if "ts" in lang.split("/")[-1][:2] or "typescript" in lang
                               else "javascript", at, [])
        elif tag in ("py-script", "mpy-script"):
            self.out.unread.append(f"line {at + 1}: a program in Python inside a page")
        elif tag == "link" and a.get("href") and ("modulepreload" in a.get("rel", "").lower().split() or a.get("as", "").strip().lower() in ("script", "worker")):
            self.address(a["href"], tag)
        for k, v in dict.fromkeys((k.lower(), v or "") for k, v in attrs):              # every value that a reader may take
            if k == "srcdoc" and v:
                self.out.add(page_loads(v), at)
            code = v if re.fullmatch(r"on[a-z]+", k) else v.split(":", 1)[1] if re.match(r"\s*javascript:", re.sub(r"[\t\r\n]", "", v), re.I) else ""
            bound = "" if code or not _BOUND.fullmatch(k) else v                                   # there a word such as Worker names a thing of the product
            if _WORTH_READING.search(code):
                self.out.add(script_loads(code), at)
            elif _CALLS.search(bound) or re.search(r"\b(?:Deno|Bun|createElement|write|eval|Function)\b", bound):
                self.out.add(script_loads(f"({bound})" if bound.lstrip().startswith("{") else bound), at)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """`<script/>` ends in a drawing or a component; in a page it is open, and what follows is its text."""
        self.handle_starttag(tag, attrs)
        if self.script and tag == "script":
            self.unread("a script closed in its own tag: whether what follows is its text depends on the reader")
        self.script = None

    def import_map(self, text: str) -> None:
        """The addresses of an import map. A browser drops a map, or a rule of it, whose values have the wrong type, and of a name given twice
        the last one counts: such a map does not say what is meant, so it is reported and none of it is guessed (DEC28-21)."""
        try:
            doc = json.loads(text, object_pairs_hook=_once, parse_constant=_no_constant)
            parts = {k: doc.get(k, {}) for k in ("imports", "scopes", "integrity")} if isinstance(doc, dict) else {"": None}
            maps = [parts.get("imports"), *(parts["scopes"].values() if isinstance(parts.get("scopes"), dict) else [None])]
            if not all(isinstance(m, dict) for m in [*parts.values(), *maps]):
                raise ValueError("not an object")
            rules = [(k, v) for m in maps for k, v in m.items()]
            if not all(isinstance(v, str) and v.strip() for v in [*(v for _k, v in rules), *parts["integrity"].values()]):
                raise ValueError("an address that is no text")
        except (ValueError, RecursionError):
            return self.unread("an import map that cannot be read")
        for k, v in rules:
            self.address(v, "script", FOLDER if k.endswith("/") or v.rstrip().endswith("/") else ADDRESS)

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
                self.import_map(text)
            else:
                got = script_loads(text, kind)
                self.out.add(got, at)
                if self.base.strip("/.") and any(s.startswith(".") for _k, s, _n in got.named):
                    self.unread("a script loads from a place below the page's base")
        self.script = None


def _in_address(before: str) -> bool:
    """Whether a place stands inside the value of `src`, `href` or the kind of a script: a statement there chooses the name, elsewhere it states none."""
    at = max(before.rfind('="'), before.rfind("='"))
    return at >= 0 and before[at + 1] not in before[at + 2:] and before[:at].endswith(("src", "href", "type", "lang"))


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
    page = "".join([*out, text[at:]])
    for m in re.finditer(rf"<{_HOLE}[^<>]*\b(?:src|href)\s*=", page):
        p.out.unread.append(f"line {page.count(chr(10), 0, m.start()) + 1}: an element whose tag the text does not state")
    p.feed(re.sub(r"<!--(-?)>", "<!-- -->", page))      # a browser ends the comment there, Python's parser does not
    p.close()
    p.end_script()
    return p.out

