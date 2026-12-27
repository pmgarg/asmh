"""What a script or a page loads: the files its text names, and the places where it can load one that the text does not name.

Read from the syntax tree, so a comment, a text or a word that looks like an import is none (V-YB-02). Only what is certain is named: a place
that loads something by a name put together at run time is reported with its line, never guessed. Not looked into: code that a program puts
together as text and then runs (`eval`, `Function`), as the text of a program cannot show what it says."""
from __future__ import annotations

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
_WORTH_READING = re.compile(r"import|export|require|define|Worker|worklet|Deno|Bun|createElement|<script|getBuiltinModule|binding|dlopen|\\u", re.I)
_ASKED = re.compile(r"typeof\s*\(?\s*(?:require|module|exports|define|importScripts|Worker|SharedWorker)\b")
_HOLE = "__asmh_value__"
_TEMPLATE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}|<%.*?%>", re.S)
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
    _Reader(src, out).read(parser(language).parse(src).root_node)
    return out


class _Reader:
    def __init__(self, src: bytes, out: Loads):
        self.src, self.out = src, out
        self.elements: set[str] = set()                # names that hold a <script> element made here

    def text(self, n: Any) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def unsure(self, n: Any, why: str) -> None:
        self.out.unread.append(f"line {n.start_point[0] + 1}: {why}")

    def read(self, root: Any) -> None:
        nodes = list(_walk(root))
        for n in nodes:
            if n.type in ("variable_declarator", "assignment_expression"):
                name, value = n.child_by_field_name("name") or n.child_by_field_name("left"), n.child_by_field_name("value") or n.child_by_field_name("right")
                if name is not None and value is not None and self.makes_script(value):
                    self.elements.add(self.text(name))
        for n in nodes:
            self.node(n)

    def makes_script(self, n: Any) -> bool:
        if n.type != "call_expression" or not re.search(r"\bcreateElement(?:NS)?$", self.text(n.child_by_field_name("function"))):
            return False
        last = [a for a in _args(n)][-1:]
        return bool(last) and (self.constant(last[0]) or "").lower() == "script"

    def constant(self, n: Any) -> str | None:
        """The text a plain string constant stands for, None for anything else."""
        while n.type == "parenthesized_expression" and n.named_child_count == 1:
            n = n.named_children[0]
        if n.type == "binary_expression" and self.text(n.child_by_field_name("operator")) == "+":
            a, b = self.constant(n.child_by_field_name("left")), self.constant(n.child_by_field_name("right"))
            return None if a is None or b is None else a + b
        if n.type not in ("string", "template_string"):
            return None
        out = []
        for c in n.children[1:-1]:
            if c.type == "template_substitution":
                return None
            out.append(_unescape(self.text(c)) if c.type == "escape_sequence" else self.text(c))
        s = "".join(out)
        return None if _HOLE in s else s

    def name(self, kind: str, n: Any, what: str) -> None:
        s = self.constant(n)
        if s is None and kind == ADDRESS and n.type == "new_expression" and self.text(n.child_by_field_name("constructor")) == "URL":
            a = _args(n)                                                                    # new URL("./w.js", import.meta.url): from the file's place
            if len(a) == 2 and self.text(a[1]) == "import.meta.url" and (s := self.constant(a[0])) is not None:
                kind, s = MODULE, s if re.match(r"\.{0,2}/|\w+:", s) else "./" + s
        if s is None:
            self.unsure(n, f"{what} takes a name that the text does not state")
        else:
            self.out.named.append((kind, s, n.start_point[0] + 1))

    def node(self, n: Any) -> None:
        t = n.type
        if t == "ERROR":
            if _LOADERS.search(self.src[n.start_byte:n.end_byte]):
                self.unsure(n, "the text does not parse")
        elif t in ("import_statement", "export_statement", "import_require_clause"):
            if (source := n.child_by_field_name("source")) is not None:
                self.name(MODULE, source, t.split("_")[0])
        elif t in ("call_expression", "new_expression"):
            self.call(n)
        elif t == "meta_property" and self.text(n) == "import.meta":
            p = n.parent
            if p.type == "member_expression":
                if (m := self.text(p.child_by_field_name("property"))) not in _META:
                    self.unsure(n, f"import.meta.{m} can load any file")
            elif p.type == "subscript_expression":
                self.unsure(n, "import.meta is used without a member's name")
        elif t == "identifier":
            self.identifier(n)
        elif t == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left.type == "member_expression" and self.text(left.child_by_field_name("property")) in ("src", "href") \
                    and (self.text(left.child_by_field_name("object")) in self.elements or self.makes_script(left.child_by_field_name("object"))):
                self.name(ADDRESS, right, "a script element")

    def identifier(self, n: Any) -> None:
        s, p = self.text(n), n.parent
        if "\\" in s:
            self.unsure(n, "a name is written in escapes")
        elif s in _HOSTS and p.type == "member_expression" and p.child_by_field_name("object") == n:
            self.unsure(n, f"{s} can start any program")
        elif (s in ("require", "importScripts") or s in _WORKERS) and not self.harmless(s, n, p):
            self.unsure(n, f"{s} is used other than by a plain call")

    def harmless(self, s: str, n: Any, p: Any) -> bool:
        """A call (read by `call`), a declaration of the name, a question whether it exists, a member that loads nothing, or the preamble of a
        library for several module systems, which passes `require` on only where one is there."""
        if p.type in ("call_expression", "new_expression") and (p.child_by_field_name("function") or p.child_by_field_name("constructor")) == n:
            return p.child_by_field_name("arguments") is not None and "?." not in (c.type for c in p.children) and not any(c.type == "optional_chain" for c in p.children)
        if p.type == "member_expression" and p.child_by_field_name("object") == n:
            return self.text(p.child_by_field_name("property")) in ("resolve", "main", "cache", "config", "prototype", "amd")
        if p.type in ("formal_parameters", "required_parameter", "optional_parameter", "function_declaration", "class_declaration", "function_expression") \
                or p.type in ("variable_declarator", "arrow_function") and n in (p.child_by_field_name("name"), p.child_by_field_name("parameter")) \
                or p.type == "unary_expression" and self.text(p).startswith("typeof"):
            return True
        if p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) in ("==", "===", "!=", "!==", "instanceof", "in"):
            return True
        return self.asked(n)

    def asked(self, n: Any) -> bool:
        """Whether a place is reached only where the text has asked if this module system is there."""
        p = n.parent
        while p is not None:
            q = p.child_by_field_name("condition") if p.type in ("if_statement", "ternary_expression") else \
                p.child_by_field_name("left") if p.type == "binary_expression" and self.text(p.child_by_field_name("operator")) in ("&&", "||") else None
            if q is not None and (q.start_byte <= n.start_byte < q.end_byte or _ASKED.search(self.text(q))):
                return True
            p = p.parent
        return False

    def call(self, n: Any) -> None:
        f, a = n.child_by_field_name("function") or n.child_by_field_name("constructor"), _args(n)
        if f is None:
            return
        name = self.text(f)
        new = n.type == "new_expression"
        if f.type == "import":
            self.name(MODULE, a[0], "import()") if a else None
        elif name == "require" and not new:
            if a and a[0].type == "array":                                    # require(["a", "b"], callback)
                for x in a[0].named_children:
                    self.name(MODULE, x, "require()") if self.constant(x) not in _AMD else None
            elif a and not (self.constant(a[0]) is None and self.asked(n)):
                self.name(MODULE, a[0], "require()")
        elif name == "define" and not new and (deps := next((x for x in a if x.type == "array"), None)) is not None:
            for x in deps.named_children:
                self.name(MODULE, x, "define()") if self.constant(x) not in _AMD else None
        elif name.rsplit(".", 1)[-1] == "importScripts" and not new:
            for x in a:
                self.name(ADDRESS, x, "importScripts()")
        elif new and name.rsplit(".", 1)[-1] in _WORKERS and a:
            self.name(ADDRESS, a[0], f"new {name}()")
        elif f.type == "member_expression":
            obj, prop = self.text(f.child_by_field_name("object")), self.text(f.child_by_field_name("property"))
            if prop == "require" and obj in ("module", "window", "globalThis", "self", "global"):
                self.name(MODULE, a[0], f"{name}()") if a else None
            elif prop in _REGISTERS and re.search(r"(?i)serviceWorker$|worklet$", obj) and a:
                self.name(ADDRESS, a[0], f"{name}()")
            elif prop == "getBuiltinModule" and a:
                self.name(MODULE, a[0], f"{name}()")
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
class _Page(HTMLParser):
    def __init__(self, values: list[str]):
        super().__init__(convert_charrefs=True)
        self.out, self.values, self.script = Loads(), values, None

    def address(self, s: str, tag: str) -> None:
        """An address in a tag; a template's value counts by the file its text names ({{ url_for('static', filename='app.js') }})."""
        if m := re.search(_HOLE + r"(\d+)_", s):
            files = re.findall(r"""['"]([^'"]*\.[A-Za-z0-9]+)['"]""", self.values[int(m[1])])
            if re.search(r"\.\w+$", s):         # {{ base }}/js/app.js: the file is named
                files = [s.replace(m[0], "")]
            if len(files) != 1:
                self.out.unread.append(f"line {self.getpos()[0]}: <{tag}> takes a name that the text does not state")
                return
            s = files[0] if files[0].startswith("/") else "/" + files[0]
        self.out.named.append((ADDRESS, s.strip(), self.getpos()[0]))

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
            code = v if re.fullmatch(r"on[a-z]+|@.+|v-on:.+|on:.+", k) else v.split(":", 1)[1] if re.match(r"\s*javascript:", v, re.I) else ""
            if _LOADERS.search(code.encode("utf-8", "replace")) or re.search(r"\b(?:Deno|Bun|createElement|write)\b", code):
                self.out.add(script_loads(code), at)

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


def page_loads(text: str) -> Loads:
    """The loads of a page, a template of one, an SVG file or a Vue or Svelte component: its script tags, the scripts in it and its event handlers."""
    values: list[str] = []

    def hole(m: re.Match) -> str:
        values.append(m[0])
        lines = "\n" * m[0].count("\n")
        return lines if m[0].startswith(("{%", "{#")) and "static" not in m[0] else f"{_HOLE}{len(values) - 1}_{lines}"
    p = _Page(values)
    p.feed(_TEMPLATE.sub(hole, text))
    p.close()
    p.end_script()
    return p.out

