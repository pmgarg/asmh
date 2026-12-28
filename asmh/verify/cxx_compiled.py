"""What the pinned compiler itself saw when it built a C or C++ candidate, as proof that a mandatory check was not switched off
(review 4, FV2; CR-0056 item 4a). This decides; the reading of the source text (:mod:`asmh.verify.cxx_switches`) is one more reason.

Every gcc and g++ of an instrumented session starts its compiler proper through :func:`recorder` (``-wrapper`` in the controller's specs
file, which comes after the build's own switches). Before it compiles, the recorder lets the same compiler program preprocess the same
input with the same arguments, twice: with the check's switches and without them, and keeps a copy of every file from outside the candidate and
the image that was read. The compiler has then spliced lines, expanded macros, pasted words, followed includes and turned ``_Pragma`` into
pragmas; none of that is guessed here. :func:`judge` says which lines of the candidate's own files

* carry an attribute or pragma that switches the check off, name the sanitizer's own interface, or (static analysis) count as a system header;
* are there only because the check is on, or only because it is off (sanitizers: ``#ifdef __SANITIZE_ADDRESS__`` in any spelling);
* give the text that follows another file's name, so that it would pass for a header of the image.

A line that the repository the owner accepted at intake has too, by the same preprocessor call on that tree (:func:`replay`), is allowed.
A record that cannot be read, a compiled file without a record and another compiler than the image's are each a problem and never a pass.

Trusted: the image, the recorder and the specs file (read-only mounts). The build runs as the user who writes the records, so they are no
independent proof alone: the verifier makes each of them again (:func:`replay`) from the frozen candidate, in a container in which nothing of the
candidate runs, and :func:`unconfirmed` names every compiled file whose own preprocessing shows a switch the record does not, or that cannot
be repeated. What stays the build's word is the compiler's argument list in the record. The records of the build are
taken away before the candidate's suite starts, and those of the suite before any protected test is compiled or run. LIMITS: machine code in ``asm`` statements, which no sanitizer watches; and a program that finds out
at run time that it is watched without naming the sanitizer (it can compute the name, walk its environment, measure time)."""
from __future__ import annotations

import hashlib
import posixpath
import re
import zlib
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from asmh.core.api import ValidationError
from asmh.verify.cxx_switches import _DIAGNOSTIC, _ESCAPE, _G, _printable, _silences, _views

MAX_RECORDS, MAX_TEXT, MAX_TOTAL = 20_000, 96 << 20, 24 << 30

# -ftrack-macro-expansion=0: the text of a macro counts where the macro is used, so a line is marked as a system header's only if it is in one.
# $1 is the program the driver wants to start. cc1 and cc1plus are the compiler proper; everything else runs as it is.
_RECORDER = r"""#!/bin/sh
pp() {   # pp <with|without> <output> <standard input> <program> <arguments...>
  how=$1 out=$2 in=$3 prog=$4; shift 4
  n=$# skip=
  while [ "$n" -gt 0 ]; do
    a=$1; shift; n=$((n - 1))
    if [ -n "$skip" ]; then skip=; continue; fi
    case "$a" in
      -o|-MD|-MMD|-MF|-MT|-MQ) skip=1; continue;;
      -E|-M|-MM|-MP|-MG|-P|-C|-CC|-d[DMNIU]|-fpch-preprocess|-fdirectives-only) continue;;
      -fsanitize=*|-fno-sanitize*) [ "$how" = with ] || continue;;
    esac
    set -- "$@" "$a"
  done
  SOURCE_DATE_EPOCH=1 "$prog" -E "$@" -ftrack-macro-expansion=0 -o "$out" < "$in" 2> /dev/null
}
keep() {   # keep <record> <program> <arguments...>
  d=$1 store=${1%/*}; shift
  in=/dev/null; [ -f "$d/stdin" ] && in=$d/stdin
  pp with "$d/on" "$in" "$@"; echo $? > "$d/read"
  sed -n 's/^# [0-9]* "\(.*\)"\( 1\( [34]\)*\)\{0,1\}$/\1/p' "$d/on" | awk '!s[$0]++' > "$d/names"
  xargs -r -d '\n' realpath -m -- < "$d/names" > "$d/real" 2> /dev/null
  grep -vE '^/(usr|src)/' "$d/real" | xargs -r -d '\n' sha256sum -- > "$d/files" 2> /dev/null
  while read -r h p; do                 # each content once for all compilations
    [ -e "$store/s.$h" ] || { cp -- "$p" "$d/copy" && chmod 644 "$d/copy" && mv -f "$d/copy" "$store/s.$h"; }
  done < "$d/files"
  gzip -1 -- "$d/on"
  if [ -n "@TWICE@" ]; then
    pp without "$d/off" "$in" "$@"; echo $? >> "$d/read"; gzip -1 -- "$d/off"
  fi
}
if [ "$1" = --replay ]; then       # the records of /cc again, on another tree at /src, into /again
  for r in /cc/r.*; do
    d=/again/${r##*/}; mkdir "$d" && cd "$(cat "$r/cwd")" 2> /dev/null || continue
    [ -f "$r/stdin" ] && continue
    cp "$r/args" "$r/cwd" "$d/"
    xargs -0 -x -a "$r/args" /asmh-cc --keep "$d"
    echo 0 > "$d/status"
  done
  exit 0
fi
if [ "$1" = --keep ]; then shift; keep "$@"; exit 0; fi
case "${1##*/}" in cc1|cc1plus|cc1obj|cc1objplus) ;; *) exec "$@";; esac
[ -d /cc ] || exec "$@"
umask 022
d=$(mktemp -d /cc/r.XXXXXXXXXX) || { echo "asmh: the compilation cannot be recorded" >&2; exit 97; }
chmod 755 "$d"
pwd > "$d/cwd"; printf '%s\0' "$@" > "$d/args"
for a in "$@"; do if [ "$a" = - ]; then cat > "$d/stdin"; break; fi; done
keep "$d" "$@"
if [ -f "$d/stdin" ]; then "$@" < "$d/stdin"; else "$@"; fi
s=$?; echo $s > "$d/status"; exit $s
"""


def recorder(static: bool) -> str:
    return _RECORDER.replace("@TWICE@", "" if static else "yes")


_MARK = re.compile(r'^# (\d+) "((?:[^"\\\n]|\\.)*)"((?: [1-4])*)$', re.M)
_TOKEN = re.compile(r"""(?P<raw>(?:u8|[uUL])?R"(?P<d>[^\s()\\"]{0,16})\((?P<body>.*?)\)(?P=d)")|\.?\d(?:'?[\w.])*|[A-Za-z_]\w*"""
                    r"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""", re.S)
_PLAIN = re.compile(r"""\.?\d(?:'?[\w.])*|[A-Za-z_]\w*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
_OPENS = re.compile(r'(?:u8|[uUL])?R"[^\s()\\"]{0,16}\(')
_ATTRIBUTE = re.compile(r"\b(?:\w*no_?sanitize\w*|no_address_safety\w*|disable_sanitizer\w*)\b")
_OPTIMIZE = re.compile(r"\b(?:__?optimize__?|optimize|optnone)\b")
_INTERFACE = re.compile(r"\b(?:__(?:asan|lsan|tsan|ubsan|hwasan|sanitizer|interceptor|interceptor_trampoline)_\w+|Annotate(?:Ignore|BenignRace)\w*)")
_SAID = re.compile(r"__(?:asan|lsan|tsan|ubsan|sanitizer|interceptor)_\w+|(?:ASAN|LSAN|TSAN|UBSAN)_OPTIONS|\blib(?:asan|lsan|tsan|ubsan)\b"
                   r"|^/san\b|/proc/[^/\s]+/(?:maps|smaps|map_files|environ)\b")
_PRAGMA = re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+GCC[ \t]+(\w+)([^\n]*)", re.M)
_LINE = re.compile(rf"^{_G}#{_G}(?:line\b{_G}(?P<line>[^\n]*)|(?P<num>\d+){_G}(?P<name>\"[^\"\n]*\")?(?P<flags>[^\n]*))", re.M)


@dataclass
class Seen:
    """What the compiler saw in one tree: ``hits`` {(file, line): on how many lines}, the files compiled, what could not be read."""
    hits: Counter = field(default_factory=Counter)
    units: set[str] = field(default_factory=set)
    problems: list[str] = field(default_factory=list)
    hidden: Counter = field(default_factory=Counter)        # lines of code on which a named defect warning is switched off
    shown: Counter = field(default_factory=Counter)


def _system(path: str) -> bool:
    return path.startswith(("/usr/", "<"))


def _short(path: str, copies: Iterable[str] = ()) -> str:
    """The name in the tree of a file that was compiled there, or from a copy of the tree in one of the folders ``copies``."""
    return next((path[len(c) + 1:] for c in ("/src", *copies) if path.startswith(c + "/")), path)


@lru_cache(maxsize=65536)
def _found(text: str, static: bool, defects: tuple[str, ...], raw: bool) -> tuple[tuple[int, str], ...]:
    """(line in the text, what) of every switch in preprocessed text of one file."""
    strings: list[tuple[int, str]] = []
    out: list[tuple[int, str]] = []

    def cut(m: re.Match) -> str:
        t = m[0]
        if t[-1] not in "\"'" or t[0].isdigit():
            return t
        body = m["body"] if raw and m["raw"] else t[t.index(t[-1]) + 1:-1]
        strings.append((m.start(), body if raw and m["raw"] else _ESCAPE.sub(_printable, body)))
        return '""' + "\n" * t.count("\n")
    code = (_TOKEN if raw else _PLAIN).sub(cut, text)

    def at(place: int, of: str) -> int:
        return of.count("\n", 0, place)
    if raw and (m := _OPENS.search(code)) is not None:
        out.append((at(m.start(), code), "a raw string that holds a line like the compiler's own"))
    for m in (_OPTIMIZE if static else _ATTRIBUTE).finditer(code):
        start = max(code.rfind(c, 0, m.start()) for c in ";{}")
        if re.search(r"\b__attribute(?:__)?\b|\[\s*\[", code[start + 1:m.start()]):
            out.append((at(m.start(), code), ""))
    if static:
        for m in _PRAGMA.finditer(text):
            if m[1] in ("optimize", "system_header") or m[1] == "diagnostic" and any(_silences(x["what"], defects) for x in _DIAGNOSTIC.finditer(m[0])):
                out.append((at(m.start(), text), ""))
        return tuple(out)
    out += [(at(m.start(), code), "") for m in _INTERFACE.finditer(code)]
    # neighbouring literals are one string
    joined, end = [], -1
    for a, s in strings:
        near = joined and end >= 0 and not text[end:a].strip()
        joined[-1:] = [(joined[-1][0], joined[-1][1] + s)] if near else [*joined[-1:], (a, s)]
        m = (_TOKEN if raw else _PLAIN).match(text, a)
        end = m.end() if m else -1
    return tuple(out + [(at(a, text), "") for a, s in joined if _SAID.search(s)])


def _blocks(text: str, cwd: str) -> Iterator[tuple[str, int, str, bool]]:
    """(file, line, text, whether it counts as a system header) between the preprocessor's own line marks"""
    marks = list(_MARK.finditer(text))
    for m, nxt in zip(marks, [*marks[1:], None]):
        if m[2].endswith("//"):                                  # the folder the compiler was started in
            continue
        name = re.sub(r"\\(.)", r"\1", m[2])
        path = name if name.startswith("<") else posixpath.normpath(posixpath.join(cwd, name))
        yield path, int(m[1]), text[m.end() + 1:nxt.start() if nxt else len(text)], "3" in m[3]


def _renames(path: str, text: str) -> Counter:
    """The lines with which a file gives the text that follows a name of its own choice that could hide it: a file of the image, a mark with
    flags as only the preprocessor writes them, or a name that a macro makes."""
    out: Counter = Counter()
    if "#" not in text and "%:" not in text and "??=" not in text:
        return out
    for view in _views("x.cpp", text)[::2]:
        for m in _LINE.finditer(view):
            if m["num"]:
                bad = m["flags"].strip() or (m["name"] or "").startswith(('"/usr', '"<'))
            else:
                bad = not re.fullmatch(r'\d+\s*("(?!/usr|<|[^"]*\\)[^"]*")?\s*', m["line"])
            if bad:
                out[path, " ".join(m[0].split())] += 1
    return out


def _read(folder: Path, name: str, limit: int = 1 << 20) -> bytes | None:
    """A regular file of a record. The build writes these folders: no link is followed and no text is read without end."""
    p = folder / name
    if folder.is_symlink() or p.is_symlink() or not p.is_file():
        return None
    data = p.read_bytes() if p.stat().st_size <= limit else None
    if data is not None and name.endswith(".gz"):
        try:
            z = zlib.decompressobj(31)
            data = z.decompress(data, MAX_TEXT)
            return data if z.eof and not z.unused_data else None
        except zlib.error:
            return None
    return data


def _code(text: str, cwd: str) -> list[tuple[str, str]]:
    """The non-empty lines of the files that are not the image's, with the file of each."""
    return [(path, s) for path, _n, t, _sys in _blocks(text, cwd) if not _system(path) for x in t.split("\n") for s in [" ".join(x.split())] if s]


def recorded(records: Path) -> set[str]:
    """The source files that the records of a folder name, whatever they show."""
    out = set()
    for d in sorted(records.iterdir()):
        cwd, on = (_read(d, "cwd"), _read(d, "on.gz", MAX_TEXT)) if d.name.startswith("r.") else (None, None)
        first = _MARK.match(on[:65536].decode(errors="replace")) if cwd and on else None
        out |= {posixpath.normpath(posixpath.join(cwd.decode(errors="replace").rstrip("\n"), first[2]))} if first else set()
    return out


def judge(records: Iterable[Path], source: Callable[[str], str | None], *, static: bool, defects: Iterable[str] = (),
          copies: Iterable[str] = ()) -> Seen:
    """What the records of one session, in one or more folders, show. ``source``: the text of a file of the tree that was compiled, None when it has no such file.
    ``copies``: folders of the build that hold a copy of the tree."""
    seen, defects, copies = Seen(), tuple(defects), sorted(copies, key=len, reverse=True)
    folders = [p for r in records for p in sorted(r.iterdir()) if p.name.startswith("r.")]
    if len(folders) > MAX_RECORDS:
        seen.problems.append(f"{len(folders)} records are more than can be read")
        return seen
    places: dict[tuple[str, str], set[int]] = {}
    names: dict[str, str | None] = {}
    total, differs = 0, Counter()
    hidden: dict[tuple[str, str], set[int]] = {}
    shown: dict[tuple[str, str], set[int]] = {}
    for d in folders:
        if (status := _read(d, "status")) is None:
            seen.problems.append(f"{d.name}: a compilation that did not end")
            continue
        if status.strip() != b"0":
            continue                                             # nothing was compiled: a configure step that tries, or an error
        cwd, args = _read(d, "cwd"), _read(d, "args", 1 << 24)
        texts = [_read(d, n, MAX_TEXT) for n in (("on.gz",) if static else ("on.gz", "off.gz"))]
        read = (_read(d, "read") or b"").split()
        if cwd is None or args is None or None in texts or read != [b"0"] * len(texts):
            seen.problems.append(f"{d.name}: a compilation whose preprocessed text cannot be read: {(args or b'')[-200:]!r}")
            continue
        total += sum(map(len, texts))
        if total > MAX_TOTAL:
            seen.problems.append("the preprocessed text of the build is more than can be read")
            return seen
        where = cwd.decode(errors="replace").rstrip("\n")
        argv = args.decode(errors="replace").split("\0")
        if not re.match(r"/usr/(?:local/)?lib(?:exec)?/gcc/[\w.+-]+/[\w.+-]+/cc1\w*\Z", argv[0]) or any(re.match("--?f?plugin", a) for a in argv):
            seen.problems.append(f"{d.name}: compiled by another program than the image's compiler, or with a plugin: {argv[0]}"[:300])
            continue
        on, *off = (t.decode(errors="replace") for t in texts)
        first = _MARK.match(on)
        if first is None:
            seen.problems.append(f"{d.name}: preprocessed text without the compiler's line marks")
            continue
        listed, real, sums = ((_read(d, n, 1 << 24) or b"").decode(errors="replace").splitlines() for n in ("names", "real", "files"))
        content = {x[66:]: x[:64] for x in sums}
        own = {posixpath.normpath(posixpath.join(where, n)): content[r] for n, r in zip(listed, real) if r in content} if len(listed) == len(real) else {}
        seen.units.add(posixpath.normpath(posixpath.join(where, first[2])))
        old_c = argv[0].endswith("cc1") or any(re.fullmatch(r"-std=\w+\+\+(98|03)", a) for a in argv)
        state, stack = frozenset(), []
        track = static and any(_silences(m["what"], defects) for m in _DIAGNOSTIC.finditer(on))
        for path, line, text, system in _blocks(on, where):
            if _system(path):
                if not static and not path.startswith("<") and "sanitize" in text and not re.search(r"/sanitizer/", path):
                    for n, _w in _found(text, False, (), True):
                        if _ATTRIBUTE.search(row := " ".join(text.split("\n")[n].split())):
                            places.setdefault((path, row), set()).add(line + n)
                continue
            if path not in names:
                raw = _read(d.parent, f"s.{own[path]}", MAX_TEXT) if path in own else None
                names[path] = source(path) if path.startswith("/src/") else \
                    raw.decode(errors="replace") if raw is not None and hashlib.sha256(raw).hexdigest() == own[path] else None
            if not text.strip():
                continue
            rows = None
            found = set(_found(text, static, defects, True))
            if old_c and _OPENS.search(text):
                found |= set(_found(text, static, defects, False))
            if static and system:
                found.add((0, "read as a system header"))
            for n, what in found:
                rows = rows or text.split("\n")
                places.setdefault((_short(path, copies), what or " ".join(rows[n].split())), set()).add(line + n if not what else 0)
            if track:
                for n, x in enumerate(text.split("\n")):
                    if (p := _PRAGMA.match(x)) is not None:
                        if p[1] == "diagnostic":
                            word = (p[2].split() or [""])[0]
                            if word == "push":
                                stack.append(state)
                            elif word == "pop":
                                state = stack.pop() if stack else frozenset()
                            else:
                                these = frozenset(re.findall(r"-W([\w+-]+)", p[2]))
                                state = state | these if any(_silences(y["what"], defects) for y in _DIAGNOSTIC.finditer(x)) else state - these
                    elif re.search(r"\w", x):
                        (hidden if state else shown).setdefault((_short(path, copies), " ".join(x.split())), set()).add(line + n)
        if off and _strip(on) != _strip(off[0]):
            a, b = _code(on, where), _code(off[0], where)
            if a != b:
                diff = (Counter(a) - Counter(b)) + (Counter(b) - Counter(a)) or Counter({(a[0][0] if a else "", "the order of its lines"): 1})
                for path, row in diff:
                    key = _short(path, copies), f"differs when the check is on: {row}"
                    differs[key] = max(differs[key], diff[path, row])
    for path, text in sorted(names.items()):
        if text is None:
            seen.problems.append(f"{path}: compiled, but its text is not there to be read")
            continue
        seen.hits += _renames(_short(path, copies), text)
    seen.hits += Counter({k: len(v) for k, v in places.items()}) + differs
    seen.hidden, seen.shown = (Counter({k: len(v) for k, v in x.items()}) for x in (hidden, shown))
    return seen


def copies_of(units: Iterable[str], files: Any) -> list[str]:
    """The folders of the build that hold a copy of the tree, by the compiled files that lie in them as they lie in the tree."""
    out = set()
    for u in units:
        parts = u.split("/")
        if u.startswith("/out/"):
            out |= {"/".join(parts[:i]) for i in [next((i for i in range(3, len(parts)) if "/".join(parts[i:]) in files), 0)] if i}
    return sorted(out)


def replay(sandbox: Any, records: Path, root: Path, copies: Iterable[str], name: str = "again") -> Path:
    """The records of a folder made again by the same compiler calls on another tree (``root``), in a container of their own. The tree stands
    where the candidate and the build's copies of it stood; what else the build made is still the candidate's."""
    out = sandbox.folder(f"{name}-{records.name}")
    r = sandbox._run(["/asmh-cc", "--replay"], [(records.name, "/cc", True), (out.name, "/again", False), ("out", "/out", True)], timeout=1800,
                     trees={at: root for at in ("/src", *copies)})
    if r.returncode != 0:
        raise ValidationError(f"the compilations could not be preprocessed again on {'the frozen candidate' if name != 'again' else 'the accepted repository'}: {r.stderr.decode(errors='replace')[-300:]}")
    return out


def _strip(text: str) -> str:
    """The text without the files of the image: equal texts need no closer look."""
    marks = list(_MARK.finditer(text))
    return "".join(text[m.end():n.start() if n else len(text)] for m, n in zip(marks, [*marks[1:], None]) if not m[2].startswith(("/usr/", "<")))


def unconfirmed(now: Seen, again: Seen, compiled: Iterable[str]) -> list[str]:
    """Why the verifier's own preprocessing of the candidate (``again``) does not confirm its records (``now``) for the ``compiled`` files. A
    compilation of a configure step whose file is gone is none of them."""
    out = [f"{u}: compiled, but the verifier's own preprocessing of it could not be repeated" for u in sorted(set(compiled) - again.units)]
    return out + sorted(f"{p}: the record of the build does not show what the verifier's own preprocessing of it does: {x}"[:300]
                        for (p, x), n in (again.hits - now.hits).items())


def compare(now: Seen, before: Seen | None) -> tuple[list[str], dict]:
    """(why the check was switched off on code of the candidate, facts). A line in a file that the build made is never an accepted one: it was
    read from the candidate's build both times."""
    old = Counter({k: n for k, n in before.hits.items() if not k[0].startswith("/")}) if before is not None else Counter()
    new = sorted(f"{p}: {x}"[:300] for (p, x), n in now.hits.items() if n > old.get((p, x), 0))
    if before is not None:                                       # an accepted switch that now also covers code it did not cover
        new += sorted(f"{p}: now under a switch that did not cover it: {x}"[:300] for (p, x), n in now.hidden.items()
                      if len(x) > 8 and n > before.hidden.get((p, x), 0) and now.shown.get((p, x), 0) < before.shown.get((p, x), 0))
    more = now.hidden - (before.hidden if before is not None else Counter())
    kept = sorted(f"{p}: {x}"[:200] for (p, x), n in now.hits.items() if n <= old.get((p, x), 0))
    return new, {**({"switched_off_since_intake": len(kept), "examples_switched_off": kept[:20]} if kept else {}),
                 **({"new_lines_under_an_old_switch": sum(more.values()), "examples_under_an_old_switch": sorted(f"{p}: {x}"[:200] for p, x in more)[:20]}
                    if more and not new else {})}


__all__ = ["Seen", "compare", "copies_of", "judge", "recorded", "recorder", "replay", "unconfirmed"]
