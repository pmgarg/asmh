"""S4.5.4: licence obligations, the NOTICE file of a release, and verbatim matches with licensed code (FR-AD-05; LLD C04.8).

* `notice`: the NOTICE of a release file: of the packages in it, and of the licensed code that is in the product's own source (`Copy`). The build
  service writes it into the file, so it is about exactly this file.
* `all_copies`: that licensed code. What a file says of its own licence, and what is the same as in a package of the release, is found from the release
  file alone; copies of other known source material (asmh.release.merge_licences) are handed over by the control plane, which alone knows what it fetched.
* `licence_refusal`: the verification controller makes the NOTICE again from the file and reads the licences by the approved
  dependency policy: what the admission said once is not taken for what the shipped package says. A package or a copy whose licence asks for its text
  is refused when the text is not there.
* `verbatim_matches`, `verbatim_refusal`: generated code against an index of licensed code, for the merge decision.

A copyleft licence on the path the policy takes is an obligation that somebody has to meet (a source offer, the licence of the whole
work). Meeting it is a legal decision that the approved policy cannot record yet, so such an obligation is always open and refuses the release."""
from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass
from email.parser import BytesParser
from hashlib import blake2b
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from asmh.core.api import ValidationError
from asmh.release import bundle
from asmh.release.licence_texts import NAMED, has_text, holds_phrase, licence_of_text
from asmh.security.api import licence_outcome, licence_terms, stated_licence

# what a copyleft licence covers when a product uses the package: the changed files, the library, the whole work, or its use over a network
COPYLEFT = (("NETWORK", re.compile(r"AGPL|SSPL|OSL|EUPL")), ("LIBRARY", re.compile(r"LGPL")), ("WORK", re.compile(r"GPL")), ("FILE", re.compile(r"MPL|EPL|CDDL|CPL|MS-RL")))
NO_NOTICE = frozenset({"0BSD", "CC0-1.0", "Unlicense"})
TEXTS = re.compile(r"(licen[cs]e|copying|notice|authors|copyright)", re.I)
MAX_NOTICE, MAX_FILE = 20 << 20, 8 << 20       # bytes; a larger single file of the source is data, and no source code


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    licence: str | None                        # as the package itself states it, read like the registry's word at its admission
    texts: tuple[tuple[str, str], ...]         # (file name, content) of the licence texts it ships


@dataclass(frozen=True)
class Copy:
    """Licensed code in the product's own source."""
    work: str                                  # the package, archive or page it is the same as
    licence: str
    texts: tuple[tuple[str, str], ...]         # the licence texts and notices of that work
    files: tuple[str, ...]                     # the product's own files that hold it

    @classmethod
    def of(cls, doc: Mapping[str, Any]) -> "Copy":
        try:
            work, licence, texts, files = doc["work"], doc["licence"], tuple((n, t) for n, t in doc["texts"]), tuple(doc["files"])
        except (KeyError, TypeError, ValueError):
            raise ValidationError("licensed code in the source is named by its work, its licence, the licence texts and the files") from None
        if not files or not all(isinstance(x, str) for x in (work, licence, *files, *(x for t in texts for x in t))):
            raise ValidationError("licensed code in the source is named by its work, its licence, the licence texts and the files")
        return cls(work, licence, texts, files)

    def doc(self) -> dict[str, Any]:
        return {"work": self.work, "licence": self.licence, "texts": [list(t) for t in self.texts], "files": list(self.files)}


@dataclass(frozen=True)
class Obligation:
    package: str
    version: str
    kind: str                                  # NOTICE | SOURCE_OFFER | COPYLEFT
    detail: str                                # COPYLEFT: FILE, LIBRARY, WORK or NETWORK
    licence: str
    open: bool


# ---------------------------------------------------------------------------------------------------- what is in the release file
def packages(dependencies: Path) -> list[Package]:
    out = []
    for info in sorted(Path(dependencies).glob("*/*.dist-info")) if Path(dependencies).is_dir() else []:
        try:
            meta = BytesParser().parsebytes((info / "METADATA").read_bytes(), headersonly=True)
        except OSError:
            raise ValidationError(f"{info.name} has no METADATA") from None
        said = _stated(meta)
        texts = [(p.relative_to(info).as_posix(), p.read_bytes().decode("utf-8", "replace")) for p in sorted(info.rglob("*"))
                 if p.is_file() and not p.is_symlink() and TEXTS.search(p.relative_to(info).as_posix())]
        out.append(Package(str(meta.get("Name")), str(meta.get("Version")), said, tuple(texts)))
    return sorted(out, key=lambda p: (p.name.lower(), p.version))


def _stated(meta: Any) -> str | None:
    return stated_licence({"license_expression": meta.get("License-Expression"), "license": meta.get("License"), "classifiers": meta.get_all("Classifier") or []})


def stated_by(metadata: bytes) -> tuple[str, str | None]:
    """(name and version, licence) as the METADATA of a package states them."""
    meta = BytesParser().parsebytes(metadata, headersonly=True)
    return f"{meta.get('Name')} {meta.get('Version')}", _stated(meta)


def notice(dependencies: Path, copies: Iterable[Copy] = ()) -> bytes:
    """The same packages and copies give the same bytes."""
    rule, parts = "=" * 100, ["NOTICE\n\nThis product contains the following third-party packages.\n"]
    found = packages(dependencies)
    for p in found:
        parts.append(f"\n{rule}\n{p.name} {p.version}\nLicence: {p.licence or 'not stated'}\n")
        parts += [f"\n--- {name}\n{text.rstrip()}\n" for name, text in p.texts] or ["\n(The package ships no licence text.)\n"]
    if not found:
        parts.append("\nNone.\n")
    for n, c in enumerate(sorted(copies, key=lambda c: (c.work, c.licence))):
        parts.append(("" if n else f"\n{rule}\n{rule}\nThis product's own source contains the following licensed code.\n")
                     + f"\n{rule}\n{c.work}\nLicence: {c.licence}\nIn: {', '.join(c.files)}\n")
        parts += [f"\n--- {name}\n{text.rstrip()}\n" for name, text in c.texts] or ["\n(No licence text is known.)\n"]
    out = "".join(parts).encode()
    if len(out) > MAX_NOTICE:
        raise ValidationError(f"the NOTICE would have {len(out)} bytes")
    return out


def obligations(found: Iterable[Package], *, policy: Mapping[str, Any], profile: str) -> list[Obligation]:
    rules, out = policy["licences"]["profiles"][profile], []
    for p in found:
        for term in sorted(licence_terms(p.licence or "", rules, policy)):
            scope = next((s for s, names in COPYLEFT if names.search(term)), None)
            if scope is not None:
                out += [Obligation(p.name, p.version, "COPYLEFT", scope, term, True), Obligation(p.name, p.version, "SOURCE_OFFER", scope, term, True)]
            if term not in NO_NOTICE:
                there = has_text(p.texts, term)
                out.append(Obligation(p.name, p.version, "NOTICE", "" if there else "its licence text is not there", term, not there))
    return out


def licence_refusal(release: bundle.Release, *, policy: Mapping[str, Any], profile: str, copied: Iterable[Copy] = ()) -> str | None:
    """Why the licences of this release file are not in order, or None. `policy`: the approved dependency policy; `profile`: the project's;
    `copied`: copies in its source of known source material that is not in the file itself."""
    at = release.root / bundle.NOTICE
    held = at.read_bytes() if at.is_file() and not at.is_symlink() else None
    if held is None:
        return "the release has no NOTICE file"
    folder = release.root / bundle.DEPENDENCIES
    copies = all_copies(release.root / bundle.SOURCE, folder, copied)
    if held != notice(folder, copies):
        dues = notice(folder)
        only = held.startswith(dues) and [c.work for c in copies if f"\n{c.work}\nLicence: {c.licence}\n".encode() not in held[len(dues):]]
        return (f"the NOTICE file does not name licensed code in the product's own source: {'; '.join(only[:10])}" if only else
                "the NOTICE file is not the one of the packages in this release and of the licensed code in its source")
    found = packages(folder)
    listed = {(_name(d["name"]), d["version"]) for d in release.about["dependencies"]}
    if {(_name(p.name), p.version) for p in found} != listed:
        return f"the packages in the release are not the {len(listed)} its commit lists"
    works = [*found, *(Package(f"{c.work} (in the product's own source)", "", c.licence, c.texts) for c in copies)]
    open_ = [o for o in obligations(works, policy=policy, profile=profile) if o.open]
    if due := [f"{_said(o)} ({o.licence}, {o.detail})" for o in open_ if o.kind == "COPYLEFT"]:
        return f"unresolved copyleft obligations: {', '.join(due[:10])}; no source offer and no licence of the whole work is shown for them"
    rules = policy["licences"]["profiles"][profile]
    if bad := [f"{_said(p)}: {p.licence!r} is {got}" for p in works if (got := licence_outcome(p.licence, rules, policy)) != "PERMITTED"]:
        return f"licences the policy does not permit: {'; '.join(bad[:10])}"
    due = [f"{_said(o)} ({o.licence}: {o.detail})" for o in open_]
    return f"unresolved notice obligations: {', '.join(due[:10])}" if due else None


def _said(o: Any) -> str:
    return f"{o.package if isinstance(o, Obligation) else o.name} {o.version}".strip()


def _name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------------------------------------------- licensed code in the product's own source
def all_copies(source: Path, dependencies: Path, copied: Iterable[Copy] = ()) -> list[Copy]:
    """`copied`: what was handed over; for a work that is found here as well, what the release file itself shows counts."""
    here = [*_copies_of_packages(files := _sources(source), dependencies), *stated_copies(files)]
    return [*here, *(c for c in copied if c.work not in {h.work for h in here})]


def _sources(source: Path) -> dict[str, str]:
    out = {}
    for folder, _dirs, names in os.walk(source):
        for at in (Path(folder) / n for n in names):
            if at.is_file() and not at.is_symlink() and at.stat().st_size <= MAX_FILE and b"\0" not in (data := at.read_bytes()):
                out[at.relative_to(source).as_posix()] = data.decode("utf-8", "replace")
    return dict(sorted(out.items()))


def _copies_of_packages(files: Mapping[str, str], dependencies: Path) -> list[Copy]:
    """The files of the source that hold a passage of a package in the release, or are the same as one of its files."""
    mine: dict[Any, set[str]] = {}
    for path, text in files.items():
        if licence_of_text(text) is None:
            for h in (*(h for _line, h in _windows(text)), _whole(text)):
                mine.setdefault(h, set()).add(path)
    mine.pop(None, None)
    out, known = [], {_name(f"{p.name}-{p.version}.dist-info"): p for p in packages(dependencies)} if mine else {}
    for folder in sorted(Path(dependencies).iterdir()) if mine and Path(dependencies).is_dir() else []:
        whose = dict[str, str]()
        for record in folder.glob("*.dist-info/RECORD"):
            whose |= {row[0]: record.parent.name for row in csv.reader(record.read_text("utf-8", "replace").splitlines()) if row}
        found: dict[str, set[str]] = {}
        for name, text in _sources(folder).items():
            if ".dist-info/" not in name and licence_of_text(text) is None:
                for h in (*(h for _line, h in _windows(text)), _whole(text)):
                    if h in mine:
                        found.setdefault(whose.get(name, ""), set()).update(mine[h])
        for info, paths in sorted(found.items()):
            p = known.get(_name(info))
            out.append(Copy(f"{p.name} {p.version}" if p else f"a file of no package in {folder.name}", (p and p.licence) or "not stated", p.texts if p else (), tuple(sorted(paths))))
    return out


def stated_copies(files: Mapping[str, str]) -> list[Copy]:
    """The files that state a licence themselves, by licence: with what they say of their authors, and the texts of that licence in the source."""
    out: dict[str, list[str]] = {}
    for path, text in files.items():
        if licence_of_text(text) is None:
            for licence in stated_licences(path, text):
                out.setdefault(licence, []).append(path)
    return [Copy(f"Files that state the licence {licence} themselves", licence, tuple(t for p in paths for t in header_texts(p, files[p], licence))
                 + licence_files(files, licence), tuple(paths)) for licence, paths in sorted(out.items())]


def licence_files(files: Mapping[str, str], licence: str) -> tuple[tuple[str, str], ...]:
    """The licence texts in the source that are texts of this licence, by what they say."""
    terms = set(re.findall(r"[\w.+-]+", licence)) - {"AND", "OR", "WITH"}
    return tuple((n, t) for n, t in sorted(files.items()) if NAMED.search(n) and any(holds_phrase(t, x) and has_text([(n, t)], x) for x in terms))


def header_texts(path: str, text: str, licence: str) -> tuple[tuple[str, str], ...]:
    """The comments of a file that name its authors or its licence. Only a comment with the text of the licence itself is called one."""
    terms = set(re.findall(r"[\w.+-]+", licence)) - {"AND", "OR", "WITH"}
    said = [m[0].strip() for m in _BLOCK.finditer(text) if re.search(r"copyright|licen[cs]e|redistribut", m[0], re.I)]
    return tuple((f"{path} ({'licence ' if any(holds_phrase(c, x) for x in terms) else ''}header{f' {n}' if n else ''})", c) for n, c in enumerate(said))


# ---------------------------------------------------------------------------------------------------- generated code
WINDOW = 60                                    # so many tokens in a row that are the same are a copy, whatever the layout and the comments
VARIED = 12                                    # with fewer different tokens it is a table or a repetition, not somebody's work
KEPT = 20                                      # of the index, the smallest hash of so many windows in a row: a copy of WINDOW + KEPT - 1 is found for sure
_TOKEN = re.compile(r"[^\W\d]\w*|\d+|[^\w\s]")
_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\w\"'])//[^\n]*|(?<![\w\"'&])#[^\n]*", re.S)
_GAP = r"[\s#*/;-]+"                             # words of a licence header are broken over comment lines
_HEADER = re.compile(r"(?m:^)[^\w\n]*SPDX-License-Identifier:\s*([^\n*#]+)|(?:under|subject to|terms of|of)" + _GAP + "the" + _GAP + "(" + "|".join(
    n.replace(" ", _GAP) for n in ("GNU Affero General Public License", "GNU Lesser General Public License", "GNU Library General Public License",
                                   "GNU General Public License", "Server Side Public License", "Business Source License", "Mozilla Public License")) + ")", re.I)
_BLOCK = re.compile(r"/\*.*?\*/|<!--.*?-->|(?:^[ \t]*(?://|#|;|--)[^\n]*(?:\n|\Z))+", re.S | re.M)
# what a file says that carries one of the licences which ask for their notice; in a document it is said of something else
_GRANT = re.compile(r"(?m:^)[ \t#*/;<!-]*(?:" + "|".join(f"({x.replace(' ', _GAP)})" for x in (
    "Licensed under the Apache License,? Version 2\\.0", "Permission is hereby granted,? free of charge", "Redistribution and use in source and binary forms")) + ")", re.I)
_DOCUMENT = re.compile(r"\.(?:md|rst|txt|adoc|html?)$", re.I)
_NAMED = {"gnu affero general public license": "AGPL-3.0-only", "gnu lesser general public license": "LGPL-3.0-only", "gnu library general public license":
          "LGPL-2.1-only", "gnu general public license": "GPL-3.0-only", "server side public license": "SSPL-1.0",
          "business source license": "BUSL-1.1", "mozilla public license": "MPL-2.0"}
_MOD, _BASE = (1 << 61) - 1, 1_000_003


@dataclass(frozen=True)
class Match:
    path: str
    line: int
    source: str                                # what it matches: "<package or work>: <file>", or the licence header in the file itself
    licence: str
    outcome: str                               # by the approved policy; PERMITTED: allowed, with the notice the licence asks for
    work: str | None = None                    # None: the file says it itself


def _windows(text: str) -> Iterator[tuple[int, int]]:
    """(line, hash) of every window of WINDOW tokens that is varied enough."""
    plain = _COMMENT.sub(lambda m: "\n" * m[0].count("\n"), text)
    tokens = [(m[0], m.start()) for m in _TOKEN.finditer(plain)]
    if len(tokens) < WINDOW:
        return
    numbers: dict[str, int] = {}
    seq = [numbers.setdefault(t, int.from_bytes(blake2b(t.encode(), digest_size=7).digest(), "big")) if t not in numbers else numbers[t] for t, _ in tokens]
    top, h, count, line, at = pow(_BASE, WINDOW - 1, _MOD), 0, {}, 1, 0
    for i, n in enumerate(seq):
        if i >= WINDOW:
            old = seq[i - WINDOW]
            h = (h - old * top) % _MOD
            count[old] -= 1
            if not count[old]:
                del count[old]
        h = (h * _BASE + n) % _MOD
        count[n] = count.get(n, 0) + 1
        if i >= WINDOW - 1:
            start = tokens[i - WINDOW + 1][1]
            line, at = line + plain.count("\n", at, start), start
            if len(count) >= VARIED:
                yield line, h


def _whole(text: str) -> str | None:
    """The words and signs of a whole file, as one hash; None: too few different ones to be somebody's work. No threshold stands beside it: a file
    that is the same from its first word to its last is a copy, however short."""
    tokens = _TOKEN.findall(_COMMENT.sub(" ", text))
    return blake2b("\0".join(tokens).encode(), digest_size=16).hexdigest() if len(set(tokens)) >= VARIED else None


class CodeIndex:
    """Licensed code by the hashes of its windows and of its whole files. `works`: {name: (licence expression, {path: content}, its licence texts)}.
    The licence texts themselves are nobody's code."""

    def __init__(self, works: Mapping[str, tuple[Any, ...]]):
        self.licence, self.where = {n: w[0] for n, w in works.items()}, dict[Any, dict[str, str]]()      # {hash: {work: its first file}}
        self.texts = {n: tuple(w[2]) if len(w) > 2 else () for n, w in works.items()}
        for name, (_lic, files, *_texts) in sorted(works.items()):
            for path, data in sorted(files.items()):
                text = data.decode("utf-8", "replace")
                if licence_of_text(text) is not None or NAMED.search(path) and (_DOCUMENT.search(path) or "." not in path.rsplit("/", 1)[-1]):
                    continue
                if (whole := _whole(text)) is not None:
                    self.where.setdefault(whole, {}).setdefault(name, path)
                hashes = [h for _line, h in _windows(text)]
                for i in range(max(1, len(hashes) - KEPT + 1) if hashes else 0):
                    self.where.setdefault(min(hashes[i:i + KEPT]), {}).setdefault(name, path)

    @classmethod
    def joined(cls, parts: Iterable["CodeIndex"]) -> "CodeIndex":
        """One index of several; code that two works hold counts for both, so a permitted one hides no other."""
        out = cls({})
        for p in parts:
            out.licence |= p.licence
            out.texts |= p.texts
            for h, works in p.where.items():
                out.where[h] = works | out.where.get(h, {})
        return out


def verbatim_matches(files: Mapping[str, bytes], index: CodeIndex, *, policy: Mapping[str, Any] | None, profile: str,
                     before: Mapping[str, bytes] | None = None) -> list[Match]:
    """The first match of each file with each work, and the licence headers the files themselves carry. No policy: nobody judges (UNKNOWN).
    `before`: what a file held until now; the passages and headers in it are not looked at again, everything else is."""
    def judged(licence: str) -> str:
        return "UNKNOWN" if policy is None else licence_outcome(licence, policy["licences"]["profiles"][profile], policy)

    out: list[Match] = []
    for path, data in sorted(files.items()):
        text, was = data.decode("utf-8", "replace"), (before or {}).get(path, b"").decode("utf-8", "replace")
        if licence_of_text(text) is not None:
            continue                                            # the text of a permitted licence is nobody's code
        stated, seen, held = {n for _at, n in _headers(was, path)}, set[str](), {h for _line, h in _windows(was)}
        for at, licence in _headers(text, path):
            if licence not in stated:
                stated.add(licence)
                out.append(Match(path, text.count("\n", 0, at) + 1, "the licence header of the file", licence, judged(licence)))
        for line, h in (*_windows(text), (1, _whole(text))):
            for work, source in (index.where.get(h) or {}).items() if h not in held else ():
                if work not in seen:
                    seen.add(work)
                    out.append(Match(path, line, f"{work}: {source}", index.licence[work], judged(index.licence[work]), work))
    return out


def _headers(text: str, path: str) -> Iterator[tuple[int, str]]:
    """(where, licence) of every licence header."""
    for m in _HEADER.finditer(text):
        yield m.start(), (m[1] or _NAMED[" ".join(re.findall(r"\w+", m[2])).lower()]).strip().removesuffix("-->").strip()
    for m in _GRANT.finditer(text) if not (_DOCUMENT.search(path) or NAMED.search(path)) else ():
        yield m.start(), "Apache-2.0" if m[1] else "MIT" if m[2] else "BSD-3-Clause" if re.search("neither" + _GAP + "the" + _GAP + "name", text[m.end():m.end() + 3000], re.I) else "BSD-2-Clause"


def stated_licences(path: str, text: str) -> list[str]:
    return list(dict.fromkeys(licence for _at, licence in _headers(text, path)))


def verbatim_refusal(files: Mapping[str, bytes], index: CodeIndex | None, *, policy: Mapping[str, Any] | None, profile: str,
                     before: Mapping[str, bytes] | None = None, source: Mapping[str, str] | None = None) -> str | None:
    """For the merge decision: the verbatim matches with code whose licence the policy does not permit, or whose licence asks for a text that
    is not there, so that no NOTICE could hold it; or None. `files`: what the change adds or changes; `before`: what those files held until now,
    whose copies are not the change's; `source`: the licence texts in the merged tree. Without an index nobody knows, so the merge is refused."""
    if index is None:
        return "no index of licensed code is composed, so nobody can say whether this code is a copy"
    found = verbatim_matches(files, index, policy=policy, profile=profile, before=before)
    if bad := [f"{m.path}:{m.line} is {m.source} ({m.licence}: {m.outcome})" for m in found if m.outcome != "PERMITTED"]:
        return f"verbatim matches with code under a licence the policy does not permit: {'; '.join(bad[:10])}"
    for m in found:
        texts = index.texts[m.work] if m.work is not None else header_texts(m.path, files[m.path].decode("utf-8", "replace"), m.licence) + licence_files(source or {}, m.licence)
        if any(o.open for o in obligations([Package(m.source, "", m.licence, texts)], policy=policy or {}, profile=profile)):
            bad.append(f"{m.path}:{m.line} is {m.source} ({m.licence})")
    return f"copied code whose licence asks for its text in the NOTICE, and the text is not there: {'; '.join(bad[:10])}" if bad else None


__all__ = ["CodeIndex", "Copy", "Match", "Obligation", "Package", "all_copies", "licence_refusal", "notice", "obligations", "packages", "stated_by", "stated_licences",
           "verbatim_matches", "verbatim_refusal"]
