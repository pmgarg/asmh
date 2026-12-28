"""S4.5.4: licence obligations, the NOTICE file of a release, and verbatim matches with licensed code (FR-AD-05; LLD C04.8).

* `notice`: the NOTICE of the packages in a release file. The build service writes it into the file, so it is about exactly these packages.
* `licence_refusal`: the verification controller makes it again from the packages in the file and reads their licences by the approved
  dependency policy: what the admission said once is not taken for what the shipped package says.
* `verbatim_matches`, `verbatim_refusal`: generated code against an index of licensed code, for the merge decision.

A copyleft licence on the path the policy takes is an obligation that somebody has to meet (a source offer, the licence of the whole
work). Meeting it is a legal decision that the approved policy cannot record yet, so such an obligation is always open and refuses the release."""
from __future__ import annotations

import re
from dataclasses import dataclass
from email.parser import BytesParser
from hashlib import blake2b
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from asmh.core.api import ValidationError
from asmh.release import bundle
from asmh.security.api import licence_outcome, licence_terms, stated_licence

# what a copyleft licence covers when a product uses the package: the changed files, the library, the whole work, or its use over a network
COPYLEFT = (("NETWORK", re.compile(r"AGPL|SSPL|OSL|EUPL")), ("LIBRARY", re.compile(r"LGPL")), ("WORK", re.compile(r"GPL")), ("FILE", re.compile(r"MPL|EPL|CDDL|CPL|MS-RL")))
NO_NOTICE = frozenset({"0BSD", "CC0-1.0", "Unlicense"})
TEXTS = re.compile(r"(licen[cs]e|copying|notice|authors|copyright)", re.I)
MAX_TEXT, MAX_NOTICE = 200_000, 20 << 20


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    licence: str | None                        # as the package itself states it, read like the registry's word at its admission
    texts: tuple[tuple[str, str], ...]         # (file name, content) of the licence texts it ships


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
        texts = [(p.relative_to(info).as_posix(), p.read_bytes()[:MAX_TEXT].decode("utf-8", "replace")) for p in sorted(info.rglob("*"))
                 if p.is_file() and not p.is_symlink() and TEXTS.search(p.relative_to(info).as_posix())]
        out.append(Package(str(meta.get("Name")), str(meta.get("Version")), said, tuple(texts)))
    return sorted(out, key=lambda p: (p.name.lower(), p.version))


def _stated(meta: Any) -> str | None:
    return stated_licence({"license_expression": meta.get("License-Expression"), "license": meta.get("License"), "classifiers": meta.get_all("Classifier") or []})


def stated_by(metadata: bytes) -> tuple[str, str | None]:
    """(name and version, licence) as the METADATA of a package states them."""
    meta = BytesParser().parsebytes(metadata, headersonly=True)
    return f"{meta.get('Name')} {meta.get('Version')}", _stated(meta)


def notice(dependencies: Path) -> bytes:
    """The same packages give the same bytes."""
    rule, parts = "=" * 100, ["NOTICE\n\nThis product contains the following third-party packages.\n"]
    found = packages(dependencies)
    for p in found:
        parts.append(f"\n{rule}\n{p.name} {p.version}\nLicence: {p.licence or 'not stated'}\n")
        parts += [f"\n--- {name}\n{text.rstrip()}\n" for name, text in p.texts] or ["\n(The package ships no licence text.)\n"]
    if not found:
        parts.append("\nNone.\n")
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
                out.append(Obligation(p.name, p.version, "NOTICE", "" if p.texts else "the package ships no licence text", term, False))
    return out


def licence_refusal(release: bundle.Release, *, policy: Mapping[str, Any], profile: str) -> str | None:
    """Why the licences of this release file are not in order, or None. `policy`: the approved dependency policy; `profile`: the project's."""
    at = release.root / bundle.NOTICE
    held = at.read_bytes() if at.is_file() and not at.is_symlink() else None
    if held is None:
        return "the release has no NOTICE file"
    folder = release.root / bundle.DEPENDENCIES
    if held != notice(folder):
        return "the NOTICE file is not the one of the packages in this release"
    found = packages(folder)
    listed = {(_name(d["name"]), d["version"]) for d in release.about["dependencies"]}
    if {(_name(p.name), p.version) for p in found} != listed:
        return f"the packages in the release are not the {len(listed)} its commit lists"
    due = [o for o in obligations(found, policy=policy, profile=profile) if o.open and o.kind == "COPYLEFT"]
    if due:
        return "unresolved copyleft obligations: " + ", ".join(f"{o.package} {o.version} ({o.licence}, {o.detail})" for o in due[:10])
    rules = policy["licences"]["profiles"][profile]
    bad = [f"{p.name} {p.version}: {p.licence!r} is {got}" for p in found if (got := licence_outcome(p.licence, rules, policy)) != "PERMITTED"]
    return f"licences the policy does not permit: {'; '.join(bad[:10])}" if bad else None


def _name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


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


class CodeIndex:
    """Licensed code by the hashes of its windows. `works`: {name: (licence expression, {path: content})}."""

    def __init__(self, works: Mapping[str, tuple[str, Mapping[str, bytes]]]):
        self.licence, self.where = {n: lic for n, (lic, _files) in works.items()}, dict[int, dict[str, str]]()      # {hash: {work: its first file}}
        for name, (_lic, files) in sorted(works.items()):
            for path, data in sorted(files.items()):
                hashes = [h for _line, h in _windows(data.decode("utf-8", "replace"))]
                for i in range(max(1, len(hashes) - KEPT + 1) if hashes else 0):
                    self.where.setdefault(min(hashes[i:i + KEPT]), {}).setdefault(name, path)

    @classmethod
    def joined(cls, parts: Iterable["CodeIndex"]) -> "CodeIndex":
        """One index of several; code that two works hold counts for both, so a permitted one hides no other."""
        out = cls({})
        for p in parts:
            out.licence |= p.licence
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
        stated, seen, held = {n for _at, n in _headers(was)}, set[str](), {h for _line, h in _windows(was)}
        for at, licence in _headers(text):
            if licence not in stated:
                stated.add(licence)
                out.append(Match(path, text.count("\n", 0, at) + 1, "the licence header of the file", licence, judged(licence)))
        for line, h in _windows(text):
            for work, source in (index.where.get(h) or {}).items() if h not in held else ():
                if work not in seen:
                    seen.add(work)
                    out.append(Match(path, line, f"{work}: {source}", index.licence[work], judged(index.licence[work])))
    return out


def _headers(text: str) -> Iterator[tuple[int, str]]:
    """(where, licence) of every licence header."""
    for m in _HEADER.finditer(text):
        yield m.start(), (m[1] or _NAMED[" ".join(re.findall(r"\w+", m[2])).lower()]).strip().removesuffix("-->").strip()


def verbatim_refusal(files: Mapping[str, bytes], index: CodeIndex | None, *, policy: Mapping[str, Any] | None, profile: str,
                     before: Mapping[str, bytes] | None = None) -> str | None:
    """For the merge decision: the verbatim matches with code whose licence the policy does not permit, or None. `files`: what the change
    adds or changes; `before`: what those files held until now, whose copies are not the change's. Without an index nobody knows, so the
    merge is refused."""
    if index is None:
        return "no index of licensed code is composed, so nobody can say whether this code is a copy"
    bad = [m for m in verbatim_matches(files, index, policy=policy, profile=profile, before=before) if m.outcome != "PERMITTED"]
    return "verbatim matches with code under a licence the policy does not permit: " + "; ".join(
        f"{m.path}:{m.line} is {m.source} ({m.licence}: {m.outcome})" for m in bad[:10]) if bad else None


__all__ = ["CodeIndex", "Match", "Obligation", "Package", "licence_refusal", "notice", "obligations", "packages", "verbatim_matches", "verbatim_refusal"]
