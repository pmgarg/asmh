"""S4.5.4: what research read, as source material for the comparison of licensed code (FR-AD-05, FR-RS-04; the reuse policy of SR-03).

What was read is taken from the research broker's own records, which only the broker writes: its log of every fetch (`record:research_fetch`) and the
content it kept (`record:research_source`). No agent is asked. Every page or file that was fetched for the project counts, whoever published it; a
repository on a code host is read the same way, file by file.

The licence of a file is what the file itself says and what the licence texts at the top of the same repository and version say, if the broker
fetched them; both count together. Otherwise it is not stated, and then the policy permits no copy.

No answer, and never "no copy": content that is gone, is not what its digest says or is no text; and a repository named in the project's paper contract
of which the broker did not fetch exactly that file in that version. The contract is written by an agent, so it can only add such a question, never answer one."""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
from html.parser import HTMLParser
from typing import Any, Iterator, Mapping
from urllib.parse import unquote, urlsplit

from asmh.core.api import ReadView, ValidationError, bytes_digest
from asmh.release.licence_texts import NAMED, licence_of_text
from asmh.release.licensing import CodeIndex, stated_licences

FETCHES, CONTENT, CONTRACT = "record:research_fetch", "record:research_source", "record:paper_contract"
UNREADABLE = 0.01                              # of the characters: with more that no text could be made of, the content is no text
_RAW = re.compile(r"/([^/]+/[^/]+)/([^/]+)/(.+)")                                                             # raw.githubusercontent.com
_FILE = re.compile(r"/(.+?)(?:/-)?/(?:blob|raw|src|plain)/(?:(?:branch|commit|tag)/)?([^/]+)/(.+)")               # the usual code hosts


def file_of(url: str) -> tuple[str, str, str] | None:
    """(repository, version, path) of a file on a code host."""
    u = urlsplit(url)
    host, path = (u.hostname or "").lower(), unquote(u.path)
    raw = host == "raw.githubusercontent.com"
    m = (_RAW if raw else _FILE).fullmatch(path)
    return None if m is None else (f"{'github.com' if raw else host}/{m[1].lower().removesuffix('.git')}", m[2], m[3])


def research_index(view: ReadView, project_id: str, known: dict[str, CodeIndex]) -> list[CodeIndex]:
    """An index of all that was fetched for the project. `known`: what was indexed already, by content. ValidationError: of something nobody can say what it holds."""
    rows = {(d["url"], d["digest"]) for p in view.projections(FETCHES) if (d := p.data).get("project_id") == project_id and d.get("outcome") == "FETCHED"}
    held = {p.data.get("digest"): p.data for p in view.projections(CONTENT)} if rows else {}
    texts = {(url, digest): _text(url, digest, held.get(digest)) for url, digest in sorted(rows)}
    licences: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for (url, _digest), text in texts.items():
        if (at := file_of(url)) is not None and "/" not in at[2] and NAMED.search(at[2]):
            licences.setdefault(at[:2], []).append((at[2], text))
    _contract(view, project_id, {f for url, _digest in rows if (f := file_of(url)) is not None})
    out = []
    for (url, digest), text in texts.items():
        at = file_of(url)
        beside = licences.get(at[:2], []) if at is not None else []
        said = [*stated_licences(at[2] if at is not None else "", text), *(licence_of_text(t) or "not stated" for _n, t in beside)]
        licence = " AND ".join(f"({x})" for x in dict.fromkeys(said)) if len(set(said)) > 1 else said[0] if said else "not stated"
        key = f"{url} {digest} {licence} {bytes_digest(repr(beside).encode())}"
        if key not in known:
            known[key] = CodeIndex({f"{url} ({digest[7:19]})": ("not stated" if "not stated" in said else licence, {
                url if n == 0 else f"{url} (reading {n + 1})": t.encode() for n, t in enumerate(_readings(text))}, tuple(beside))})
        out.append(known[key])
    return out


def _text(url: str, digest: Any, kept: Mapping[str, Any] | None) -> str:
    text = None if kept is None else kept.get("text")
    if not isinstance(text, str) or not isinstance(digest, str):
        raise ValidationError(f"research read {url[:200]}, and its content is not kept: nobody can compare it")
    odd = text.count("�")
    if "\0" in text or odd > UNREADABLE * len(text):
        raise ValidationError(f"research read {url[:200]}, and its content is no readable text: nobody can compare it")
    if not odd and bytes_digest(text.encode()) != digest:
        raise ValidationError(f"research read {url[:200]}, and the kept content is not what was read")
    return text


def _contract(view: ReadView, project_id: str, files: set[tuple[str, str, str]]) -> None:
    """A contract that was frozen is handed to the agents that write the code, with the files of other repositories that it names."""
    for d in (p.data for p in view.projections(CONTRACT)):
        for e in d["contract"]["reference_evidence"] if d.get("project_id") == project_id and d["status"] in ("FROZEN", "WITHDRAWN") else ():
            u = urlsplit(str(e.get("repo")))
            repository = f"{(u.hostname or '').lower()}{u.path.rstrip('/').lower().removesuffix('.git')}"
            if (repository, e.get("commit"), str(e.get("path")).lstrip("/")) not in files:
                raise ValidationError(f"the paper contract rests on {e.get('path')} of the repository {e.get('repo')} at {str(e.get('commit'))[:12]}, which the harness did not "
                                      "read itself: nobody can compare it")


# ---------------------------------------------------------------------------------------------------- the forms in which a page carries code
def _readings(text: str) -> Iterator[str]:
    """The content as it is; as a reader of the page sees it; and the texts inside a JSON answer or a page's own data, also in base64."""
    yield text
    if re.search(r"<(?:!doctype|html|body|pre|code)\b", text[:200_000], re.I):
        page = _Page()
        page.feed(text)
        page.close()
        yield "".join(page.seen)
        for data in page.data:
            yield from _json(data)
    elif text.lstrip()[:1] in ("{", "["):
        yield from _json(text)


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.seen, self.data, self._in = list[str](), list[str](), ""

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self._in = tag if tag in ("script", "style") else ""
        if tag in ("br", "p", "div", "tr", "li", "pre"):
            self.seen.append("\n")

    def handle_endtag(self, tag: str) -> None:
        self._in = ""

    def handle_data(self, data: str) -> None:
        if self._in == "script":
            self.data.append(data)
        elif not self._in:
            self.seen.append(data)


def _json(text: str) -> Iterator[str]:
    try:
        stack = [json.loads(text)]
    except (ValueError, RecursionError):
        return
    strings: list[str] = []
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if x.get("encoding") == "base64" and isinstance(x.get("content"), str):
                try:
                    strings.append(base64.b64decode(x["content"]).decode("utf-8", "replace"))
                except (binascii.Error, ValueError):
                    raise ValidationError("an answer that research read holds content that is not what it says: nobody can compare it") from None
            stack += reversed(list(x.values()))
        elif isinstance(x, list):
            stack += reversed(x)
        elif isinstance(x, str):
            strings.append(html.unescape(x) if "&" in x else x)
    if strings:
        yield "\n".join(strings)


__all__ = ["file_of", "research_index"]
