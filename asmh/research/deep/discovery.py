"""Research discovery and content-level verification (S5.4.4; LLD C09.13, C09.15 H16; FR-RS-16; P19 DuMate).

Reads only what the controller holds: the broker's snapshots and log, the catalogue, the ledger and the plan. Every text here is data from
the web. A page decides nothing about another page, and nothing in its own favour:

* `superseded` marks a source only by a certain sign: the catalogue names another current version, or this research read a newer version of
  the same document. A page that says of itself or of something else that it is outdated is a question (`notices`), never a mark.
* `citations`, `leads`: where the evidence points to that nobody has read (backward), and what was read and cites a source (forward).
* `blocks`, `located`: the passages, equations and tables of a snapshot with their locators.
* a DECISIVE claim needs a search for what contradicts it (`unsearched`): a VERIFY_CLAIM subtask that names the claim in `evidence_ids` and read a
  page the claim does not rest on. That it was honest work the controller cannot know; what it read and did not file is named (`unfiled`).
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import bytes_digest
from asmh.research.semantics import ELIGIBLE_QUALITY

MAX_CITED = 200                       # citations read from one page
_ARXIV = re.compile(r"\barxiv(?::|\.org/(?:abs|pdf|html)/)\s{0,3}(\d{4}\.\d{4,5})(?:v(\d{1,3}))?", re.I)
_DOI = re.compile(r"\b10\.\d{4,9}/[^\s\"'<>)\]},;]{1,200}")
_URL = re.compile(r"https://[^\s\"'<>)\]}]{1,2000}")
_NOTICE = re.compile(r"\b(?:obsoleted|superseded|replaced) by\b|\bretracted\b|\bno longer (?:supported|maintained)\b|\bnewer version\b|\bunsupported version\b", re.I)
_LABEL = re.compile(r"\b(table|equation|eq\.?|algorithm)\s{0,3}\(?(\d{1,4}(?:\.\d{1,4})?)\)?", re.I)
_OPEN = {"TABLE": ("<table", "\\begin{table}", "\\begin{tabular}"), "EQUATION": ("<math", "\\begin{equation}", "\\begin{align}", "$$"),
         "ALGORITHM": ("\\begin{algorithm}",)}
_CLOSE = {"<table": "</table>", "<math": "</math>", "$$": "$$"}
_HEAD = re.compile(r"\s{0,3}(#{1,6})\s+(\S.{0,300})|\s{0,40}<h([1-6])(?:\s[^>]{0,300})?>(.{0,300})", re.I)
MAX_BLOCK = 2000                      # lines: an opening without its close is no block


# ---------------------------------------------------------------------------------------------- passages, equations, tables (locators)
def blocks(text: str) -> list[dict[str, Any]]:
    """The sections, tables, equations and algorithms of a text: {kind, value, first, last} (lines from 1). `value` is the printed number
    ("2") where the block or the line beside it has one, else "#n", the n-th of its kind; for a section its heading."""
    lines, out, count = text.splitlines(), [], {}
    heads: list[tuple[int, int, str]] = []
    n, no_close = 0, set()
    while n < len(lines):
        line = lines[n]
        low = line.lower()
        if m := _HEAD.match(line):
            heads.append((n + 1, len(m[1]) if m[1] else int(m[3]), re.sub(r"<[^>]{0,300}>", "", m[2] or m[4]).strip("# \t")))
        kind = last = None
        if low.lstrip().startswith("|") and low.count("|") >= 2:
            kind, last = "TABLE", n
            while last + 1 < len(lines) and lines[last + 1].lstrip().startswith("|"):
                last += 1
        else:
            for k, tags in _OPEN.items():
                tag = next((t for t in tags if t in low), None)
                if tag is None or tag in no_close:
                    continue
                close = _CLOSE.get(tag, tag.replace("\\begin", "\\end"))
                at = low.index(tag) + len(tag)
                last = n if close in low[at:] else next((i for i in range(n + 1, min(len(lines), n + MAX_BLOCK)) if close in lines[i].lower()), None)
                if last is None:
                    no_close.add(tag)              # what is not closed within a block's length is not looked for again: the time stays linear
                    continue
                kind = k
                break
        if kind is None:
            n += 1
            continue
        count[kind] = count.get(kind, 0) + 1
        out.append({"kind": kind, "value": _number(kind, lines, n, last) or f"#{count[kind]}", "first": n + 1, "last": last + 1})
        n = last + 1
    stack: list[tuple[int, int, str]] = []
    for at, level, title in [*heads, (len(lines) + 1, 0, "")]:
        while stack and stack[-1][1] >= level:
            first, _, name = stack.pop()
            out.append({"kind": "SECTION", "value": name, "first": first, "last": at - 1})
        stack.append((at, level, title))
    return sorted(out, key=lambda b: (b["first"], -b["last"]))


def _number(kind: str, lines: list[str], first: int, last: int) -> str | None:
    want = {"TABLE": "table", "EQUATION": "eq", "ALGORITHM": "algorithm"}[kind]
    for i in (first - 1, first, last, last + 1):
        if 0 <= i < len(lines):
            for m in _LABEL.finditer(lines[i][:2000]):
                if m[1].lower().startswith(want):
                    return m[2]
    m = re.search(r"\\tag\{(\d{1,4}(?:\.\d{1,4})?)\}", "\n".join(lines[first:last + 1])[:20_000]) if kind == "EQUATION" else None
    return m[1] if m else None


def located(text: str, locator: Mapping | None) -> str | None:
    """The part of the text that a TABLE, EQUATION, ALGORITHM or SECTION locator names; None: this locator names no single block that is
    certain (the caller then looks in the whole text, as before). "" for a number the text's own numbered blocks of that kind do not have."""
    kind, value = (locator or {}).get("kind"), str((locator or {}).get("value") or "").strip()
    if kind not in ("TABLE", "EQUATION", "ALGORITHM", "SECTION") or not value or len(value) > 400:
        return None
    if kind == "SECTION":
        name = " ".join(value.casefold().split())
        hit = [b for b in blocks(text) if b["kind"] == kind and " ".join(b["value"].casefold().split()) == name]
    else:
        m = re.search(r"#?\d{1,4}(?:\.\d{1,4})?", value)
        of_kind = [b for b in blocks(text) if b["kind"] == kind]
        hit = [b for b in of_kind if m and b["value"] == m[0]]
        if m and not hit and of_kind and all(b["value"][0] != "#" for b in of_kind):
            return ""
    return "\n".join(text.splitlines()[hit[0]["first"] - 1:hit[0]["last"]]) if len(hit) == 1 else None


# ---------------------------------------------------------------------------------------------- identity and versions
def document(url: str, pattern: str | None = None, versions: Iterable[str] = ()) -> tuple[str, str | None]:
    """(what document an address is about, its version or None). Known are arXiv's own numbering and the catalogue's `version_pattern` of the host."""
    if m := _ARXIV.search(url):
        return f"arxiv:{m[1]}", m[2]
    parts = urllib.parse.urlsplit(url)
    path = parts.path + "/"
    if pattern and pattern.count("{v}") == 1:
        a, b = pattern.split("{v}")
        for m in re.finditer(re.escape(a) + r"([^/\s]{1,40}?)" + re.escape(b), path):
            if re.match(r"v?\d", m[1]) or m[1] in versions:
                return f"{parts.hostname}{path[:m.start(1)]}*{path[m.end(1):]}".rstrip("/"), m[1]
    return f"{parts.hostname}{path}".rstrip("/"), None


def _newer(a: str, b: str) -> bool:
    """Version a is newer than b, where both are plain numbers with dots; anything else is not certain."""
    num = [re.fullmatch(r"v?(\d{1,9}(?:\.\d{1,9}){0,5})", x) for x in (a, b)]
    if not all(num):
        return False
    x, y = ([int(p) for p in m[1].split(".")] for m in num)
    return x > y


def superseded(sources: Iterable[Mapping], read: Iterable[str], entry_of: Callable[[str], Any]) -> dict[str, str]:
    """source id -> why it is SUPERSEDED. `read`: every address this research fetched; `entry_of(url)`: the catalogue's entry of its host, or None."""
    def doc(url: str) -> tuple[str, str | None]:
        e = entry_of(url)
        return document(url, getattr(e, "version_pattern", None), {e.current_version} if e is not None and e.current_version else ())
    known: dict[str, list[tuple[str, str]]] = {}
    for u in read:
        d, v = doc(u)
        if v is not None:
            known.setdefault(d, []).append((v, u))
    out = {}
    for s in sources:
        url = (s.get("identity") or {}).get("url") or ""
        if not url:
            continue
        (d, v), e = doc(url), entry_of(url)
        if v is None:
            continue
        if e is not None and e.current_version and v != e.current_version and not d.startswith("arxiv:"):
            out[s["source_id"]] = f"version {v}; the catalogue's current version is {e.current_version}"
        elif better := next((x for x in known.get(d, ()) if _newer(x[0], v)), None):
            out[s["source_id"]] = f"version {v}; version {better[0]} was read at {better[1]}"
    return out


def notices(text: str) -> list[dict[str, Any]]:
    """Lines at the head of a page that speak of a newer version, a replacement or a retraction: a question, for the page may mean something else."""
    return [{"line": n, "text": line.strip()[:300]} for n, line in enumerate(text[:20_000].splitlines(), 1) if _NOTICE.search(line[:2000])][:5]


# ---------------------------------------------------------------------------------------------- citation traversal
def citations(text: str) -> list[str]:
    """What a page cites, as ids or addresses, in its order."""
    out: dict[str, None] = {}
    for rx, form in ((_ARXIV, lambda m: f"arxiv:{m[1]}"), (_DOI, lambda m: "doi:" + m[0].rstrip(".").lower()), (_URL, lambda m: m[0].rstrip(".,;"))):
        for k, m in enumerate(rx.finditer(text)):
            if k >= MAX_CITED * 5 or len(out) >= MAX_CITED * 3:
                break
            v = form(m)
            if v.startswith("https://") and (_ARXIV.search(v) or "doi.org/" in v):
                continue                                   # named by its id already
            out.setdefault(v)
    return list(out)


def _names(url: str) -> set[str]:
    a = _ARXIV.search(url)
    d = _DOI.search(urllib.parse.unquote(url))
    return {url.split("#")[0], *([f"arxiv:{a[1]}"] if a else []), *(["doi:" + d[0].rstrip(".").lower()] if d else [])}


def traverse(sources: Iterable[Mapping], pages: Mapping[str, str], readable: Callable[[str], bool]) -> dict[str, dict[str, list[str]]]:
    """source id -> {backward: what it cites and nobody has read, forward: pages read that cite it}. `pages`: address -> snapshot of what was read. An id
    (arXiv, DOI) is always told; an address only where the broker may read its host."""
    cited = {u: [c for c in citations(t)] for u, t in pages.items()}
    have = {n for u in pages for n in _names(u)}
    out = {}
    for s in sources:
        url = (s.get("identity") or {}).get("url") or ""
        mine = _names(url)
        back = [c for c in cited.get(url, ()) if c.split("#")[0] not in have and (not c.startswith("https://") or readable(c))]
        fwd = [u for u, cs in cited.items() if u != url and mine & {c.split("#")[0] for c in cs}] if url else []
        if back or fwd:
            out[s["source_id"]] = {"backward": back[:10], "forward": fwd[:10]}
    return out


# ---------------------------------------------------------------------------------------------- the search for contradictions
def statement_digest(claim: Mapping) -> str:
    return bytes_digest(str(claim.get("statement") or "").encode("utf-8"))


def _decisive(ledger: Mapping | None) -> list[Mapping]:
    return [c for c in (ledger or {}).get("claims") or () if c.get("materiality") == "DECISIVE" and c.get("status") == "SUPPORTED"]


def unsearched(plan: Mapping, ledger: Mapping | None, searches: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The supported DECISIVE claims nobody has looked for a contradiction of. `searches`: the controller's record per VERIFY_CLAIM subtask,
    {claims: {claim id: digest of its statement when the search began}, urls: the pages it read}."""
    ended = {s["id"] for s in plan["subtasks"] if s["type"] == "VERIFY_CLAIM" and s["status"] == "SUCCEEDED"}
    urls = {s["source_id"]: (s.get("identity") or {}).get("url") for s in (ledger or {}).get("sources") or ()}
    out = []
    for c in _decisive(ledger):
        rests_on = {urls.get(p["source_id"]) for p in c.get("supporting") or ()}
        if not any(i in ended and (r.get("claims") or {}).get(c["id"]) == statement_digest(c) and set(r.get("urls") or ()) - rests_on
                   for i, r in searches.items()):
            out.append(c["id"])
    return out


def outdated(ledger: Mapping | None, marks: Mapping[str, str]) -> list[str]:
    """The supported DECISIVE claims whose every eligible support is SUPERSEDED."""
    quality = {s["source_id"]: s.get("quality") for s in (ledger or {}).get("sources") or ()}
    out = []
    for c in _decisive(ledger):
        good = {v["source_id"] for v in c.get("passage_verdicts") or () if v["side"] == "SUPPORTING" and v["valid_quote"] and v["entailment"] == "SUPPORTS"}
        good = {i for i in good if quality.get(i) in ELIGIBLE_QUALITY}
        if good and good <= set(marks):
            out.append(c["id"])
    return out


def unfiled(ledger: Mapping | None, searches: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Pages a search for contradictions read that no source of the ledger names."""
    named = {(s.get("identity") or {}).get("url") for s in (ledger or {}).get("sources") or ()}
    return sorted({u for r in searches.values() for u in r.get("urls") or ()} - named)


__all__ = ["blocks", "citations", "document", "located", "notices", "outdated", "statement_digest", "superseded", "traverse", "unfiled", "unsearched"]
