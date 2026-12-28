"""The attack on the running product (SEC-1, DAST): the release file is started in an environment of its own, thrown away afterwards, and OWASP ZAP
asks it for every page and operation its runtime manifest declares or its sitemap names, follows their links and forms, and attacks what it found.

ZAP is an image pinned by digest, on the product's own network, which has no way out. A finding of high risk blocks; lower ones are said.
No answer (never a PASS): a product that does not speak HTTP, one that went down under the attack, a declared path nobody answered, a
report that is not there, and an address behind a sign-in (CR-0132 point 3): the tool does not sign in, so whatever stands there was not attacked. Only security evidence
of the authenticated part, current and signed by somebody independent, could close that; no form of it exists in this version, so nothing is taken for it.
What it does not see: faults that only a script inside a browser shows."""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote, urljoin, urlsplit

from asmh.core.api import Unavailable, documents, new_id, workdirs
from asmh.release import scanners
from asmh.release.code_scan import Scan
from asmh.release.model import STAGING
from asmh.release.operations import asked_for, pages, sitemap, sitemap_path
from asmh.release.targets import ContainerTarget, DeployFailed, Revision

WARNED = 2                                     # ZAP's exit code: the plan ran to its end, with warnings
HIGH = "3"                                     # ZAP's risk "high", whatever its confidence
LOWER = ("0", "1", "2")
MINUTES = 5
KEEP = 200_000                                 # of an answer, for the links and the fields in it
HOPS = 5
MORE = 300                                     # addresses that a page links to and nobody declared
REFUSED = (401, 403, 407)
ASKS_FOR_A_WORD = re.compile(r"""\btype["']?\s*[:=]\s*["']?password\b|\bautocomplete\s*=\s*["']?(?:current-password|one-time-code|webauthn)\b""", re.I)
LINKS = re.compile(r"""\b(?:href|action|src|formaction)\s*=\s*(?:"([^"]{1,2000})"|'([^']{1,2000})'|([^\s"'<>]{1,2000}))""", re.I)
DOM_XSS = 40026                                # needs a browser for every page; ZAP ends without a report where it cannot start one


def attack(digest: str, file: bytes, runtime: Mapping[str, Any], *, project_id: str, image: str | None = None) -> Scan:
    out = Scan(tools={"zap": scanners.ZAP})
    with workdirs.held("release-attack") as work:
        target = ContainerTarget(Path(work) / "target", project_id, file={digest: file}.__getitem__, passing=True, **({"image": image} if image else {}))
        try:
            release_id = new_id("rel")
            target.apply(STAGING, Revision("attack", release_id, (digest,), 100))
            _attacked(target, release_id, runtime, Path(work) / "zap", out)
        except DeployFailed as e:
            out.open.append(f"the product did not start for the attack: {e}"[:600])
        finally:
            target.remove()
    return out


def _attacked(target: ContainerTarget, release_id: str, runtime: Mapping[str, Any], at: Path, out: Scan) -> None:
    at_map = {"method": "GET", "path": sitemap_path(runtime)}
    of_map = target.ask(STAGING, release_id, [{**at_map, "keep": KEEP}])["answers"]
    served = sitemap(of_map)
    if nameless := pages(runtime, served)[1]:
        out.open.append(f"no address is declared for the pages {', '.join(nameless[:10])}")
    wanted = asked_for(runtime, served)
    before = target.ask(STAGING, release_id, [{**r, "keep": KEEP} for r in wanted])["answers"]
    if silent := [f"{r['method']} {r['path']}" for r, a in zip(wanted, before, strict=True) if a["code"] is None]:
        out.open.append(f"nobody answered {', '.join(silent[:10])}")
    doors, untold = behind_a_sign_in(lambda asked: target.ask(STAGING, release_id, asked)["answers"], [*zip(wanted, before, strict=True), *zip([at_map], of_map)])
    if doors:
        out.open.append(f"NOT attacked behind the sign-in: {', '.join(doors[:20])}{f' and {len(doors) - 20} more' if len(doors) > 20 else ''}")
    if untold:
        out.open.append(f"it is not known whether a sign-in stands before {', '.join(untold[:10])}")
    at.mkdir()
    at.chmod(0o777)                                             # the image's own user writes the report
    host = target.host(STAGING, release_id)
    (at / "plan.yaml").write_text(json.dumps(_plan(host, wanted)))                                     # JSON is YAML
    r = target.beside(STAGING, scanners.ZAP, ["zap.sh", "-Xmx1g", "-cmd", "-silent", "-autorun", "/zap/wrk/plan.yaml"], work=at, to="/zap/wrk",
                      timeout=60 * (MINUTES + 4))
    said = r.stdout.decode(errors="replace")
    if r.returncode not in (0, WARNED) or not (at / "report.json").is_file():
        raise Unavailable(f"the attack ended without a report ({r.returncode}): {said[-300:]}")
    if r.returncode == WARNED and (left := unexplained(said, host)):
        out.open.append(f"the attack did not do all of its plan: {'; '.join(left)[:400]}")
    report = documents.read(at / "report.json", "the report of the attack", refuse=Unavailable)
    alerts = [a for s in report.get("site") or [] if s.get("@name") == host for a in s.get("alerts") or []]
    if not any(s.get("@name") == host for s in report.get("site") or []):
        out.open.append("the report of the attack says nothing about the product")
    judged(alerts, host, out)
    if target.restarts(STAGING, release_id):
        out.open.append("the product went down under the attack")


def _inside(link: str, at: str) -> str | None:
    """The address on the product itself that a link or a redirect at `at` leads to; None: elsewhere."""
    try:
        here, to = urlsplit("http://product" + at), urlsplit(urljoin("http://product" + at, link.strip()))
    except ValueError:
        return None
    if to.scheme not in ("http", "https") or to.netloc != here.netloc:
        return None
    return (to.path or "/") + (f"?{to.query}" if to.query else "")


def behind_a_sign_in(ask: Callable[[list[dict[str, Any]]], list[Mapping[str, Any]]], seen: Iterable[tuple[Mapping[str, Any], Mapping[str, Any]]]) -> tuple[list[str], list[str]]:
    """(the addresses that a sign-in keeps the attack from, those where that could not be found out). `seen`: the requests with their answers. An
    address is behind a sign-in when it refuses (401, 403, 407), or answers with a field for a password, or leads to such an address or out of
    the product; so is one that a page of the product links to and nobody declared."""
    rows = [(f"{r.get('method', 'GET')} {r['path']}", str(r["path"]), a) for r, a in seen]
    known, more = {p for _n, p, _a in rows}, list[str]()
    for _name, path, a in rows:
        for m in LINKS.finditer(str(a.get("text") or "")):
            to = _inside(html.unescape(next(x for x in m.groups() if x)), path)
            if to is not None and to not in known:
                known.add(to)
                more.append(to)
    untold = [f"{len(more) - MORE} further addresses that pages link to"] if len(more) > MORE else []
    more = more[:MORE]
    rows += [(f"GET {p}", p, a) for p, a in zip(more, ask([{"method": "GET", "path": p, "keep": KEEP} for p in more]) if more else [], strict=True)]
    doors = []
    for name, path, a in rows:
        for _hop in range(HOPS):
            if not isinstance(a.get("code"), int) or not 300 <= a["code"] < 400 or a["code"] == 304:
                break
            path = None if not a.get("to") else _inside(str(a["to"]), path)
            if path is None:
                break
            (a,) = ask([{"method": "GET", "path": path, "keep": KEEP}])
        if path is None or a.get("code") in REFUSED or ASKS_FOR_A_WORD.search(str(a.get("text") or "")):
            doors.append(name)
        elif a.get("code") is None or 300 <= a["code"] < 400 and a["code"] != 304:
            untold.append(name)
    return list(dict.fromkeys(doors)), untold


def judged(alerts: list[Mapping[str, Any]], host: str, out: Scan) -> None:
    """High risk blocks, whatever the tool says of its confidence; a finding without a risk the tool knows is no answer."""
    for a in alerts:
        where = f"attack: {a.get('alert')} at {(a.get('instances') or [{}])[0].get('uri', host).removeprefix(host)[:200]}"
        risk = a.get("riskcode")
        (out.findings if risk == HIGH else out.noted if risk in LOWER else out.open).append(where)


def unexplained(said: str, host: str) -> list[str]:
    """What the tool warned of, without the one warning that is no gap: a service that has no page at `/`. The spider starts there and says so;
    the operations of the product were asked for by their own addresses."""
    warned = [x.strip() for x in said.partition("Automation plan warnings:")[2].splitlines() if x.strip()]
    no_page = re.compile(r"Job spider error accessing URL " + re.escape(host) + r"/? status code returned : 40[45] expected 200")
    return [x for x in warned if not no_page.fullmatch(x)] or ([] if warned else ["it warned and did not say of what"])


def _plan(host: str, wanted: list[dict[str, Any]]) -> dict[str, Any]:
    ask = [{"url": host + quote(r["path"], safe="/?&=%-._~:@!$'()*+,;"), "method": r["method"],
            **({"data": json.dumps(r["body"]), "headers": ["Content-Type:application/json"]} if "body" in r else {})} for r in wanted]
    return {"env": {"contexts": [{"name": "product", "urls": [host], "includePaths": [f"{host}.*"]}],
                    "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True}},
            "jobs": [{"type": "requestor", "requests": ask},
                     {"type": "spider", "parameters": {"context": "product", "maxDuration": 1}},
                     {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
                     {"type": "activeScan", "parameters": {"context": "product", "maxScanDurationInMins": MINUTES},
                      "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "medium", "rules": [{"id": DOM_XSS, "threshold": "off"}]}},
                     {"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk", "reportFile": "report.json"}}]}


__all__ = ["asked_for", "attack"]
