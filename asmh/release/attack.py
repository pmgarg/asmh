"""The attack on the running product (SEC-1, DAST): the release file is started in an environment of its own, thrown away afterwards, and OWASP ZAP
asks it for every page and operation its runtime manifest declares or its sitemap names, follows their links and forms, and attacks what it found.

ZAP is an image pinned by digest, on the product's own network, which has no way out. A finding of high risk blocks; lower ones are said.
No answer (never a PASS): a product that does not speak HTTP, one that went down under the attack, a declared path nobody answered, a
report that is not there. What it does not see: what lies behind a sign-in (the record names each such address), and faults that only a script inside a browser shows."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote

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
    served = sitemap(target.ask(STAGING, release_id, [{"path": sitemap_path(runtime), "keep": 200_000}])["answers"])
    if nameless := pages(runtime, served)[1]:
        out.open.append(f"no address is declared for the pages {', '.join(nameless[:10])}")
    wanted = asked_for(runtime, served)
    before = target.ask(STAGING, release_id, wanted)["answers"]
    if silent := [f"{r['method']} {r['path']}" for r, a in zip(wanted, before, strict=True) if a["code"] is None]:
        out.open.append(f"nobody answered {', '.join(silent[:10])}")
    if doors := [f"{r['method']} {r['path']}" for r, a in zip(wanted, before, strict=True) if a["code"] in (401, 403)]:
        out.noted.append(f"attack: NOT attacked behind the sign-in: {', '.join(doors[:20])}{f' and {len(doors) - 20} more' if len(doors) > 20 else ''}")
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
