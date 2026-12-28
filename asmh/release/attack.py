"""The attack on the running product (SEC-1, DAST): the release file is started in an environment of its own, thrown away afterwards, and OWASP ZAP
asks it for every page and operation its runtime manifest declares or its sitemap names, follows their links and forms, and attacks what it found.

ZAP is an image pinned by digest, on the product's own network, which has no way out. A finding of high risk blocks; lower ones are said.
No answer (never a PASS): a product that does not speak HTTP, one that went down under the attack, a declared path nobody answered, a
report that is not there. What it does not see: pages behind a sign-in, and faults that only a script inside a browser shows."""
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
from asmh.release.operations import operations, pages, sitemap_path
from asmh.release.targets import ContainerTarget, DeployFailed, Revision

HIGH, NOT_ONE = "3", "0"                       # ZAP's risk "high", and its confidence "false positive"
MINUTES = 5
DOM_XSS = 40026                                # needs a browser for every page; ZAP ends without a report where it cannot start one


def asked_for(runtime: Mapping[str, Any], served: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """One request for each page and operation, with a body from the journeys; a record is asked for by the id 1."""
    out = [{"method": "GET", "path": p} for p in pages(runtime, served)]
    out += [{**o.request, "path": re.sub(r"\{\w+\}", "1", o.path)} for o in operations(runtime, served)]
    return [r for n, r in enumerate(out) if r not in out[:n]]


def attack(digest: str, file: bytes, runtime: Mapping[str, Any], *, project_id: str, image: str | None = None) -> Scan:
    out = Scan(tools={"zap": scanners.ZAP})
    with workdirs.held("release-attack") as work:
        target = ContainerTarget(Path(work) / "target", project_id, file={digest: file}.__getitem__, **({"image": image} if image else {}))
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
    said = target.ask(STAGING, release_id, [{"path": sitemap_path(runtime), "keep": 200_000}])["answers"][0]
    try:
        served = json.loads(said["text"]) if said["code"] == 200 else None
    except ValueError:
        served = None
    wanted = asked_for(runtime, served if isinstance(served, dict) else None)
    before = target.ask(STAGING, release_id, wanted)["answers"]
    if silent := [f"{r['method']} {r['path']}" for r, a in zip(wanted, before, strict=True) if a["code"] is None]:
        out.open.append(f"nobody answered {', '.join(silent[:10])}")
    at.mkdir()
    at.chmod(0o777)                                             # the image's own user writes the report
    host = target.host(STAGING, release_id)
    (at / "plan.yaml").write_text(json.dumps(_plan(host, wanted)))                                     # JSON is YAML
    r = target.beside(STAGING, scanners.ZAP, ["zap.sh", "-Xmx1g", "-cmd", "-silent", "-autorun", "/zap/wrk/plan.yaml"], work=at, to="/zap/wrk",
                      timeout=60 * (MINUTES + 4))
    if r.returncode or not (at / "report.json").is_file():
        raise Unavailable(f"the attack ended without a report ({r.returncode}): {r.stdout.decode(errors='replace')[-300:]}")
    report = documents.read(at / "report.json", "the report of the attack", refuse=Unavailable)
    alerts = [a for s in report.get("site") or [] if s.get("@name") == host for a in s.get("alerts") or []]
    if not any(s.get("@name") == host for s in report.get("site") or []):
        out.open.append("the report of the attack says nothing about the product")
    for a in alerts:
        where = f"{a['alert']} at {(a.get('instances') or [{}])[0].get('uri', host).removeprefix(host)[:200]}"
        if a["riskcode"] == HIGH and a.get("confidence") != NOT_ONE:
            out.findings.append(f"attack: {where}")
        else:
            out.noted.append(f"attack: {where}")
    if target.restarts(STAGING, release_id):
        out.open.append("the product went down under the attack")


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
