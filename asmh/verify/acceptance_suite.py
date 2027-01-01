"""The independent acceptance suite of a protected trial (CP33-IR04) and what of its checks leaves the verification controller.

A suite holds HTTP requests with the exact answers expected. The QA person signs a runtime manifest that holds every one of them
(asmh/evals/qa_review.py). Where the verification controller runs as a service of its own (owner decision I of 2026-12-27), suite and manifest lie
there, and the control plane works with an :func:`outline`: the same manifest in which a check says that it exists, for which criteria, through which
channel and by which kind of oracle, and names its request and its expected answer only by digest. :func:`resolved` is the way back, in the service.
Judged checks and journeys stay as they are: a person of the control plane judges the first, and the suite holds none of the second."""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, record_digest
from asmh.verify.manifest import WITHHELD, obligation_content, obligation_digest, withheld

SUITE_FORMAT, ANSWER_FORMAT = "asmh-e07-acceptance/1", "asmh-qa-manifest-answer/1"
CHECK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
FIELD = re.compile(r"^(code|body(\.[A-Za-z0-9_-]+)+)\Z")


def _suite(raw: bytes) -> dict:
    try:
        s = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValidationError("the acceptance suite is not JSON") from None
    checks = s.get("checks") if isinstance(s, dict) else None
    if not isinstance(s, dict) or s.get("format") != SUITE_FORMAT or not isinstance(checks, list) or not checks:
        raise ValidationError(f"not an acceptance suite ({SUITE_FORMAT} with a non-empty checks list)")
    seen: set[str] = set()
    for n, c in enumerate(checks, 1):          # a problem names the position only: the content never reaches a log
        ok = isinstance(c, dict) and isinstance(c.get("id"), str) and CHECK_ID.match(c["id"]) and c["id"] not in seen \
            and c.get("method") == "GET" and c.get("body") is None \
            and isinstance(c.get("path"), str) and c["path"].startswith("/") and not re.search(r"\s", c["path"])
        exp = c.get("expect") if ok else None
        if not ok or not isinstance(exp, list) or not exp or any(
                not isinstance(e, dict) or set(e) != {"field", "equals"} or not FIELD.match(str(e["field"])) for e in exp) \
                or len({e["field"] for e in exp}) != len(exp):
            raise ValidationError(f"check {n} of the acceptance suite is not a GET request with exact expected answers")
        seen.add(c["id"])
    return s


def load_suite(path: Any, *, sha256: str | None = None) -> dict:
    """{"task", "suite", "digest", "file_sha256", "checks"} of a suite file: a ZIP holding task.txt and checks.json, or checks.json alone
    (task None). ``sha256``: the committed hash of the file; any other file is refused."""
    raw = Path(path).read_bytes()
    got = hashlib.sha256(raw).hexdigest()
    if sha256 is not None and got != sha256:
        raise PolicyDenied("the acceptance suite file is not the one whose hash is recorded")
    task = None
    if zipfile.is_zipfile(Path(path)):
        with zipfile.ZipFile(path) as z:
            by = {}
            for i in z.infolist():
                if not i.is_dir() and Path(i.filename).name in ("task.txt", "checks.json"):
                    if Path(i.filename).name in by or i.file_size > 1_000_000:
                        raise ValidationError("the acceptance suite ZIP holds task.txt and checks.json once each")
                    by[Path(i.filename).name] = z.read(i)
        if set(by) != {"task.txt", "checks.json"}:
            raise ValidationError("the acceptance suite ZIP holds task.txt and checks.json once each")
        task, raw = by["task.txt"].decode("utf-8").strip(), by["checks.json"]
        if not task:
            raise ValidationError("the acceptance suite's task is empty")
    s = _suite(raw)
    return {"task": task, "suite": s, "digest": record_digest(s), "file_sha256": got, "checks": len(s["checks"])}


def suite_checks(suite: Mapping) -> list[dict]:
    """The suite as runtime-manifest checks without criteria: one per expected value, so a failure names exactly one."""
    return [{"id": f"{c['id']}.{e['field']}", "channel": "API", "mandatory": True,
             "actions": [{"op": "api", "method": c["method"], "path": c["path"]}],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": e["field"], "expected": e["equals"]}}
            for c in suite["checks"] for e in c["expect"]]


def _as_judged(v: Any) -> str | None:
    """A value as the product's answers are compared (asmh.verify.oracles): true is not 1, and 1.0 is not 1. None: it is no JSON."""
    try:
        return json.dumps(v, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        return None


def suite_problems(manifest: Mapping, suite: Mapping) -> list[str]:
    """Why ``manifest`` does not run the whole independent suite unchanged (ids only, never a request or an answer)."""
    have: dict[Any, list] = {}
    for c in manifest.get("checks") or []:
        if isinstance(c, Mapping):
            have.setdefault(c.get("id"), []).append({k: v for k, v in c.items() if k != "criteria"})
    out = []
    for c in suite_checks(suite):
        got, want = have.get(c["id"]), _as_judged(c)
        if got is None:
            out.append(f"independent check {c['id']} is missing")
        elif want is None or any(_as_judged(g) != want for g in got):   # DEC28-07: Python's == takes true for 1
            out.append(f"independent check {c['id']} was changed")
        elif len(got) > 1:
            out.append(f"independent check {c['id']} is there {len(got)} times")
    return out


# ---------------------------------------------------------------------------------------------- what leaves the verification controller
def outline(manifest: Mapping) -> dict:
    """``manifest`` without the requests and expected answers of its checks."""
    kept = ("id", "criteria", "mandatory", "source", "channel", "weight", "limits")
    checks = [c if (c.get("oracle") or {}).get("type") == "JUDGED" else
              {**{k: c[k] for k in kept if k in c}, "actions": [{"op": a.get("op")} for a in c.get("actions") or []],
               "oracle": {"type": (c.get("oracle") or {}).get("type"), WITHHELD: {"obligation": obligation_digest(c), "content": obligation_content(c)}}}
              for c in manifest.get("checks") or []]
    return {**manifest, "checks": checks}


def resolved(manifest: Mapping, held: Mapping[str, Mapping]) -> dict:
    """The manifest an :func:`outline` stands for. ``held``: obligation digest -> the check, of every manifest the service took in."""
    checks = []
    for c in manifest.get("checks") or []:
        if (kept := withheld(c)) is not None:
            full = held.get(str(kept.get("obligation")))
            if full is None:
                raise NotFound(f"no QA person gave this service the check {str(c.get('id'))[:80]}")
            c = {**full, **{k: c[k] for k in ("mandatory", "source") if k in c}}                 # all that the digest does not hold
        checks.append(c)
    return {**manifest, "checks": checks}


def filled_in(request: Mapping, manifests: Iterable[Mapping]) -> dict:
    """A replacement request (CR-0091) that came from an outline, with the checks of ``manifests``, the signed answers its approver got from
    their author; what none of them holds stays withheld, and :func:`asmh.evals.qa_review.request_problems` refuses to show it for approval."""
    held = {obligation_digest(c): c for m in manifests for c in m.get("checks") or []}

    def full(o: Mapping) -> Mapping:
        return resolved({"checks": [o]}, held)["checks"][0] if (withheld(o) or {}).get("obligation") in held else o
    return {**request, "manifest": {**request["manifest"], "checks": [full(c) for c in request["manifest"].get("checks") or []]},
            "replaced": [{**r, "before": [{**b, "obligation": full(b["obligation"])} for b in r["before"]], "after": [full(o) for o in r["after"]]}
                         for r in request["replaced"]]}


def withheld_ids(manifest: Mapping) -> set[str]:
    return {str(c.get("id")) for c in manifest.get("checks") or [] if withheld(c) is not None}


def without_answers(got: tuple, full: Mapping, hidden: set[str]) -> tuple:
    """What a product run (asmh.verify.product_validation.run_product) says to the control plane when the checks ``hidden`` are: their verdicts,
    and by digest everything that shows a request or an answer of theirs: reasons, traces, the observations of the same requests, the product's log."""
    if not hidden:
        return got
    obs, verdict, separation, artifact, log = got

    def shown(text: Any) -> str:
        return f"withheld, {record_digest(text)}"
    asked = [{k: v for k, v in a.items() if k != "timed"} for c in full.get("checks") or [] if str(c.get("id")) in hidden for a in c.get("actions") or []]
    said = [c["reason"] for c in obs.get("checks") or [] if str(c.get("id")) in hidden and c.get("reason")]

    def plain(reason: str) -> str:
        for r in said:
            reason = reason.replace(r, shown(r))
        return reason

    def silent(v: Any) -> Any:
        """``v`` without the ends of the product's log: it names each request the product got, with the answer's code (FR-04-5)."""
        if isinstance(v, Mapping):
            return {k: shown(x) if k == "tail" and x else silent(x) for k, x in v.items()}
        return [silent(x) for x in v] if isinstance(v, (list, tuple)) else v
    checks = [{**c, "reason": shown(c["reason"]) if c.get("reason") else c.get("reason"), "trace": []} if str(c.get("id")) in hidden else silent(c)
              for c in obs.get("checks") or []]
    kept, begun = [], False
    for e in log:
        secret = {k: v for k, v in e["action"].items() if k != "timed"} in asked
        begun = begun or secret                                      # before the first hidden request the log holds none
        kept.append({"action": {"op": e["action"].get("op")}, "withheld": record_digest(json.dumps(e, sort_keys=True, default=str))}
                    if secret or begun and e["action"].get("op") == "logs" else silent(e) if begun else e)
    more = {"exploration": silent(obs["exploration"])} if obs.get("exploration") else {}
    return ({**obs, **more, "checks": checks, "logs": [shown(obs["logs"])] if obs.get("logs") else obs.get("logs", [])},
            {**verdict, "reasons": [plain(r) for r in verdict.get("reasons") or []]}, separation, artifact, kept)


__all__ = ["ANSWER_FORMAT", "SUITE_FORMAT", "filled_in", "load_suite", "outline", "resolved", "suite_checks", "suite_problems", "withheld_ids", "without_answers"]
