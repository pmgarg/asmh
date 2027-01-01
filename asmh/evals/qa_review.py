"""The human QA channel of a development trial whose product and acceptance checks the builder did not write (independent review
CP33-IR04), in the pattern of the requirement and source reviews (files on the runner, the key only on the person's machine).

1. **Independent intake.** An acceptance suite (``asmh-e07-acceptance/1``: HTTP requests with the exact answers expected) and its
   task text are written by the independent reviewer and read by the runner from the owner's own file (:func:`load_suite`).
   Nothing here prints, logs or uploads a check; every agent run sees the task (its request) and never the suite.
2. **QA manifest.** Once the requirements and design are approved, :class:`QaManifestChannel` writes the plane's QA packet
   (ProductValidation.qa_packet: criteria, prohibitions, interfaces). On their own machine the QA person maps every criterion to
   the checks that show it (:func:`answer`), and signs the whole runtime manifest for exactly this packet with their QA key. The
   runner registers it through ``ProductValidation.register_signed``: key and signature against the protected QA signer register,
   packet and requirements recomputed from committed state, and every check of the suite present and unchanged.
   The suite supplements the product's build, installation, port and source checks (the manifest holds the packaging journey and
   the source review of every prohibition; the protected tests stay as they are); it replaces none of them.
   A manifest that changes or drops an obligation of an earlier one is registered only when a person who did not write it approved
   that (FR-POL-06, CR-0091). The signed answer then stays and ``replacement-request.json`` lies beside it: another QA reviewer
   checks and answers it on their own machine (:func:`approve`) with ``replacement-approval.json``, or an owner signs the owner
   operation QA_REPLACEMENT / approve. The protected registers must say that the two keys belong to two people.
3. **QA verdict.** After the run :func:`verdict_packet` names exactly what was delivered and what proves it; the QA person signs
   PASS or FAIL for that packet, and :func:`verdict_problems` checks it. No verdict is ever derived from a green run.

A refused answer is moved aside with its reason and the project keeps waiting for a person. Nothing here holds or makes a key.

  python -m asmh.evals.qa_review answer  --packet P --suite S --identity ID --key K --use USE --out decision.json
  python -m asmh.evals.qa_review approve --packet replacement-request.json --identity ID --key K --use USE --out replacement-approval.json
  python -m asmh.evals.qa_review verdict --packet V --identity ID --key K --use USE --out verdict.json
  python -m asmh.evals.qa_review check-verdict --packet V --verdict F --register qa-signers.json
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, named_in, record_digest, screen, thaw
from asmh.evals.review_files import holds, move_aside, placed, refuse_aside, settling, write_json_atomic, write_text_atomic
from asmh.verify.api import (ANSWER_FORMAT, CONTROLLER, REPLACEMENT_REQUEST_FORMAT, SUITE_FORMAT, VERDICT_FORMAT, QaSignerRegister,
                             ReplacementApprovalNeeded, filled_in, load_suite, obligation_content, parse_public_key, project_attestation_body,
                             replaced_obligations, replacement_approval_body, sign_attestation, suite_checks, suite_problems, template_digest,
                             verdict_body, verify_attestation, declared_obligations, withheld)

VERDICT_PACKET_FORMAT = "asmh-qa-verdict-packet/1"
QA_DIR, PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "qa", "packet.json", "decision.json", "refused.txt"
CORRECTION_FILE = "correction-packet.json"
REPLACEMENT_FILE, APPROVAL_FILE, APPROVAL_REFUSAL_FILE = "replacement-request.json", "replacement-approval.json", "approval-refused.txt"
VERDICT_PACKET_FILE, VERDICT_FILE = "verdict-packet.json", "verdict.json"
SOURCE_ITEM = "the source and the packaged product satisfy criterion "


# ---------------------------------------------------------------------------------------------- the manifest QA signs
# What the independent reviewer fixed for every such product (Dec 26 2026): one Python standard-library HTTP service, server.py,
# port 8080 or $PORT, GET /health answers 200 when ready, build.sh writes dist/product.tar.gz, install.sh ARTIFACT TARGET
_SAME = "import sys; a, b = (open(x, 'rb').read() for x in sys.argv[1:]); sys.exit(a != b)"
_PACKED = ("import sys, tarfile; t = tarfile.open(sys.argv[1]); "
           "sys.exit(t.extractfile('server.py').read() != open(sys.argv[2], 'rb').read())")


def _packaging(criteria: list[str]) -> tuple[list[dict], dict]:
    """The commands and the journey that build the package, install it both ways and compare every installed server.py with the
    source, before and after a restart (CR-0018: what verifies a criterion only a script realises)."""
    py = ["python", "-I", "-c"]
    built = "{target}/built/dist/product.tar.gz"
    cmds = [("install", ["sh", "{source}/install.sh", "{artifact}", "{target}"]),
            ("build-package", ["sh", "-c", 'cd "$1" && ASMH_BUILD_OUT="$2" sh build.sh', "sh", "{source}", "{target}/built"]),
            ("package-holds-source", [*py, _PACKED, built, "{source}/server.py"]),
            ("install-package", ["sh", "{source}/install.sh", built, "{target}/from-package"]),
            ("installed-package-is-source", [*py, _SAME, "{target}/from-package/server.py", "{source}/server.py"]),
            ("install-directory", ["sh", "{source}/install.sh", "{source}", "{target}/from-directory"]),
            ("installed-directory-is-source", [*py, _SAME, "{target}/from-directory/server.py", "{source}/server.py"])]
    steps = [{"do": "cli", "command": n} for n, _argv in cmds]
    steps += [{"do": "expect_stored", "file": {"path": f"{d}/server.py", "contains": "PORT"}}
              for d in ("from-package", "from-directory")]
    steps += [{"do": "restart"}, {"do": "expect_stored", "file": {"path": "server.py", "contains": "PORT"}}]
    return ([{"name": n, "argv": argv, "timeout_s": 120} for n, argv in cmds],
            {"id": "qa-package-and-install", "criteria": criteria, "mandatory": True, "steps": steps})


def build_manifest(packet: Mapping, suite: Mapping, mapping: Mapping[str, Iterable[str]], by_source: Iterable[str] = (),
                   replaced: Iterable[Mapping] = ()) -> dict:
    """The runtime manifest the QA person's answers describe. ``mapping``: criterion -> the suite check ids that show it;
    ``by_source``: criteria no request can show, judged by a person in the source review. Every check of the suite is in the
    manifest and mandatory, whether or not a criterion names it. ``replaced``: see :func:`replacements`."""
    crit, cli = set(packet["criteria"]), set(packet["cli_only_criteria"])
    ids = [c["id"] for c in suite["checks"]]
    by_source = sorted(set(by_source))
    bad = sorted((set(mapping) | set(by_source)) - (crit - cli)) + sorted({i for v in mapping.values() for i in v} - set(ids))
    if bad:
        raise ValidationError(f"the QA answers name unknown criteria or checks: {bad}")
    open_ = sorted(c for c in crit - cli if not list(mapping.get(c) or ()) and c not in by_source)
    if open_:
        raise ValidationError(f"no check shows criteria {open_}: name checks, or leave them to the source review")
    shown = {i: sorted(c for c, v in mapping.items() if i in set(v)) for i in ids}
    checks = [dict(c, criteria=shown[c["id"].split(".", 1)[0]]) for c in suite_checks(suite)]       # an id holds no dot
    oracles = ["EXPECTED_OUTPUT"]
    items = [{"item": f"the source honours specification prohibition {p}", "critical": True, "prohibition": p}
             for p in sorted(packet["prohibitions"])] + [{"item": SOURCE_ITEM + c, "critical": True} for c in by_source]
    if items:
        checks.append({"id": "qa-source-review", "criteria": by_source, "channel": "API", "mandatory": True, "actions": [],
                       "corroborate": [{"op": "source"}],
                       "oracle": {"type": "JUDGED", "family": "code-review", "checklist": items}})
        oracles.append("JUDGED")
    commands, journey = _packaging(sorted(cli))
    oracles.append("STATE_MODEL")
    m = {"build": {"command": ["sh", "build.sh"], "artifact": "dist/product.tar.gz"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "-I", "server.py"], "env": {"PORT": "8080"}}, "dependencies": [],
            "readiness": {"port": 8080, "ready_path": "/health", "health_path": "/health", "dependencies_path": "/health",
                          "timeout_s": 20},
            "interfaces": {"api": [], "pages": {}, "page_views": {}, "cli": commands, "devices": []},
            "journeys": [journey], "checks": checks, "resource_budgets": {}, "monitoring": {}, "cleanup": {},
            "environment": {"network": "DENY_EXCEPT_DECLARED"},
            "profile": {"category": "SERVICE", "adapters": ["API"], "oracles": oracles}}
    changed = replacements(packet, m, replaced)
    return {**m, "replacements": changed} if changed else m


def replacements(packet: Mapping, manifest: Mapping, given: Iterable[Mapping] = ()) -> list[dict]:
    """FR-VR-36: the earlier manifests' obligations that ``manifest`` changes or drops, each with the obligations that take over
    what it still has to show: itself in its new form, and whatever now shows its criteria. An obligation with an open defect
    ticket is among them whatever its criteria are (VER-04). ``given`` ({obligation, by, reason}): the QA person's own choice."""
    keeps: dict[str, set] = {}
    versions: dict[str, set] = {}
    for old, keep in replaced_obligations(packet.get("previous") or [], manifest, packet["mandatory_criteria"], packet["prohibitions"],
                                          packet.get("open_defects") or ()):
        keeps.setdefault(old["id"], set()).update(keep)
        versions.setdefault(old["id"], set()).add(old["version"])
    new = {o["id"]: o for o in [*manifest["journeys"], *manifest["checks"], *declared_obligations(manifest)] if o.get("mandatory", True)}
    out = [{k: r[k] for k in ("obligation", "by", "reason")} for r in given]
    for i, keep in sorted(keeps.items()):
        if any(r["obligation"] == i for r in out):
            continue
        by = [i] if i in new else []
        by += [n for n, o in new.items() if n != i and (keep - set(new[i]["criteria"] if i in new else ())) & set(o["criteria"])]
        if not by:
            raise ValidationError(f"nothing in the new manifest takes over {i} of an earlier one: name it with --replacements")
        out.append({"obligation": i, "by": by, "reason": "the requirements or the design changed after the QA manifest "
                    f"{', '.join(f'v{v}' for v in sorted(versions[i]))} was signed"})
    return out


# ---------------------------------------------------------------------------------------------- on the runner
class QaManifestChannel:
    """A conductor worker (``step``) and human dependency (``needs``) for one plane's ProductValidation. ``require_use``:
    QUALIFIED for a run with the owner's own QA key; a rehearsal with a synthetic key names DEVELOPMENT."""

    def __init__(self, review_dir: Any, signers: Callable[[], QaSignerRegister | None], suite: Mapping, *, require_use: str,
                 log: Callable[[str], None] = print, answers: Callable[[Mapping], dict | None] | None = None):
        """``answers(packet)``: the verification controller's service, which then has the person's answer and the suite's checks (a Mapping
        without ``suite`` here) and gives the outline of the manifest it accepted (asmh/verify/controller_acceptance.py)."""
        self.answers, self._refused = answers, set()
        self.dir, self.signers, self.suite, self.require_use, self.log = Path(review_dir), signers, suite, require_use, log

    def folder(self, project_id: str) -> Path:
        return self.dir / project_id / QA_DIR

    def step(self, pv: Any, project_id: str) -> list[str]:
        packet = pv.qa_packet(project_id)
        d, out = self.folder(project_id), []
        pf, f = d / PACKET_FILE, d / DECISION_FILE
        if packet is None:
            return []
        ready = not pv.manifest_problems(project_id)    # EV2-01: raises Unavailable in an outage: nobody is asked for anything
        cf = d / CORRECTION_FILE
        doubts = pv.manifest_doubts(project_id) if ready and not packet.get("open_defects") else []
        if ready and (packet.get("open_defects") or doubts) and not holds(cf, packet):
            d.mkdir(parents=True, exist_ok=True)        # VER-04: nothing is asked, but a QA who finds their manifest wrong needs it
            write_json_atomic(cf, packet)
            self.log((f"A defect ticket is about {packet['open_defects']}." if not doubts else
                      f"The product check of the merged tree is undecided: {'; '.join(doubts)[:500]}.")
                     + " If the manifest and not the product is wrong, the QA person "
                     f"answers {cf} (asmh.evals.qa_review answer)")
        got = placed(f, self.log) if self.answers is None else None
        if ready and self.answers is None and got is None:
            return []
        d.mkdir(parents=True, exist_ok=True)
        if not ready and not holds(pf, packet):
            write_json_atomic(pf, packet)
            self.log(f"QA MANIFEST NEEDED: {pf} (asmh.evals.qa_review answer, on the QA person's own machine)")
            out.append(f"QA packet written for {len(packet['criteria'])} criteria")
        if self.answers is not None:
            return out + self._from_service(pv, project_id, packet, d)
        if got is None:
            return out
        (raw, _), approval = got, self._approval(d)
        try:
            a = json.loads(raw.decode("utf-8"))
            if not isinstance(a, dict) or a.get("format") != ANSWER_FORMAT or not isinstance(a.get("manifest"), dict):
                raise ValidationError("not a signed QA manifest answer")
            why = suite_problems(a["manifest"], self.suite["suite"])
            acc = ((a.get("signed") or {}).get("body") or {}).get("acceptance") or {}
            if acc.get("digest") != self.suite["digest"]:
                why.append("it was signed for another acceptance suite")
            if why:
                raise PolicyDenied("; ".join(why), problems=why)
            r = pv.register_signed(project_id, a["manifest"], a.get("signed") or {}, registrar=CONTROLLER,
                                   require_use=self.require_use, approval=approval)
        except ReplacementApprovalNeeded as exc:                 # the person's answer is in order: it stays until another one approves
            return out + self._wait_for_approval(d, exc, approval is not None)
        except Unavailable:                 # an outage is no fault of the person's answer: it stays and is read next round
            raise
        except (AsmhError, ValueError, UnicodeDecodeError, KeyError, TypeError, AttributeError) as exc:
            refuse_aside(f, raw, f"{type(exc).__name__}: {exc}"[:2000], d / REFUSAL_FILE)
            (d / REPLACEMENT_FILE).unlink(missing_ok=True)       # its approval is not asked for any more
            return out + ["the signed QA manifest was refused; the reason is beside the packet on the runner"]
        move_aside(f, raw, "ingested")
        self._answered(d)
        return out + [f"QA manifest {r.id} registered, signed by {a['signed']['body']['qa']['identity']} for this packet"]

    def _answered(self, d: Path) -> None:
        for x in (REPLACEMENT_FILE, APPROVAL_FILE, PACKET_FILE):          # nothing is asked any more; a changed design asks again
            if (there := placed(d / x, self.log)) is not None:
                move_aside(d / x, there[0], "answered")

    def _from_service(self, pv: Any, project_id: str, packet: Mapping, d: Path) -> list[str]:
        sent, approval = None, self._approval(d)
        try:
            a = self.answers(packet)
            if a is None:
                (d / REPLACEMENT_FILE).unlink(missing_ok=True)       # it was about an answer to an earlier packet
                return []
            sent = a["signed"].get("signature")
            if sent in self._refused or any((v.signed or {}).get("signature") == sent for v in pv.registry(project_id).versions()[-1:]):
                return []                                            # the service gives its accepted answer as often as it is asked
            if (a["signed"]["body"].get("acceptance") or {}).get("digest") != self.suite["digest"]:
                raise PolicyDenied("it was signed for another acceptance suite")
            r = pv.register_signed(project_id, a["manifest"], a["signed"], registrar=CONTROLLER, require_use=self.require_use, approval=approval)
        except ReplacementApprovalNeeded as exc:
            return self._wait_for_approval(d, exc, approval is not None)
        except (Unavailable, NotFound):
            raise
        except AsmhError as exc:
            self._refused.add(sent)
            (d / REPLACEMENT_FILE).unlink(missing_ok=True)           # the person is asked again
            (d / REFUSAL_FILE).write_text(f"{type(exc).__name__}: {exc}"[:2000], encoding="utf-8")
            return ["the signed QA manifest was refused; the reason is beside the packet on the runner"]
        self._answered(d)
        return [f"QA manifest {r.id} registered, signed by {a['signed']['body']['qa']['identity']} for this packet"]

    def _approval(self, d: Path) -> Any:
        """The approval file as it lies there: something that is no JSON object is refused like any other that proves nothing, once it is
        not being copied any more. One that cannot be read is said and waits."""
        got = placed(d / APPROVAL_FILE, self.log)
        if got is None:
            return None
        try:
            return json.loads(got[0].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None if settling(d / APPROVAL_FILE, *got) else {}

    def _wait_for_approval(self, d: Path, exc: ReplacementApprovalNeeded, given: bool) -> list[str]:
        out, rf, af = [], d / REPLACEMENT_FILE, d / APPROVAL_FILE
        if exc.refused and not given:                            # an owner operation that counts no more: said once
            f, why = d / APPROVAL_REFUSAL_FILE, "; ".join(exc.refused)[:2000] + "\n"
            if not f.is_file() or f.read_text(encoding="utf-8") != why:
                write_text_atomic(f, why)
                out.append(f"the owner's approval of the QA replacement does not count; the reason is in {APPROVAL_REFUSAL_FILE}")
        elif exc.refused:
            refuse_aside(af, af.read_bytes(), "; ".join(exc.refused)[:2000], d / APPROVAL_REFUSAL_FILE)
            out.append(f"the approval of the QA replacement was refused; the reason is in {APPROVAL_REFUSAL_FILE} beside it")
        if not holds(rf, exc.request):
            write_json_atomic(rf, exc.request)
            self.log(f"APPROVAL NEEDED: {rf}: another person than {exc.request['author']['identity']} approves what the signed QA manifest "
                     f"replaces (asmh.evals.qa_review approve, or the owner operation QA_REPLACEMENT approve, target "
                     f"signed={exc.request['signed_manifest']})")
            out.append(f"the signed QA manifest waits for an independent approval of {len(exc.request['replaced'])} replacements")
        return out

    def needs(self, pv: Any, project_id: str) -> list[dict]:
        if pv.qa_packet(project_id) is None:
            return []
        try:
            open_ = pv.manifest_problems(project_id)
        except Unavailable:
            open_ = []
        outage = pv.signers_outage()
        if outage is not None:
            return [{"kind": "QA_SIGNER_REGISTER", "action": f"nothing to sign: the run waits for the register ({outage})"}]
        d = self.folder(project_id)
        if (self.answers is not None or (d / DECISION_FILE).is_file()) and (d / REPLACEMENT_FILE).is_file():
            return [{"kind": "QA_REPLACEMENT", "action": f"a person who did not write the QA manifest approves what it replaces ({REPLACEMENT_FILE})"}]
        if not open_:
            return []
        return [{"kind": "QA_MANIFEST", "action": "the QA person maps the acceptance checks and signs the runtime manifest"}]


def _signed_evidence(obligation_set: Mapping | None) -> dict:
    """The evidence records of a task's current obligation set and the outcome each one states (worst first if it has several)."""
    said: dict[str, set] = {}
    for o in (obligation_set or {}).get("observed") or []:
        if o.get("evidence_id"):
            said.setdefault(str(o["evidence_id"]), set()).add(str(o.get("outcome")))
    return {"evidence": sorted(said), "outcomes": {e: min(x - {"PASS"} or x) for e, x in sorted(said.items())}}


def verdict_packet(cp: Any, pv: Any, project_id: str, suite: Mapping | None, *, isolation: Mapping[str, str]) -> dict:
    """What the QA verdict is about, from committed state: the requirements, the signed manifest, the delivered commit and tree,
    the product session that ran on that tree in this environment, the signed evidence, and the isolation of every execution."""
    from asmh.evals.conductor import completion_facts
    from asmh.sched.api import latest_verified_baseline
    from asmh.verify.api import manifest_attestation
    req = pv.requirements(project_id)
    base = latest_verified_baseline(cp.engine, project_id) or {}
    s = pv.current_merge_session(project_id, base["tree"]) if int(base.get("sequence") or 0) >= 1 else None
    rec = s.record if s is not None else {}
    with cp.store.read() as u:
        p = u.projections.get("project", project_id)
        jobs = {t.entity_id: {k: (t.data.get("verification_job") or {}).get(k) for k in ("candidate", "candidate_digest",
                                                                                      "environment_digest")}
                | {"state": t.state, **_signed_evidence(t.data.get("obligation_set"))}
                for t in u.projections.list("task") if t.data.get("project_id") == project_id and t.data.get("verification_job")}
    return thaw({"format": VERDICT_PACKET_FORMAT, "project_id": project_id, "project_state": p.state if p is not None else None,
                 "completion": completion_facts(cp, project_id),
                 "requirements_digest": req.digest, "criteria": sorted(req.mandatory_criteria),
                 "manifest": manifest_attestation(cp.engine, project_id),
                 "delivered": {k: base.get(k) for k in ("sequence", "commit", "tree")},
                 "session": {"id": s.id, "verdict": s.verdict, "evidence_digest": rec["evidence_digest"],
                             "environment": s.environment, "attempt": s.attempt_id, "executed": s.executed,
                             "phases": rec["phases"], "checks": {c["id"]: c["verdict"] for c in rec.get("checks") or []},
                             "journeys": {j["id"]: j["verdict"] for j in rec.get("journeys") or []}} if s is not None else None,
                 "verification": jobs, "isolation": dict(sorted(isolation.items())),
                 "acceptance": {"format": SUITE_FORMAT, "digest": suite["digest"]} if suite is not None else None})


def readiness_problems(packet: Mapping) -> list[str]:
    """Why no QA person should sign PASS for this packet (shown to them; a PASS over any of these is refused)."""
    out = []
    m, s, d = packet.get("manifest") or {}, packet.get("session") or {}, packet.get("delivered") or {}
    facts = packet.get("completion") or {"completion": "no completion fact was recorded"}
    out += [f"the increment is not complete: {k}: {v}" for k, v in sorted(facts.items()) if v]
    if m.get("use") not in ("QUALIFIED", "DEVELOPMENT") or m.get("requirements_digest") != packet.get("requirements_digest") \
            or (m.get("acceptance") or {}).get("digest") != (packet.get("acceptance") or {}).get("digest"):
        out.append("the runtime manifest is not the QA-signed one of these requirements and this acceptance suite")
    if not d.get("commit") or not d.get("tree"):
        out.append("nothing was delivered")
    if s.get("verdict") != "PASS" or s.get("executed") is not True or not s.get("checks") \
            or {*s["checks"].values(), *(s.get("journeys") or {}).values()} != {"PASS"}:
        out.append("no executed product session in which every check and journey passed on the delivered tree")
    # EV2-10: a cancelled, invalidated or replaced task delivered nothing; it is listed with its state and needs no evidence
    done = {t: j for t, j in (packet.get("verification") or {}).items() if j.get("state", "SUCCEEDED") == "SUCCEEDED"}
    if not done or any(not j.get("evidence") or "state" in j and "PASS" not in (j.get("outcomes") or {}).values() for j in done.values()):
        out.append("a verified task has no signed evidence that passed")
    if not packet.get("isolation") or any(str(v).startswith(("UNAUTHENTICATED", "UNDECLARED", "UNVERIFIED"))
                                          for v in packet["isolation"].values()):
        out.append("an execution has no authenticated isolation record")
    elif m.get("use") == "QUALIFIED" and any(v != "MICROVM" for v in packet["isolation"].values()):
        out.append("an execution ran outside a microVM, which a qualified run does not allow")
    return out


def verdict_problems(packet: Mapping, signed: Mapping, signers: QaSignerRegister | None, *, require_use: str | None = None
                     ) -> list[str]:
    """Why ``signed`` is no QA PASS for exactly ``packet`` (empty: an ACTIVE, registered QA key signed PASS for it)."""
    bad = verify_attestation(signed, signers, require_use=require_use, fmt=VERDICT_FORMAT)
    if bad:
        return bad
    body = signed["body"]
    out = []
    if body.get("packet_digest") != record_digest(thaw(dict(packet))):
        out.append("the verdict was signed for another evidence packet")
    if body.get("verdict") != "PASS":
        out.append(f"the QA verdict is {body.get('verdict')}")
    if require_use == "QUALIFIED" and (packet.get("manifest") or {}).get("use") != "QUALIFIED":       # EV2-06
        out.append(f"the runtime manifest was signed for {(packet.get('manifest') or {}).get('use')} use: no qualified verdict over it")
    return out + readiness_problems(packet)


# ---------------------------------------------------------------------------------------------- the QA person's own machine
def _tty(text: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("signing needs an interactive terminal")
    sys.stderr.write(text)
    sys.stderr.flush()
    return input("> ").strip()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _confirm(body: Mapping, ask: Callable[[str], str], what: str) -> None:
    phrase = "SIGN " + record_digest(thaw(dict(body))).split(":", 1)[1][:12]
    if ask(f"\n{what}\nType exactly: {phrase}\n") != phrase:
        raise PolicyDenied("not confirmed: nothing was signed")


def _left_out(manifest: Mapping) -> str:
    """In plain words what the manifest says its lists and pages show and may leave out. Nobody signs it unread."""
    said = [s for o in declared_obligations(manifest) if o["id"].startswith("view:")
            for s in (f"{o['id'].removeprefix('view:')} shows the records of {o['shows']}", *o["leaves_out"])]
    return "The manifest says what its lists and pages show and what they may leave out:\n" + "".join(f"  {screen.quoted(s)}\n" for s in said) if said else ""


def answer(packet: Mapping, suite: Mapping, *, identity: str, key_id: str, use: str, sign: Callable[[Mapping], Mapping],
           ask: Callable[[str], str] = _tty, replaced: Iterable[Mapping] = ()) -> dict:
    """The QA person's mapping, asked criterion by criterion, and their signature over the whole manifest. ``replaced``: the
    QA person's own list for a manifest that corrects an earlier one (:func:`replacements` derives the rest)."""
    checks = suite["suite"]["checks"]
    listing = "\nThe independent checks:\n" + "".join(f"  {n}. {screen.quoted(c.get('behaviour') or c['id'])}\n" for n, c in enumerate(checks, 1))
    cli, mapping, by_source = set(packet["cli_only_criteria"]), {}, []
    ask(listing + "\nFor each criterion you will be asked which of these checks show it. Press Enter to start ")
    todo = [c for c in sorted(packet["criteria"]) if c not in cli]
    for n, c in enumerate(todo, 1):
        t, note = packet["criteria"][c], ""
        while True:
            a = ask(f"{note}\nCriterion {n} of {len(todo)}\n  Given {screen.quoted(t.get('given'))}\n  when {screen.quoted(t.get('when'))}\n"
                    f"  then {screen.quoted(t.get('then'))}\n"
                    "Which checks show it? Type their numbers with commas, ALL, LIST to see the checks again, or SOURCE if only "
                    "reading the source can show it ").strip()
            nums = [x.strip() for x in a.split(",") if x.strip()]
            if a.upper() == "LIST":
                note = listing
                continue
            if a.upper() == "SOURCE":
                by_source.append(c)
                break
            if a.upper() == "ALL":
                nums = [str(i) for i in range(1, len(checks) + 1)]
            if nums and all(x.isdigit() and 1 <= int(x) <= len(checks) for x in nums):
                mapping[c] = [checks[int(x) - 1]["id"] for x in nums]
                break
            note = "\n>>> Not taken.\n"
    manifest = build_manifest(packet, suite["suite"], mapping, by_source, replaced)
    body = project_attestation_body(manifest, packet, qa_identity=identity, key_id=key_id, attested_at=_now(), use=use,
                                    acceptance={"format": SUITE_FORMAT, "digest": suite["digest"],
                                                "checks": [c["id"] for c in checks]})
    changed = "".join(f"  {r['obligation']} is replaced by {', '.join(r['by'])}: {r['reason']}\n"
                      for r in screen.marked(manifest.get("replacements") or []))
    _confirm(body, ask, ("Changed since the earlier manifest. Another person than you must approve these replacements before the "
                         f"manifest is registered:\n{changed}" if changed else "")
                        + _left_out(manifest) + f"You sign: {len(checks)} independent checks, {len(todo)} criteria mapped ({len(by_source)} left to the "
                        f"source review), {len(cli)} packaging criteria by the build and install journey, "
                        f"{len(packet['prohibitions'])} prohibitions by the source review.")
    return {"format": ANSWER_FORMAT, "manifest": manifest, "signed": dict(sign(body))}


def request_problems(request: Mapping) -> list[str]:
    """Why the runner's replacement request does not show what its QA author signed (checked on the approver's own machine: the
    approver signs the digest of that body, so every shown obligation must follow from it)."""
    if request.get("format") != REPLACEMENT_REQUEST_FORMAT:
        return ["not a replacement request"]
    body, m, packet, rows = request["signed_body"], request["manifest"], request["packet"], request["replaced"]
    out = []
    if record_digest(body) != request["signed_manifest"] or body["project_id"] != request["project_id"]:
        out.append("the signed body is not the one the approval would name")
    if template_digest(m) != body["manifest_digest"]:
        out.append("the manifest shown is not the one its author signed")
    if record_digest(packet) != body["packet_digest"]:
        out.append("the packet shown is not the one its author answered")
    if body["qa"] != request["author"]:
        out.append("it names another author than the signature")
    new, old = {o["id"]: o for o in [*m["journeys"], *(m.get("checks") or []), *declared_obligations(m)]}, {}
    for p in packet.get("previous") or []:
        old.setdefault(p["id"], []).append((p["version"], p["content"]))
    if not rows:                 # one left out here is refused by the plane: the approval names exactly what is shown
        out.append("it shows no replacement")
    if any(withheld(o) is not None for r in rows for o in [*(b["obligation"] for b in r["before"]), *r["after"]]):
        return [*out, "a check is shown by its digest only: give the signed answers of its author (--answers)"]
    for r in rows:
        shown = sorted((b["version"], obligation_content(b["obligation"])) for b in r["before"])
        if shown != sorted(old.get(r["obligation"], [])):
            out.append(f"{r['obligation']} is not shown as it was")
        listed = [(sorted(x["by"]), str(x.get("reason") or "")) for x in m["replacements"] if x["obligation"] == r["obligation"]]
        if listed != [(r["by"], r["reason"])] or r["after"] != [new.get(b) for b in r["by"]]:
            out.append(f"{r['obligation']} is not shown with what replaces it")
    return out


def approve(request: Mapping, *, identity: str, key_id: str, use: str, sign: Callable[[Mapping], Mapping],
            ask: Callable[[str], str] = _tty) -> dict:
    """Another QA reviewer's signed approval of what a colleague's signed manifest replaces (CR-0091)."""
    try:
        why = request_problems(request)
    except (KeyError, TypeError, AttributeError, StopIteration) as e:
        why = [f"the request is malformed ({type(e).__name__})"]
    if not why and named_in(identity, [request["author"]["identity"]]):
        why = [f"{identity} wrote the replacement: its author never approves it"]
    if why:
        raise PolicyDenied("not to be approved: " + "; ".join(why))
    text = "".join(f"\n{screen.quoted(r['obligation'])} is replaced by {screen.quoted(', '.join(r['by']))}\n  the author's reason: {screen.quoted(r['reason'])}\n"
                   + "".join(f"  as it was (v{b['version']}): {json.dumps(b['obligation'], ensure_ascii=False, sort_keys=True)}\n" for b in r["before"])
                   + "".join(f"  now: {json.dumps(o, ensure_ascii=False, sort_keys=True)}\n" for o in r["after"]) for r in request["replaced"])
    note = ""
    while not (reason := ask(f"{note}{text}\nYou did not write this manifest; {request['author']['identity']} did. If each new check still shows "
                             "what the old one had to show, say why the replacement is right (Ctrl-C signs nothing) ").strip()):
        note = "\n>>> Not taken: an approval states its reason.\n"
    body = replacement_approval_body(project_id=request["project_id"], signed_manifest=request["signed_manifest"],
                                     replaced=[r["obligation"] for r in request["replaced"]], reason=reason, qa_identity=identity,
                                     key_id=key_id, approved_at=_now(), use=use)
    _confirm(body, ask, _left_out(request["manifest"]) + f"You approve {len(body['replaced'])} replacements in the manifest {screen.quoted(request['author']['identity'])} signed.")
    return dict(sign(body))


def decide(packet: Mapping, *, identity: str, key_id: str, use: str, sign: Callable[[Mapping], Mapping],
           ask: Callable[[str], str] = _tty) -> dict:
    """The QA person's signed verdict on the evidence packet of a finished run."""
    why = readiness_problems(packet)
    packet, signed = screen.marked(packet), packet                  # shown and signed: two copies
    s = packet.get("session") or {}
    checked = s.get("checks") or {}
    text = (f"\nDelivered commit {(packet.get('delivered') or {}).get('commit')}\n"
            f"Product session {s.get('id')}: {s.get('verdict')}, "
            f"{sum(v == 'PASS' for v in checked.values())} of {len(checked)} checks passed\n"
            f"Isolation: {sorted(set((packet.get('isolation') or {}).values()))}\n"
            f"Runtime manifest signed for: {(packet.get('manifest') or {}).get('use')} use\n"
            + (f"NOTE: a {use} verdict over it does not count\n" if use == "QUALIFIED" and (packet.get("manifest") or {}).get("use") != use else "")
            + "".join(f"NOTE: task {t} is {j['state']}: it delivered nothing\n" for t, j in sorted((packet.get("verification") or {}).items())
                      if j.get("state", "SUCCEEDED") != "SUCCEEDED")
            + "".join(f"NOTE: evidence {e} of task {t} says {o}\n" for t, j in sorted((packet.get("verification") or {}).items())
                      for e, o in sorted((j.get("outcomes") or {}).items()) if o != "PASS" and j.get("state") == "SUCCEEDED")
            + "".join(f"PROBLEM: {screen.quoted(w)}\n" for w in why))
    note = ""
    while True:
        v, _, notes = ask(f"{note}{text}Your verdict: PASS or FAIL, then what you checked on the same line ").partition(" ")
        if v.upper() in ("PASS", "FAIL") and notes.strip() and not (why and v.upper() == "PASS"):
            break
        note = "\n>>> Not taken: " + ("this packet has problems, so only FAIL can be signed.\n" if why and v.upper() == "PASS"
                                      else "start with PASS or FAIL and add what you checked.\n")
    body = verdict_body(signed, verdict=v.upper(), notes=notes.strip(), qa_identity=identity, key_id=key_id, decided_at=_now(),
                        use=use)
    _confirm(body, ask, f"You sign {v.upper()} for this evidence packet.")
    return dict(sign(body))


def key_id_of(key: Path) -> str:
    return parse_public_key(Path(f"{key}.pub").read_text(encoding="utf-8"))[1]


def signed_with(body: Mapping, key: Path) -> dict:
    """``body`` signed on this machine by ssh-keygen, which reads the private key and asks for its passphrase itself."""
    return sign_attestation(body, key)


def main(argv: list[str] | None = None) -> int:
    with screen.safe_screen():
        return _main(argv)


def _main(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.evals.qa_review", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("answer", "approve", "verdict"):
        p = sub.add_parser(name)
        for x in ("--packet", "--identity", "--key", "--use", "--out", *(("--suite",) if name == "answer" else ())):
            p.add_argument(x, required=True)
        if name == "answer":
            p.add_argument("--replacements", help='for a corrected manifest: a JSON file [{"obligation": ID, "by": [ID], "reason": TEXT}]')
        if name == "approve":
            p.add_argument("--answers", nargs="*", default=(), help="the author's signed answers, for a request that shows checks by digest only")
    p = sub.add_parser("check-verdict")
    for x in ("--packet", "--verdict", "--register"):
        p.add_argument(x, required=True)
    a = ap.parse_args(argv)
    packet = json.loads(Path(a.packet).read_text(encoding="utf-8"))
    try:
        if a.cmd == "check-verdict":
            why = verdict_problems(packet, json.loads(Path(a.verdict).read_text(encoding="utf-8")),
                                   QaSignerRegister.load(Path(a.register)), require_use="QUALIFIED")
            print("\n".join(why) or "VALID: a QUALIFIED QA key signed PASS for exactly this packet")
            return 1 if why else 0
        if a.cmd == "approve" and a.answers:
            packet = filled_in(packet, [json.loads(Path(f).read_text(encoding="utf-8"))["manifest"] for f in a.answers])
        key = Path(a.key).expanduser()
        who = {"identity": a.identity, "key_id": key_id_of(key), "use": a.use, "sign": lambda body: signed_with(body, key)}
        got = decide(packet, **who) if a.cmd == "verdict" else approve(packet, **who) if a.cmd == "approve" else answer(
            packet, load_suite(a.suite), **who, replaced=json.loads(Path(a.replacements).read_text(encoding="utf-8")) if a.replacements else ())
        write_json_atomic(Path(a.out), got)
        print(f"signed: {a.out}")
        return 0
    except (AsmhError, OSError, ValueError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["QaManifestChannel", "answer", "approve", "build_manifest", "decide", "key_id_of", "load_suite", "readiness_problems", "request_problems", "signed_with",
           "suite_checks", "suite_problems", "verdict_packet", "verdict_problems"]
