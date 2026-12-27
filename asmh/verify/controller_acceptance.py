"""The independent acceptance suite and the QA person's signed manifest, held by the verification controller's service
(asmh/verify/controller_service.py; CP33-IR04; owner decision I of 2026-12-27). The control plane gets the task, the digests and the outline of the
manifest (asmh/verify/acceptance_suite.py); requests and expected answers stay in the service's state.

  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_acceptance FILE
        # the owner, on the computer of the service: a suite file, a decision.json, or the ANSWERS.json of tools/owner_round.py sign

The owner's command puts the file into the service's directory ``acceptance``, where neither the runner's account nor a candidate reads. Suite files
are found by their hash, which the protected governance ref names; an answer is accepted for exactly the packet the control plane asks about."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, record_digest, thaw, workdirs
from asmh.security import api as S
from asmh.verify import oracles as OR
from asmh.verify.acceptance_suite import ANSWER_FORMAT, load_suite, outline, resolved, suite_problems
from asmh.verify.manifest import obligation_digest

MAX_BYTES = 4_000_000
ROUND_ANSWERS = "asmh-owner-round-answers/1"      # tools/owner_round.py ANSWERS


def _suite(service: Any, *, sha256: str) -> dict[str, Any]:
    path = service.acceptance / f"suite-{sha256}" if sha256.isalnum() else None
    if path is None or not path.is_file():
        raise NotFound("OWNER: the verification service was not given this acceptance suite (tools/setup_zones.md)")
    return load_suite(path, sha256=sha256)


def suite(session: Any, *, sha256: str) -> dict[str, Any]:
    """The task and the digests of the suite with this file hash; none of its checks."""
    return {k: v for k, v in _suite(session.service, sha256=sha256).items() if k != "suite"}


def answer(session: Any, *, packet: Mapping, sha256: str) -> dict[str, Any] | None:
    """The outline of the manifest that a QA person signed for exactly ``packet``, with their signature; None while nobody has answered."""
    from asmh.verify.controller_product import signed_use
    if packet.get("project_id") != session.project:
        raise ValidationError("the QA packet is of another project than this session")
    file = session.service.acceptance / f"answer-{session.project}.json"
    if not os.path.lexists(file):                                  # asked again: the accepted one, whose first answer may have been lost
        old = [e for e in session.service.qa.read(session.project) if e["signed"]["body"]["packet_digest"] == record_digest(thaw(dict(packet)))]
        return {"manifest": outline(old[-1]["manifest"]), "signed": old[-1]["signed"]} if old else None
    try:
        raw = file.read_bytes()
        a = json.loads(raw)
        if not isinstance(a, dict) or a.get("format") != ANSWER_FORMAT or not isinstance(a.get("manifest"), dict) or not isinstance(a.get("signed"), dict):
            raise ValidationError("not a signed QA manifest answer")
        manifest, signed = a["manifest"], a["signed"]
        kept = _suite(session.service, sha256=sha256)
        why = suite_problems(manifest, kept["suite"])
        body = signed.get("body") or {}
        if (body.get("acceptance") or {}).get("digest") != kept["digest"]:
            why.append("it was signed for another acceptance suite")
        if body.get("packet_digest") != record_digest(thaw(dict(packet))):
            why.append("it answers another QA packet: the criteria, prohibitions or design in force are not the ones reviewed")
        profile = (manifest.get("profile") or {}).get("oracles") or []
        why += [f"check {str(c.get('id'))[:80]} is no valid obligation" for c in manifest.get("checks") or [] if OR.check_spec_errors(c, profile)]
        if why:
            raise PolicyDenied("; ".join(why), issues=why)
        signed_use(session, {"project_id": session.project, "requirements_digest": body.get("requirements_digest"), "manifest": manifest}, signed)
    except (AsmhError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        if isinstance(e, (NotFound, Unavailable)):                 # nothing the person did: the answer stays
            raise
        if file.is_dir() and not file.is_symlink():
            workdirs.remove_tree(file)
        else:
            file.unlink()                                          # the person has their own copy; here it would lie unsealed for good
        # what a parser says may quote the file: only this service's own words go out
        why = e.detail if isinstance(e, AsmhError) else f"it cannot be read ({type(e).__name__})" if isinstance(e, OSError) else "it is damaged"
        raise PolicyDenied(f"the signed QA manifest was refused: {why}"[:2000]) from None
    signed = {"body": body, "signature": signed["signature"]}
    session.service.qa.append(session.project, {"manifest": manifest, "signed": signed})
    file.unlink()                                                  # sealed in the log above, under a key that ends with its period
    session.service.ledger(session.project, {"kind": "QA", "session": session.id, "manifest": body["manifest_digest"], "packet": body["packet_digest"],
                                             "by": (body.get("qa") or {}).get("identity"), "suite": kept["digest"]})
    return {"manifest": outline(manifest), "signed": signed}


def full(session: Any, manifest: Mapping) -> dict:
    """The manifest that an outline stands for."""
    held = {obligation_digest(c): c for e in session.service.qa.read(session.project) for c in e["manifest"].get("checks") or []}
    return resolved(manifest, held)


# ---------------------------------------------------------------------------------------------- the owner's command
def give(path: str | os.PathLike, entry: Mapping[str, Any]) -> list[Path]:
    """Put a suite or the signed manifests of an answer into the directory of the service named by ``entry`` (the deployment's "controller")."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValidationError(f"{path} is not a file")
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValidationError(f"{path} is too large for a suite or an answer")
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and doc.get("format") == ROUND_ANSWERS:
        said = doc.get("answers") if isinstance(doc.get("answers"), dict) else {}
        signed = {name.partition("/")[2]: a for name, a in said.items() if name.startswith("qa-manifest/")}
        if not signed:
            raise ValidationError(f"{path} holds no signed runtime manifest (it was given already, or none was signed)")
        put = {f"answer-{_project(a, named)}.json": json.dumps(a).encode() for named, a in signed.items()}
    elif isinstance(doc, dict) and doc.get("format") == ANSWER_FORMAT:
        put = {f"answer-{_project(doc)}.json": raw}
    else:
        put = {f"suite-{hashlib.sha256(raw).hexdigest()}": raw}
    return [_put(name, data, entry) for name, data in sorted(put.items())]


def _project(answer_: Any, named: str | None = None) -> str:
    """The project the signature of the answer names; ``named``: the one its file says, which has to be the same."""
    body = (answer_.get("signed") or {}).get("body") if isinstance(answer_, dict) and answer_.get("format") == ANSWER_FORMAT \
        and isinstance(answer_.get("signed"), dict) else None
    project = str(body.get("project_id")) if isinstance(body, dict) else ""
    if not S.PROJECT_ID.fullmatch(project):
        raise ValidationError("the answer names no project")
    if named not in (None, project):
        raise ValidationError(f"the signed manifest names another project than {str(named)[:40]!r}")
    return project


def _put(name: str, raw: bytes, entry: Mapping[str, Any]) -> Path:
    user, d = pwd.getpwnam(entry["user"]), Path(entry["state"]) / "acceptance"
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != user.pw_uid or st.st_mode & 0o077:
        raise PolicyDenied(f"{d} is not the directory of {entry['user']} alone")
    tmp = d / f".{secrets.token_hex(8)}"
    out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(out, "wb") as f:
        f.write(raw)
        os.fchown(f.fileno(), user.pw_uid, user.pw_gid)
    if name.startswith("suite-"):
        try:
            load_suite(tmp)
        except AsmhError:
            tmp.unlink()
            raise
    os.replace(tmp, d / name)
    return d / name


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Give the verification controller's service an acceptance suite or a signed QA answer (as root)")
    ap.add_argument("file")
    ap.add_argument("--deployment", default=str(S.DEPLOYMENT))
    a = ap.parse_args(argv)
    try:
        S.refuse_foreign_code_as_root()
        got = ", ".join(p.name for p in give(a.file, S.deployment(a.deployment)["controller"]))
    except (AsmhError, OSError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    print(f"the verification service has it as {got}. Now delete {a.file} and every other copy on this computer (an ANSWERS.json that "
          "tools/owner_round.py deliver still needs: afterwards; it takes the private checks out itself).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
